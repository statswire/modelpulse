"""Structured API Schema Capability Diff Scanner (OpenAI OpenAPI, Google Discovery, Anthropic TS SDK).

Parses official API contracts into structured semantic objects (endpoints, parameters,
reasoning/thinking enums, built-in tool types, modalities, and beta headers) and emits
dark-mode `cli-insights` capability cards whenever a genuinely new API capability appears
ahead of public blog announcements. Uses silent initial seeding and never-forget registries.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import pathlib
import re
import tarfile
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

from tracker.cli_insights import build_cli_insights_card
from tracker.scanners import _BASELINES_LOCK, _load_baselines as _locked_load_baselines, _save_baselines as _locked_save_baselines


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
BASELINES_FILE = DATA_DIR / "source_baselines.json"

OPENAI_OPENAPI_URL = "https://raw.githubusercontent.com/openai/openai-openapi/main/openapi.yaml"
OPENAI_OPENAPI_PAGE = "https://github.com/openai/openai-openapi/blob/main/openapi.yaml"
GOOGLE_DISCOVERY_URLS = {
    "v1beta": "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta",
    "v1alpha": "https://generativelanguage.googleapis.com/$discovery/rest?version=v1alpha",
}
ANTHROPIC_SDK_NPM_LATEST = "https://registry.npmjs.org/@anthropic-ai/sdk/latest"


def _load_baselines() -> Dict[str, Any]:
    return _locked_load_baselines()


def _save_baselines(baselines: Dict[str, Any]) -> None:
    with _BASELINES_LOCK:
        fresh = _locked_load_baselines()
        if "api_schema_capabilities" in baselines:
            fresh["api_schema_capabilities"] = baselines["api_schema_capabilities"]
        else:
            fresh.update(baselines)
        _locked_save_baselines(fresh)


def _http_get_bytes(url: str, timeout: int = 25, headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes, Dict[str, str]]:
    hdrs = {"User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, b"", dict(exc.headers or {})
        raise


# ---------------------------------------------------------------------------
# 1. Google Gemini Discovery JSON structured extractor
# ---------------------------------------------------------------------------

def extract_google_discovery_capabilities(doc: Dict[str, Any]) -> Dict[str, List[str]]:
    """Extract structured enums, tools, generation params, and modalities from Gemini Discovery JSON."""
    schemas = doc.get("schemas") if isinstance(doc, dict) else None
    if not isinstance(schemas, dict):
        return {"reasoning_enums": [], "tool_types": [], "request_params": [], "modalities": []}

    reasoning_enums: Set[str] = set()
    tool_types: Set[str] = set()
    request_params: Set[str] = set()
    modalities: Set[str] = set()

    # ThinkingConfig & thinkingLevel enums
    tc = schemas.get("ThinkingConfig") or {}
    tc_props = tc.get("properties") or {}
    for pname in tc_props:
        request_params.add(f"ThinkingConfig.{pname}")
    tl = tc_props.get("thinkingLevel") or {}
    for val in (tl.get("enum") or []):
        if isinstance(val, str) and val and not val.endswith("_UNSPECIFIED"):
            reasoning_enums.add(val)

    # Tool properties (each property is a built-in Gemini tool capability)
    tool_schema = schemas.get("Tool") or {}
    for tname in (tool_schema.get("properties") or {}):
        if isinstance(tname, str) and tname:
            tool_types.add(tname)

    # GenerationConfig properties & responseModalities enum
    gc = schemas.get("GenerationConfig") or {}
    gc_props = gc.get("properties") or {}
    for pname in gc_props:
        if isinstance(pname, str) and pname:
            request_params.add(f"GenerationConfig.{pname}")
    rm = gc_props.get("responseModalities") or {}
    rm_items = rm.get("items") or {}
    for val in (rm_items.get("enum") or []):
        if isinstance(val, str) and val and not val.endswith("_UNSPECIFIED"):
            modalities.add(val)
    mr = gc_props.get("mediaResolution") or {}
    for val in (mr.get("enum") or []):
        if isinstance(val, str) and val and not val.endswith("_UNSPECIFIED"):
            modalities.add(f"mediaResolution:{val}")

    # GenerateContentRequest top-level properties
    gcr = schemas.get("GenerateContentRequest") or {}
    for pname in (gcr.get("properties") or {}):
        if isinstance(pname, str) and pname:
            request_params.add(f"GenerateContentRequest.{pname}")

    return {
        "reasoning_enums": sorted(reasoning_enums),
        "tool_types": sorted(tool_types),
        "request_params": sorted(request_params),
        "modalities": sorted(modalities),
    }


# ---------------------------------------------------------------------------
# 2. OpenAI OpenAPI YAML structured extractor (zero PyYAML dependency)
# ---------------------------------------------------------------------------

def _extract_yaml_component_block(spec_text: str, schema_name: str) -> str:
    """Slice a top-level `components.schemas.<schema_name>:` block (4-space indent in OpenAI spec)."""
    pat = re.compile(rf"^    {re.escape(schema_name)}:\s*$", re.M)
    m = pat.search(spec_text)
    if not m:
        return ""
    start = m.end()
    m_next = re.search(r"^    [A-Za-z0-9_.-]+:\s*$", spec_text[start:], re.M)
    end = start + m_next.start() if m_next else min(len(spec_text), start + 30000)
    return spec_text[start:end]


def _extract_yaml_enum_values(block: str) -> List[str]:
    m = re.search(r"^( +)enum:\s*\n((?:\1  - [^\n]+\n?)+)", block, re.M)
    if not m:
        return []
    vals: List[str] = []
    for line in m.group(2).splitlines():
        v = line.strip().lstrip("-").strip().strip("\"'")
        if v and v != "null":
            vals.append(v)
    return vals


def _extract_yaml_properties(block: str) -> List[str]:
    """Extract immediate property keys under `properties:` inside a YAML schema block."""
    m = re.search(r"^( +)properties:\s*\n", block, re.M)
    if not m:
        return []
    prop_indent = m.group(1) + "  "
    props: List[str] = []
    for line in block[m.end() :].splitlines():
        if not line.strip():
            continue
        lead = len(line) - len(line.lstrip(" "))
        if lead < len(prop_indent):
            break
        if lead == len(prop_indent):
            km = re.match(r"([a-zA-Z0-9_.-]+):", line.strip())
            if km:
                props.append(km.group(1))
    return props


def extract_openai_openapi_capabilities(spec_text: str) -> Dict[str, List[str]]:
    """Extract structured OpenAI API reasoning enums, tool types, request params, and endpoints."""
    if not spec_text:
        return {"reasoning_enums": [], "tool_types": [], "request_params": [], "endpoints": []}

    reasoning_enums: Set[str] = set()
    tool_types: Set[str] = set()
    request_params: Set[str] = set()
    endpoints: Set[str] = set()

    # ReasoningEffort enum
    re_block = _extract_yaml_component_block(spec_text, "ReasoningEffort")
    for v in _extract_yaml_enum_values(re_block):
        reasoning_enums.add(v)

    # ServiceTier enum (e.g. auto, default, flex, scale, priority)
    st_block = _extract_yaml_component_block(spec_text, "ServiceTier")
    for v in _extract_yaml_enum_values(st_block):
        request_params.add(f"service_tier:{v}")

    # CreateResponse / CreateModelResponseProperties / CreateChatCompletionRequest params
    for sname, prefix in (
        ("CreateResponse", "responses"),
        ("CreateModelResponseProperties", "responses"),
        ("ModelResponseProperties", "responses"),
        ("CreateChatCompletionRequest", "chat"),
    ):
        blk = _extract_yaml_component_block(spec_text, sname)
        for p in _extract_yaml_properties(blk):
            request_params.add(f"{prefix}.{p}")

    # Response API tool union (`Tool:` schema `anyOf`/`oneOf` refs)
    tool_blk = _extract_yaml_component_block(spec_text, "Tool")
    for ref in re.findall(r"#/components/schemas/([A-Za-z0-9_]+Tool[A-Za-z0-9_]*)", tool_blk):
        tool_types.add(ref)

    # Top-level API path roots (e.g. /responses, /realtime/sessions, /containers, /videos)
    for m in re.finditer(r"^  (/[a-z][a-z0-9_/-]{1,42}):\s*$", spec_text, re.M):
        path = m.group(1)
        if "{" not in path and path.count("/") <= 2:
            endpoints.add(path)

    return {
        "reasoning_enums": sorted(reasoning_enums),
        "tool_types": sorted(tool_types),
        "request_params": sorted(request_params),
        "endpoints": sorted(endpoints),
    }


# ---------------------------------------------------------------------------
# 3. Anthropic TypeScript SDK `.d.ts` structured extractor
# ---------------------------------------------------------------------------

def extract_anthropic_sdk_capabilities(dts_bundle: Dict[str, str]) -> Dict[str, List[str]]:
    """Extract structured beta headers, dated tool types, effort/thinking enums, and MessageCreate params."""
    betas: Set[str] = set()
    tool_types: Set[str] = set()
    reasoning_enums: Set[str] = set()
    request_params: Set[str] = set()

    for fname, txt in dts_bundle.items():
        if not txt:
            continue
        # Beta headers
        for b in re.findall(r"'([a-z][a-z0-9-]{3,50}-202[56789]-\d{2}-\d{2})'", txt):
            betas.add(b)
        # Versioned built-in tool types (e.g. computer_20251124, agent_toolset_20260401, memory_toolset_20261030)
        for t in re.findall(r"type:\s*'([a-z][a-z0-9_]{2,35}_202[456789]\d{4})'", txt):
            tool_types.add(t)
        # Effort / ThinkingConfig types
        for em in re.finditer(r"export type [A-Za-z0-9_]*(?:Effort|ThinkingConfig)[A-Za-z0-9_]*\s*=\s*([^;]{4,240});", txt):
            for lit in re.findall(r"'([a-z][a-z0-9_-]{1,30})'", em.group(1)):
                reasoning_enums.add(lit)
        # MessageCreateParamsBase properties
        if fname.endswith("messages.d.ts"):
            mb = re.search(r"export interface (?:Beta)?MessageCreateParamsBase\s*\{(.*?)\n\}", txt, re.S)
            if mb:
                for pm in re.finditer(r"^  ([a-z][a-z0-9_]{1,40})\??:", mb.group(1), re.M):
                    request_params.add(f"messages.{pm.group(1)}")

    return {
        "beta_headers": sorted(betas),
        "tool_types": sorted(tool_types),
        "reasoning_enums": sorted(reasoning_enums),
        "request_params": sorted(request_params),
    }


# ---------------------------------------------------------------------------
# Unified Scanner
# ---------------------------------------------------------------------------

def _build_capability_insights(
    provider_label: str,
    fresh: Dict[str, List[str]],
    max_items: int = 4,
) -> List[Dict[str, str]]:
    """Convert structured API schema deltas into crisp, deterministic Insights bullets."""
    spec_rows = [
        ("reasoning_enums", "Reasoning & Effort Enums", "New reasoning/thinking enum"),
        ("beta_headers", "API Beta Headers", "New API beta header"),
        ("tool_types", "Built-in API Tool Types", "New API tool type"),
        ("modalities", "API Modalities", "New API modality"),
        ("endpoints", "New API Endpoints", "New API endpoint"),
        ("request_params", "API Request Parameters", "New API request parameter"),
    ]
    insights: List[Dict[str, str]] = []
    for key, topic, singular in spec_rows:
        items = fresh.get(key) or []
        if not items:
            continue
        sample = ", ".join(f"`{x}`" for x in items[:4])
        extra = f" (+{len(items) - 4} more)" if len(items) > 4 else ""
        label = f"{singular}s" if len(items) > 1 else singular
        insights.append(
            {
                "topic": topic,
                "text": f"{label} {sample}{extra} **added to live {provider_label} API schema**.",
            }
        )
        if len(insights) >= max_items:
            break
    return insights


class ApiSchemaCapabilityScanner:
    """
    Monitors structured OpenAI OpenAPI, Google Gemini Discovery, and Anthropic TS SDK
    contracts for new API parameters, reasoning enums, tool types, modalities, and endpoints.
    """

    def _diff_provider(
        self,
        *,
        state: Dict[str, Any],
        prov_key: str,
        tool_slug: str,
        tool_name: str,
        provider_slug: str,
        provider_name: str,
        accent_color: str,
        evidence: str,
        source_text: str,
        link_label: str,
        link_url: str,
        version_label: str,
        extracted: Dict[str, List[str]],
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        pstate: Dict[str, Any] = state.setdefault(prov_key, {})
        prev_seen: Set[str] = set(pstate.get("seen_tokens") or [])
        prev_ver = str(pstate.get("latest_version") or "")
        prev_card = pstate.get("latest_card")

        curr_tokens: Set[str] = set()
        for cat, vals in extracted.items():
            for v in vals:
                curr_tokens.add(f"{cat}:{v}")

        if not curr_tokens:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        # One-time silent baseline seed
        if not prev_seen:
            pstate["seen_tokens"] = sorted(curr_tokens)
            pstate["latest_version"] = version_label
            pstate["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        fresh: Dict[str, List[str]] = {}
        for cat, vals in extracted.items():
            added = [v for v in vals if f"{cat}:{v}" not in prev_seen]
            if added:
                fresh[cat] = added

        changed = bool(fresh) or (version_label and version_label != prev_ver)
        if changed:
            pstate["seen_tokens"] = sorted(prev_seen | curr_tokens)
            pstate["latest_version"] = version_label

        if fresh:
            insights = _build_capability_insights(provider_name, fresh, max_items=4)
            if insights:
                card = build_cli_insights_card(
                    tool_slug=tool_slug,
                    tool_name=tool_name,
                    provider_slug=provider_slug,
                    provider_name=provider_name,
                    accent_color=accent_color,
                    old_version=prev_ver or "baseline",
                    new_version=version_label,
                    insights=insights,
                    evidence=evidence,
                    source_text=source_text,
                    links=[{"label": link_label, "url": link_url}],
                    detected_at=datetime.now(timezone.utc).isoformat(),
                    icon_slug=provider_slug,
                    scanner_name="api-schema-diff",
                )
                pstate["latest_card"] = card
                return card, True

        return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), changed

    def _scan_google(self, state: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
        merged: Dict[str, Set[str]] = {
            "reasoning_enums": set(),
            "tool_types": set(),
            "request_params": set(),
            "modalities": set(),
        }
        revs: List[str] = []
        for ver, url in GOOGLE_DISCOVERY_URLS.items():
            try:
                st, body, _ = _http_get_bytes(url, timeout=18)
                if st == 200 and body:
                    doc = json.loads(body.decode("utf-8", errors="replace"))
                    if doc.get("revision"):
                        revs.append(f"{ver}:{doc['revision']}")
                    caps = extract_google_discovery_capabilities(doc)
                    for k, vals in caps.items():
                        merged[k].update(vals)
            except Exception as exc:
                print(f"[ApiSchemaScanner] Google Discovery {ver} warning: {exc}")
        ver_label = ",".join(revs) if revs else datetime.now(timezone.utc).strftime("%Y.%m.%d")
        return self._diff_provider(
            state=state,
            prov_key="google",
            tool_slug="google-api-schema",
            tool_name="Gemini API Schema",
            provider_slug="google",
            provider_name="Google",
            accent_color="#4285F4",
            evidence="generativelanguage.googleapis.com/$discovery/rest (v1alpha + v1beta)",
            source_text="official Google Gemini API Discovery schema.",
            link_label="Gemini Discovery v1beta",
            link_url=GOOGLE_DISCOVERY_URLS["v1beta"],
            version_label=ver_label,
            extracted={k: sorted(v) for k, v in merged.items()},
        )

    def _scan_openai(self, state: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
        pstate = state.get("openai") or {}
        hdrs = {"If-None-Match": pstate["etag"]} if pstate.get("etag") else None
        st, body, resp_hdrs = _http_get_bytes(OPENAI_OPENAPI_URL, timeout=25, headers=hdrs)
        if st == 304:
            prev_card = pstate.get("latest_card")
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False
        spec_txt = body.decode("utf-8", errors="ignore")
        caps = extract_openai_openapi_capabilities(spec_txt)
        ver_m = re.search(r"^\s*version:\s*['\"]?([0-9][0-9A-Za-z._-]+)['\"]?", spec_txt[:2000], re.M)
        ver_label = ver_m.group(1) if ver_m else datetime.now(timezone.utc).strftime("%Y.%m.%d")
        card, changed = self._diff_provider(
            state=state,
            prov_key="openai",
            tool_slug="openai-api-schema",
            tool_name="OpenAI API Schema",
            provider_slug="openai",
            provider_name="OpenAI",
            accent_color="#10b981",
            evidence="openai/openai-openapi openapi.yaml (structured schema diff)",
            source_text="official OpenAI OpenAPI specification.",
            link_label="OpenAI OpenAPI spec",
            link_url=OPENAI_OPENAPI_PAGE,
            version_label=ver_label,
            extracted=caps,
        )
        new_etag = resp_hdrs.get("ETag") or resp_hdrs.get("etag") or ""
        if new_etag and state.get("openai", {}).get("etag") != new_etag:
            state.setdefault("openai", {})["etag"] = new_etag
            changed = True
        return card, changed

    def _scan_anthropic(self, state: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
        st, body, _ = _http_get_bytes(ANTHROPIC_SDK_NPM_LATEST, timeout=15)
        if st != 200 or not body:
            return None, False
        meta = json.loads(body.decode("utf-8"))
        ver = str(meta.get("version") or "").strip()
        tarball = str((meta.get("dist") or {}).get("tarball") or "").strip()
        pstate = state.get("anthropic") or {}
        if ver and pstate.get("seen_tokens") and pstate.get("latest_version") == ver:
            prev_card = pstate.get("latest_card")
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False
        if not ver or not tarball:
            return None, False

        _, tgz, _ = _http_get_bytes(tarball, timeout=30)
        dts_bundle: Dict[str, str] = {}
        with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as tf:
            for m in tf.getmembers():
                if m.isfile() and m.name.endswith(".d.ts") and ("messages" in m.name or "beta" in m.name):
                    fobj = tf.extractfile(m)
                    if fobj:
                        dts_bundle[m.name] = fobj.read().decode("utf-8", errors="replace")
        caps = extract_anthropic_sdk_capabilities(dts_bundle)
        return self._diff_provider(
            state=state,
            prov_key="anthropic",
            tool_slug="anthropic-api-schema",
            tool_name="Anthropic API Schema",
            provider_slug="anthropic",
            provider_name="Anthropic",
            accent_color="#f97316",
            evidence=f"@anthropic-ai/sdk@{ver} TypeScript API definitions",
            source_text="official Anthropic TypeScript SDK release.",
            link_label="@anthropic-ai/sdk npm",
            link_url="https://www.npmjs.com/package/@anthropic-ai/sdk?activeTab=versions",
            version_label=ver,
            extracted=caps,
        )

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state: Dict[str, Any] = baselines.setdefault("api_schema_capabilities", {})
        cards: List[Dict[str, Any]] = []
        any_changed = False

        for name, fn in (
            ("google", self._scan_google),
            ("openai", self._scan_openai),
            ("anthropic", self._scan_anthropic),
        ):
            try:
                card, ch = fn(state)
                if ch:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[ApiSchemaScanner] {name} warning: {exc}")

        if any_changed:
            _save_baselines(baselines)
        return cards
