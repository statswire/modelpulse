"""Public artifact readers for the observation lane. No package code is executed."""
import ast
import base64
import hashlib
import html
import json
import re
from typing import Any, Callable
from urllib.parse import urlsplit

from tracker.intelligence import archive_members, verify_digest

RAW = "https://raw.githubusercontent.com/"
OPENAI = RAW + "openai/openai-python/main/src/openai/types/shared/"
GALLERY = "https://api.github.com/repos/google-ai-edge/gallery/contents/model_allowlists"
PYPI = {"whisper": "openai-whisper", "tiktoken": "tiktoken"}
NPM = {
    "genkit": "@genkit-ai/google-genai",
    "workers": "@cloudflare/workers-types",
    "google-genai-js": "@google/genai",
}
PACKAGE_HISTORY = {
    "openai-python": ("https://pypi.org/pypi/openai/json", "pypi"),
    "anthropic-python": ("https://pypi.org/pypi/anthropic/json", "pypi"),
    "google-genai-python": ("https://pypi.org/pypi/google-genai/json", "pypi"),
    "xai-sdk-python": ("https://pypi.org/pypi/xai-sdk/json", "pypi"),
    "mistralai-python": ("https://pypi.org/pypi/mistralai/json", "pypi"),
    "openai-node": ("https://registry.npmjs.org/openai", "npm"),
    "anthropic-node": ("https://registry.npmjs.org/@anthropic-ai/sdk", "npm"),
    "google-genai-node": ("https://registry.npmjs.org/@google/genai", "npm"),
    "mistralai-node": ("https://registry.npmjs.org/@mistralai/mistralai", "npm"),
    "google-antigravity": ("https://pypi.org/pypi/google-antigravity/json", "pypi"),
    "openai-go": ("https://proxy.golang.org/github.com/openai/openai-go/@v/list", "go"),
}
TYPES = {"openai-chat": "ChatModel", "openai-responses": "ResponsesModel",
         "anthropic-models": "ModelParam", "openai-reasoning": "ReasoningEffort"}
TS_TYPES = {
    "anthropic-js-models": ("Model", "Model"),
    "xai-ts-models": ("KnownModelId", "KnownModelId"),
}
ARTIFACTS = {
    "edge-gallery": (GALLERY, 1),
    "bedrock-cdk": (RAW + "aws/aws-cdk/main/packages/aws-cdk-lib/aws-bedrock/lib/foundation-model.ts", 6),
    "openai-chat": (OPENAI + "chat_model.py", 1),
    "openai-go-chat": (RAW + "openai/openai-go/main/shared/shared.go", 6),
    "openai-js-chat": (RAW + "openai/openai-node/master/src/resources/shared.ts", 6),
    "openai-responses": (OPENAI + "responses_model.py", 1),
    "openai-reasoning": (OPENAI + "reasoning_effort.py", 1),
    "anthropic-models": (RAW + "anthropics/anthropic-sdk-python/main/src/anthropic/types/model_param.py", 1),
    "anthropic-js-models": (RAW + "anthropics/anthropic-sdk-typescript/main/src/resources/messages/messages.ts", 6),
    "xai-ts-models": (RAW + "xai-org/xai-sdk-ts/main/src/models.ts", 6),
    **{k: (f"https://pypi.org/pypi/{name}/json", 24) for k, name in PYPI.items()},
    **{k: ("https://registry.npmjs.org/" + name.replace("/", "%2f") + "/latest",
           1 if k == "genkit" else (6 if k == "google-genai-js" else 24)) for k, name in NPM.items()},
    "xai-releases": ("https://docs.grok.com/developers/release-notes.md", 12),
    "xai-models": ("https://docs.grok.com/developers/models.md", 6),
    "meta-models": ("https://dev.meta.ai/docs/overview", 24),
    "mistral-releases": ("https://docs.mistral.ai/llms/resources/release-notes/llms.txt", 12),
    "mistral-models": ("https://docs.mistral.ai/llms/models/llms.txt", 6),
    "antigravity-releases": ("https://antigravity.google/api/releases.json", 1),
    "antigravity-models": ("https://antigravity.google/docs/models.md", 6),
}


def _row(identifier: str, scope: str, kind: str, **metadata: Any) -> dict:
    return {"id": identifier, "scope": scope, "kind": kind, "metadata": metadata}


def _chat_literals(source: str, body: bytes) -> list[dict]:
    text = body.decode()
    if source == "openai-go-chat":
        block = re.search(r"^type ChatModel = string\s+const \(\s*(.*?)^\)", text, re.M | re.S)
        declarations = block[1].splitlines() if block else []
        pattern = r'ChatModel\w+\s+ChatModel\s*=\s*"([\w.-]+)"'
    else:
        block = re.search(r"^export type ChatModel\s*=\s*\|?([^;]+);", text, re.M)
        declarations = block[1].split("|") if block else []
        pattern = r"'([\w.-]+)'"
    rows = []
    deprecated = False
    for declaration in declarations:
        if source == "openai-go-chat" and declaration.strip().startswith("//"):
            deprecated |= declaration.strip().startswith("// Deprecated:")
            continue
        match = re.fullmatch(pattern, declaration.strip())
        if not match:
            raise ValueError("Unexpected ChatModel declaration")
        rows.append(_row(match[1], "ChatModel", "sdk_literal", sdk_type="ChatModel"))
        if deprecated:
            rows[-1]["metadata"]["deprecated"] = True
            deprecated = False
    if not rows:
        raise ValueError("Missing ChatModel declarations")
    return rows


def _assignments(payload: bytes) -> dict[str, ast.expr]:
    found = {}
    for node in ast.parse(payload).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(target, ast.Name):
                found[target.id] = node.value
    return found


def _python_rows(source: str, payload: bytes) -> list[dict]:
    assignments = _assignments(payload)
    rows = []
    if source in TYPES:
        symbol = TYPES[source]
        for node in ast.walk(assignments[symbol]):
            if isinstance(node, ast.Subscript) and ast.unparse(node.value).split(".")[-1] == "Literal":
                for item in ast.walk(node.slice):
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        kind = "reasoning_capability" if symbol == "ReasoningEffort" else "sdk_literal"
                        rows.append(_row(item.value, symbol, kind, sdk_type=symbol))
    elif source == "whisper":
        for alias, url in ast.literal_eval(assignments["_MODELS"]).items():
            digest, filename = urlsplit(url).path.split("/")[-2:]
            if not re.fullmatch("[a-f0-9]{64}", digest):
                raise ValueError("Missing checkpoint digest")
            rows.append(_row(alias, "whisper", "checkpoint_alias", expected_sha256=digest, filename=filename))
    else:
        for symbol, kind in (("MODEL_TO_ENCODING", "tokenizer"), ("MODEL_PREFIX_TO_ENCODING", "tokenizer_prefix")):
            for key, encoding in ast.literal_eval(assignments[symbol]).items():
                rows.append(_row(key, symbol, kind, encoding=encoding))
    return rows


def _gallery_rows(payload: bytes) -> list[dict]:
    rows = []

    def visit(value: Any, platform: str) -> None:
        if isinstance(value, list):
            for child in value:
                visit(child, platform)
        elif isinstance(value, dict):
            if value.get("modelId") and value.get("modelFile"):
                fields = {k: v for k, v in value.items() if k not in {"modelId", "description", "modelFile"}}
                rows.append(_row(value["modelId"], f"{platform}:{value['modelFile']}", "client_build",
                                 model_file=value["modelFile"], settings=fields))
            else:
                for key, child in value.items():
                    visit(child, key if key.lower() in {"android", "ios", "web"} else platform)

    # Some published allowlists include trailing commas. Preserve quoted values.
    text = re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[\]}])', lambda m: m[1] or "", payload.decode())
    visit(json.loads(text), "gallery")
    return rows


def _ts_type_literals(source: str, body: bytes) -> list[dict]:
    symbol, scope = TS_TYPES[source]
    text = body.decode("utf-8", "replace")
    match = re.search(rf"export\s+type\s+{re.escape(symbol)}\s*=\s*([\s\S]*?);", text)
    if not match:
        raise ValueError(f"Missing TypeScript {symbol} declaration")
    seen: set[str] = set()
    rows = []
    for raw_lit in re.findall(r"""['"]([a-zA-Z0-9][a-zA-Z0-9_./:-]{1,119})['"]""", match[1]):
        if raw_lit in seen or raw_lit == "string":
            continue
        seen.add(raw_lit)
        rows.append(_row(raw_lit, scope, "sdk_literal", sdk_type=symbol))
    if not rows:
        raise ValueError(f"Empty TypeScript {symbol} declaration")
    return rows


def _package_rows(source: str, url: str, payload: bytes) -> list[dict]:
    suffixes = {
        "genkit": ("package/src/googleai/gemini.ts", "package/src/vertexai/gemini.ts",
                   "package/lib/googleai/gemini.js", "package/lib/vertexai/gemini.js"),
        "workers": ("package/index.d.ts",),
        "google-genai-js": ("package/dist/vertex_internal/index.d.ts",),
        "whisper": ("/whisper/__init__.py",),
        "tiktoken": ("/tiktoken/model.py",),
    }[source]
    rows = []
    files = {}
    for path, body in archive_members(payload, url, download_limit=16 << 20, expanded_limit=128 << 20,
                                      member_limit=8 << 20, member_suffixes=suffixes):
        if path in files:
            raise ValueError("Duplicate archive member")
        files[path] = body
    if source == "genkit":
        suffixes = suffixes[:2] if all(p in files for p in suffixes[:2]) else suffixes[2:]
        files = {k: files[k] for k in suffixes if k in files}
    if len(files) != len(suffixes):
        raise ValueError("Incomplete package")
    for path, body in files.items():
        if source in PYPI:
            records = _python_rows(source, body)
        elif source == "workers":
            bindings = re.findall(r"""["'](@cf/[\w./:-]+)["']\s*:\s*([\w$]+)""", body.decode())
            records = [_row(route, "AiModels", "hosted_offer", binding=typ) for route, typ in bindings]
        elif source == "google-genai-js":
            text = body.decode("utf-8", "replace")
            records = []
            seen_keys: set[tuple[str, str, str]] = set()
            enum_m = re.search(r"enum\s+ThinkingLevel\s*\{([\s\S]*?)\}", text)
            if enum_m:
                for val in re.findall(r"""=\s*["']([A-Z0-9_]+)["']""", enum_m.group(1)):
                    key = (val, "ThinkingLevel", "reasoning_capability")
                    if key not in seen_keys:
                        seen_keys.add(key)
                        records.append(_row(val, "ThinkingLevel", "reasoning_capability", sdk_type="ThinkingLevel"))
            for mid in sorted(set(re.findall(r"""['"`](gemini-[a-z0-9][a-z0-9.-]{1,80})['"`]""", text))):
                key = (mid, "google-genai-js", "sdk_literal")
                if key not in seen_keys:
                    seen_keys.add(key)
                    records.append(_row(mid, "google-genai-js", "sdk_literal", sdk_type="string"))
        else:
            adapter = path.split("/")[-2]
            routes = sorted(set(re.findall(r"""['"`](gemini-[\w.-]+)['"`]""", body.decode())))
            records = [_row(route, adapter, "adapter_route", adapter=adapter) for route in routes]
        if not records:
            raise ValueError("Missing package declarations")
        for record in records:
            record["metadata"]["member"] = path.split("/", 1)[1]
        rows.extend(records)
    return rows


def _parse_xai_releases(body: bytes) -> list[dict]:
    raw = body.decode("utf-8", "ignore")
    plain = html.unescape(re.sub(r"<[^>]+>", " ", raw))
    section = ""
    by_id: dict[str, dict] = {}
    for line in plain.splitlines():
        clean_line = re.sub(r"\s+", " ", line).strip()
        if not clean_line:
            continue
        if clean_line.startswith("### "):
            section = clean_line.lstrip("# ").strip()
        elif clean_line.startswith("## "):
            section = clean_line.lstrip("# ").strip()
        for match in re.finditer(r"(?i)\b(grok-(?:[a-z0-9][a-z0-9_.:-]*-)?[a-z0-9][a-z0-9_.:-]*)\b", clean_line):
            ident = match[1].strip(".,:;()[]{}").lower()
            if not ident or len(ident) < 6:
                continue
            context = clean_line[max(0, match.start() - 180):match.end() + 180]
            if ident not in by_id:
                by_id[ident] = _row(
                    ident,
                    "xai",
                    "alias_transition",
                    evidence_context=context[:600],
                    release_status="mentioned",
                    sections=[section] if section else [],
                )
            else:
                meta = by_id[ident]["metadata"]
                if section and section not in meta["sections"] and len(meta["sections"]) < 5:
                    meta["sections"].append(section)
    rows = list(by_id.values())
    if not rows:
        raise ValueError("Missing xAI release identifier")
    return rows


def _parse_xai_models(body: bytes) -> list[dict]:
    text = body.decode("utf-8", "replace")
    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    section = ""
    headers: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            headers = []
            continue
        if not line.startswith("|"):
            continue
        cells = [html.unescape(re.sub(r"<[^>]+>", " ", c)).strip() for c in line.strip("|").split("|")]
        if not cells or all(set(c) <= {"-", ":", " "} for c in cells):
            continue
        first_l = cells[0].lower()
        if first_l in ("model", "mode"):
            headers = [c.lower() for c in cells]
            continue
        model_cell = cells[0]
        m_id = re.search(r"(grok-[a-z0-9._-]+)", model_cell, re.I)
        if not m_id:
            continue
        ident = m_id.group(1).lower()
        tier_m = re.search(r"\(([^)]*prompt tokens[^)]*)\)", model_cell, re.I)
        tier = tier_m.group(1).strip() if tier_m else ""
        norm_tier = tier.lower().replace("≥", "ge ").replace(">=", "ge ").replace("≤", "le ").replace("<=", "le ").replace("<", "lt ").replace(">", "gt ")
        scope = "xai:" + re.sub(r"[^a-z0-9]+", "_", norm_tier).strip("_") if tier else "xai"
        deprecated = "deprecated" in model_cell.lower()
        meta: dict[str, Any] = {"section": section}
        if tier:
            meta["prompt_tier"] = tier
        if deprecated:
            meta["deprecated"] = True
        for h, val in zip(headers[1:], cells[1:]):
            clean_val = " ".join(val.split())
            if not clean_val:
                continue
            if "context" in h:
                meta["context_window"] = clean_val
            elif h.startswith("input"):
                meta["pricing_input"] = clean_val
            elif "cached" in h:
                meta["pricing_cached"] = clean_val
            elif h.startswith("output"):
                meta["pricing_output"] = clean_val
            elif "cost" in h:
                meta["cost"] = clean_val
        key = (ident, scope, "pricing")
        if key not in seen:
            seen.add(key)
            rows.append(_row(ident, scope, "pricing", **meta))
    if not rows:
        raise ValueError("Missing xAI model pricing entries")
    return rows


def _parse_mistral_releases(body: bytes) -> list[dict]:
    raw = body.decode("utf-8", "ignore")
    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    # Format 1: llms.txt structured bullets "- 2026-12-17 — [Title](/llms/resources/release-notes/<slug>/llms.txt) (Category · Area)"
    llms_pat = re.compile(
        r"^\s*-\s*(\d{4}-\d{2}-\d{2})\s*[—-]\s*\[([^\]]+)\]\(([^)]+)\)(?:\s*\(([^)]+)\))?"
    )
    for line in raw.splitlines():
        m = llms_pat.match(line)
        if not m:
            continue
        pub_date, title, rel_url, tag_blob = m.group(1), m.group(2).strip(), m.group(3).strip(), (m.group(4) or "").strip()
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
        if not slug:
            continue
        key = (slug, "mistral", "product_release")
        if key in seen:
            continue
        seen.add(key)
        entry_url = f"https://docs.mistral.ai{rel_url}" if rel_url.startswith("/") else rel_url
        rows.append(_row(
            slug,
            "mistral",
            "product_release",
            title=title,
            published_at=pub_date,
            category=tag_blob,
            entry_url=entry_url,
            evidence_context=line.strip()[:600],
        ))

    if rows:
        return rows

    # Format 2: HTML / Markdown headings fallback (preserves offline test fixtures)
    text = html.unescape(re.sub(r"<[^>]+>", "\n", raw))
    titles = re.findall(r"(?im)^#{1,3}\s*(.+(?:Studio|General Availability|release|Workflows).*)$", text)
    if not titles:
        flat = re.sub(r"\s+", " ", text)
        titles = re.findall(
            r"(?i)\b((?:[A-Z][A-Za-z0-9 -]{2,80})?(?:Studio|General Availability|Workflows)\b(?:[A-Z][A-Za-z0-9 -]{0,80}|[a-z0-9 -]{0,80}))",
            flat,
        )
    else:
        flat = re.sub(r"\s+", " ", text)
    for title in titles:
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
        if not slug:
            continue
        key = (slug, "mistral", "product_release")
        if key in seen:
            continue
        seen.add(key)
        idx = flat.find(title.strip())
        ctx = flat[max(0, idx - 180):idx + 600] if idx >= 0 else title.strip()
        rows.append(_row(slug, "mistral", "product_release", title=title.strip(), evidence_context=ctx))
    if not rows:
        raise ValueError("Missing Mistral release notice")
    return rows


def _parse_mistral_models(body: bytes) -> list[dict]:
    text = body.decode("utf-8", "replace")
    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    section = ""
    line_re = re.compile(r"^\s*-\s*\[([^\]]+)\]\(([^)]+)\)\s*(?:\(([^)]+)\))?\s*:?\s*(.*)$")
    for raw_line in text.splitlines():
        if raw_line.startswith("## "):
            section = raw_line.lstrip("# ").strip()
            continue
        m = line_re.match(raw_line)
        if not m:
            continue
        display_name, href, paren_blob, desc = m.group(1).strip(), m.group(2).strip(), (m.group(3) or ""), m.group(4).strip()
        backticks = [bt.strip().lower() for bt in re.findall(r"`([^`]+)`", paren_blob) if bt.strip()]
        if not backticks:
            slug_m = re.search(r"/llms/models/([a-z0-9.-]+)/llms\.txt", href)
            if slug_m:
                backticks = [slug_m.group(1).lower()]
        if not backticks:
            continue
        ctx_m = re.search(r"\b(\d+(?:\.\d+)?[KM])\s*context\b", paren_blob + " " + desc, re.I)
        ver_m = re.match(r"^(v?[0-9]+(?:\.[0-9]+)*(?:-[a-z0-9.-]+)?)\s*·", paren_blob, re.I)
        param_m = re.search(r"\b(\d+(?:\.\d+)?[BM])\s*\((\d+(?:\.\d+)?[BM])\s*active\)", desc, re.I)
        arch = "MoE" if ("moe" in desc.lower() or "mixture-of-experts" in desc.lower()) else ""
        doc_url = f"https://docs.mistral.ai{href}" if href.startswith("/") else href
        for ident in backticks:
            key = (ident, "mistral", "model_metadata")
            if key in seen:
                continue
            seen.add(key)
            meta: dict[str, Any] = {
                "display_name": display_name,
                "section": section,
                "aliases": [a for a in backticks if a != ident],
                "doc_url": doc_url,
            }
            if ctx_m:
                meta["context_window"] = ctx_m.group(1).upper()
            if ver_m:
                meta["version"] = ver_m.group(1)
            if param_m:
                meta["total_params"] = param_m.group(1).upper()
                meta["active_params"] = param_m.group(2).upper()
            if arch:
                meta["architecture"] = arch
            if desc:
                meta["summary"] = desc[:300]
            rows.append(_row(ident, "mistral", "model_metadata", **meta))
    if not rows:
        raise ValueError("Missing Mistral model catalog entries")
    return rows


def _parse_antigravity_releases(body: bytes) -> list[dict]:
    doc = json.loads(body.decode("utf-8", "replace"))
    if not isinstance(doc, dict) or not isinstance(doc.get("latest"), dict):
        raise ValueError("Invalid antigravity releases.json payload")
    content_hash = str(doc.get("contentHash") or "")
    by_key: dict[tuple[str, str, str], dict] = {}

    for prod, meta in doc["latest"].items():
        if not isinstance(meta, dict) or not meta.get("version"):
            continue
        ver = str(meta["version"]).strip()
        ident = f"antigravity-{prod}" if prod != "models" else ver
        kind = "official_announcement" if prod == "models" else "client_build"
        row = _row(
            ident,
            f"antigravity:{prod}",
            kind,
            product=str(prod),
            version=ver,
            published_at=str(meta.get("date") or ""),
            url=str(meta.get("url") or ""),
            content_hash=content_hash,
        )
        by_key[(row["id"], row["scope"], row["kind"])] = row

    for rel in (doc.get("releases") or []):
        if not isinstance(rel, dict) or not rel.get("version"):
            continue
        if not (rel.get("isModelLaunch") or rel.get("product") == "models"):
            continue
        ident = str(rel["version"]).strip()
        row = _row(
            ident,
            "antigravity:models",
            "official_announcement",
            product=str(rel.get("product") or "models"),
            version=ident,
            published_at=str(rel.get("date") or ""),
            url=str(rel.get("url") or ""),
            description=str(rel.get("description") or "")[:240],
            is_model_launch=bool(rel.get("isModelLaunch")),
        )
        by_key[(row["id"], row["scope"], row["kind"])] = row

    if not by_key:
        raise ValueError("Missing Antigravity release entries")
    return list(by_key.values())


def _parse_antigravity_models(body: bytes) -> list[dict]:
    text = html.unescape(body.decode("utf-8", "replace"))
    by_key: dict[tuple[str, str, str], dict] = {}
    has_ok = lambda c: "✅" in c
    has_no = lambda c: "❌" in c

    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cols = [c.strip() for c in s.strip("|").split("|")]
        if len(cols) < 5:
            continue
        first_col = re.sub(r"!\[[^\]]*\]\([^)]+\)", "", cols[0])
        first_col = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", first_col)
        first_col = re.sub(r"\*+", "", first_col).strip()
        low = first_col.lower()
        if not first_col or low == "model" or set(first_col) <= {"-", ":"}:
            continue
        if not any(has_ok(c) or has_no(c) for c in cols[1:5]):
            continue
        slug = re.sub(r"\s*\([^)]*\)\s*", " ", first_col).strip()
        ident = re.sub(r"[^a-z0-9.]+", "-", slug.lower()).strip("-")
        if not ident:
            continue
        tiers = {
            "free_plus": has_ok(cols[1]),
            "ai_pro": has_ok(cols[2]),
            "ai_ultra": has_ok(cols[3]),
            "enterprise": has_ok(cols[4]),
        }
        eligible = [t for t, v in tiers.items() if v]
        row = _row(
            ident,
            "antigravity:models-doc",
            "model_availability",
            display_name=first_col,
            tiers=tiers,
            eligible_plans=eligible,
        )
        by_key[(row["id"], row["scope"], row["kind"])] = row

    # Capture documented Thinking levels & CLI effort tokens
    doc_levels = sorted(
        {m.lower() for m in re.findall(r"\b(MINIMAL|LOW|MEDIUM|HIGH|EXTRA_HIGH|XHIGH|MAX)\b", text)}
    )
    if by_key and doc_levels:
        row = _row("antigravity-thinking-levels", "antigravity:models-doc", "reasoning_capability", levels=doc_levels)
        by_key[(row["id"], row["scope"], row["kind"])] = row

    if not by_key:
        raise ValueError("Missing Antigravity model matrix rows")
    return list(by_key.values())


def parse_artifact(source: str, body: bytes, download: Callable[[str], bytes],
                   previous: dict) -> tuple[list[dict] | None, dict]:
    """None means a previously verified immutable payload is still selected."""
    url = ARTIFACTS[source][0]
    proof = {"url": url, "sha256": hashlib.sha256(body).hexdigest(), "verification": "public_source"}
    if source in TYPES:
        return _python_rows(source, body), proof
    if source in TS_TYPES:
        return _ts_type_literals(source, body), proof
    if source in {"openai-go-chat", "openai-js-chat"}:
        return _chat_literals(source, body), proof
    if source == "xai-releases":
        return _parse_xai_releases(body), proof
    if source == "xai-models":
        return _parse_xai_models(body), proof
    if source == "antigravity-releases":
        return _parse_antigravity_releases(body), proof
    if source == "antigravity-models":
        return _parse_antigravity_models(body), proof
    if source == "meta-models":
        text = body.decode("utf-8", "ignore")
        by_id: dict[str, dict] = {}
        for edition in re.findall(r"(?i)Muse\s+(Wonder|Spark|Spark\s+Open|Code)", text):
            edition = re.sub(r"\s+", "-", edition)
            edition_lower = edition.lower()
            ident = f"muse-{edition_lower}"
            by_id.setdefault(ident, _row(ident, "meta", "model_family",
                             edition=edition, distribution="open_weight" if "spark-open" in edition_lower else "documented"))
        rows = list(by_id.values())
        if "1M" in text or "1M-token" in text:
            for row in rows:
                row["metadata"]["context_window"] = "1M"
        if not rows:
            raise ValueError("Missing Meta Muse edition")
        return rows, proof
    if source == "mistral-releases":
        return _parse_mistral_releases(body), proof
    if source == "mistral-models":
        return _parse_mistral_models(body), proof
    if source == "bedrock-cdk":
        symbols = re.findall(r"""static\s+(?:readonly\s+)?(\w+)\s*(?::[^=;]+)?=\s*new\s+FoundationModelIdentifier\(\s*['"]([\w.:-]+)['"]""",
                             body.decode())
        rows = [_row(route, symbol, "infrastructure_id", symbol=symbol) for symbol, route in symbols]
        profiles = re.findall(r"""(?i)(?:inference[_-]?profile[_-]?(?:id|arn)?|cross[_-]?region[_-]?profile)\s*(?:=|:)\s*['"]([^'"]+)['"]""",
                              body.decode())
        rows.extend(_row(profile, "bedrock", "inference_profile",
                         profile_id=profile,
                         regional_scope="cross_region" if "global" in profile.lower() else "provider_declared")
                    for profile in sorted(set(profiles)))
        if not rows:
            raise ValueError("Missing Bedrock identifiers")
        return rows, proof

    manifest = json.loads(body)
    if source == "edge-gallery":
        if not isinstance(manifest, list) or not all(isinstance(item, dict) for item in manifest):
            raise ValueError("Invalid client directory")
        versions = {tuple(map(int, item["name"][:-5].split("_"))): item for item in manifest
                    if re.fullmatch(r"\d+_\d+_\d+\.json", item["name"])}
        item = versions[max(versions)]
        sha = item["sha"]
        url = RAW + "google-ai-edge/gallery/main/model_allowlists/" + item["name"]
        if previous.get("blob") == sha and previous.get("url") == url:
            return None, previous
        payload = download(url)
        verify_digest(f"blob {len(payload)}\0".encode() + payload, sha, "sha1")
        return _gallery_rows(payload), {"url": url, "blob": sha, "version": item["name"],
                                        "verification": "git_blob", "sha256": hashlib.sha256(payload).hexdigest()}
    if not isinstance(manifest, dict):
        raise ValueError("Invalid package manifest")
    if source in PYPI:
        version = manifest["info"]["version"]
        if manifest["info"]["name"] != PYPI[source]:
            raise ValueError("Unexpected PyPI project")
        dist, = [item for item in manifest["urls"] if item["packagetype"] == "sdist" and not item["yanked"]]
        url = dist["url"]
        algorithm, digest = "sha256", dist["digests"]["sha256"]
        proof["published_at"] = dist["upload_time_iso_8601"]
        host = "files.pythonhosted.org"
    else:
        if manifest["name"] != NPM[source]:
            raise ValueError("Unexpected npm package")
        version = manifest["version"]
        url = manifest["dist"]["tarball"]
        algorithm, encoded = str(manifest["dist"]["integrity"]).split("-", 1)
        if algorithm != "sha512":
            raise ValueError("Missing npm SHA-512")
        digest = base64.b64decode(encoded, validate=True).hex()
        host = "registry.npmjs.org"
    if urlsplit(url).netloc != host or not url.endswith((".tgz", ".tar.gz")):
        raise ValueError("Unexpected package origin")
    if (previous.get("version"), previous.get("digest"), previous.get("url")) == (version, digest, url):
        return None, previous
    payload = download(url)
    proof.update(url=url, version=version, verification=algorithm, digest=digest,
                 sha256=verify_digest(payload, digest, algorithm))
    return _package_rows(source, url, payload), proof
