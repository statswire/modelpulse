"""Automatic static artifact analyzer for ModelPulse.

Downloaded artifacts are NEVER executed. Supports:
- Checksum integrity verification (SHA-256 / SHA-1)
- Bun native executables (strips Bun chunk framing + extracts JS/docs)
- Go ELF64 binaries (section-bounded .rodata/.noptrdata + gluing guard)
- Electron app.asar archives (pure-Python binary header parser)
- Compressed archives (.tar.gz, .zip, .nupkg, .gz, .br) with zip-bomb caps
- Context-gated unknown model discovery (not restricted to hardcoded watchlists)
- Strict single-object-scoped model specification intelligence (never contaminates
  one model with adjacent model numbers; distinguishes confirmed, inherited_default,
  and conflicting evidence)
- Embedded migration / deprecation documentation extraction
- Build-to-build structural diffing
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import pathlib
import re
import struct
import tarfile
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_NATIVE_BINARY_BYTES = 512 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 4000
MAX_DECOMPRESSION_RATIO = 100
MAX_ASAR_FILES = 4000

# Context-gated model identifier syntax (never matches bare English words)
_MODEL_ID_SYNTAX_RE = re.compile(r"^[a-z][a-z0-9]*(?:[-_./:][a-z0-9]+)+$", re.I)

# Reject CSS classes, internal engine classes, localization/UI noise, and Go string-gluing artifacts
_FALSE_POSITIVE_SUFFIX_RE = re.compile(
    r"(?:renderer|parser|tokenizer|processor|config|handler|kernel|mixin|adapter|schema|registry|statfs|readyenable|pluginits|temporary)$",
    re.I,
)
_CSS_OR_UI_NOISE_RE = re.compile(
    r"^(?:max-[wh]|min-[wh]|bg-|text-|border-|flex-|grid-|edge-|icon-|btn-|nav-|tab-|font-|line-|shadow-|rounded-|padding-|margin-|color-|gap-|space-|col-|row-|z-|sr-|hover-|focus-|dark-|light-|aria-|data-|webkit-|moz-|ms-|battery-|ws-|nls\.)",
    re.I,
)
_DOTTED_CODE_SYMBOL_RE = re.compile(r"^[a-z0-9_]+\.[a-z][a-zA-Z0-9_]+$")
_IGNORED_MEMBER_PATH_RE = re.compile(
    r"(?:^|/)(?:nls\.(?:metadata|messages)\.json|package\.nls(?:\.[^/]+)?\.json|[^/]+\.nls(?:\.[^/]+)?\.json|(?:i18n|l10n|locales)/|mermaid-markdown-features/)",
    re.I,
)

# Structured object extraction in JS/JSON/Bun bundles
_BUN_CHUNK_HEADER_RE = re.compile(rb".[\x00-\x03]\x00\x80.{3}\x00", re.DOTALL)
_OBJECT_ID_FIELD_RE = re.compile(
    r'(?<![a-zA-Z0-9_])["\']?(?:id|model_id|modelId|slug|model)["\']?\s*:\s*["\']([a-zA-Z][a-zA-Z0-9_./:-]{3,96})["\']'
)
_INHERITED_MARKER_RE = re.compile(
    r'(?:inherits|extends|fallbackModel|fallback_model|defaultPricing|default_pricing|inherited)["\']?\s*[:=]\s*(?:true|["\'][^"\']+["\'])',
    re.I,
)
# Structured Claude model core for strict extraction boundary validation in .bun / ELF binaries.
# Stops cleanly before adjacent glued binary strings (e.g. `5-6original_works_guidance`,
# `4-7Claude`, `5-5us.anthropic...`, `4-6-v1context_changed...`) while preserving valid
# dated variants, revision tags (`-v1:0`, `@YYYYMMDD`), and future unknown Claude families.
_CLAUDE_MODEL_CORE_PATTERN = (
    r"claude-"
    r"(?:"
    r"\d+(?:[.-]\d+)*-[a-z][a-z0-9]{1,15}"
    r"|[a-z][a-z0-9]{1,15}(?:-[a-z][a-z0-9]{1,15})?-\d+(?:[.-]\d+)*"
    r"|\d+(?:\.\d+)?"
    r")"
    r"(?:-\d{8})?"
    r"(?:-v\d+(?::\d+)?)?"
    r"(?:@\d{8})?"
    r"(?:-(?!claude-|us\.|eu\.|global\.|apac\.)[a-z0-9]{1,14}(?![A-Za-z0-9_]))*"
)
_PROVIDER_MAPPING_RE = re.compile(
    r'(?:(?:us|eu|global|apac)\.)?(?:anthropic|amazon|meta|mistral)\.(' + _CLAUDE_MODEL_CORE_PATTERN + r')|'
    r'(?<![a-zA-Z0-9_])(?:vertex_ai|bedrock|anthropic|openai|google|xai|azure_ai)/('
    + _CLAUDE_MODEL_CORE_PATTERN
    + r'|[a-z][a-z0-9._:@-]{3,60}(?![a-zA-Z0-9_.-]))'
)
_GLUED_CAMEL_RE = re.compile(r"[a-z0-9][A-Z][a-z]")
_UUID_FRAGMENT_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_MULTI_MODEL_GLUE_RE = re.compile(r"(?:us|eu|global|apac)\.(?:anthropic|amazon|meta|mistral)\.|(?:claude-|gemini-|gpt-).{2,}(?:claude-|gemini-|gpt-)", re.I)
_FLOAT_OR_LONG_NUM_RE = re.compile(r"\d{9,}|\d+\.\d{4,}")
_DIGIT_WORD_GLUE_RE = re.compile(r"\d(?!(?:bit|ctx|tok)(?:$|[-_./:]))[a-z]{3,}", re.I)
_CLAUDE_PREFIX_STRIP_RE = re.compile(
    r"^(?:(?:us|eu|global|apac)\.anthropic\.|(?:anthropic|bedrock|vertex_ai|azure_ai)/)"
)
_CLAUDE_VALID_LEAF_RE = re.compile(r"^claude(?:-[a-z0-9.]+)+(?::\d+)?(?:@\d{8})?$")
_CLAUDE_DIGIT_GLUE_RE = re.compile(r"\d[a-z]{2,}")
_CLAUDE_RELEASE_TAGS = frozenset({"instant", "latest", "preview", "eap", "alpha", "beta", "exp"})
_KNOWN_MODEL_FAMILY_PREFIXES = (
    "claude-", "gemini-", "gemma-", "gpt-", "chatgpt-", "codex-", "grok-",
    "deepseek-", "qwen", "llama-", "mistral-", "codestral-", "veo-", "imagen-",
    "lyria-", "nova-", "command-", "jamba-", "kimi-", "minimax-", "glm-", "sonar-",
)
_EFFORT_SUFFIX_RE = re.compile(
    r"^(?P<base>[a-z][a-z0-9._-]{2,70})-(?P<effort>minimal|low|medium|high|xhigh|max|fast|thinking|reasoning)$",
    re.I,
)
_MIGRATION_DOC_RE = re.compile(
    r"(?:^|\n)(#{1,4}\s+[^\n]*(?:migrat|deprecat|effort|reasoning|retention|zero data retention|zdr|pricing|context window|opus\s+\d|sonnet\s+\d|gemini\s+\d|gpt-\d)[^\n]*\n(?:[^\n]*\n){1,14})",
    re.I,
)

# Model-context keys required to treat an arbitrary identifier as a model candidate
_MODEL_CONTEXT_KEYS = (
    "family", "contextwindow", "context_window", "contextlength", "context_length",
    "maxoutput", "max_output", "maxoutputtokens", "max_output_tokens",
    "inputcost", "outputcost", "input_price", "output_price", "costpermillion",
    "reasoningeffort", "reasoning_effort", "effortlevels", "effort_levels", "thinkinglevel",
    "fastmode", "fast_mode", "provider", "bedrock", "vertex", "foundry", "alias",
    "dataretention", "data_retention", "modalities", "supports_tools", "toolcalling",
)


def verify_artifact_checksum(
    payload: bytes,
    *,
    expected_sha256: str = "",
    expected_sha1: str = "",
) -> Dict[str, Any]:
    """Verify artifact integrity via SHA-256 and/or SHA-1."""
    actual_sha256 = hashlib.sha256(payload).hexdigest()
    actual_sha1 = hashlib.sha1(payload).hexdigest()
    checks: Dict[str, Any] = {
        "sha256": actual_sha256,
        "sha1": actual_sha1,
        "size_bytes": len(payload),
        "verified": True,
        "mismatch": None,
    }
    if expected_sha256:
        exp = expected_sha256.strip().lower()
        if actual_sha256 != exp:
            checks["verified"] = False
            checks["mismatch"] = f"sha256 expected {exp}, got {actual_sha256}"
    if expected_sha1 and checks["verified"]:
        exp1 = expected_sha1.strip().lower()
        if actual_sha1 != exp1:
            checks["verified"] = False
            checks["mismatch"] = f"sha1 expected {exp1}, got {actual_sha1}"
    return checks


def _is_valid_claude_model_id(raw: str) -> bool:
    """Strictly validate Claude model IDs (plain or provider-prefixed) against boundary gluing."""
    if raw != raw.lower():
        return False
    leaf = _CLAUDE_PREFIX_STRIP_RE.sub("", raw)
    if not leaf.startswith("claude-") or "_" in leaf:
        return False
    if not _CLAUDE_VALID_LEAF_RE.fullmatch(leaf):
        return False
    # Strip optional :rev or @YYYYMMDD before segment checks
    core = leaf.split("@", 1)[0].split(":", 1)[0]
    parts = core.split("-")
    if len(parts) < 2 or len(parts) > 8:
        return False
    if parts[0] != "claude":
        return False
    for seg in parts[1:]:
        if not seg or len(seg) > 20 or seg == "claude":
            return False
        if _CLAUDE_DIGIT_GLUE_RE.search(seg):
            return False
    return True


def is_plausible_model_id(raw: str) -> bool:
    """Validate candidate model ID syntax and reject CSS/UI/internal class & Bun-glued noise."""
    s = (raw or "").strip()
    if not s or len(s) < 4 or len(s) > 64:
        return False
    if _GLUED_CAMEL_RE.search(s):
        return False
    if _UUID_FRAGMENT_RE.search(s):
        return False
    if _FLOAT_OR_LONG_NUM_RE.search(s):
        return False
    low = s.lower()
    if "tengu_" in low or low.endswith(("anthropic", "claudecode")):
        return False
    # Claude-specific strict validation (supports valid provider prefixes like us.anthropic., vertex_ai/, bedrock/, azure_ai/)
    leaf_low = _CLAUDE_PREFIX_STRIP_RE.sub("", low)
    if leaf_low.startswith("claude-"):
        return _is_valid_claude_model_id(s)
    if not _MODEL_ID_SYNTAX_RE.fullmatch(s):
        return False
    if _MULTI_MODEL_GLUE_RE.search(s):
        return False
    if _DIGIT_WORD_GLUE_RE.search(s):
        return False
    if _CSS_OR_UI_NOISE_RE.match(low):
        return False
    if _FALSE_POSITIVE_SUFFIX_RE.search(low):
        return False
    if _DOTTED_CODE_SYMBOL_RE.fullmatch(s):
        return False
    if low.endswith((".js", ".ts", ".json", ".css", ".png", ".svg", ".md", ".html", ".map", ".node")):
        return False
    if "/" in low and not low.startswith(("anthropic/", "openai/", "google/", "xai/", "x-ai/", "vertex_ai/", "bedrock/", "azure_ai/", "deepseek/", "meta/", "mistralai/", "qwen/", "moonshotai/", "minimax/", "models/")):
        return False
    return True


def is_valid_provider_mapped_model_id(raw: str) -> bool:
    """Validate model IDs extracted from unstructured provider/model regex scans.

    Rejects internal feature/header paths like `anthropic/mcp-poller` or
    `anthropic/remote-control-meta` while preserving all versioned models,
    known model families, and future numbered codenames.
    """
    if not is_plausible_model_id(raw):
        return False
    low = raw.strip().lower()
    leaf = low.rsplit("/", 1)[-1]
    if any(ch.isdigit() for ch in leaf):
        return True
    return leaf.startswith(_KNOWN_MODEL_FAMILY_PREFIXES)


def sanitize_artifact_analysis(analysis: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Return a sanitized copy of an artifact analysis with invalid/glued IDs removed."""
    if not isinstance(analysis, dict):
        return {"models": {}, "provider_mappings": {}, "migration_docs": []}, []
    raw_models = analysis.get("models") or {}
    raw_mappings = analysis.get("provider_mappings") or {}
    clean_models: Dict[str, Any] = {}
    clean_mappings: Dict[str, List[str]] = {}
    removed: List[str] = []

    for mid, mdata in raw_models.items():
        methods = list((mdata or {}).get("discovery_methods") or []) if isinstance(mdata, dict) else []
        valid = (
            is_valid_provider_mapped_model_id(mid)
            if methods == ["provider_mapping"]
            else is_plausible_model_id(mid)
        )
        if not valid:
            removed.append(mid)
            continue
        clean_models[mid] = mdata
        if mid in raw_mappings and isinstance(raw_mappings[mid], list):
            kept_maps = [mp for mp in raw_mappings[mid] if isinstance(mp, str) and not _GLUED_CAMEL_RE.search(mp)]
            if kept_maps:
                clean_mappings[mid] = kept_maps

    cleaned = dict(analysis)
    cleaned["models"] = clean_models
    cleaned["provider_mappings"] = clean_mappings
    if "model_count" in cleaned:
        cleaned["model_count"] = len(clean_models)
    return cleaned, sorted(removed)


def _iter_balanced_leaf_objects(text: str, max_len: int = 3000) -> Iterable[str]:
    """Yield single-level balanced `{...}` object literals without crossing into sibling objects.

    Prevents adjacent objects (e.g., Opus 5.5 pricing next to Opus 5.6) from ever
    contaminating a model's specification extraction.
    """
    n = len(text)
    i = 0
    while i < n:
        pos = text.find("{", i)
        if pos == -1:
            break
        depth = 0
        in_str: Optional[str] = None
        escaped = False
        end = -1
        limit = min(n, pos + max_len)
        for j in range(pos, limit):
            ch = text[j]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = j + 1
                    break
        if end != -1:
            yield text[pos:end]
            # Continue inside nested objects if this outer object had nested braces
            i = pos + 1
        else:
            i = pos + 1


def parse_electron_asar(payload: bytes) -> Dict[str, bytes]:
    """Pure-Python read-only Electron app.asar parser (never executes code)."""
    if len(payload) < 20:
        raise ValueError("ASAR payload too small")
    pickle_size, header_size, _hdr_pickle_size, json_len = struct.unpack_from("<IIII", payload, 0)
    if pickle_size != 4 or json_len <= 0 or 16 + json_len > len(payload):
        raise ValueError("Invalid ASAR header")
    data_offset = 8 + header_size
    if data_offset > len(payload):
        raise ValueError("Invalid ASAR data offset")
    header_json = json.loads(payload[16 : 16 + json_len].decode("utf-8"))
    if not isinstance(header_json, dict) or not isinstance(header_json.get("files"), dict):
        raise ValueError("Invalid ASAR file table")

    extracted: Dict[str, bytes] = {}
    total_read = 0

    def walk(node: Dict[str, Any], prefix: str) -> None:
        nonlocal total_read
        for name, entry in node.items():
            if len(extracted) >= MAX_ASAR_FILES or total_read >= MAX_EXPANDED_BYTES:
                return
            rel = f"{prefix}/{name}" if prefix else name
            if not isinstance(entry, dict):
                continue
            if "files" in entry and isinstance(entry["files"], dict):
                walk(entry["files"], rel)
            elif "offset" in entry and "size" in entry and not entry.get("unpacked"):
                if _IGNORED_MEMBER_PATH_RE.search(rel):
                    continue
                if not rel.lower().endswith((".js", ".mjs", ".cjs", ".json", ".md", ".txt")):
                    continue
                off = int(entry["offset"])
                size = int(entry["size"])
                if size <= 0 or size > MAX_MEMBER_BYTES or data_offset + off + size > len(payload):
                    continue
                extracted[rel] = payload[data_offset + off : data_offset + off + size]
                total_read += size

    walk(header_json["files"], "")
    return extracted


def extract_go_elf_sections(payload: bytes, names: Tuple[str, ...] = (".rodata", ".noptrdata")) -> Dict[str, bytes]:
    """Extract named ELF64 sections safely (read-only) with bounds verification."""
    if len(payload) < 64 or payload[:6] != b"\x7fELF\x02\x01":
        return {}
    shoff = struct.unpack_from("<Q", payload, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", payload, 58)
    if shentsize != 64 or shnum == 0 or shnum > 8192 or shoff + shnum * shentsize > len(payload):
        raise ValueError("Malformed ELF64 section header table")
    if shstrndx >= shnum:
        raise ValueError("Malformed ELF64 shstrndx")
    str_hdr = struct.unpack_from("<IIQQQQIIQQ", payload, shoff + shstrndx * shentsize)
    str_off, str_size = str_hdr[4], str_hdr[5]
    if str_off + str_size > len(payload):
        raise ValueError("Malformed ELF64 string table")
    strtab = payload[str_off : str_off + str_size]

    out: Dict[str, bytes] = {}
    want = set(names)
    for idx in range(shnum):
        hdr = struct.unpack_from("<IIQQQQIIQQ", payload, shoff + idx * shentsize)
        name_off, sec_off, sec_size = hdr[0], hdr[4], hdr[5]
        if name_off >= len(strtab):
            continue
        nul = strtab.find(b"\x00", name_off)
        sec_name = strtab[name_off : nul if nul != -1 else len(strtab)].decode("ascii", "ignore")
        if sec_name in want and sec_off + sec_size <= len(payload) and sec_size <= MAX_MEMBER_BYTES:
            out[sec_name] = payload[sec_off : sec_off + sec_size]
    return out


def _safe_decompress(raw: bytes, name: str = "") -> bytes:
    """Decompress gzip/brotli with strict size and decompression-ratio zip-bomb guards."""
    if not raw:
        return raw
    decompressed = raw
    if name.endswith(".br"):
        try:
            import brotli  # type: ignore
            decompressed = brotli.decompress(raw)
        except Exception:
            try:
                import brotlicffi as brotli  # type: ignore
                decompressed = brotli.decompress(raw)
            except Exception:
                return raw
    elif raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            decompressed = gz.read(MAX_MEMBER_BYTES + 1)
    if len(decompressed) > MAX_MEMBER_BYTES:
        raise ValueError(f"Decompressed payload exceeded MAX_MEMBER_BYTES ({MAX_MEMBER_BYTES})")
    if len(decompressed) >= 65536 and (len(decompressed) / max(1, len(raw))) > MAX_DECOMPRESSION_RATIO:
        raise ValueError(f"Decompression ratio exceeded safe limit ({MAX_DECOMPRESSION_RATIO}x)")
    return decompressed


def _parse_number_token(val: str) -> Optional[float]:
    s = val.strip().replace(",", "").replace("_", "")
    mult = 1.0
    if s.lower().endswith("m"):
        mult = 1_000_000.0
        s = s[:-1]
    elif s.lower().endswith("k"):
        mult = 1_000.0
        s = s[:-1]
    try:
        return float(s) * mult
    except ValueError:
        return None


def _extract_specs_from_snippet(snippet: str, *, default_provenance: str = "confirmed") -> Dict[str, Dict[str, Any]]:
    """Extract structured model specifications strictly from a single model's object literal."""
    specs: Dict[str, Dict[str, Any]] = {}
    prov = "inherited_default" if _INHERITED_MARKER_RE.search(snippet) else default_provenance

    def put(field: str, value: Any, kind: Optional[str] = None) -> None:
        if value is not None and value != "" and value != []:
            specs[field] = {"value": value, "provenance": kind or prov}

    # Pricing ($/MTok)
    m_in = re.search(r'(?:input(?:Cost|Price|PerMillion|_price|_cost)|input_cost_per_token)["\']?\s*[:=]\s*\$?([0-9]+(?:\.[0-9]+)?)', snippet, re.I)
    if m_in:
        put("input_price_per_mtok", float(m_in.group(1)))
    m_out = re.search(r'(?:output(?:Cost|Price|PerMillion|_price|_cost)|output_cost_per_token)["\']?\s*[:=]\s*\$?([0-9]+(?:\.[0-9]+)?)', snippet, re.I)
    if m_out:
        put("output_price_per_mtok", float(m_out.group(1)))
    m_cr = re.search(r'(?:cacheRead(?:Cost|Price)?|cache_read(?:_price|_cost)?|cached_input)["\']?\s*[:=]\s*\$?([0-9]+(?:\.[0-9]+)?)', snippet, re.I)
    if m_cr:
        put("cache_read_price_per_mtok", float(m_cr.group(1)))
    m_cw = re.search(r'(?:cacheWrite(?:Cost|Price)?|cache_write(?:_price|_cost)?|promptCacheWrite)["\']?\s*[:=]\s*\$?([0-9]+(?:\.[0-9]+)?)', snippet, re.I)
    if m_cw:
        put("cache_write_price_per_mtok", float(m_cw.group(1)))

    # Context window & max output (strict digit grouping + word boundary so ',maxOutput' never matches 'm')
    m_ctx = re.search(r'(?:contextWindow|context_window|contextLength|context_length|maxInputTokens|max_input_tokens)["\']?\s*[:=]\s*([0-9]+(?:[_,][0-9]+)*[kKmM]?)\b', snippet, re.I)
    if m_ctx:
        v = _parse_number_token(m_ctx.group(1))
        if v and v >= 4096:
            put("context_window", int(v))
    m_maxout = re.search(r'(?:maxOutputTokens|max_output_tokens|maxOutput|max_output|maxTokens)["\']?\s*[:=]\s*([0-9]+(?:[_,][0-9]+)*[kKmM]?)\b', snippet, re.I)
    if m_maxout:
        v = _parse_number_token(m_maxout.group(1))
        if v and v >= 1024:
            put("max_output_tokens", int(v))

    # Reasoning effort levels & default
    m_levels = re.search(r'(?:effortLevels|effort_levels|reasoningLevels|reasoning_levels|thinkingLevels|supportedEfforts)["\']?\s*[:=]\s*\[([^\]]{2,200})\]', snippet, re.I)
    if m_levels:
        lvls = [x.strip().strip("\"'") for x in m_levels.group(1).split(",") if x.strip().strip("\"'")]
        if lvls:
            put("reasoning_levels", lvls)
    m_def_eff = re.search(r'(?:defaultEffort|default_effort|defaultReasoningEffort|default_reasoning_effort)["\']?\s*[:=]\s*["\']([a-zA-Z0-9_-]{2,20})["\']', snippet, re.I)
    if m_def_eff:
        put("default_reasoning_effort", m_def_eff.group(1).lower())

    # Fast mode & tool calling
    m_fast = re.search(r'(?:fastMode|fast_mode|supportsFastMode|supports_fast_mode)["\']?\s*[:=]\s*(true|false)', snippet, re.I)
    if m_fast:
        put("fast_mode", m_fast.group(1).lower() == "true")
    m_tools = re.search(r'(?:toolCalling|tool_calling|supportsTools|supports_tools|supportsFunctionCalling)["\']?\s*[:=]\s*(true|false)', snippet, re.I)
    if m_tools:
        put("tool_calling", m_tools.group(1).lower() == "true")

    # Modalities
    m_mod = re.search(r'(?:modalities|inputModalities|input_modalities)["\']?\s*[:=]\s*\[([^\]]{2,200})\]', snippet, re.I)
    if m_mod:
        mods = [x.strip().strip("\"'").lower() for x in m_mod.group(1).split(",") if x.strip().strip("\"'")]
        if mods:
            put("modalities", mods)

    # Data retention & safety restrictions
    m_ret = re.search(
        r'(?:dataRetention|data_retention|zdr|zeroDataRetention|zero_data_retention|retentionDays|retention_days|retentionPolicy|retention_policy)["\']?\s*[:=]\s*(?:"([^"]{1,64})"|\'([^\']{1,64})\'|([a-zA-Z0-9_.-]{1,48}))',
        snippet,
        re.I,
    )
    if m_ret:
        ret_val = next((g for g in m_ret.groups() if g is not None), "").strip()
        if ret_val:
            put("data_retention", ret_val)
    m_saf = re.search(
        r'(?:safetyTier|safety_tier|safetyRestrictions|safety_restrictions|cyberPermissive|cyber_permissive|requiresApproval|requires_approval|restrictedAccess|restricted_access)["\']?\s*[:=]\s*(?:"([^"]{1,64})"|\'([^\']{1,64})\'|([a-zA-Z0-9_.-]{1,48}))',
        snippet,
        re.I,
    )
    if m_saf:
        saf_val = next((g for g in m_saf.groups() if g is not None), "").strip()
        if saf_val:
            put("safety_restrictions", saf_val)

    # Subscription eligibility
    m_sub = re.search(
        r'(?:subscriptionTier|subscription_tier|requiredTier|minTier|entitlement)["\']?\s*[:=]\s*(?:"([^"]{1,64})"|\'([^\']{1,64})\'|([a-zA-Z0-9_.,-]{2,64}))',
        snippet,
        re.I,
    )
    if m_sub:
        sub_val = next((g for g in m_sub.groups() if g is not None), "").strip()
        if sub_val:
            put("subscription_eligibility", sub_val)

    # Provider availability
    provs: List[str] = []
    for p_key, p_name in (
        ("bedrock", "aws_bedrock"),
        ("vertex", "google_vertex"),
        ("foundry", "azure_foundry"),
        ("firstParty", "first_party_api"),
        ("anthropic", "anthropic_api"),
        ("openai", "openai_api"),
        ("openrouter", "openrouter"),
    ):
        if re.search(rf'\b{p_key}\b', snippet, re.I):
            provs.append(p_name)
    if provs:
        put("providers", sorted(set(provs)))

    return specs


def _merge_spec_field(dst_specs: Dict[str, Dict[str, Any]], field: str, incoming: Dict[str, Any]) -> None:
    """Merge a spec field while preserving confirmed > inherited priority and flagging conflicts."""
    if field not in dst_specs:
        dst_specs[field] = dict(incoming)
        return
    cur = dst_specs[field]
    if cur.get("value") == incoming.get("value"):
        if cur.get("provenance") == "inherited_default" and incoming.get("provenance") == "confirmed":
            cur["provenance"] = "confirmed"
        return
    # Confirmed beats inherited_default without creating a false conflict
    if cur.get("provenance") == "inherited_default" and incoming.get("provenance") == "confirmed":
        dst_specs[field] = dict(incoming)
        return
    if cur.get("provenance") == "confirmed" and incoming.get("provenance") == "inherited_default":
        return
    # Two confirmed values disagree -> mark explicitly as conflicting!
    seen_vals = list(cur.get("conflicting_values") or [cur.get("value")])
    if incoming.get("value") not in seen_vals:
        seen_vals.append(incoming.get("value"))
    dst_specs[field] = {
        "value": cur.get("value"),
        "provenance": "conflicting",
        "conflicting_values": seen_vals,
    }


_CATALOG_PROVIDER_MAP = {
    "first_party": "first_party_api",
    "anthropic_aws": "anthropic_aws",
    "bedrock": "aws_bedrock",
    "vertex": "google_vertex",
    "foundry": "azure_foundry",
    "mantle": "mantle",
    "gateway": "gateway",
}


def parse_claude_catalog_models(
    doc: Dict[str, Any],
    *,
    source_name: str = "",
) -> Dict[str, Dict[str, Any]]:
    """Parse Anthropic's official Claude model-catalog/v1/catalog.json structure.

    Extracts exact per-model IDs, display names, reasoning levels, default effort,
    context window, max output tokens, fast mode, capabilities, and provider availability
    strictly scoped to each model entry (zero cross-model bleeding).
    """
    if not isinstance(doc, dict) or not isinstance(doc.get("surfaces"), dict):
        return {}

    models: Dict[str, Dict[str, Any]] = {}
    effort_by_surface: Dict[str, Dict[str, str]] = {}
    rt_effort_by_surface: Dict[str, Dict[str, str]] = {}
    fast_true_models: Set[str] = set()
    fast_false_models: Set[str] = set()
    caps_by_model: Dict[str, Set[str]] = {}
    provs_by_model: Dict[str, Set[str]] = {}

    def ensure(mid: str) -> Dict[str, Any]:
        entry = models.setdefault(mid, {
            "id": mid,
            "display_name": "",
            "discovery_methods": ["claude_model_catalog"],
            "sources": [source_name] if source_name else [],
            "surfaces": [],
            "specs": {},
        })
        if source_name and source_name not in entry["sources"]:
            entry["sources"].append(source_name)
        return entry

    surfaces = doc.get("surfaces") or {}
    for sname, sbody in surfaces.items():
        if not isinstance(sbody, dict):
            continue

        # 1. model_selector_state -> per-surface thinking_by_model defaults
        for state_item in sbody.get("model_selector_state") or []:
            if not isinstance(state_item, dict):
                continue
            for tbm in state_item.get("thinking_by_model") or []:
                if not isinstance(tbm, dict):
                    continue
                mid = str(tbm.get("id") or "").strip()
                if not is_plausible_model_id(mid):
                    continue
                entry = ensure(mid)
                if sname not in entry["surfaces"]:
                    entry["surfaces"].append(sname)
                thinking = tbm.get("thinking")
                if isinstance(thinking, dict) and thinking.get("effort"):
                    eff = str(thinking["effort"]).strip().lower()
                    effort_by_surface.setdefault(mid, {})[sname] = eff

        # 2. model_selector_config -> authoritative per-model definitions
        for cfg_item in sbody.get("model_selector_config") or []:
            if not isinstance(cfg_item, dict):
                continue
            for m in cfg_item.get("models") or []:
                if not isinstance(m, dict):
                    continue
                mid = str(m.get("id") or "").strip()
                if not is_plausible_model_id(mid):
                    continue
                entry = ensure(mid)
                if sname not in entry["surfaces"]:
                    entry["surfaces"].append(sname)

                name = str(m.get("name") or "").strip()
                if name and not entry["display_name"]:
                    entry["display_name"] = name

                specs = entry["specs"]
                rt = m.get("runtime") if isinstance(m.get("runtime"), dict) else {}

                # Context window & max output tokens
                max_in = rt.get("max_input_tokens")
                if isinstance(max_in, (int, float)) and max_in >= 4096:
                    _merge_spec_field(specs, "context_window", {"value": int(max_in), "provenance": "confirmed"})
                max_out = rt.get("max_output_tokens")
                if isinstance(max_out, (int, float)) and max_out >= 1024:
                    _merge_spec_field(specs, "max_output_tokens", {"value": int(max_out), "provenance": "confirmed"})

                # Reasoning levels (prefer runtime.effort_levels; fallback to thinking.effort_options)
                rt_levels = rt.get("effort_levels")
                if isinstance(rt_levels, list) and rt_levels:
                    lvls = [str(x).strip().lower() for x in rt_levels if str(x).strip()]
                    if lvls:
                        _merge_spec_field(specs, "reasoning_levels", {"value": lvls, "provenance": "confirmed"})
                elif "reasoning_levels" not in specs:
                    t_opts = (m.get("thinking") or {}).get("effort_options") if isinstance(m.get("thinking"), dict) else None
                    if isinstance(t_opts, list) and t_opts:
                        lvls = [str(o.get("id")).strip().lower() for o in t_opts if isinstance(o, dict) and o.get("id")]
                        if lvls:
                            _merge_spec_field(specs, "reasoning_levels", {"value": lvls, "provenance": "confirmed"})

                # Runtime default effort
                rt_def = rt.get("default_effort")
                if isinstance(rt_def, str) and rt_def.strip():
                    eff = rt_def.strip().lower()
                    rt_effort_by_surface.setdefault(mid, {})[sname] = eff
                    effort_by_surface.setdefault(mid, {})[sname] = eff

                # Fast mode (strictly per-model, never bleeds from sibling models)
                fm_raw = m.get("fast_mode")
                sfm_raw = m.get("supports_fast_mode")
                if isinstance(fm_raw, dict) or fm_raw is True or sfm_raw is True:
                    fast_true_models.add(mid)
                elif fm_raw is False or sfm_raw is False:
                    fast_false_models.add(mid)

                # Capabilities (union of runtime list + truthy top-level capability flags)
                cset = caps_by_model.setdefault(mid, set())
                if isinstance(rt.get("capabilities"), list):
                    for cap in rt["capabilities"]:
                        if isinstance(cap, str) and cap.strip():
                            cset.add(cap.strip())
                if isinstance(m.get("capabilities"), dict):
                    for cap_k, cap_v in m["capabilities"].items():
                        if cap_v is True and isinstance(cap_k, str) and cap_k.strip():
                            cset.add(cap_k.strip())

                # Providers (offered_on)
                if isinstance(m.get("offered_on"), list):
                    pset = provs_by_model.setdefault(mid, set())
                    for p in m["offered_on"]:
                        if isinstance(p, str) and p.strip():
                            pset.add(_CATALOG_PROVIDER_MAP.get(p.strip().lower(), p.strip().lower()))

                # Optional retention / safety fields if present in catalog schema
                for rkey in ("data_retention", "retention_policy", "zero_data_retention"):
                    val = rt.get(rkey) if rkey in rt else m.get(rkey)
                    if val is not None and val != "":
                        _merge_spec_field(specs, "data_retention", {"value": str(val), "provenance": "confirmed"})
                        break
                for skey in ("safety_restrictions", "safety_tier", "restricted_access"):
                    val = rt.get(skey) if skey in rt else m.get(skey)
                    if val is not None and val != "":
                        _merge_spec_field(specs, "safety_restrictions", {"value": str(val), "provenance": "confirmed"})
                        break

    # Finalize per-model specs cleanly
    for mid, entry in models.items():
        entry["surfaces"] = sorted(entry["surfaces"])
        specs = entry["specs"]

        # Prioritize cc runtime.default_effort > any runtime.default_effort > cc state > any state
        rt_map = rt_effort_by_surface.get(mid) or {}
        st_map = effort_by_surface.get(mid) or {}
        chosen_eff = (
            rt_map.get("cc")
            or (next(iter(rt_map.values())) if rt_map else None)
            or st_map.get("cc")
            or (next(iter(st_map.values())) if st_map else None)
        )
        if chosen_eff:
            specs["default_reasoning_effort"] = {"value": chosen_eff, "provenance": "confirmed"}
        if st_map:
            entry["default_effort_by_surface"] = dict(sorted(st_map.items()))

        if mid in fast_true_models:
            specs["fast_mode"] = {"value": True, "provenance": "confirmed"}
        elif mid in fast_false_models:
            specs["fast_mode"] = {"value": False, "provenance": "confirmed"}

        if caps_by_model.get(mid):
            specs["capabilities"] = {"value": sorted(caps_by_model[mid]), "provenance": "confirmed"}

        if provs_by_model.get(mid):
            specs["providers"] = {"value": sorted(provs_by_model[mid]), "provenance": "confirmed"}

    return models


def _is_match_at_top_level_of_object(obj_text: str, match_start: int) -> bool:
    """Return True iff `match_start` lies at brace depth 1 inside `obj_text` (not inside a nested child object)."""
    depth = 0
    in_str: Optional[str] = None
    escaped = False
    for idx in range(match_start):
        ch = obj_text[idx]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
    return depth == 1


def analyze_text_surface(text: str, source_name: str = "") -> Dict[str, Any]:
    """Extract models, single-object-scoped specs, provider mappings, and migration docs."""
    # 0. Structured Claude signed model catalog JSON (schema_version + surfaces)
    stripped = text.lstrip()
    if stripped.startswith("{") and '"surfaces"' in text and '"schema_version"' in text:
        try:
            doc = json.loads(stripped)
        except Exception:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("surfaces"), dict) and "schema_version" in doc:
            return {
                "models": parse_claude_catalog_models(doc, source_name=source_name),
                "provider_mappings": {},
                "migration_docs": [],
            }

    models: Dict[str, Dict[str, Any]] = {}
    provider_mappings: Dict[str, List[str]] = {}
    migration_docs: List[str] = []

    def ensure_model(mid: str, discovery_method: str) -> Dict[str, Any]:
        entry = models.setdefault(mid, {
            "id": mid,
            "discovery_methods": [],
            "sources": [],
            "specs": {},
        })
        if discovery_method not in entry["discovery_methods"]:
            entry["discovery_methods"].append(discovery_method)
        if source_name and source_name not in entry["sources"]:
            entry["sources"].append(source_name)
        return entry

    # 1. Strict balanced single-model object scoping (never mixes adjacent model numbers)
    for obj_text in _iter_balanced_leaf_objects(text):
        id_matches = [
            m
            for m in _OBJECT_ID_FIELD_RE.finditer(obj_text)
            if is_plausible_model_id(m.group(1).strip())
        ]
        unique_ids = list(dict.fromkeys(m.group(1).strip() for m in id_matches))
        # Reject outer container objects that span multiple distinct model IDs;
        # the balanced iterator will visit each inner single-model object individually!
        if len(unique_ids) != 1:
            continue
        # Reject outer wrapper objects whose sole model ID lives inside a nested child object
        # (prevents sibling fallback/default sub-objects from contaminating the model's specs).
        if not any(_is_match_at_top_level_of_object(obj_text, m.start()) for m in id_matches):
            continue
        mid = unique_ids[0]
        low_snip = obj_text.lower()
        if not any(k in low_snip for k in _MODEL_CONTEXT_KEYS):
            continue
        entry = ensure_model(mid, "structured_model_object")
        specs = _extract_specs_from_snippet(obj_text)
        for k, v in specs.items():
            _merge_spec_field(entry["specs"], k, v)

    # 2. Provider-prefixed mappings (Bedrock / Vertex / Foundry / Gateway)
    for m in _PROVIDER_MAPPING_RE.finditer(text):
        raw_full = m.group(0)
        mid = (m.group(1) or m.group(2) or "").split(":")[0].strip()
        if not is_valid_provider_mapped_model_id(mid):
            continue
        entry = ensure_model(mid, "provider_mapping")
        provider_mappings.setdefault(mid, [])
        if raw_full not in provider_mappings[mid]:
            provider_mappings[mid].append(raw_full)
        prov_set = set((entry["specs"].get("providers") or {}).get("value") or [])
        if "anthropic." in raw_full.lower():
            prov_set.add("aws_bedrock")
        elif "vertex_ai/" in raw_full.lower():
            prov_set.add("google_vertex")
        elif "azure_ai/" in raw_full.lower():
            prov_set.add("azure_foundry")
        if prov_set:
            entry["specs"]["providers"] = {"value": sorted(prov_set), "provenance": "confirmed"}

    # 3. Effort-variant family clustering (catches completely unknown codenames with >=2 effort siblings)
    effort_groups: Dict[str, Set[str]] = {}
    for tok in re.findall(r'["\']([a-z][a-z0-9._-]{4,75})["\']', text):
        em = _EFFORT_SUFFIX_RE.match(tok)
        if em and is_plausible_model_id(tok):
            effort_groups.setdefault(em.group("base").lower(), set()).add(tok)
    for base, siblings in effort_groups.items():
        if len(siblings) >= 2 and is_plausible_model_id(base):
            for sib in sorted(siblings):
                entry = ensure_model(sib, "effort_variant_cluster")
                eff = _EFFORT_SUFFIX_RE.match(sib).group("effort").lower()  # type: ignore[union-attr]
                existing_lvls = set((entry["specs"].get("reasoning_levels") or {}).get("value") or [])
                existing_lvls.add(eff)
                entry["specs"]["reasoning_levels"] = {
                    "value": sorted(existing_lvls),
                    "provenance": "confirmed",
                }

    # 4. Embedded migration & deprecation documentation snippets
    for dm in _MIGRATION_DOC_RE.finditer(text):
        block = dm.group(1).strip()
        if 30 <= len(block) <= 1800 and block not in migration_docs:
            migration_docs.append(block)
            if len(migration_docs) >= 20:
                break

    return {
        "models": models,
        "provider_mappings": provider_mappings,
        "migration_docs": migration_docs,
    }


def analyze_artifact(
    payload: bytes,
    *,
    filename: str = "",
    artifact_format: str = "auto",
    expected_sha256: str = "",
    expected_sha1: str = "",
) -> Dict[str, Any]:
    """Run read-only static analysis across Bun, Go ELF, Electron ASAR, archives, or text."""
    integrity = verify_artifact_checksum(
        payload, expected_sha256=expected_sha256, expected_sha1=expected_sha1
    )
    if not integrity["verified"]:
        raise ValueError(f"Artifact integrity check failed: {integrity['mismatch']}")

    surfaces: List[Tuple[str, str]] = []
    detected_format = artifact_format

    low_name = filename.lower()
    if detected_format == "auto":
        if low_name.endswith(".asar"):
            detected_format = "electron_asar"
        elif low_name.endswith((".tar.gz", ".tgz")):
            detected_format = "tar_gz"
        elif low_name.endswith((".zip", ".whl", ".nupkg")):
            detected_format = "zip"
        elif payload[:6] == b"\x7fELF\x02\x01":
            detected_format = "bun_or_elf"
        elif low_name.endswith(".br") or payload[:2] == b"\x1f\x8b":
            detected_format = "compressed_binary"
        else:
            detected_format = "text"

    if detected_format == "electron_asar":
        members = parse_electron_asar(payload)
        for path, raw in members.items():
            surfaces.append((path, raw.decode("utf-8", "ignore")))
    elif detected_format == "tar_gz":
        total = 0
        count = 0
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
            for member in tf.getmembers():
                if count >= MAX_ARCHIVE_MEMBERS:
                    break
                if not member.isfile() or member.size <= 0 or member.size > MAX_MEMBER_BYTES:
                    continue
                if _IGNORED_MEMBER_PATH_RE.search(member.name):
                    continue
                if total + member.size > MAX_EXPANDED_BYTES:
                    break
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                raw = _safe_decompress(fobj.read(MAX_MEMBER_BYTES + 1), member.name)
                total += len(raw)
                count += 1
                cleaned = _BUN_CHUNK_HEADER_RE.sub(b"\n", raw)
                surfaces.append((member.name, cleaned.decode("utf-8", "ignore")))
    elif detected_format == "zip":
        total = 0
        count = 0
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                if count >= MAX_ARCHIVE_MEMBERS:
                    break
                if info.is_dir() or info.file_size <= 0 or info.file_size > MAX_MEMBER_BYTES:
                    continue
                if _IGNORED_MEMBER_PATH_RE.search(info.filename):
                    continue
                if not info.filename.lower().endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".d.ts", ".json", ".md", ".txt")):
                    continue
                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_DECOMPRESSION_RATIO:
                    raise ValueError(f"Zip member {info.filename} exceeded decompression ratio limit")
                if total + info.file_size > MAX_EXPANDED_BYTES:
                    break
                raw = zf.read(info)
                total += len(raw)
                count += 1
                surfaces.append((info.filename, raw.decode("utf-8", "ignore")))
    elif detected_format in ("bun_or_elf", "go_elf", "bun"):
        if payload[:6] == b"\x7fELF\x02\x01":
            try:
                secs = extract_go_elf_sections(payload)
                for sec_name, sec_bytes in secs.items():
                    surfaces.append((f"{filename}:{sec_name}", sec_bytes.decode("utf-8", "ignore")))
            except ValueError:
                pass
        if b"Bun" in payload[:65536] or b"---- Bun! ----" in payload[-65536:] or detected_format == "bun":
            cleaned = _BUN_CHUNK_HEADER_RE.sub(b"\n", payload)
            surfaces.append((f"{filename}:bun_bundle", cleaned.decode("utf-8", "ignore")))
        elif not surfaces:
            cleaned = _BUN_CHUNK_HEADER_RE.sub(b"\n", payload)
            surfaces.append((filename or "binary", cleaned.decode("utf-8", "ignore")))
    elif detected_format == "compressed_binary":
        raw = _safe_decompress(payload, filename)
        cleaned = _BUN_CHUNK_HEADER_RE.sub(b"\n", raw)
        surfaces.append((filename or "decompressed", cleaned.decode("utf-8", "ignore")))
    else:
        surfaces.append((filename or "text", payload.decode("utf-8", "ignore")))

    merged_models: Dict[str, Dict[str, Any]] = {}
    merged_mappings: Dict[str, List[str]] = {}
    merged_docs: List[str] = []

    for sname, stext in surfaces:
        res = analyze_text_surface(stext, source_name=sname)
        for mid, mdata in res["models"].items():
            dst = merged_models.setdefault(mid, {
                "id": mid,
                "discovery_methods": [],
                "sources": [],
                "specs": {},
            })
            if mdata.get("display_name") and not dst.get("display_name"):
                dst["display_name"] = mdata["display_name"]
            if mdata.get("surfaces"):
                dst["surfaces"] = sorted(set(dst.get("surfaces") or []) | set(mdata["surfaces"]))
            if mdata.get("default_effort_by_surface"):
                dst.setdefault("default_effort_by_surface", {}).update(mdata["default_effort_by_surface"])
            for dm in mdata["discovery_methods"]:
                if dm not in dst["discovery_methods"]:
                    dst["discovery_methods"].append(dm)
            for src in mdata["sources"]:
                if src not in dst["sources"]:
                    dst["sources"].append(src)
            for sk, sv in mdata["specs"].items():
                _merge_spec_field(dst["specs"], sk, sv)
        for mid, maps in res["provider_mappings"].items():
            dst_m = merged_mappings.setdefault(mid, [])
            for mp in maps:
                if mp not in dst_m:
                    dst_m.append(mp)
        for doc in res["migration_docs"]:
            if doc not in merged_docs:
                merged_docs.append(doc)

    return {
        "format": detected_format,
        "integrity": integrity,
        "model_count": len(merged_models),
        "models": merged_models,
        "provider_mappings": merged_mappings,
        "migration_docs": merged_docs[:20],
    }


def analyze_artifact_file(
    path: Union[str, pathlib.Path],
    *,
    filename: str = "",
    artifact_format: str = "auto",
    expected_sha256: str = "",
    expected_sha1: str = "",
    max_bytes: int = MAX_NATIVE_BINARY_BYTES,
) -> Dict[str, Any]:
    """Read a streamed artifact from disk with bounded size and run read-only static analysis.

    Defaults to 512 MB (`MAX_NATIVE_BINARY_BYTES`) so large 317 MB+ native binaries
    are analyzed safely without failing the legacy 128 MB in-memory download cap.
    """
    p = pathlib.Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Artifact file not found: {p}")
    file_size = p.stat().st_size
    if max_bytes > 0 and file_size > max_bytes:
        raise ValueError(
            f"Artifact file {p.name} ({file_size} bytes) exceeds max_bytes limit ({max_bytes} bytes)"
        )

    sha256_h = hashlib.sha256()
    sha1_h = hashlib.sha1()
    buf = bytearray()
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if max_bytes > 0 and len(buf) + len(chunk) > max_bytes:
                raise ValueError(
                    f"Artifact file {p.name} exceeded max_bytes limit ({max_bytes} bytes) while reading"
                )
            sha256_h.update(chunk)
            sha1_h.update(chunk)
            buf.extend(chunk)

    actual_sha256 = sha256_h.hexdigest()
    actual_sha1 = sha1_h.hexdigest()
    if expected_sha256 and actual_sha256 != expected_sha256.strip().lower():
        raise ValueError(
            f"Artifact integrity check failed: sha256 expected {expected_sha256.strip().lower()}, got {actual_sha256}"
        )
    if expected_sha1 and actual_sha1 != expected_sha1.strip().lower():
        raise ValueError(
            f"Artifact integrity check failed: sha1 expected {expected_sha1.strip().lower()}, got {actual_sha1}"
        )

    return analyze_artifact(
        bytes(buf),
        filename=filename or p.name,
        artifact_format=artifact_format,
        expected_sha256=expected_sha256,
        expected_sha1=expected_sha1,
    )


def diff_artifact_analyses(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two static artifact analyses and return structured deltas (ignoring invalid/glued IDs)."""
    clean_old, _ = sanitize_artifact_analysis(old or {})
    clean_new, _ = sanitize_artifact_analysis(new or {})
    old_models = clean_old.get("models") or {}
    new_models = clean_new.get("models") or {}

    old_ids = set(old_models.keys())
    new_ids = set(new_models.keys())

    added_models = sorted(new_ids - old_ids)
    removed_models = sorted(old_ids - new_ids)

    spec_changes: List[Dict[str, Any]] = []
    conflicting_specs: List[Dict[str, Any]] = []
    for mid in sorted(new_ids):
        n_specs = (new_models[mid] or {}).get("specs") or {}
        for field, srec in n_specs.items():
            if isinstance(srec, dict) and srec.get("provenance") == "conflicting":
                conflicting_specs.append({
                    "model_id": mid,
                    "field": field,
                    "values": srec.get("conflicting_values") or [],
                })

    for mid in sorted(old_ids & new_ids):
        o_specs = (old_models[mid] or {}).get("specs") or {}
        n_specs = (new_models[mid] or {}).get("specs") or {}
        for field in sorted(set(o_specs.keys()) | set(n_specs.keys())):
            ov = (o_specs.get(field) or {}).get("value")
            nv = (n_specs.get(field) or {}).get("value")
            if ov != nv and nv is not None:
                spec_changes.append({
                    "model_id": mid,
                    "field": field,
                    "before": ov,
                    "after": nv,
                    "provenance": (n_specs.get(field) or {}).get("provenance", "confirmed"),
                })

    old_docs = set(old.get("migration_docs") or [])
    new_docs = [d for d in (new.get("migration_docs") or []) if d not in old_docs]

    return {
        "added_models": added_models,
        "removed_models": removed_models,
        "spec_changes": spec_changes,
        "conflicting_specs": conflicting_specs,
        "added_migration_docs": new_docs,
        "has_changes": bool(added_models or spec_changes or new_docs),
    }
