"""Shared artifact extraction, protobuf AST diffing, caching, and fetch utilities.

Provides pure-Python read-only static extraction for ModelPulse scanners:
- Protobuf FileDescriptorProto decoding, raw/gzip/zlib/base64-JS carving, and AST diffs
- Structured artifact snapshots & functional-vs-metadata-only diffing
- ELF64 .rodata Range extraction (configurable ceiling, default 32 MB)
- Size-bounded tar.gz / zip / Electron ASAR archive inspection
- Content-addressed SHA-256 artifact cache with retention cleanup
- Conditional HTTPS fetcher (verified TLS via ssl.create_default_context)
- Metrics recording and cross-process scan overlap locking
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import ssl
import struct
import tarfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from tracker.extractor import extract_models_from_bytes, extract_models_from_text
from tracker.state import exclusive, replace_text
from tracker.static_analyzer import extract_go_elf_sections, parse_electron_asar

LABEL_MAP: Dict[int, str] = {1: "optional", 2: "required", 3: "repeated"}
TYPE_MAP: Dict[int, str] = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32",
    6: "fixed64", 7: "fixed32", 8: "bool", 9: "string", 10: "group",
    11: "message", 12: "bytes", 13: "uint32", 14: "enum", 15: "sfixed32",
    16: "sfixed64", 17: "sint32", 18: "sint64",
}

_PROTO_META_KEYS = frozenset({"_bytes", "_sha", "_offset", "_encoding"})
_PROTO_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.proto$")
_MODEL_ENUM_RE = re.compile(r"\b(?:MODEL_[A-Z][A-Z0-9_]{2,63}|GEMINI_(?:FLASH|PRO)_[A-Z0-9_]*NEXT[A-Z0-9_]*)\b")
_CONFIG_SYMBOL_RE = re.compile(r"\b[A-Z][A-Za-z0-9_]*(?:Config|Policy|Fallback(?:Config|Policy)?)\b")
_CLIENT_MODEL_CONFIGS_KEY_RE = re.compile(r'["\']clientModelConfigs["\']\s*:\s*')
_REASONING_CONTROL_RE = re.compile(
    r"\b(?:reasoning_effort|reasoningEffort|effort_levels|effortLevels|default_effort|defaultEffort|"
    r"thinking_budget|thinkingBudget|thinking_level|thinkingLevel|thinking_config|thinkingConfig|"
    r"reasoning_config|reasoningConfig|max_thinking_tokens|extended_thinking)\b"
)
_CAPABILITY_FLAG_RE = re.compile(
    r"\b(?:supports_[a-z][a-z0-9_]{2,40}|can_[a-z][a-z0-9_]{2,32}|"
    r"enable_[a-z][a-z0-9_]{2,40}|has_[a-z][a-z0-9_]{2,32})\b"
)
_COMMAND_FLAG_RE = re.compile(r"(?:^|[\s\"'`])(--[a-z][a-z0-9-]{2,36})(?=$|[\s\"'`=,:;])")
_UTF16LE_ASCII_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_FILEDESC_B64_RE = re.compile(r"""fileDesc\s*\(\s*["']([A-Za-z0-9+/=_-]{16,})["']""")
_QUOTED_PROTO_B64_RE = re.compile(r"""["'](C[A-Za-z0-9+/=_-]{27,})["']""")
_METADATA_ONLY_ARCHIVE_RE = re.compile(
    r"(?:^|/)(?:META-INF/|[^/]*_CodeSignature/|CodeResources$)|"
    r"\.(?:sig|sf|rsa|dsa|asc|cer|p7s)$",
    re.I,
)
_TEXT_MEMBER_SUFFIXES = (
    ".js", ".mjs", ".cjs", ".json", ".md", ".txt", ".yaml", ".yml",
    ".toml", ".proto", ".xml", ".cfg", ".ini", ".py",
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_DECOMPRESSED_PROTO_BYTES = 4_000_000


# ---------------------------------------------------------------------------
# Protobuf FileDescriptorProto decoder & extractor
# ---------------------------------------------------------------------------

def read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Read an unsigned protobuf varint from buf starting at pos."""
    res = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
        if shift > 64:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def parse_fields(buf: bytes) -> List[Tuple[int, int, Any]]:
    """Parse raw protobuf wire fields as (field_number, wire_type, value) tuples."""
    pos = 0
    out: List[Tuple[int, int, Any]] = []
    n = len(buf)
    while pos < n:
        tag, pos = read_varint(buf, pos)
        fn = tag >> 3
        wt = tag & 7
        if fn == 0:
            raise ValueError("zero field number")
        if wt == 0:
            val: Any
            val, pos = read_varint(buf, pos)
        elif wt == 1:
            if pos + 8 > n:
                raise ValueError("truncated 64-bit field")
            val = buf[pos : pos + 8]
            pos += 8
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if pos + ln > n:
                raise ValueError("truncated length-delimited field")
            val = buf[pos : pos + ln]
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                raise ValueError("truncated 32-bit field")
            val = buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
        out.append((fn, wt, val))
    return out


def _decode_enum(buf: bytes) -> Dict[str, Any]:
    name = ""
    values: List[Tuple[int, str]] = []
    for fn, wt, val in parse_fields(buf):
        if fn == 1 and wt == 2:
            name = val.decode("utf-8", "replace")
        elif fn == 2 and wt == 2:
            vname = ""
            vnum = 0
            for efn, ewt, eval_ in parse_fields(val):
                if efn == 1 and ewt == 2:
                    vname = eval_.decode("utf-8", "replace")
                elif efn == 2 and ewt == 0:
                    vnum = eval_
            values.append((vnum, vname))
    return {"name": name, "values": values}


def _decode_message(buf: bytes) -> Dict[str, Any]:
    name = ""
    fields: List[Dict[str, Any]] = []
    nested: List[Dict[str, Any]] = []
    enums: List[Dict[str, Any]] = []
    oneofs: List[str] = []
    for fn, wt, val in parse_fields(buf):
        if fn == 1 and wt == 2:
            name = val.decode("utf-8", "replace")
        elif fn == 2 and wt == 2:
            finfo: Dict[str, Any] = {
                "name": "",
                "number": 0,
                "label": "",
                "type": "",
                "type_name": "",
                "json_name": "",
                "oneof_index": None,
            }
            for ffn, fwt, fval in parse_fields(val):
                if ffn == 1 and fwt == 2:
                    finfo["name"] = fval.decode("utf-8", "replace")
                elif ffn == 3 and fwt == 0:
                    finfo["number"] = fval
                elif ffn == 4 and fwt == 0:
                    finfo["label"] = LABEL_MAP.get(fval, str(fval))
                elif ffn == 5 and fwt == 0:
                    finfo["type"] = TYPE_MAP.get(fval, str(fval))
                elif ffn == 6 and fwt == 2:
                    finfo["type_name"] = fval.decode("utf-8", "replace")
                elif ffn == 9 and fwt == 0:
                    finfo["oneof_index"] = fval
                elif ffn == 10 and fwt == 2:
                    finfo["json_name"] = fval.decode("utf-8", "replace")
            fields.append(finfo)
        elif fn == 3 and wt == 2:
            nested.append(_decode_message(val))
        elif fn == 4 and wt == 2:
            enums.append(_decode_enum(val))
        elif fn == 8 and wt == 2:
            for ofn, owt, oval in parse_fields(val):
                if ofn == 1 and owt == 2:
                    oneofs.append(oval.decode("utf-8", "replace"))
    return {"name": name, "fields": fields, "nested": nested, "enums": enums, "oneofs": oneofs}


def _decode_service(buf: bytes) -> Dict[str, Any]:
    name = ""
    methods: List[Dict[str, Any]] = []
    for fn, wt, val in parse_fields(buf):
        if fn == 1 and wt == 2:
            name = val.decode("utf-8", "replace")
        elif fn == 2 and wt == 2:
            method: Dict[str, Any] = {
                "name": "",
                "input": "",
                "output": "",
                "client_streaming": False,
                "server_streaming": False,
            }
            for mfn, mwt, mval in parse_fields(val):
                if mfn == 1 and mwt == 2:
                    method["name"] = mval.decode("utf-8", "replace")
                elif mfn == 2 and mwt == 2:
                    method["input"] = mval.decode("utf-8", "replace")
                elif mfn == 3 and mwt == 2:
                    method["output"] = mval.decode("utf-8", "replace")
                elif mfn == 5 and mwt == 0:
                    method["client_streaming"] = bool(mval)
                elif mfn == 6 and mwt == 0:
                    method["server_streaming"] = bool(mval)
            methods.append(method)
    return {"name": name, "methods": methods}


def decode_file_descriptor(raw: bytes) -> Dict[str, Any]:
    """Decode a serialized google.protobuf.FileDescriptorProto into a plain dict AST."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError("FileDescriptorProto input must be bytes-like")
    buf = bytes(raw)
    if not buf:
        raise ValueError("empty FileDescriptorProto payload")
    fd: Dict[str, Any] = {
        "name": "",
        "package": "",
        "deps": [],
        "messages": [],
        "enums": [],
        "services": [],
        "syntax": "",
    }
    for fn, wt, val in parse_fields(buf):
        if fn == 1 and wt == 2:
            fd["name"] = val.decode("utf-8", "replace")
        elif fn == 2 and wt == 2:
            fd["package"] = val.decode("utf-8", "replace")
        elif fn == 3 and wt == 2:
            fd["deps"].append(val.decode("utf-8", "replace"))
        elif fn == 4 and wt == 2:
            fd["messages"].append(_decode_message(val))
        elif fn == 5 and wt == 2:
            fd["enums"].append(_decode_enum(val))
        elif fn == 6 and wt == 2:
            fd["services"].append(_decode_service(val))
        elif fn == 12 and wt == 2:
            fd["syntax"] = val.decode("utf-8", "replace")
    return fd


def _is_valid_fd_candidate(fd: Dict[str, Any], expected_name: str = "") -> bool:
    name = fd.get("name", "")
    if not name or not _PROTO_FILENAME_RE.fullmatch(name):
        return False
    if expected_name and name != expected_name:
        return False
    has_defs = bool(fd.get("messages") or fd.get("enums") or fd.get("services"))
    if "/" in name:
        return has_defs or bool(fd.get("package"))
    return bool(fd.get("package")) and has_defs


def _record_proto(
    out: Dict[str, Dict[str, Any]],
    fd: Dict[str, Any],
    raw_bytes: bytes,
    *,
    offset: int,
    encoding: str,
) -> None:
    fname = fd["name"]
    prev = out.get(fname)
    if prev is None or len(raw_bytes) > prev.get("_bytes", 0):
        item = dict(fd)
        item["_bytes"] = len(raw_bytes)
        item["_sha"] = hashlib.sha256(raw_bytes).hexdigest()[:16]
        item["_offset"] = offset
        item["_encoding"] = encoding
        out[fname] = item


def extract_raw_protos(
    data: bytes,
    *,
    max_window: int = 2_500_000,
    max_field_len: int = 1_500_000,
) -> Dict[str, Dict[str, Any]]:
    """Carve raw serialized FileDescriptorProto records out of binary data."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return {}
    buf = bytes(data)
    protos: Dict[str, Dict[str, Any]] = {}
    idx = 0
    n = len(buf)
    seen_starts: Set[int] = set()

    while True:
        pos = buf.find(b".proto", idx)
        if pos == -1:
            break
        idx = pos + 6
        for start in range(max(0, pos - 200), pos):
            if buf[start] != 0x0A:
                continue
            try:
                slen, hdr_end = read_varint(buf, start + 1)
            except ValueError:
                continue
            if hdr_end + slen != pos + 6:
                continue
            fname_b = buf[hdr_end : pos + 6]
            if not fname_b or not all(32 <= b < 127 for b in fname_b):
                continue
            fname = fname_b.decode("ascii")
            if not _PROTO_FILENAME_RE.fullmatch(fname) or start in seen_starts:
                continue
            seen_starts.add(start)

            cur = start
            fd_end = start
            ok_fields = 0
            limit_end = min(n, start + max_window)
            while cur < limit_end:
                try:
                    tag, next_p = read_varint(buf, cur)
                except ValueError:
                    break
                fn = tag >> 3
                wt = tag & 7
                if fn < 1 or fn > 14 or wt not in (0, 2):
                    break
                if ok_fields > 0 and fn == 1:
                    break
                if wt == 0:
                    try:
                        _, cur2 = read_varint(buf, next_p)
                    except ValueError:
                        break
                else:
                    try:
                        ln, cur_val = read_varint(buf, next_p)
                    except ValueError:
                        break
                    if ln > max_field_len or cur_val + ln > n:
                        break
                    cur2 = cur_val + ln
                cur = cur2
                fd_end = cur
                ok_fields += 1

            if ok_fields >= 2 and fd_end > start + 10:
                raw_fd = buf[start:fd_end]
                try:
                    fd = decode_file_descriptor(raw_fd)
                except ValueError:
                    continue
                if _is_valid_fd_candidate(fd, expected_name=fname):
                    _record_proto(protos, fd, raw_fd, offset=start, encoding="raw")
    return protos


def extract_gzip_zlib_protos(
    data: bytes,
    *,
    max_decompressed_bytes: int = _MAX_DECOMPRESSED_PROTO_BYTES,
) -> Dict[str, Dict[str, Any]]:
    """Extract gzip- and zlib-compressed FileDescriptorProto payloads from bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return {}
    buf = bytes(data)
    out: Dict[str, Dict[str, Any]] = {}

    def _scan_magic(magic: bytes, wbits: int, encoding: str, max_probes: int) -> None:
        pos = 0
        probes = 0
        while probes < max_probes:
            idx = buf.find(magic, pos)
            if idx < 0:
                break
            pos = idx + len(magic)
            probes += 1
            try:
                dec_obj = zlib_decompressobj(wbits)
                dec = dec_obj.decompress(buf[idx : idx + 1_500_000], max_decompressed_bytes)
                if len(dec) >= max_decompressed_bytes:
                    continue
            except Exception:
                continue
            if len(dec) > 15 and b".proto" in dec[:256]:
                try:
                    fd = decode_file_descriptor(dec)
                except ValueError:
                    continue
                if _is_valid_fd_candidate(fd):
                    _record_proto(out, fd, dec, offset=idx, encoding=encoding)

    _scan_magic(b"\x1f\x8b\x08", 16 + 15, "gzip", 5000)
    # Limit zlib probes on very large binaries so random header bytes stay fast
    zlib_cap = 2500 if len(buf) > 10_000_000 else 5000
    for magic in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        _scan_magic(magic, 15, "zlib", zlib_cap)
    return out


def zlib_decompressobj(wbits: int) -> Any:
    import zlib
    return zlib.decompressobj(wbits)


def _decode_b64_candidate(b64_str: str, max_decoded_bytes: int) -> Optional[bytes]:
    cleaned = b64_str.strip().replace("-", "+").replace("_", "/")
    if len(cleaned) < 16 or len(cleaned) > (max_decoded_bytes * 4 // 3 + 8):
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception:
        return None
    if len(raw) < 12 or len(raw) > max_decoded_bytes or raw[0] != 0x0A:
        return None
    return raw


def extract_base64_js_protos(
    text: Union[str, bytes],
    *,
    max_decoded_bytes: int = _MAX_DECOMPRESSED_PROTO_BYTES,
) -> Dict[str, Dict[str, Any]]:
    """Extract base64-encoded FileDescriptorProto blobs from JS/TS/HTML sources."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        s = bytes(text).decode("utf-8", "ignore")
    elif isinstance(text, str):
        s = text
    else:
        return {}
    if not s:
        return {}

    out: Dict[str, Dict[str, Any]] = {}
    seen_b64: Set[str] = set()

    for pattern in (_FILEDESC_B64_RE, _QUOTED_PROTO_B64_RE):
        for match in pattern.finditer(s):
            blob = match.group(1)
            if blob in seen_b64:
                continue
            seen_b64.add(blob)
            raw = _decode_b64_candidate(blob, max_decoded_bytes)
            if raw is None or b".proto" not in raw[:256]:
                continue
            try:
                fd = decode_file_descriptor(raw)
            except ValueError:
                continue
            if _is_valid_fd_candidate(fd):
                _record_proto(out, fd, raw, offset=match.start(), encoding="base64_js")
    return out


def extract_all_protos_from_bytes(
    data: bytes,
    include_b64_js: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """Combine raw, gzip/zlib, and optional base64-JS FileDescriptorProto extraction."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return {}
    buf = bytes(data)
    combined: Dict[str, Dict[str, Any]] = {}
    sources: List[Dict[str, Dict[str, Any]]] = [
        extract_raw_protos(buf),
        extract_gzip_zlib_protos(buf),
    ]
    if include_b64_js:
        sources.append(extract_base64_js_protos(buf))
    for src in sources:
        for fname, fd in src.items():
            prev = combined.get(fname)
            if prev is None or fd.get("_bytes", 0) > prev.get("_bytes", 0):
                combined[fname] = fd
    return combined


def _strip_proto_meta(fd: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in fd.items() if k not in _PROTO_META_KEYS}


def _flatten_proto_file(fd: Dict[str, Any]) -> Dict[str, Any]:
    """Flatten messages, fields, enums, enum values, and services for structural diffing."""
    messages: Dict[str, Dict[str, Any]] = {}
    fields: Dict[str, Dict[str, Any]] = {}
    enums: Dict[str, Dict[int, str]] = {}
    services: Dict[str, Set[str]] = {}

    def walk_enum(prefix: str, enum_def: Dict[str, Any]) -> None:
        ename = enum_def.get("name", "")
        full = f"{prefix}.{ename}" if prefix else ename
        vals: Dict[int, str] = {}
        for item in enum_def.get("values") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                vals[int(item[0])] = str(item[1])
        enums[full] = vals

    def walk_msg(prefix: str, msg_def: Dict[str, Any]) -> None:
        mname = msg_def.get("name", "")
        full = f"{prefix}.{mname}" if prefix else mname
        messages[full] = msg_def
        for f in msg_def.get("fields") or []:
            fkey = f"{full}.{f.get('name', '')}"
            fields[fkey] = {
                "number": f.get("number"),
                "label": f.get("label"),
                "type": f.get("type"),
                "type_name": f.get("type_name"),
                "json_name": f.get("json_name"),
            }
        for ne in msg_def.get("enums") or []:
            walk_enum(full, ne)
        for nm in msg_def.get("nested") or []:
            walk_msg(full, nm)

    for e in fd.get("enums") or []:
        walk_enum("", e)
    for m in fd.get("messages") or []:
        walk_msg("", m)
    for s in fd.get("services") or []:
        sname = s.get("name", "")
        services[sname] = {str(meth.get("name", "")) for meth in (s.get("methods") or [])}

    return {"messages": messages, "fields": fields, "enums": enums, "services": services}


def diff_proto_asts(old_protos: Dict[str, Dict[str, Any]], new_protos: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Compute a structural diff between two FileDescriptorProto AST maps."""
    old_map = old_protos or {}
    new_map = new_protos or {}
    old_files = set(old_map.keys())
    new_files = set(new_map.keys())

    added_files = sorted(new_files - old_files)
    removed_files = sorted(old_files - new_files)
    modified_files: List[str] = []

    added_messages: List[str] = []
    removed_messages: List[str] = []
    added_fields: List[Dict[str, Any]] = []
    removed_fields: List[Dict[str, Any]] = []
    modified_fields: List[Dict[str, Any]] = []
    added_enums: List[str] = []
    removed_enums: List[str] = []
    added_enum_values: List[Dict[str, Any]] = []
    removed_enum_values: List[Dict[str, Any]] = []
    added_services: List[str] = []
    removed_services: List[str] = []
    added_methods: List[str] = []
    removed_methods: List[str] = []

    def _record_whole_file(fname: str, fd: Dict[str, Any], added: bool) -> None:
        flat = _flatten_proto_file(fd)
        msg_target = added_messages if added else removed_messages
        enum_target = added_enums if added else removed_enums
        svc_target = added_services if added else removed_services
        meth_target = added_methods if added else removed_methods
        fld_target = added_fields if added else removed_fields
        ev_target = added_enum_values if added else removed_enum_values
        for mname in sorted(flat["messages"]):
            msg_target.append(f"{fname}:{mname}")
        for fkey in sorted(flat["fields"]):
            mname, field_name = fkey.rsplit(".", 1)
            fmeta = flat["fields"][fkey]
            fld_target.append({"file": fname, "message": mname, "field": field_name, **fmeta})
        for ename in sorted(flat["enums"]):
            enum_target.append(f"{fname}:{ename}")
            for vnum, vname in sorted(flat["enums"][ename].items()):
                ev_target.append({"file": fname, "enum": ename, "number": vnum, "name": vname})
        for sname in sorted(flat["services"]):
            svc_target.append(f"{fname}:{sname}")
            for meth in sorted(flat["services"][sname]):
                meth_target.append(f"{fname}:{sname}.{meth}")

    for fname in added_files:
        _record_whole_file(fname, new_map[fname], added=True)
    for fname in removed_files:
        _record_whole_file(fname, old_map[fname], added=False)

    for fname in sorted(old_files & new_files):
        old_clean = _strip_proto_meta(old_map[fname])
        new_clean = _strip_proto_meta(new_map[fname])
        if old_clean == new_clean:
            continue
        modified_files.append(fname)
        old_flat = _flatten_proto_file(old_clean)
        new_flat = _flatten_proto_file(new_clean)

        for mname in sorted(set(new_flat["messages"]) - set(old_flat["messages"])):
            added_messages.append(f"{fname}:{mname}")
        for mname in sorted(set(old_flat["messages"]) - set(new_flat["messages"])):
            removed_messages.append(f"{fname}:{mname}")

        old_fkeys = set(old_flat["fields"])
        new_fkeys = set(new_flat["fields"])
        for fkey in sorted(new_fkeys - old_fkeys):
            mname, field_name = fkey.rsplit(".", 1)
            added_fields.append({"file": fname, "message": mname, "field": field_name, **new_flat["fields"][fkey]})
        for fkey in sorted(old_fkeys - new_fkeys):
            mname, field_name = fkey.rsplit(".", 1)
            removed_fields.append({"file": fname, "message": mname, "field": field_name, **old_flat["fields"][fkey]})
        for fkey in sorted(old_fkeys & new_fkeys):
            if old_flat["fields"][fkey] != new_flat["fields"][fkey]:
                mname, field_name = fkey.rsplit(".", 1)
                modified_fields.append({
                    "file": fname,
                    "message": mname,
                    "field": field_name,
                    "old": old_flat["fields"][fkey],
                    "new": new_flat["fields"][fkey],
                })

        old_ekeys = set(old_flat["enums"])
        new_ekeys = set(new_flat["enums"])
        for ename in sorted(new_ekeys - old_ekeys):
            added_enums.append(f"{fname}:{ename}")
        for ename in sorted(old_ekeys - new_ekeys):
            removed_enums.append(f"{fname}:{ename}")
        for ename in sorted(old_ekeys | new_ekeys):
            ov = old_flat["enums"].get(ename, {})
            nv = new_flat["enums"].get(ename, {})
            old_pairs = set(ov.items())
            new_pairs = set(nv.items())
            for vnum, vname in sorted(new_pairs - old_pairs):
                added_enum_values.append({"file": fname, "enum": ename, "number": vnum, "name": vname})
            for vnum, vname in sorted(old_pairs - new_pairs):
                removed_enum_values.append({"file": fname, "enum": ename, "number": vnum, "name": vname})

        old_skeys = set(old_flat["services"])
        new_skeys = set(new_flat["services"])
        for sname in sorted(new_skeys - old_skeys):
            added_services.append(f"{fname}:{sname}")
        for sname in sorted(old_skeys - new_skeys):
            removed_services.append(f"{fname}:{sname}")
        for sname in sorted(old_skeys | new_skeys):
            om = old_flat["services"].get(sname, set())
            nm = new_flat["services"].get(sname, set())
            for meth in sorted(nm - om):
                added_methods.append(f"{fname}:{sname}.{meth}")
            for meth in sorted(om - nm):
                removed_methods.append(f"{fname}:{sname}.{meth}")

    has_changes = bool(added_files or removed_files or modified_files)
    return {
        "has_changes": has_changes,
        "added_files": added_files,
        "removed_files": removed_files,
        "modified_files": modified_files,
        "added_messages": added_messages,
        "removed_messages": removed_messages,
        "added_fields": added_fields,
        "removed_fields": removed_fields,
        "modified_fields": modified_fields,
        "added_enums": added_enums,
        "removed_enums": removed_enums,
        "added_enum_values": added_enum_values,
        "removed_enum_values": removed_enum_values,
        "added_services": added_services,
        "removed_services": removed_services,
        "added_methods": added_methods,
        "removed_methods": removed_methods,
        "summary": {
            "added_files": len(added_files),
            "removed_files": len(removed_files),
            "modified_files": len(modified_files),
            "added_messages": len(added_messages),
            "added_fields": len(added_fields),
            "added_enum_values": len(added_enum_values),
        },
    }


# ---------------------------------------------------------------------------
# Archive & ELF64 utilities
# ---------------------------------------------------------------------------

def _default_range_fetch(url: str, start: int, end: int, timeout: float = 20.0) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    req = urllib.request.Request(
        url,
        headers={
            "Range": f"bytes={start}-{end}",
            "User-Agent": "ModelPulse-Tracker/2.0",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read()


def extract_elf_rodata_full(
    url_or_bytes: Union[str, bytes, bytearray, memoryview],
    *,
    cache_key: str = "",
    max_bytes: int = 32_000_000,
    metrics: Optional["MetricsRecorder"] = None,
    cache: Optional["ArtifactCacheManager"] = None,
    range_fetch: Optional[Callable[[str, int, int], bytes]] = None,
) -> bytes:
    """Extract ELF64 .rodata up to max_bytes (default 32 MB, replacing legacy 3.5 MB cap).

    Accepts either raw ELF64 bytes or an HTTP(S) URL supporting Range requests.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    if isinstance(url_or_bytes, (bytes, bytearray, memoryview)):
        payload = bytes(url_or_bytes)
        if len(payload) < 64 or payload[:4] != b"\x7fELF" or payload[4] != 2:
            raise ValueError("Not a valid ELF64 binary")
        sections = extract_go_elf_sections(payload, names=(".rodata",))
        rodata = sections.get(".rodata")
        if rodata is None:
            raise ValueError("No .rodata section found in ELF64 binary")
        clipped = rodata[:max_bytes]
        if metrics is not None and len(rodata) > len(clipped):
            metrics.record_skip(len(rodata) - len(clipped))
        return clipped

    if not isinstance(url_or_bytes, str) or not url_or_bytes.strip():
        raise ValueError("url_or_bytes must be a URL string or ELF64 bytes")
    url = url_or_bytes.strip()

    if cache is not None and cache_key and _SHA256_RE.fullmatch(cache_key.lower()):
        cached = cache.get(cache_key.lower())
        if cached is not None:
            if metrics is not None:
                metrics.record_cache_hit(len(cached))
            return cached[:max_bytes]

    fetch = range_fetch or _default_range_fetch

    def _get(start: int, end: int) -> bytes:
        if metrics is not None:
            metrics.record_request()
        chunk = fetch(url, start, end)
        if metrics is not None:
            metrics.record_download(len(chunk))
        return chunk

    ehdr = _get(0, 63)
    if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF" or ehdr[4] != 2:
        raise ValueError(f"Not a valid ELF64 binary at {url}")

    (e_shoff,) = struct.unpack_from("<Q", ehdr, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ehdr, 58)
    if (
        not e_shoff
        or e_shentsize < 64
        or e_shnum == 0
        or e_shnum > 8192
        or e_shstrndx >= e_shnum
    ):
        raise ValueError(f"Malformed ELF64 section header table at {url}")

    shdrs_len = e_shentsize * e_shnum
    shdrs = _get(e_shoff, e_shoff + shdrs_len - 1)
    if len(shdrs) < shdrs_len:
        raise ValueError(f"Truncated ELF64 section header table at {url}")

    str_sh_off = e_shstrndx * e_shentsize
    shstr_offset, shstr_size = struct.unpack_from("<QQ", shdrs, str_sh_off + 24)
    if not shstr_offset or not shstr_size or shstr_size > 16_000_000:
        raise ValueError(f"Malformed ELF64 shstrtab at {url}")
    shstrtab = _get(shstr_offset, shstr_offset + shstr_size - 1)
    if len(shstrtab) < shstr_size:
        raise ValueError(f"Truncated ELF64 shstrtab at {url}")

    rodata_offset = 0
    rodata_size = 0
    for i in range(e_shnum):
        off = i * e_shentsize
        (sh_name,) = struct.unpack_from("<I", shdrs, off)
        if sh_name >= len(shstrtab):
            continue
        sh_offset, sh_size = struct.unpack_from("<QQ", shdrs, off + 24)
        end_idx = shstrtab.find(b"\x00", sh_name)
        sec_name = (shstrtab[sh_name:end_idx] if end_idx != -1 else shstrtab[sh_name:]).decode("ascii", "ignore")
        if sec_name == ".rodata":
            rodata_offset = sh_offset
            rodata_size = sh_size
            break

    if not rodata_offset or not rodata_size:
        raise ValueError(f"No .rodata section found in {url}")

    slice_len = min(rodata_size, max_bytes)
    data = _get(rodata_offset, rodata_offset + slice_len - 1)
    if len(data) < slice_len:
        raise ValueError(f"Truncated .rodata fetch: expected {slice_len} bytes, got {len(data)}")
    if metrics is not None and rodata_size > slice_len:
        metrics.record_skip(rodata_size - slice_len)
    if cache is not None:
        cache.put(data)
    return data


def extract_elf_non_exec_sections(
    payload: bytes,
    *,
    max_total_bytes: int = 128_000_000,
    exclude_sections: Tuple[str, ...] = (".rodata",),
    metrics: Optional["MetricsRecorder"] = None,
) -> Dict[str, Any]:
    """Extract non-executable, non-NOBITS, non-debug ELF64 sections and trailing overlay bytes.

    Skips SHF_EXECINSTR (0x4, e.g. .text), SHT_NOBITS (8, e.g. .bss), SHT_NULL (0),
    .debug_* sections, and any names listed in ``exclude_sections``.
    """
    empty_len = len(payload) if isinstance(payload, (bytes, bytearray, memoryview)) else 0

    def _bad() -> Dict[str, Any]:
        return {
            "ok": False,
            "sections": {},
            "section_sizes": {},
            "included_sections": [],
            "omitted_sections": [],
            "truncated": False,
            "total_bytes": 0,
            "elf_total_bytes": empty_len,
            "overlay_bytes": 0,
        }

    if max_total_bytes < 0 or not isinstance(payload, (bytes, bytearray, memoryview)):
        return _bad()
    buf = bytes(payload)
    if len(buf) < 64 or buf[:6] != b"\x7fELF\x02\x01":
        return _bad()

    (e_shoff,) = struct.unpack_from("<Q", buf, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    shdr_table_end = e_shoff + e_shentsize * e_shnum
    if (
        not e_shoff
        or e_shentsize < 64
        or e_shnum == 0
        or e_shnum > 8192
        or e_shstrndx >= e_shnum
        or shdr_table_end > len(buf)
    ):
        return _bad()

    str_hdr = struct.unpack_from("<IIQQQQIIQQ", buf, e_shoff + e_shstrndx * e_shentsize)
    str_off, str_size = str_hdr[4], str_hdr[5]
    if str_off + str_size > len(buf):
        return _bad()
    shstrtab = buf[str_off : str_off + str_size]

    exclude_set = set(exclude_sections or ())
    sections: Dict[str, bytes] = {}
    section_sizes: Dict[str, int] = {}
    included_sections: List[str] = []
    omitted_sections: List[str] = []
    total_bytes = 0
    truncated = False
    max_end = shdr_table_end

    candidates: List[Tuple[int, int, str, int, int]] = []

    for idx in range(e_shnum):
        sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info, _sh_align, _sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", buf, e_shoff + idx * e_shentsize)
        )
        if sh_type == 0 or sh_size == 0:
            continue
        if sh_name < len(shstrtab):
            nul = shstrtab.find(b"\x00", sh_name)
            sec_name = shstrtab[sh_name : nul if nul != -1 else len(shstrtab)].decode("ascii", "ignore")
        else:
            sec_name = ""
        key = sec_name or f"section_{idx}"
        if key in section_sizes:
            key = f"{key}#{idx}"
        section_sizes[key] = sh_size

        if sh_type != 8 and sh_offset + sh_size <= len(buf):
            if sh_offset + sh_size > max_end:
                max_end = sh_offset + sh_size

        # Skip SHT_NOBITS (.bss), SHF_EXECINSTR (.text/.plt/.init), .debug_*, and excluded sections
        if sh_type == 8 or (sh_flags & 0x4) != 0 or sec_name.startswith(".debug") or sec_name in exclude_set or key in exclude_set:
            omitted_sections.append(key)
            continue

        if sh_offset + sh_size > len(buf):
            omitted_sections.append(key)
            truncated = True
            if metrics is not None:
                metrics.record_skip(sh_size)
            continue

        # Prioritize high-signal protobuf/model data sections before large relocation/cold tables
        # so default max_total_bytes=128 MB never starves protodesc_cold or .noptrdata.
        if sec_name in ("protodesc_cold", "pb_defaults", "flags_help_cold", "filewrapper_toc", ".go.buildinfo", ".go.module", ".data"):
            prio = 0
        elif sec_name == ".noptrdata":
            prio = 1
        elif sec_name in (".data.rel.ro", ".rodata.str1.1", ".rodata.str1.8"):
            prio = 2
        elif sec_name in (".lrodata", ".ldata"):
            prio = 4
        elif sec_name.startswith(".rela.") or sec_name in (".eh_frame", ".eh_frame_hdr", ".gcc_except_table"):
            prio = 5
        else:
            prio = 3
        candidates.append((prio, idx, key, sh_offset, sh_size))

    candidates.sort(key=lambda item: (item[0], item[1]))
    for _prio, _idx, key, sh_offset, sh_size in candidates:
        if total_bytes + sh_size <= max_total_bytes:
            sections[key] = buf[sh_offset : sh_offset + sh_size]
            included_sections.append(key)
            total_bytes += sh_size
        else:
            omitted_sections.append(key)
            truncated = True
            if metrics is not None:
                metrics.record_skip(sh_size)

    overlay_bytes = max(0, len(buf) - max_end)
    if overlay_bytes > 0:
        section_sizes["__overlay__"] = overlay_bytes
        if "__overlay__" in exclude_set:
            omitted_sections.append("__overlay__")
        elif total_bytes + overlay_bytes <= max_total_bytes:
            sections["__overlay__"] = buf[max_end:]
            included_sections.append("__overlay__")
            total_bytes += overlay_bytes
        else:
            omitted_sections.append("__overlay__")
            truncated = True
            if metrics is not None:
                metrics.record_skip(overlay_bytes)

    return {
        "ok": True,
        "sections": sections,
        "section_sizes": section_sizes,
        "included_sections": included_sections,
        "omitted_sections": omitted_sections,
        "truncated": truncated,
        "total_bytes": total_bytes,
        "elf_total_bytes": len(buf),
        "overlay_bytes": overlay_bytes,
    }


def _normalize_archive_path(name: str) -> Optional[str]:
    clean = name.replace("\\", "/").lstrip("/")
    if not clean:
        return None
    parts = [p for p in clean.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _read_bounded(stream: Any, max_bytes: int) -> Tuple[bytes, bool]:
    chunks: List[bytes] = []
    total = 0
    truncated = False
    while True:
        want = min(65536, max_bytes - total + 1)
        if want <= 0:
            truncated = True
            break
        piece = stream.read(want)
        if not piece:
            break
        if total + len(piece) > max_bytes:
            chunks.append(piece[: max_bytes - total])
            total = max_bytes
            truncated = True
            break
        chunks.append(piece)
        total += len(piece)
    return b"".join(chunks), truncated


def inspect_tar_gz_stream(
    raw_or_stream: Union[bytes, bytearray, memoryview, io.IOBase],
    *,
    max_uncompressed_bytes: int = 512_000_000,
    max_members: int = 4000,
    member_filter: Optional[Callable[[str], bool]] = None,
    include_content: bool = False,
    max_content_bytes: int = 64_000_000,
) -> Dict[str, Any]:
    """Stream-inspect a .tar.gz archive read-only with strict decompression bounds."""
    if isinstance(raw_or_stream, (bytes, bytearray, memoryview)):
        stream: Any = io.BytesIO(bytes(raw_or_stream))
    else:
        stream = raw_or_stream

    members: Dict[str, Dict[str, Any]] = {}
    contents: Dict[str, bytes] = {}
    omitted_oversized_members: List[Dict[str, Any]] = []
    total_bytes = 0
    stored_content = 0
    truncated = False
    error = ""
    keep_bytes = include_content or member_filter is not None

    try:
        with tarfile.open(fileobj=stream, mode="r|gz") as tf:
            for member in tf:
                if len(members) >= max_members:
                    truncated = True
                    error = f"member count exceeded {max_members}"
                    break
                norm = _normalize_archive_path(member.name)
                if not norm:
                    continue
                if not member.isfile():
                    continue
                if member_filter is not None and not member_filter(norm):
                    continue
                remaining = max_uncompressed_bytes - total_bytes
                if remaining <= 0:
                    truncated = True
                    error = f"uncompressed size exceeded {max_uncompressed_bytes}"
                    break
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                data, cut = _read_bounded(fobj, remaining)
                total_bytes += len(data)
                members[norm] = {
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()[:16],
                }
                if keep_bytes:
                    if stored_content + len(data) <= max_content_bytes:
                        contents[norm] = data
                        stored_content += len(data)
                    else:
                        omitted_oversized_members.append({
                            "path": norm,
                            "size": len(data),
                            "reason": "exceeded_max_content_bytes",
                        })
                if cut:
                    truncated = True
                    error = f"uncompressed size exceeded {max_uncompressed_bytes}"
                    break
    except Exception as exc:
        truncated = True
        error = str(exc)

    return {
        "ok": not error and not truncated,
        "format": "tar_gz",
        "members": members,
        "contents": contents,
        "omitted_oversized_members": omitted_oversized_members,
        "partial_content": bool(omitted_oversized_members),
        "member_count": len(members),
        "total_bytes": total_bytes,
        "truncated": truncated,
        "error": error,
    }


def inspect_zip_bytes(
    data: bytes,
    *,
    member_filter: Optional[Callable[[str], bool]] = None,
    max_uncompressed_bytes: int = 512_000_000,
    max_members: int = 8000,
    include_content: bool = False,
    max_content_bytes: int = 64_000_000,
) -> Dict[str, Any]:
    """Inspect a ZIP/VSIX/JAR/WHL archive in memory read-only with size guards."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return {
            "ok": False,
            "format": "zip",
            "members": {},
            "contents": {},
            "omitted_oversized_members": [],
            "partial_content": False,
            "member_count": 0,
            "total_bytes": 0,
            "truncated": True,
            "error": "empty or invalid zip payload",
        }

    members: Dict[str, Dict[str, Any]] = {}
    contents: Dict[str, bytes] = {}
    omitted_oversized_members: List[Dict[str, Any]] = []
    total_bytes = 0
    stored_content = 0
    truncated = False
    error = ""
    keep_bytes = include_content or member_filter is not None

    try:
        with zipfile.ZipFile(io.BytesIO(bytes(data)), mode="r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if len(members) >= max_members:
                    truncated = True
                    error = f"member count exceeded {max_members}"
                    break
                norm = _normalize_archive_path(info.filename)
                if not norm:
                    continue
                if member_filter is not None and not member_filter(norm):
                    continue
                remaining = max_uncompressed_bytes - total_bytes
                if remaining <= 0:
                    truncated = True
                    error = f"uncompressed size exceeded {max_uncompressed_bytes}"
                    break
                with zf.open(info, mode="r") as zmember:
                    raw, cut = _read_bounded(zmember, remaining)
                total_bytes += len(raw)
                members[norm] = {
                    "size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest()[:16],
                }
                if keep_bytes:
                    if stored_content + len(raw) <= max_content_bytes:
                        contents[norm] = raw
                        stored_content += len(raw)
                    else:
                        omitted_oversized_members.append({
                            "path": norm,
                            "size": len(raw),
                            "reason": "exceeded_max_content_bytes",
                        })
                if cut:
                    truncated = True
                    error = f"uncompressed size exceeded {max_uncompressed_bytes}"
                    break
    except Exception as exc:
        truncated = True
        error = str(exc)

    return {
        "ok": not error and not truncated,
        "format": "zip",
        "members": members,
        "contents": contents,
        "omitted_oversized_members": omitted_oversized_members,
        "partial_content": bool(omitted_oversized_members),
        "member_count": len(members),
        "total_bytes": total_bytes,
        "truncated": truncated,
        "error": error,
    }


def inspect_asar_bytes(data: bytes) -> Dict[str, Any]:
    """Inspect an Electron app.asar archive by delegating to static_analyzer.parse_electron_asar."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return {
            "ok": False,
            "format": "asar",
            "members": {},
            "contents": {},
            "member_count": 0,
            "total_bytes": 0,
            "truncated": True,
            "error": "empty or invalid asar payload",
        }
    try:
        extracted = parse_electron_asar(bytes(data))
    except Exception as exc:
        return {
            "ok": False,
            "format": "asar",
            "members": {},
            "contents": {},
            "member_count": 0,
            "total_bytes": 0,
            "truncated": True,
            "error": str(exc),
        }

    members: Dict[str, Dict[str, Any]] = {}
    total_bytes = 0
    for path, raw in sorted(extracted.items()):
        total_bytes += len(raw)
        members[path] = {
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()[:16],
        }
    return {
        "ok": True,
        "format": "asar",
        "members": members,
        "contents": extracted,
        "member_count": len(members),
        "total_bytes": total_bytes,
        "truncated": False,
        "error": "",
    }


# ---------------------------------------------------------------------------
# Structured artifact snapshot & functional-vs-metadata diff
# ---------------------------------------------------------------------------

def _extract_balanced_json_value(text: str, start: int, max_len: int = 250_000) -> Optional[str]:
    while start < len(text) and text[start] in " \t\r\n":
        start += 1
    if start >= len(text) or text[start] not in "{[":
        return None
    open_ch = text[start]
    close_ch = "}" if open_ch == "{" else "]"
    depth = 0
    in_str = False
    esc = False
    limit = min(len(text), start + max_len)
    for i in range(start, limit):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def _extract_client_model_configs(text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for m in _CLIENT_MODEL_CONFIGS_KEY_RE.finditer(text):
        snippet = _extract_balanced_json_value(text, m.end())
        if not snippet:
            continue
        try:
            parsed = json.loads(snippet)
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, dict):
                    key = str(
                        entry.get("id")
                        or entry.get("modelId")
                        or entry.get("model_id")
                        or entry.get("slug")
                        or entry.get("label")
                        or ""
                    ).strip()
                    if key:
                        out[key] = entry
        elif isinstance(parsed, dict):
            for k, v in parsed.items():
                if k:
                    out[str(k)] = v
    return out


def _extract_json_surface_signals(
    doc: Any,
    *,
    models: Set[str],
    commands: Set[str],
    settings: Set[str],
    tools: Set[str],
    capabilities: Set[str],
    reasoning_controls: Set[str],
    client_model_configs: Dict[str, Any],
    metadata: Dict[str, Any],
) -> None:
    if not isinstance(doc, dict):
        return

    if "version" in doc and isinstance(doc["version"], (str, int, float)) and "version" not in metadata:
        metadata["version"] = str(doc["version"])

    cmc = doc.get("clientModelConfigs")
    if isinstance(cmc, list):
        for entry in cmc:
            if isinstance(entry, dict):
                key = str(
                    entry.get("id")
                    or entry.get("modelId")
                    or entry.get("model_id")
                    or entry.get("slug")
                    or entry.get("label")
                    or ""
                ).strip()
                if key:
                    client_model_configs[key] = entry
                    models.add(key)
    elif isinstance(cmc, dict):
        for k, v in cmc.items():
            client_model_configs[str(k)] = v

    # VS Code / extension package.json contributions
    contributes = doc.get("contributes")
    if isinstance(contributes, dict):
        for cmd in contributes.get("commands") or []:
            if isinstance(cmd, dict) and cmd.get("command"):
                commands.add(str(cmd["command"]))
        cfg = contributes.get("configuration")
        cfg_list = cfg if isinstance(cfg, list) else ([cfg] if isinstance(cfg, dict) else [])
        for cobj in cfg_list:
            if isinstance(cobj, dict) and isinstance(cobj.get("properties"), dict):
                for sk in cobj["properties"]:
                    settings.add(str(sk))

    if isinstance(doc.get("commands"), list):
        for c in doc["commands"]:
            if isinstance(c, str) and c.strip():
                commands.add(c.strip())
            elif isinstance(c, dict) and (c.get("name") or c.get("command")):
                commands.add(str(c.get("command") or c.get("name")))

    if isinstance(doc.get("settings"), dict):
        for sk in doc["settings"]:
            settings.add(str(sk))

    if isinstance(doc.get("tools"), list):
        for t in doc["tools"]:
            if isinstance(t, str) and t.strip():
                tools.add(t.strip())
            elif isinstance(t, dict) and (t.get("name") or t.get("id")):
                tools.add(str(t.get("name") or t.get("id")))

    caps = doc.get("capabilities")
    if isinstance(caps, list):
        for cap in caps:
            if isinstance(cap, str) and cap.strip():
                capabilities.add(cap.strip())
    elif isinstance(caps, dict):
        for ck, cv in caps.items():
            if cv:
                capabilities.add(str(ck))

    for rk in ("reasoning_effort", "reasoningEffort", "effort_levels", "effortLevels", "thinking_budget", "thinkingBudget"):
        if rk in doc:
            reasoning_controls.add(rk)


def _collect_proto_signals(
    protos: Dict[str, Dict[str, Any]],
    *,
    model_enums: Set[str],
    config_messages: Set[str],
    tools: Set[str],
    reasoning_controls: Set[str],
) -> None:
    def walk_enum(enum_def: Dict[str, Any]) -> None:
        for item in enum_def.get("values") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                vname = str(item[1])
                if vname.startswith("MODEL_") or ("_NEXT" in vname and ("GEMINI" in vname or "MODEL" in vname)):
                    model_enums.add(vname)
                if "TOOL_" in vname:
                    tools.add(vname)

    def walk_msg(msg_def: Dict[str, Any]) -> None:
        mname = str(msg_def.get("name", ""))
        if _CONFIG_SYMBOL_RE.fullmatch(mname):
            config_messages.add(mname)
        for f in msg_def.get("fields") or []:
            fname = str(f.get("name", ""))
            ftype = str(f.get("type_name", "")).rsplit(".", 1)[-1]
            if _CONFIG_SYMBOL_RE.fullmatch(ftype):
                config_messages.add(f"{mname}.{fname}:{ftype}")
            if "fallback" in fname.lower() or "quota" in fname.lower():
                config_messages.add(f"{mname}.{fname}")
            if _REASONING_CONTROL_RE.search(fname):
                reasoning_controls.add(fname)
            if fname.lower().endswith("_tool") or fname.lower() == "tools":
                tools.add(f"{mname}.{fname}")
        for e in msg_def.get("enums") or []:
            walk_enum(e)
        for nm in msg_def.get("nested") or []:
            walk_msg(nm)

    for fd in protos.values():
        for e in fd.get("enums") or []:
            walk_enum(e)
        for m in fd.get("messages") or []:
            walk_msg(m)


def _detect_artifact_format(buf: bytes, name: str, is_js: bool) -> str:
    low = name.lower()
    if is_js or low.endswith((".js", ".mjs", ".cjs")):
        return "js"
    if low.endswith(".asar"):
        return "asar"
    if low.endswith((".tar.gz", ".tgz")):
        return "tar_gz"
    if low.endswith((".zip", ".vsix", ".jar", ".whl", ".nupkg")):
        return "zip"
    if low.endswith(".json"):
        return "json"
    if buf[:4] == b"\x7fELF":
        return "elf"
    if buf[:4] == b"PK\x03\x04":
        return "zip"
    if buf[:2] == b"\x1f\x8b":
        return "tar_gz"
    if len(buf) >= 20:
        try:
            pickle_size, _, _, json_len = struct.unpack_from("<IIII", buf, 0)
            if pickle_size == 4 and 10 < json_len < len(buf):
                return "asar"
        except struct.error:
            pass
    return "text" if b"\x00" not in buf[:2048] else "binary"


def _scan_text_chunk(
    text: str,
    *,
    models: Set[str],
    model_enums: Set[str],
    config_messages: Set[str],
    reasoning_controls: Set[str],
    capabilities: Set[str],
    commands: Set[str],
    client_model_configs: Dict[str, Any],
) -> None:
    models.update(extract_models_from_text(text))
    model_enums.update(_MODEL_ENUM_RE.findall(text))
    config_messages.update(_CONFIG_SYMBOL_RE.findall(text))
    reasoning_controls.update(_REASONING_CONTROL_RE.findall(text))
    capabilities.update(_CAPABILITY_FLAG_RE.findall(text))
    for flag in _COMMAND_FLAG_RE.findall(text):
        commands.add(flag)
    if "clientModelConfigs" in text:
        cmc = _extract_client_model_configs(text)
        client_model_configs.update(cmc)
        models.update(k for k in cmc if len(k) >= 3)


def extract_structured_artifact_snapshot(
    data: bytes,
    *,
    name: str = "",
    version: str = "",
    is_js: bool = False,
) -> Dict[str, Any]:
    """Extract a normalized, diffable snapshot of functional signals & metadata from bytes."""
    buf = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
    fmt = _detect_artifact_format(buf, name, is_js)
    sha256 = hashlib.sha256(buf).hexdigest()

    protos: Dict[str, Dict[str, Any]] = {}
    models: Set[str] = set()
    model_enums: Set[str] = set()
    config_messages: Set[str] = set()
    client_model_configs: Dict[str, Any] = {}
    commands: Set[str] = set()
    settings: Set[str] = set()
    tools: Set[str] = set()
    reasoning_controls: Set[str] = set()
    capabilities: Set[str] = set()
    archive_members: Dict[str, str] = {}
    i18n_hashes: Dict[str, str] = {}
    metadata: Dict[str, Any] = {
        "name": name,
        "version": version,
        "sha256": sha256,
        "size_bytes": len(buf),
    }

    def _process_member_bytes(mpath: str, mbytes: bytes, depth: int = 0) -> None:
        mhash = hashlib.sha256(mbytes).hexdigest()[:16]
        archive_members[mpath] = mhash
        low_p = mpath.lower()
        if "i18n" in low_p or "nls." in low_p or "/locales/" in low_p:
            i18n_hashes[mpath] = mhash
        if depth == 0 and low_p.endswith(("frontend.zip", ".jar")) and mbytes[:4] == b"PK\x03\x04":
            nested = inspect_zip_bytes(mbytes, include_content=True, max_content_bytes=32_000_000)
            for npath, nbytes in nested["contents"].items():
                _process_member_bytes(f"{mpath}!/{npath}", nbytes, depth=depth + 1)
            return
        if not low_p.endswith(_TEXT_MEMBER_SUFFIXES):
            if low_p.endswith((".dll", ".exe", ".so")):
                models.update(extract_models_from_bytes(mbytes))
                for u16 in _UTF16LE_ASCII_RE.findall(mbytes):
                    utext = u16.decode("utf-16le", "ignore")
                    _scan_text_chunk(
                        utext,
                        models=models,
                        model_enums=model_enums,
                        config_messages=config_messages,
                        reasoning_controls=reasoning_controls,
                        capabilities=capabilities,
                        commands=commands,
                        client_model_configs=client_model_configs,
                    )
            return
        mtext = mbytes.decode("utf-8", "ignore")
        member_is_js = low_p.endswith((".js", ".mjs", ".cjs"))
        for pf, pfd in extract_all_protos_from_bytes(mbytes, include_b64_js=member_is_js).items():
            prev = protos.get(pf)
            if prev is None or pfd.get("_bytes", 0) > prev.get("_bytes", 0):
                protos[pf] = pfd
        _scan_text_chunk(
            mtext,
            models=models,
            model_enums=model_enums,
            config_messages=config_messages,
            reasoning_controls=reasoning_controls,
            capabilities=capabilities,
            commands=commands,
            client_model_configs=client_model_configs,
        )
        if low_p.endswith(".json"):
            try:
                doc = json.loads(mtext)
            except (ValueError, TypeError):
                doc = None
            if isinstance(doc, dict):
                _extract_json_surface_signals(
                    doc,
                    models=models,
                    commands=commands,
                    settings=settings,
                    tools=tools,
                    capabilities=capabilities,
                    reasoning_controls=reasoning_controls,
                    client_model_configs=client_model_configs,
                    metadata=metadata,
                )

    if fmt == "zip":
        info = inspect_zip_bytes(buf, include_content=True, max_content_bytes=64_000_000)
        for mpath, mbytes in info["contents"].items():
            _process_member_bytes(mpath, mbytes)
    elif fmt == "asar":
        info = inspect_asar_bytes(buf)
        for mpath, mbytes in info["contents"].items():
            _process_member_bytes(mpath, mbytes)
    elif fmt == "tar_gz":
        info = inspect_tar_gz_stream(buf, include_content=True, max_content_bytes=64_000_000)
        for mpath, mbytes in info["contents"].items():
            _process_member_bytes(mpath, mbytes)
    else:
        protos.update(extract_all_protos_from_bytes(buf, include_b64_js=is_js or fmt in ("js", "text", "json")))
        models.update(extract_models_from_bytes(buf))
        text_body = buf.decode("utf-8", "ignore")
        _scan_text_chunk(
            text_body,
            models=models,
            model_enums=model_enums,
            config_messages=config_messages,
            reasoning_controls=reasoning_controls,
            capabilities=capabilities,
            commands=commands,
            client_model_configs=client_model_configs,
        )
        if fmt == "binary":
            for u16 in _UTF16LE_ASCII_RE.findall(buf):
                utext = u16.decode("utf-16le", "ignore")
                _scan_text_chunk(
                    utext,
                    models=models,
                    model_enums=model_enums,
                    config_messages=config_messages,
                    reasoning_controls=reasoning_controls,
                    capabilities=capabilities,
                    commands=commands,
                    client_model_configs=client_model_configs,
                )
        if fmt == "json" or (text_body.lstrip().startswith("{") and len(buf) < 8_000_000):
            try:
                doc = json.loads(text_body)
            except (ValueError, TypeError):
                doc = None
            if isinstance(doc, dict):
                _extract_json_surface_signals(
                    doc,
                    models=models,
                    commands=commands,
                    settings=settings,
                    tools=tools,
                    capabilities=capabilities,
                    reasoning_controls=reasoning_controls,
                    client_model_configs=client_model_configs,
                    metadata=metadata,
                )

    _collect_proto_signals(
        protos,
        model_enums=model_enums,
        config_messages=config_messages,
        tools=tools,
        reasoning_controls=reasoning_controls,
    )

    return {
        "name": name,
        "version": version,
        "format": fmt,
        "sha256": sha256,
        "size_bytes": len(buf),
        "protos": protos,
        "models": sorted(models),
        "model_enums": sorted(model_enums),
        "config_messages": sorted(config_messages),
        "client_model_configs": client_model_configs,
        "commands": sorted(commands),
        "settings": sorted(settings),
        "tools": sorted(tools),
        "reasoning_controls": sorted(reasoning_controls),
        "capabilities": sorted(capabilities),
        "archive_members": archive_members,
        "i18n_hashes": i18n_hashes,
        "metadata": metadata,
    }


def _diff_sorted_sets(old_items: Any, new_items: Any) -> Dict[str, List[str]]:
    old_set = {str(x) for x in (old_items or [])}
    new_set = {str(x) for x in (new_items or [])}
    return {
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def diff_artifact_snapshots(old_snap: Dict[str, Any], new_snap: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two structured artifact snapshots and separate metadata-only bumps."""
    old_s = old_snap or {}
    new_s = new_snap or {}

    models_diff = _diff_sorted_sets(old_s.get("models"), new_s.get("models"))
    old_cmc = old_s.get("client_model_configs") or {}
    new_cmc = new_s.get("client_model_configs") or {}
    models_modified = sorted(
        k for k in (set(old_cmc) & set(new_cmc)) if old_cmc[k] != new_cmc[k]
    )
    models_diff["modified"] = models_modified

    model_enums_diff = _diff_sorted_sets(old_s.get("model_enums"), new_s.get("model_enums"))
    config_msgs_diff = _diff_sorted_sets(old_s.get("config_messages"), new_s.get("config_messages"))
    commands_diff = _diff_sorted_sets(old_s.get("commands"), new_s.get("commands"))
    settings_diff = _diff_sorted_sets(old_s.get("settings"), new_s.get("settings"))
    tools_diff = _diff_sorted_sets(old_s.get("tools"), new_s.get("tools"))
    reasoning_diff = _diff_sorted_sets(old_s.get("reasoning_controls"), new_s.get("reasoning_controls"))
    caps_diff = _diff_sorted_sets(old_s.get("capabilities"), new_s.get("capabilities"))
    proto_diff = diff_proto_asts(old_s.get("protos") or {}, new_s.get("protos") or {})

    # Archive member diff (separating signing/metadata files from functional members)
    old_mem = old_s.get("archive_members") or {}
    new_mem = new_s.get("archive_members") or {}
    mem_added = sorted(set(new_mem) - set(old_mem))
    mem_removed = sorted(set(old_mem) - set(new_mem))
    mem_modified = sorted(k for k in (set(old_mem) & set(new_mem)) if old_mem[k] != new_mem[k])
    functional_mem_changes = [
        p for p in (mem_added + mem_removed + mem_modified)
        if not _METADATA_ONLY_ARCHIVE_RE.search(p)
    ]
    frontend_zip_changed = any("frontend.zip" in p.lower() for p in functional_mem_changes)
    i18n_changed = (old_s.get("i18n_hashes") or {}) != (new_s.get("i18n_hashes") or {})
    asar_changed = (
        old_s.get("format") == "asar" or new_s.get("format") == "asar"
    ) and bool(functional_mem_changes)

    old_meta = dict(old_s.get("metadata") or {})
    new_meta = dict(new_s.get("metadata") or {})
    for k in ("version", "sha256", "size_bytes"):
        if k in old_s and k not in old_meta:
            old_meta[k] = old_s[k]
        if k in new_s and k not in new_meta:
            new_meta[k] = new_s[k]
    metadata_changes: Dict[str, Dict[str, Any]] = {}
    for k in sorted(set(old_meta) | set(new_meta)):
        if old_meta.get(k) != new_meta.get(k):
            metadata_changes[k] = {"old": old_meta.get(k), "new": new_meta.get(k)}

    has_functional_changes = bool(
        models_diff["added"]
        or models_diff["removed"]
        or models_diff["modified"]
        or model_enums_diff["added"]
        or model_enums_diff["removed"]
        or config_msgs_diff["added"]
        or config_msgs_diff["removed"]
        or commands_diff["added"]
        or commands_diff["removed"]
        or settings_diff["added"]
        or settings_diff["removed"]
        or tools_diff["added"]
        or tools_diff["removed"]
        or reasoning_diff["added"]
        or reasoning_diff["removed"]
        or caps_diff["added"]
        or caps_diff["removed"]
        or proto_diff["has_changes"]
        or functional_mem_changes
        or i18n_changed
    )
    has_any_change = has_functional_changes or bool(metadata_changes) or bool(mem_added or mem_removed or mem_modified)
    is_metadata_only_change = has_any_change and not has_functional_changes

    return {
        "has_any_change": has_any_change,
        "has_functional_changes": has_functional_changes,
        "is_metadata_only_change": is_metadata_only_change,
        "models": models_diff,
        "model_enums": model_enums_diff,
        "config_messages": config_msgs_diff,
        "commands": commands_diff,
        "settings": settings_diff,
        "tools": tools_diff,
        "reasoning_controls": reasoning_diff,
        "capabilities": caps_diff,
        "proto_diff": proto_diff,
        "archive_diff": {
            "added": mem_added,
            "removed": mem_removed,
            "modified": mem_modified,
            "frontend_zip_changed": frontend_zip_changed,
            "i18n_changed": i18n_changed,
            "asar_changed": asar_changed,
        },
        "metadata_changes": metadata_changes,
    }


# ---------------------------------------------------------------------------
# Efficiency & reliability primitives
# ---------------------------------------------------------------------------

class MetricsRecorder:
    """Thread-safe counter and timing recorder for artifact fetches and scans."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: int = 0
        self.hits_304: int = 0
        self.cache_hits: int = 0
        self.bytes_downloaded: int = 0
        self.bytes_skipped: int = 0
        self.duration_seconds: float = 0.0
        self.downloads_skipped: int = 0
        self.errors: int = 0
        self.fallback_events: int = 0

    def record_request(self) -> None:
        with self._lock:
            self.requests += 1

    def record_304(self) -> None:
        with self._lock:
            self.hits_304 += 1
            self.downloads_skipped += 1

    def record_cache_hit(self, bytes_saved: int = 0) -> None:
        with self._lock:
            self.cache_hits += 1
            self.downloads_skipped += 1
            if bytes_saved > 0:
                self.bytes_skipped += int(bytes_saved)

    def record_download(self, num_bytes: int) -> None:
        if num_bytes > 0:
            with self._lock:
                self.bytes_downloaded += int(num_bytes)

    def record_skip(self, bytes_saved: int = 0) -> None:
        with self._lock:
            self.downloads_skipped += 1
            if bytes_saved > 0:
                self.bytes_skipped += int(bytes_saved)

    def record_error(self) -> None:
        with self._lock:
            self.errors += 1

    def record_fallback(self) -> None:
        with self._lock:
            self.fallback_events += 1

    @contextmanager
    def timer(self) -> Iterator[None]:
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = time.monotonic() - start
            with self._lock:
                self.duration_seconds += elapsed

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "requests": self.requests,
                "hits_304": self.hits_304,
                "cache_hits": self.cache_hits,
                "bytes_downloaded": self.bytes_downloaded,
                "bytes_skipped": self.bytes_skipped,
                "duration_seconds": round(self.duration_seconds, 6),
                "downloads_skipped": self.downloads_skipped,
                "errors": self.errors,
                "fallback_events": self.fallback_events,
            }


class ArtifactCacheManager:
    """SHA-256 content-addressed disk cache with max_age_days and max_bytes retention."""

    def __init__(
        self,
        cache_dir: Path,
        max_bytes: int = 512_000_000,
        max_age_days: int = 14,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.blobs_dir = self.cache_dir / "blobs"
        self.max_bytes = max(0, int(max_bytes))
        self.max_age_days = max(0, int(max_age_days))
        self.last_cache_error: str = ""

    def _blob_path(self, sha256: str) -> Optional[Path]:
        key = str(sha256 or "").strip().lower()
        if not _SHA256_RE.fullmatch(key):
            return None
        return self.blobs_dir / f"{key}.bin"

    def _json_gz_path(self, sha256: str) -> Optional[Path]:
        key = str(sha256 or "").strip().lower()
        if not _SHA256_RE.fullmatch(key):
            return None
        return self.cache_dir / key[:2] / f"{key}.json.gz"

    def _iter_cache_entries(self) -> List[Tuple[Path, Path]]:
        """Return (data_path, meta_path) pairs for both binary blobs and .json.gz entries."""
        found: List[Tuple[Path, Path]] = []
        if self.blobs_dir.exists():
            for path in self.blobs_dir.glob("*.bin"):
                found.append((path, self.blobs_dir / f"{path.stem}.meta.json"))
        if self.cache_dir.exists():
            for shard in self.cache_dir.iterdir():
                if not shard.is_dir() or len(shard.name) != 2 or not re.fullmatch(r"[0-9a-f]{2}", shard.name):
                    continue
                for path in shard.glob("*.json.gz"):
                    found.append((path, shard / f"{path.name}.meta.json"))
        return found

    def get(self, sha256: str) -> Optional[bytes]:
        path = self._blob_path(sha256)
        if path is None or not path.exists():
            return None
        try:
            data = path.read_bytes()
            os.utime(path, None)
            return data
        except OSError:
            return None

    def put(self, data: bytes, *, meta: Optional[Dict[str, Any]] = None) -> str:
        payload = bytes(data)
        digest = hashlib.sha256(payload).hexdigest()
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        path = self.blobs_dir / f"{digest}.bin"
        if not path.exists():
            tmp = self.blobs_dir / f".{digest}.{os.getpid()}.{time.monotonic_ns()}.tmp"
            try:
                tmp.write_bytes(payload)
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
        else:
            try:
                os.utime(path, None)
            except OSError:
                pass
        if meta is not None:
            meta_path = self.blobs_dir / f"{digest}.meta.json"
            replace_text(meta_path, json.dumps(meta, sort_keys=True))
        self.cleanup()
        return digest

    def put_json_gz(self, payload: Any, *, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Store canonical JSON gzipped under <sha256[:2]>/<sha256>.json.gz.

        The SHA-256 key is computed over the canonical uncompressed UTF-8 JSON bytes
        (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`).
        """
        raw_bytes = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        gz_bytes = gzip.compress(raw_bytes, mtime=0)
        shard_dir = self.cache_dir / digest[:2]
        shard_dir.mkdir(parents=True, exist_ok=True)
        path = shard_dir / f"{digest}.json.gz"
        if not path.exists():
            tmp = shard_dir / f".{digest}.{os.getpid()}.{time.monotonic_ns()}.tmp"
            try:
                tmp.write_bytes(gz_bytes)
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
        else:
            try:
                os.utime(path, None)
            except OSError:
                pass
        if meta is not None:
            meta_path = shard_dir / f"{digest}.json.gz.meta.json"
            replace_text(meta_path, json.dumps(meta, sort_keys=True))
        self.last_cache_error = ""
        self.cleanup()
        return {
            "sha256": digest,
            "raw_bytes": len(raw_bytes),
            "gz_bytes": len(gz_bytes),
            "path": str(path),
            "content_type": "application/json+gzip",
        }

    def inspect_json_gz_status(self, sha256: str) -> Dict[str, Any]:
        """Read and verify a cached .json.gz entry, returning detailed status without raising."""
        key = str(sha256 or "").strip().lower()
        path = self._json_gz_path(key)
        if path is None:
            self.last_cache_error = f"invalid_key: {sha256!r}"
            return {"status": "invalid_key", "payload": None, "error": self.last_cache_error, "path": ""}
        if not path.exists():
            self.last_cache_error = f"missing: {key}"
            return {"status": "missing", "payload": None, "error": self.last_cache_error, "path": str(path)}
        try:
            gz_bytes = path.read_bytes()
            raw_bytes = gzip.decompress(gz_bytes)
        except (OSError, EOFError, ValueError) as exc:
            self.last_cache_error = f"corrupt: {exc}"
            return {"status": "corrupt", "payload": None, "error": self.last_cache_error, "path": str(path)}
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != key:
            self.last_cache_error = f"integrity_mismatch: expected {key}, got {actual_sha}"
            return {
                "status": "integrity_mismatch",
                "payload": None,
                "error": self.last_cache_error,
                "path": str(path),
            }
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            self.last_cache_error = f"corrupt: {exc}"
            return {"status": "corrupt", "payload": None, "error": self.last_cache_error, "path": str(path)}
        try:
            os.utime(path, None)
        except OSError:
            pass
        self.last_cache_error = ""
        return {"status": "ok", "payload": payload, "error": "", "path": str(path)}

    def get_json_gz(self, sha256: str) -> Optional[Any]:
        """Return verified JSON payload for sha256, or None if missing/evicted/corrupted."""
        return self.inspect_json_gz_status(sha256)["payload"]

    def cleanup(self, *, now: Optional[float] = None) -> Dict[str, int]:
        if not self.cache_dir.exists():
            return {"removed_age": 0, "removed_size": 0, "remaining_files": 0, "remaining_bytes": 0}
        ts_now = time.time() if now is None else float(now)
        max_age_sec = self.max_age_days * 86400.0
        removed_age = 0
        removed_size = 0
        entries: List[Tuple[float, int, Path, Path]] = []

        for path, meta_path in self._iter_cache_entries():
            try:
                st = path.stat()
            except OSError:
                continue
            age = ts_now - st.st_mtime
            if self.max_age_days > 0 and age > max_age_sec:
                path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                removed_age += 1
                continue
            entries.append((st.st_mtime, st.st_size, path, meta_path))

        total_bytes = sum(sz for _, sz, _, _ in entries)
        # Evict oldest-mtime entries first until total <= max_bytes
        entries.sort(key=lambda item: (item[0], item[2].name))
        kept: List[Tuple[float, int, Path, Path]] = []
        for mtime, size, path, meta_path in entries:
            if total_bytes > self.max_bytes:
                path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                total_bytes -= size
                removed_size += 1
            else:
                kept.append((mtime, size, path, meta_path))

        return {
            "removed_age": removed_age,
            "removed_size": removed_size,
            "remaining_files": len(kept),
            "remaining_bytes": total_bytes,
        }

    def stats(self) -> Dict[str, int]:
        if not self.cache_dir.exists():
            return {
                "files": 0,
                "total_bytes": 0,
                "max_bytes": self.max_bytes,
                "max_age_days": self.max_age_days,
            }
        files = 0
        total_bytes = 0
        for path, _meta_path in self._iter_cache_entries():
            try:
                total_bytes += path.stat().st_size
                files += 1
            except OSError:
                continue
        return {
            "files": files,
            "total_bytes": total_bytes,
            "max_bytes": self.max_bytes,
            "max_age_days": self.max_age_days,
        }


@dataclass
class FetchResponse:
    url: str
    status: int = 0
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False
    truncated: bool = False
    error: str = ""
    error_category: str = ""
    elapsed_seconds: float = 0.0
    bytes_read: int = 0
    ok: bool = False
    sha256: str = ""
    dest_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out.pop("body", None)
        return out


def _headers_lower(raw_headers: Any) -> Dict[str, str]:
    if not raw_headers:
        return {}
    return {str(k).lower(): str(v) for k, v in dict(raw_headers).items()}


class ConditionalFetcher:
    """Verified-HTTPS conditional HTTP fetcher with ETag/IMS, size caps, and backoff."""

    def __init__(
        self,
        timeout: float = 20.0,
        max_retries: int = 3,
        max_bytes: int = 512_000_000,
        metrics: Optional[MetricsRecorder] = None,
        *,
        transport: Optional[Callable[[urllib.request.Request, float, ssl.SSLContext], Any]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        user_agent: str = "ModelPulse-Tracker/2.0",
    ) -> None:
        self.timeout = float(timeout)
        self.max_retries = max(1, int(max_retries))
        self.max_bytes = max(1, int(max_bytes))
        self.metrics = metrics
        self._transport = transport
        self._sleep = sleep_fn or time.sleep
        self._user_agent = user_agent
        # Always use standard verified system TLS trust store
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = True
        self._ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    def _open(self, req: urllib.request.Request, *, timeout: Optional[float] = None) -> Any:
        eff_timeout = self.timeout if timeout is None else float(timeout)
        if self._transport is not None:
            return self._transport(req, eff_timeout, self._ssl_ctx)
        return urllib.request.urlopen(req, timeout=eff_timeout, context=self._ssl_ctx)

    def _backoff(self, attempt: int, *, max_retries: Optional[int] = None) -> None:
        limit = self.max_retries if max_retries is None else max_retries
        if attempt + 1 < limit:
            delay = min(8.0, 0.5 * (2 ** attempt))
            self._sleep(delay)

    def get_conditional(
        self,
        url: str,
        *,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        expected_fallback_statuses: Optional[Any] = None,
    ) -> FetchResponse:
        start = time.monotonic()
        parsed = urllib.parse.urlparse(url or "")
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            if self.metrics is not None:
                self.metrics.record_error()
            return FetchResponse(
                url=url,
                error=f"Invalid or unsupported URL: {url}",
                error_category="invalid_url",
                elapsed_seconds=time.monotonic() - start,
                ok=False,
            )

        fallback_set = frozenset(int(s) for s in (expected_fallback_statuses or ()))
        req_headers: Dict[str, str] = {"User-Agent": self._user_agent}
        if headers:
            req_headers.update(headers)
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified

        last_err = ""
        last_cat = "network_error"
        last_status = 0

        for attempt in range(self.max_retries):
            req = urllib.request.Request(url, headers=req_headers, method="GET")
            if self.metrics is not None:
                self.metrics.record_request()
            try:
                with self._open(req) as resp:
                    status = int(getattr(resp, "status", None) or resp.getcode() or 200)
                    hdrs = _headers_lower(getattr(resp, "headers", None))
                    resp_etag = hdrs.get("etag") or (etag or "")
                    resp_lm = hdrs.get("last-modified") or (last_modified or "")

                    if status == 304:
                        if self.metrics is not None:
                            self.metrics.record_304()
                        return FetchResponse(
                            url=url,
                            status=304,
                            body=b"",
                            headers=hdrs,
                            etag=resp_etag,
                            last_modified=resp_lm,
                            not_modified=True,
                            elapsed_seconds=time.monotonic() - start,
                            ok=True,
                        )

                    if status in fallback_set:
                        if self.metrics is not None:
                            self.metrics.record_fallback()
                        return FetchResponse(
                            url=url,
                            status=status,
                            body=b"",
                            headers=hdrs,
                            etag=resp_etag,
                            last_modified=resp_lm,
                            error=f"HTTP {status} (expected fallback)",
                            error_category="expected_fallback",
                            elapsed_seconds=time.monotonic() - start,
                            ok=False,
                        )

                    content_length: Optional[int] = None
                    cl_raw = hdrs.get("content-length", "").strip()
                    if cl_raw.isdigit():
                        content_length = int(cl_raw)
                        if content_length > self.max_bytes:
                            if self.metrics is not None:
                                self.metrics.record_skip(content_length)
                            return FetchResponse(
                                url=url,
                                status=status,
                                headers=hdrs,
                                etag=resp_etag,
                                last_modified=resp_lm,
                                truncated=True,
                                error=f"Content-Length {content_length} exceeds max_bytes {self.max_bytes}",
                                error_category="size_limit",
                                elapsed_seconds=time.monotonic() - start,
                                ok=False,
                            )

                    body, hit_cap = _read_bounded(resp, self.max_bytes)
                    if self.metrics is not None:
                        self.metrics.record_download(len(body))

                    if hit_cap:
                        if self.metrics is not None:
                            self.metrics.record_error()
                        return FetchResponse(
                            url=url,
                            status=status,
                            body=body,
                            headers=hdrs,
                            etag=resp_etag,
                            last_modified=resp_lm,
                            truncated=True,
                            error=f"Response exceeded max_bytes {self.max_bytes}",
                            error_category="size_limit",
                            elapsed_seconds=time.monotonic() - start,
                            bytes_read=len(body),
                            ok=False,
                        )

                    if content_length is not None and len(body) < content_length:
                        if self.metrics is not None:
                            self.metrics.record_error()
                        return FetchResponse(
                            url=url,
                            status=status,
                            body=body,
                            headers=hdrs,
                            etag=resp_etag,
                            last_modified=resp_lm,
                            truncated=True,
                            error=f"Truncated download: expected {content_length} bytes, got {len(body)}",
                            error_category="truncated_download",
                            elapsed_seconds=time.monotonic() - start,
                            bytes_read=len(body),
                            ok=False,
                        )

                    ok = 200 <= status < 300
                    err_cat = "" if ok else f"http_{status}"
                    return FetchResponse(
                        url=url,
                        status=status,
                        body=body,
                        headers=hdrs,
                        etag=resp_etag,
                        last_modified=resp_lm,
                        elapsed_seconds=time.monotonic() - start,
                        bytes_read=len(body),
                        ok=ok,
                        error="" if ok else f"HTTP {status}",
                        error_category=err_cat,
                    )

            except urllib.error.HTTPError as exc:
                try:
                    last_status = int(exc.code)
                    hdrs = _headers_lower(getattr(exc, "headers", None))
                    if last_status == 304:
                        if self.metrics is not None:
                            self.metrics.record_304()
                        return FetchResponse(
                            url=url,
                            status=304,
                            body=b"",
                            headers=hdrs,
                            etag=hdrs.get("etag") or (etag or ""),
                            last_modified=hdrs.get("last-modified") or (last_modified or ""),
                            not_modified=True,
                            elapsed_seconds=time.monotonic() - start,
                            ok=True,
                        )
                    if last_status in fallback_set:
                        if self.metrics is not None:
                            self.metrics.record_fallback()
                        return FetchResponse(
                            url=url,
                            status=last_status,
                            body=b"",
                            headers=hdrs,
                            etag=hdrs.get("etag") or (etag or ""),
                            last_modified=hdrs.get("last-modified") or (last_modified or ""),
                            error=f"HTTP {last_status}: {exc.reason}",
                            error_category="expected_fallback",
                            elapsed_seconds=time.monotonic() - start,
                            ok=False,
                        )
                    if last_status in (401, 403):
                        last_cat = "auth_error"
                        last_err = f"HTTP {last_status}: {exc.reason}"
                        break
                    if last_status == 404:
                        last_cat = "not_found"
                        last_err = f"HTTP 404: {exc.reason}"
                        break
                    if last_status in _TRANSIENT_HTTP_STATUSES:
                        last_cat = "rate_limited" if last_status == 429 else "http_5xx"
                        last_err = f"HTTP {last_status}: {exc.reason}"
                        self._backoff(attempt)
                        continue
                    last_cat = "http_error"
                    last_err = f"HTTP {last_status}: {exc.reason}"
                    break
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass

            except ssl.SSLError as exc:
                last_cat = "tls_error"
                last_err = str(exc)
                break

            except TimeoutError as exc:
                last_cat = "timeout"
                last_err = str(exc) or "request timed out"
                self._backoff(attempt)

            except urllib.error.URLError as exc:
                reason = getattr(exc, "reason", exc)
                if isinstance(reason, ssl.SSLError):
                    last_cat = "tls_error"
                    last_err = str(reason)
                    break
                last_cat = "network_error"
                last_err = str(reason)
                self._backoff(attempt)

            except OSError as exc:
                last_cat = "network_error"
                last_err = str(exc)
                self._backoff(attempt)

        if self.metrics is not None:
            self.metrics.record_error()
        return FetchResponse(
            url=url,
            status=last_status,
            error=last_err,
            error_category=last_cat,
            elapsed_seconds=time.monotonic() - start,
            ok=False,
        )

    def download_resumable_verified(
        self,
        url: str,
        *,
        dest_path: Optional[Union[str, Path]] = None,
        expected_sha256: Optional[str] = None,
        chunk_bytes: int = 4_194_304,
        max_bytes: Optional[int] = None,
        max_retries: int = 3,
        timeout: float = 30.0,
        headers: Optional[Dict[str, str]] = None,
    ) -> FetchResponse:
        """Download via verified HTTPS using HEAD + resumable Range chunks + SHA-256 verification.

        Discards any partial or corrupted temporary file on size violation, truncation,
        network failure, or checksum mismatch.
        """
        start = time.monotonic()
        parsed = urllib.parse.urlparse(url or "")
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            if self.metrics is not None:
                self.metrics.record_error()
            return FetchResponse(
                url=url,
                error=f"Invalid or unsupported URL: {url}",
                error_category="invalid_url",
                elapsed_seconds=time.monotonic() - start,
                ok=False,
            )

        eff_max = self.max_bytes if max_bytes is None else max(1, int(max_bytes))
        eff_chunk = max(1, int(chunk_bytes))
        eff_retries = max(1, int(max_retries))
        eff_timeout = float(timeout)
        exp_sha = (expected_sha256 or "").strip().lower()

        base_headers: Dict[str, str] = {"User-Agent": self._user_agent}
        if headers:
            base_headers.update(headers)

        def _fail(
            error: str,
            category: str,
            *,
            status: int = 0,
            truncated: bool = False,
            bytes_read: int = 0,
            hdrs: Optional[Dict[str, str]] = None,
            part: Optional[Path] = None,
            record_err: bool = True,
        ) -> FetchResponse:
            if part is not None:
                part.unlink(missing_ok=True)
            if record_err and self.metrics is not None:
                self.metrics.record_error()
            return FetchResponse(
                url=url,
                status=status,
                headers=hdrs or {},
                truncated=truncated,
                error=error,
                error_category=category,
                elapsed_seconds=time.monotonic() - start,
                bytes_read=bytes_read,
                ok=False,
            )

        # 1. HEAD probe for Content-Length & Accept-Ranges (graceful fallback on 400/405/501)
        total_size: Optional[int] = None
        accepts_ranges = False
        head_hdrs: Dict[str, str] = {}
        resp_etag = ""
        resp_lm = ""

        head_req = urllib.request.Request(url, headers=base_headers, method="HEAD")
        if self.metrics is not None:
            self.metrics.record_request()
        try:
            with self._open(head_req, timeout=eff_timeout) as hresp:
                head_status = int(getattr(hresp, "status", None) or hresp.getcode() or 200)
                head_hdrs = _headers_lower(getattr(hresp, "headers", None))
                if head_status in (400, 405, 501):
                    if self.metrics is not None:
                        self.metrics.record_fallback()
                elif 200 <= head_status < 300:
                    resp_etag = head_hdrs.get("etag", "")
                    resp_lm = head_hdrs.get("last-modified", "")
                    cl_raw = head_hdrs.get("content-length", "").strip()
                    if cl_raw.isdigit():
                        total_size = int(cl_raw)
                    accepts_ranges = "bytes" in head_hdrs.get("accept-ranges", "").lower()
        except urllib.error.HTTPError as exc:
            try:
                code = int(exc.code)
                hdrs = _headers_lower(getattr(exc, "headers", None))
                if code in (400, 405, 501):
                    if self.metrics is not None:
                        self.metrics.record_fallback()
                elif code in (401, 403):
                    return _fail(f"HTTP {code}: {exc.reason}", "auth_error", status=code, hdrs=hdrs)
                elif code == 404:
                    return _fail(f"HTTP 404: {exc.reason}", "not_found", status=code, hdrs=hdrs)
                else:
                    if self.metrics is not None:
                        self.metrics.record_fallback()
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
        except ssl.SSLError as exc:
            return _fail(str(exc), "tls_error")
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ssl.SSLError):
                return _fail(str(reason), "tls_error")
            if self.metrics is not None:
                self.metrics.record_fallback()
        except (TimeoutError, OSError):
            if self.metrics is not None:
                self.metrics.record_fallback()

        if total_size is not None and total_size > eff_max:
            if self.metrics is not None:
                self.metrics.record_skip(total_size)
            return _fail(
                f"Content-Length {total_size} exceeds max_bytes {eff_max}",
                "size_limit",
                truncated=True,
                hdrs=head_hdrs,
                record_err=False,
            )

        dest: Optional[Path] = Path(dest_path) if dest_path is not None else None
        part_path: Optional[Path] = None
        mem_buf: Optional[bytearray] = None
        out_fh: Any = None
        if dest is not None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            part_path = dest.with_name(f".{dest.name}.{os.getpid()}.{time.monotonic_ns()}.part")
            out_fh = part_path.open("wb")
        else:
            mem_buf = bytearray()

        def _append_bytes(chunk: bytes) -> None:
            if out_fh is not None:
                out_fh.write(chunk)
            elif mem_buf is not None:
                mem_buf.extend(chunk)

        def _reset_sink() -> None:
            nonlocal out_fh
            if out_fh is not None:
                out_fh.seek(0)
                out_fh.truncate(0)
            elif mem_buf is not None:
                mem_buf.clear()

        def _close_sink() -> None:
            nonlocal out_fh
            if out_fh is not None:
                out_fh.close()
                out_fh = None

        hasher = hashlib.sha256()
        offset = 0
        final_hdrs = dict(head_hdrs)
        last_status = 200
        streak_failures = 0
        total_failures = 0
        max_total_failures = eff_retries * 4
        last_err = ""
        last_cat = "network_error"

        try:
            if accepts_ranges and total_size is not None and total_size > 0:
                while offset < total_size:
                    req_end = min(total_size - 1, offset + eff_chunk - 1)
                    req_headers = dict(base_headers)
                    req_headers["Range"] = f"bytes={offset}-{req_end}"
                    req = urllib.request.Request(url, headers=req_headers, method="GET")
                    if self.metrics is not None:
                        self.metrics.record_request()
                    progressed = False
                    try:
                        with self._open(req, timeout=eff_timeout) as resp:
                            status = int(getattr(resp, "status", None) or resp.getcode() or 200)
                            last_status = status
                            hdrs = _headers_lower(getattr(resp, "headers", None))
                            final_hdrs = hdrs or final_hdrs
                            resp_etag = hdrs.get("etag") or resp_etag
                            resp_lm = hdrs.get("last-modified") or resp_lm

                            if status not in (200, 206):
                                last_err = f"HTTP {status}"
                                last_cat = "rate_limited" if status == 429 else "http_error"
                                if status not in _TRANSIENT_HTTP_STATUSES:
                                    _close_sink()
                                    return _fail(last_err, last_cat, status=status, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                                streak_failures += 1
                                total_failures += 1
                            elif status == 200 and offset > 0:
                                # Server ignored Range header; restart cleanly from 0
                                _reset_sink()
                                hasher = hashlib.sha256()
                                offset = 0
                                req_end = total_size - 1
                            elif status == 206:
                                cr = hdrs.get("content-range", "")
                                m_cr = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", cr, re.I)
                                if m_cr and int(m_cr.group(1)) != offset:
                                    _close_sink()
                                    return _fail(
                                        f"Unexpected Content-Range start {m_cr.group(1)} != {offset}",
                                        "truncated_download",
                                        status=status,
                                        truncated=True,
                                        bytes_read=offset,
                                        hdrs=final_hdrs,
                                        part=part_path,
                                    )

                            if status in (200, 206):
                                target_end = (total_size - 1) if status == 200 else req_end
                                while offset <= target_end:
                                    remaining_max = eff_max - offset
                                    if remaining_max <= 0:
                                        _close_sink()
                                        return _fail(
                                            f"Download exceeded max_bytes {eff_max}",
                                            "size_limit",
                                            status=status,
                                            truncated=True,
                                            bytes_read=offset,
                                            hdrs=final_hdrs,
                                            part=part_path,
                                        )
                                    want = min(65536, target_end - offset + 1, remaining_max + 1)
                                    piece = resp.read(want)
                                    if not piece:
                                        break
                                    if offset + len(piece) > eff_max:
                                        _close_sink()
                                        return _fail(
                                            f"Download exceeded max_bytes {eff_max}",
                                            "size_limit",
                                            status=status,
                                            truncated=True,
                                            bytes_read=offset,
                                            hdrs=final_hdrs,
                                            part=part_path,
                                        )
                                    _append_bytes(piece)
                                    hasher.update(piece)
                                    offset += len(piece)
                                    if self.metrics is not None:
                                        self.metrics.record_download(len(piece))
                                    progressed = True
                                    streak_failures = 0
                                if offset <= target_end:
                                    last_err = f"Short range read at offset {offset}/{total_size}"
                                    last_cat = "truncated_download"
                                    streak_failures += 1
                                    total_failures += 1
                    except urllib.error.HTTPError as exc:
                        try:
                            code = int(exc.code)
                            last_status = code
                            if code in (401, 403):
                                _close_sink()
                                return _fail(f"HTTP {code}: {exc.reason}", "auth_error", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            if code == 404:
                                _close_sink()
                                return _fail(f"HTTP 404: {exc.reason}", "not_found", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            if code not in _TRANSIENT_HTTP_STATUSES:
                                _close_sink()
                                return _fail(f"HTTP {code}: {exc.reason}", "http_error", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            last_err = f"HTTP {code}: {exc.reason}"
                            last_cat = "rate_limited" if code == 429 else "http_5xx"
                            streak_failures += 1
                            total_failures += 1
                        finally:
                            try:
                                exc.close()
                            except Exception:
                                pass
                    except ssl.SSLError as exc:
                        _close_sink()
                        return _fail(str(exc), "tls_error", bytes_read=offset, hdrs=final_hdrs, part=part_path)
                    except TimeoutError as exc:
                        last_err = str(exc) or "request timed out"
                        last_cat = "timeout"
                        streak_failures += 1
                        total_failures += 1
                    except urllib.error.URLError as exc:
                        reason = getattr(exc, "reason", exc)
                        if isinstance(reason, ssl.SSLError):
                            _close_sink()
                            return _fail(str(reason), "tls_error", bytes_read=offset, hdrs=final_hdrs, part=part_path)
                        last_err = str(reason)
                        last_cat = "network_error"
                        streak_failures += 1
                        total_failures += 1
                    except OSError as exc:
                        last_err = str(exc)
                        last_cat = "network_error"
                        streak_failures += 1
                        total_failures += 1

                    if offset < total_size and not (progressed and streak_failures == 0):
                        if streak_failures >= eff_retries or total_failures >= max_total_failures:
                            _close_sink()
                            return _fail(
                                last_err or f"Incomplete download at {offset}/{total_size}",
                                last_cat,
                                status=last_status,
                                truncated=(last_cat == "truncated_download" or offset > 0),
                                bytes_read=offset,
                                hdrs=final_hdrs,
                                part=part_path,
                            )
                        self._backoff(streak_failures - 1, max_retries=eff_retries)
            else:
                # Non-Range or unknown Content-Length download with clean retry
                for attempt in range(eff_retries):
                    req_headers = dict(base_headers)
                    if offset > 0:
                        req_headers["Range"] = f"bytes={offset}-"
                    req = urllib.request.Request(url, headers=req_headers, method="GET")
                    if self.metrics is not None:
                        self.metrics.record_request()
                    try:
                        with self._open(req, timeout=eff_timeout) as resp:
                            status = int(getattr(resp, "status", None) or resp.getcode() or 200)
                            last_status = status
                            hdrs = _headers_lower(getattr(resp, "headers", None))
                            final_hdrs = hdrs or final_hdrs
                            resp_etag = hdrs.get("etag") or resp_etag
                            resp_lm = hdrs.get("last-modified") or resp_lm

                            if status == 200 and offset > 0:
                                _reset_sink()
                                hasher = hashlib.sha256()
                                offset = 0

                            cl_raw = hdrs.get("content-length", "").strip()
                            if status == 200 and cl_raw.isdigit():
                                total_size = int(cl_raw)
                                if total_size > eff_max:
                                    if self.metrics is not None:
                                        self.metrics.record_skip(total_size)
                                    _close_sink()
                                    return _fail(
                                        f"Content-Length {total_size} exceeds max_bytes {eff_max}",
                                        "size_limit",
                                        status=status,
                                        truncated=True,
                                        hdrs=final_hdrs,
                                        part=part_path,
                                        record_err=False,
                                    )

                            if status not in (200, 206):
                                _close_sink()
                                return _fail(f"HTTP {status}", f"http_{status}", status=status, bytes_read=offset, hdrs=final_hdrs, part=part_path)

                            while True:
                                remaining_max = eff_max - offset
                                want = min(65536, eff_chunk, remaining_max + 1)
                                piece = resp.read(want)
                                if not piece:
                                    break
                                if offset + len(piece) > eff_max:
                                    _close_sink()
                                    return _fail(
                                        f"Download exceeded max_bytes {eff_max}",
                                        "size_limit",
                                        status=status,
                                        truncated=True,
                                        bytes_read=offset,
                                        hdrs=final_hdrs,
                                        part=part_path,
                                    )
                                _append_bytes(piece)
                                hasher.update(piece)
                                offset += len(piece)
                                if self.metrics is not None:
                                    self.metrics.record_download(len(piece))
                            break
                    except urllib.error.HTTPError as exc:
                        try:
                            code = int(exc.code)
                            last_status = code
                            if code in (401, 403):
                                _close_sink()
                                return _fail(f"HTTP {code}: {exc.reason}", "auth_error", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            if code == 404:
                                _close_sink()
                                return _fail(f"HTTP 404: {exc.reason}", "not_found", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            if code not in _TRANSIENT_HTTP_STATUSES:
                                _close_sink()
                                return _fail(f"HTTP {code}: {exc.reason}", "http_error", status=code, bytes_read=offset, hdrs=final_hdrs, part=part_path)
                            last_err = f"HTTP {code}: {exc.reason}"
                            last_cat = "rate_limited" if code == 429 else "http_5xx"
                        finally:
                            try:
                                exc.close()
                            except Exception:
                                pass
                    except ssl.SSLError as exc:
                        _close_sink()
                        return _fail(str(exc), "tls_error", bytes_read=offset, hdrs=final_hdrs, part=part_path)
                    except TimeoutError as exc:
                        last_err = str(exc) or "request timed out"
                        last_cat = "timeout"
                    except urllib.error.URLError as exc:
                        reason = getattr(exc, "reason", exc)
                        if isinstance(reason, ssl.SSLError):
                            _close_sink()
                            return _fail(str(reason), "tls_error", bytes_read=offset, hdrs=final_hdrs, part=part_path)
                        last_err = str(reason)
                        last_cat = "network_error"
                    except OSError as exc:
                        last_err = str(exc)
                        last_cat = "network_error"

                    if attempt + 1 >= eff_retries:
                        _close_sink()
                        return _fail(
                            last_err or "Download failed",
                            last_cat,
                            status=last_status,
                            truncated=(offset > 0),
                            bytes_read=offset,
                            hdrs=final_hdrs,
                            part=part_path,
                        )
                    self._backoff(attempt, max_retries=eff_retries)

            # Final size & checksum integrity checks
            if total_size is not None and offset != total_size:
                _close_sink()
                return _fail(
                    f"Truncated download: expected {total_size} bytes, got {offset}",
                    "truncated_download",
                    status=last_status,
                    truncated=True,
                    bytes_read=offset,
                    hdrs=final_hdrs,
                    part=part_path,
                )

            actual_sha = hasher.hexdigest()
            if exp_sha and actual_sha != exp_sha:
                _close_sink()
                return _fail(
                    f"SHA-256 mismatch: expected {exp_sha}, got {actual_sha}",
                    "checksum_mismatch",
                    status=last_status,
                    truncated=False,
                    bytes_read=offset,
                    hdrs=final_hdrs,
                    part=part_path,
                )

            _close_sink()
            if dest is not None and part_path is not None:
                os.replace(part_path, dest)
                return FetchResponse(
                    url=url,
                    status=last_status,
                    body=b"",
                    headers=final_hdrs,
                    etag=resp_etag,
                    last_modified=resp_lm,
                    elapsed_seconds=time.monotonic() - start,
                    bytes_read=offset,
                    ok=True,
                    sha256=actual_sha,
                    dest_path=str(dest),
                )

            return FetchResponse(
                url=url,
                status=last_status,
                body=bytes(mem_buf or b""),
                headers=final_hdrs,
                etag=resp_etag,
                last_modified=resp_lm,
                elapsed_seconds=time.monotonic() - start,
                bytes_read=offset,
                ok=True,
                sha256=actual_sha,
            )
        finally:
            _close_sink()


@contextmanager
def scan_overlap_lock(lock_path: Path, scope: str = "scan") -> Iterator[None]:
    """Cross-process overlap lock delegating to tracker.state.exclusive."""
    with exclusive(Path(lock_path), scope=scope):
        yield
