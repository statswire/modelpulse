"""Deterministic tests for Wave 2 P0 scanner upgrades:
- IMP-01: AntigravityAcpScanner (.tar.gz + .zip, format migration, removed silent swallow, backfill, failure preservation)
- IMP-02: AntigravityDesktopScanner (full .rodata >3.5 MB, metadata-only vs functional diff, frontend.zip/app.asar diff)
- IMP-03: AntigravityCliScanner + cli_insights (1.6.4 vs 1.6.5 exact changelog attribution, Cloud Run rollout vs dev sighting)
- IMP-04: AntigravityIdeScanner (Dec 12 stall fix, Stable+Insiders, failed scan does not advance baseline, base64 fileDesc/proto)
- IMP-13: AntigravityCrossPlatformScanner (5 Insiders platform YMLs + Hub rollout skew)
- IMP-14: AntigravityAptScanner (weekly cadence, 304 dormant healthy, reactivation detection)
- Track 6: Gemma4AudioModel PR false-positive guard (plus real new_model_checkpoint PR regression check)
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import pathlib
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tracker import artifact_extractor, cli_insights, scanners
from tracker.artifact_extractor import (
    ConditionalFetcher,
    FetchResponse,
    extract_structured_artifact_snapshot,
)


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _ld(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _vi(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _build_proto_fd(
    name: str = "google/test/config.proto",
    package: str = "google.test",
    msg_name: str = "ModelConfig",
    field_name: str = "thinking_level",
    enum_name: str = "ModelId",
    enum_vals: tuple[tuple[int, str], ...] = ((1, "MODEL_TEST_ALPHA"),),
) -> bytes:
    fld = _ld(1, field_name.encode()) + _vi(3, 1) + _vi(4, 1) + _vi(5, 9)
    msg = _ld(1, msg_name.encode()) + _ld(2, fld)
    ev_bytes = b"".join(_ld(2, _ld(1, vn.encode()) + _vi(2, num)) for num, vn in enum_vals)
    en = _ld(1, enum_name.encode()) + ev_bytes
    return _ld(1, name.encode()) + _ld(2, package.encode()) + _ld(4, msg) + _ld(5, en)


def _build_elf64_with_rodata(rodata: bytes) -> bytes:
    ehdr_size = 64
    shstrtab = b"\x00.shstrtab\x00.rodata\x00"
    shstr_off = ehdr_size
    ro_off = shstr_off + len(shstrtab)
    sh_off = ro_off + len(rodata)

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    struct.pack_into("<Q", ehdr, 40, sh_off)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)

    def _shdr(name_idx: int, off: int, sz: int) -> bytes:
        buf = bytearray(64)
        struct.pack_into("<I", buf, 0, name_idx)
        struct.pack_into("<QQ", buf, 24, off, sz)
        return bytes(buf)

    return bytes(ehdr) + shstrtab + rodata + _shdr(0, 0, 0) + _shdr(1, shstr_off, len(shstrtab)) + _shdr(11, ro_off, len(rodata))


def _build_tar_gz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _build_asar(files: dict[str, bytes]) -> bytes:
    body = bytearray()
    tree: dict[str, dict] = {}
    for name, content in files.items():
        offset = len(body)
        body.extend(content)
        tree[name] = {"size": len(content), "offset": str(offset)}
    header_bytes = json.dumps({"files": tree}).encode("utf-8")
    header_len = len(header_bytes)
    pad = (4 - (header_len % 4)) % 4
    padded_header = header_bytes + b"\x00" * pad
    # Standard Chromium pickle framing: pickle_size=4, header_pickle_size, str_size=len(padded_header)+4, json_len
    inner_size = len(padded_header) + 4
    outer_size = inner_size + 4
    prefix = struct.pack("<IIII", 4, outer_size, inner_size, header_len)
    return prefix + padded_header + bytes(body)


def _fake_http_resp(body: bytes, status: int = 200, headers: dict[str, str] | None = None):
    class _Resp(io.BytesIO):
        def __init__(self) -> None:
            super().__init__(body)
            self.status = status
            self.headers = headers or {}

        def getcode(self) -> int:
            return self.status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    return _Resp()


class TestImp01AcpScanner(unittest.TestCase):
    def test_tar_gz_extraction_format_migration_and_backfill_suppression(self) -> None:
        fd = _build_proto_fd(enum_vals=((1, "MODEL_ACP_TAR_GZ"),))
        tar_bytes = _build_tar_gz({"antigravity": b"gemini-4-neon-high\x00" + fd})
        tar_sha = hashlib.sha256(tar_bytes).hexdigest()
        tar_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-5702762789470208/linux-x64/cli_linux_x64.tar.gz"

        registry_doc = {
            "agents": [
                {
                    "id": "antigravity-acp",
                    "version": "1.6.2",
                    "distribution": {
                        "binary": {
                            "linux-x86_64": {"archive": tar_url, "sha256": tar_sha},
                        }
                    },
                }
            ]
        }
        initial_baselines = {
            "acp_releases": {
                "1.5.2": {
                    "version": "1.5.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.2-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "e152",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {},
                    "archive_format": "zip",
                    "detected_at": "2026-11-20T00:33:31+00:00",
                }
            }
        }

        def fake_transport(req, timeout, ctx):
            return _fake_http_resp(tar_bytes, 200, {"ETag": '"t162"'})

        scanner = scanners.AntigravityAcpScanner(fetcher=ConditionalFetcher(transport=fake_transport))
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(initial_baselines), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    scanner,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {
                            "version": "1.6.2",
                            "url": tar_url,
                            "zip_size": len(tar_bytes),
                            "last_modified": "Tue, 22 Dec 2026 00:00:00 GMT",
                            "etag": "t162",
                            "detected_at": "2026-12-22T00:00:00+00:00",
                            "expected_sha256": tar_sha,
                            "archive_format": "tar_gz",
                        }
                        if v == "1.6.2"
                        else None
                    ),
                ),
            ):
                cards = scanner.scan(backfill=True, skip_discord=True)

            saved = json.loads(bl_file.read_text(encoding="utf-8"))
            self.assertIn("1.6.2", saved["acp_releases"])
            self.assertEqual(saved["acp_releases"]["1.6.2"]["catalog_mode"], "tar-gz-cli-binary")
            self.assertEqual(saved["acp_releases"]["1.6.2"]["archive_format"], "tar_gz")
            self.assertIn("gemini-4-neon-high", saved["acp_releases"]["1.6.2"]["models"])
            self.assertIn("MODEL_ACP_TAR_GZ", saved["acp_releases"]["1.6.2"]["model_enums"])

            # Format migration anomaly (zip -> tar_gz) detected explicitly!
            self.assertIsNotNone(scanner.last_health)
            assert scanner.last_health is not None
            self.assertIn("distribution_format_migration", scanner.last_health.anomalies)
            self.assertEqual(scanner.last_health.last_successfully_processed_version, "1.6.2")

            # Backfill suppression guarantees no misleading new-release Discord alerts!
            c162 = [c for c in cards if c["id"] == "ag-acp-1.5.2-1.6.2-diff"]
            self.assertEqual(len(c162), 1)
            self.assertTrue(c162[0]["backfill"])
            self.assertTrue(c162[0]["skip_discord"])

    def test_failed_extraction_records_explicit_error_and_preserves_baseline(self) -> None:
        tar_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-bad/linux-x64/cli_linux_x64.tar.gz"
        registry_doc = {
            "agents": [
                {
                    "id": "antigravity-acp",
                    "version": "1.6.2",
                    "distribution": {"binary": {"linux-x86_64": {"archive": tar_url}}},
                }
            ]
        }
        initial_baselines = {
            "acp_releases": {
                "1.5.2": {
                    "version": "1.5.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.2-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "e152",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {},
                    "archive_format": "zip",
                    "detected_at": "2026-11-20T00:33:31+00:00",
                }
            },
            "acp_health": {
                "last_successfully_processed_version": "1.5.2",
                "consecutive_failures": 0,
            },
        }
        scanner = scanners.AntigravityAcpScanner()
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(initial_baselines), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    scanner,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {"version": "1.6.2", "url": tar_url, "zip_size": 50, "etag": "bad", "archive_format": "tar_gz"}
                        if v == "1.6.2"
                        else None
                    ),
                ),
                patch.object(
                    scanner,
                    "_extract_discovery_snapshot",
                    side_effect=ValueError("[truncated_download] stream cut off at byte 25"),
                ),
            ):
                scanner.scan()

            saved = json.loads(bl_file.read_text(encoding="utf-8"))
            self.assertNotIn("1.6.2", saved["acp_releases"])
            self.assertEqual(saved["acp_health"]["last_successfully_processed_version"], "1.5.2")
            self.assertEqual(saved["acp_health"]["consecutive_failures"], 1)
            self.assertEqual(saved["acp_health"]["error_category"], "truncated_download")
            self.assertEqual(saved["acp_health"]["health_status"], "degraded")
            self.assertTrue(saved["acp_health"]["metadata_check_ok"])
            self.assertTrue(saved["acp_health"]["deep_inspection_required"])
            self.assertFalse(saved["acp_health"]["deep_inspection_ok"])
            self.assertLessEqual(saved["acp_health"]["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", saved["acp_health"]["anomalies"])
            self.assertEqual(len(scanner.last_errors), 1)
            self.assertEqual(scanner.last_errors[0]["error_category"], "truncated_download")

    def test_resumable_acp_chunk_retry_and_sha256_mismatch_clamping(self) -> None:
        fd = _build_proto_fd(enum_vals=((1, "MODEL_ACP_RESUMED"),))
        tar_bytes = _build_tar_gz({"antigravity": b"gemini-4-neon-high\x00" + fd})
        good_sha = hashlib.sha256(tar_bytes).hexdigest()
        bad_sha = "0" * 64
        mid = len(tar_bytes) // 2
        tar_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-resume/linux-x64/cli_linux_x64.tar.gz"
        state = {"dropped_once": False, "range_headers": []}

        def resumable_transport(req, timeout, ctx):
            if req.get_method() == "HEAD":
                return _fake_http_resp(
                    b"",
                    200,
                    {"Content-Length": str(len(tar_bytes)), "Accept-Ranges": "bytes", "ETag": '"r162"'},
                )
            rng = req.get_header("Range") or ""
            state["range_headers"].append(rng)
            _, span = rng.split("=")
            s_str, e_str = span.split("-")
            s, e = int(s_str), int(e_str)
            if s >= mid and not state["dropped_once"]:
                state["dropped_once"] = True
                raise TimeoutError("simulated mid-download timeout")
            chunk = tar_bytes[s : e + 1]
            return _fake_http_resp(
                chunk,
                206,
                {"Content-Range": f"bytes {s}-{e}/{len(tar_bytes)}", "Content-Length": str(len(chunk))},
            )

        fetcher = ConditionalFetcher(transport=resumable_transport, sleep_fn=lambda _s: None)
        scanner = scanners.AntigravityAcpScanner(fetcher=fetcher)

        # Force chunking across mid-point by overriding chunk_bytes via wrapper
        orig_dl = fetcher.download_resumable_verified
        with patch.object(
            fetcher,
            "download_resumable_verified",
            side_effect=lambda *a, **k: orig_dl(*a, **{**k, "chunk_bytes": max(1, mid)}),
        ):
            snap = scanner._extract_tar_gz_snapshot(
                "1.6.2",
                {"url": tar_url, "expected_sha256": good_sha, "zip_size": len(tar_bytes), "etag": "r162"},
            )
        self.assertTrue(state["dropped_once"])
        self.assertGreaterEqual(len(state["range_headers"]), 3)
        self.assertIn("gemini-4-neon-high", snap["models"])
        self.assertEqual(snap["sha256"], good_sha)

        # 2. Mismatched SHA-256 fails closed, triggers metadata_ok + deep_fail clamping, preserves 1.5.2 baseline
        registry_doc = {
            "agents": [
                {
                    "id": "antigravity-acp",
                    "version": "1.6.2",
                    "distribution": {"binary": {"linux-x86_64": {"archive": tar_url, "sha256": bad_sha}}},
                }
            ]
        }
        initial_baselines = {
            "acp_releases": {
                "1.5.2": {
                    "version": "1.5.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.2-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "e152",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {},
                    "archive_format": "zip",
                    "detected_at": "2026-11-20T00:33:31+00:00",
                }
            },
            "acp_health": {"last_successfully_processed_version": "1.5.2", "consecutive_failures": 0},
        }
        scanner_bad = scanners.AntigravityAcpScanner(fetcher=ConditionalFetcher(transport=resumable_transport, sleep_fn=lambda _s: None))
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(initial_baselines), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    scanner_bad,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {
                            "version": "1.6.2",
                            "url": tar_url,
                            "zip_size": len(tar_bytes),
                            "etag": "r162",
                            "expected_sha256": bad_sha,
                            "archive_format": "tar_gz",
                        }
                        if v == "1.6.2"
                        else None
                    ),
                ),
            ):
                scanner_bad.scan()
            saved = json.loads(bl_file.read_text(encoding="utf-8"))
        self.assertNotIn("1.6.2", saved["acp_releases"])
        self.assertEqual(saved["acp_health"]["last_successfully_processed_version"], "1.5.2")
        self.assertEqual(saved["acp_health"]["health_status"], "degraded")
        self.assertTrue(saved["acp_health"]["metadata_check_ok"])
        self.assertTrue(saved["acp_health"]["deep_inspection_required"])
        self.assertFalse(saved["acp_health"]["deep_inspection_ok"])
        self.assertLessEqual(saved["acp_health"]["coverage_completeness"], 0.5)
        self.assertIn("deep_inspection_failed", saved["acp_health"]["anomalies"])

    def test_oversized_member_error_and_failed_extraction_cooldown(self) -> None:
        tar_bytes = _build_tar_gz({"antigravity": b"gemini-4-neon-high\x00" * 50})
        tar_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-big/linux-x64/cli_linux_x64.tar.gz"
        tar_sha = hashlib.sha256(tar_bytes).hexdigest()

        # 1. Oversized binary member (> MAX_TAR_CONTENT_BYTES) raises explicit member_exceeds_size_limit error
        scanner_cap = scanners.AntigravityAcpScanner()
        with patch.object(scanner_cap, "MAX_TAR_CONTENT_BYTES", 100):
            with self.assertRaises(ValueError) as ctx:
                scanner_cap._extract_tar_gz_snapshot(
                    "1.6.2",
                    {"url": tar_url, "expected_sha256": tar_sha, "zip_size": len(tar_bytes), "etag": "big1"},
                    raw_bytes=tar_bytes,
                )
        self.assertIn("[member_exceeds_size_limit]", str(ctx.exception))

        # 2. Failed-extraction cooldown prevents repeat 132 MB download within 3600s while keeping degraded state
        registry_doc = {
            "agents": [
                {
                    "id": "antigravity-acp",
                    "version": "1.6.2",
                    "distribution": {"binary": {"linux-x86_64": {"archive": tar_url, "sha256": tar_sha}}},
                }
            ]
        }
        initial_baselines = {
            "acp_releases": {
                "1.5.2": {
                    "version": "1.5.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.2-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "e152",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {},
                    "archive_format": "zip",
                    "detected_at": "2026-11-20T00:33:31+00:00",
                }
            },
            "acp_health": {"last_successfully_processed_version": "1.5.2", "consecutive_failures": 0},
        }
        call_count = {"extract": 0}

        def _flaky_extract(ver, head_meta):
            call_count["extract"] += 1
            if call_count["extract"] == 1:
                raise ValueError("[member_exceeds_size_limit] binary exceeded cap")
            return {
                "version": ver,
                "url": head_meta["url"],
                "zip_size": head_meta["zip_size"],
                "etag": head_meta["etag"],
                "doc_size": 1000,
                "active_count": 1,
                "models": ["gemini-4-neon-high"],
                "enum_map": {},
                "archive_format": "tar_gz",
                "catalog_mode": "tar-gz-cli-binary",
                "detected_at": "2026-12-29T00:00:00+00:00",
            }

        scanner = scanners.AntigravityAcpScanner()
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(initial_baselines), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    scanner,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {"version": "1.6.2", "url": tar_url, "zip_size": len(tar_bytes), "etag": "big1", "expected_sha256": tar_sha, "archive_format": "tar_gz"}
                        if v == "1.6.2"
                        else None
                    ),
                ),
                patch.object(scanner, "_extract_discovery_snapshot", side_effect=_flaky_extract),
            ):
                # Attempt 1 fails -> records cooldown
                scanner.scan(now_epoch=1_700_000_000.0)
                self.assertEqual(call_count["extract"], 1)
                saved1 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertEqual(saved1["acp_health"]["health_status"], "degraded")
                self.assertEqual(saved1["acp_health"]["error_category"], "member_exceeds_size_limit")
                self.assertEqual(saved1["acp_health"]["last_successfully_processed_version"], "1.5.2")

                # Attempt 2 (10 min later) skips download cleanly via cooldown, stays degraded
                scanner.scan(now_epoch=1_700_000_600.0)
                self.assertEqual(call_count["extract"], 1)
                saved2 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertEqual(saved2["acp_health"]["health_status"], "degraded")
                self.assertIn("failed_extraction_cooldown_active", saved2["acp_health"]["anomalies"])
                self.assertIn("deep_inspection_failed", saved2["acp_health"]["anomalies"])
                self.assertEqual(saved2["acp_health"]["last_successfully_processed_version"], "1.5.2")

                # Attempt 3 (after 3600s cooldown expires) retries, succeeds, clears cooldown
                scanner.scan(now_epoch=1_700_004_000.0, backfill=True, skip_discord=True)
                self.assertEqual(call_count["extract"], 2)
                saved3 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertIn("1.6.2", saved3["acp_releases"])
                self.assertEqual(saved3["acp_health"]["last_successfully_processed_version"], "1.6.2")
                self.assertNotIn("1.6.2", saved3["acp_health"].get("failed_extraction_cooldown") or {})

    def test_acp_multi_section_elf_complete_vs_budget_partial_coverage(self) -> None:
        # Build synthetic ELF64 containing .rodata, .noptrdata, and .data with distinct models & protos
        ro_fd = _build_proto_fd(name="google/acp/ro.proto", enum_vals=((1, "MODEL_RO"),))
        noptr_fd = _build_proto_fd(name="google/acp/noptr.proto", enum_vals=((1, "MODEL_NOPTR"),))
        data_fd = _build_proto_fd(name="google/acp/data.proto", enum_vals=((1, "MODEL_DATA"),))
        sec_defs = [
            (b".rodata", b"gemini-4-neon-high\x00" + ro_fd),
            (b".noptrdata", b"claude-1m_840k\x00" + noptr_fd),
            (b".data", b"gemini-4-argon-low\x00" + data_fd),
        ]
        ehdr_size = 64
        shstrtab = bytearray(b"\x00.shstrtab\x00")
        name_offsets: list[int] = []
        for sname, _ in sec_defs:
            name_offsets.append(len(shstrtab))
            shstrtab.extend(sname + b"\x00")
        body = bytearray(shstrtab)
        sec_entries: list[tuple[int, int, int]] = [(1, ehdr_size, len(shstrtab))]
        for idx, (_, spayload) in enumerate(sec_defs):
            off = ehdr_size + len(body)
            body.extend(spayload)
            sec_entries.append((name_offsets[idx], off, len(spayload)))
        sh_off = ehdr_size + len(body)
        sh_count = 1 + len(sec_entries)
        ehdr = bytearray(64)
        ehdr[0:4] = b"\x7fELF"
        ehdr[4] = 2
        ehdr[5] = 1
        struct.pack_into("<Q", ehdr, 40, sh_off)
        struct.pack_into("<HHH", ehdr, 58, 64, sh_count, 1)

        def _shdr(nidx: int, stype: int, sflags: int, off: int, sz: int) -> bytes:
            b = bytearray(64)
            struct.pack_into("<IIQQQQ", b, 0, nidx, stype, sflags, 0, off, sz)
            return bytes(b)

        shdrs = _shdr(0, 0, 0, 0, 0) + _shdr(1, 3, 0, sec_entries[0][1], sec_entries[0][2])
        for nidx, off, sz in sec_entries[1:]:
            shdrs += _shdr(nidx, 1, 0x3, off, sz)
        elf = bytes(ehdr) + bytes(body) + shdrs
        tar_bytes = _build_tar_gz({"antigravity": elf})
        tar_sha = hashlib.sha256(tar_bytes).hexdigest()
        tar_url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-ms/linux-x64/cli_linux_x64.tar.gz"
        registry_doc = {
            "agents": [
                {
                    "id": "antigravity-acp",
                    "version": "1.6.2",
                    "distribution": {"binary": {"linux-x86_64": {"archive": tar_url, "sha256": tar_sha}}},
                }
            ]
        }
        base_bl = {
            "acp_releases": {
                "1.5.2": {
                    "version": "1.5.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.2-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "e152",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {},
                    "archive_format": "tar_gz",
                    "detected_at": "2026-11-20T00:33:31+00:00",
                }
            },
            "acp_health": {"last_successfully_processed_version": "1.5.2", "consecutive_failures": 0},
        }

        def _transport(req, timeout, ctx):
            return _fake_http_resp(tar_bytes, 200, {"ETag": '"ms162"'})

        # 1. Generous budget -> complete multi-section inspection recovers 100% of models + protos
        self.assertEqual(scanners.AntigravityAcpScanner.DEEP_INSPECTION_BUDGET_SECONDS, 120.0)
        sc_full = scanners.AntigravityAcpScanner(
            fetcher=ConditionalFetcher(transport=_transport),
            deep_inspection_budget_seconds=120.0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(base_bl), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    sc_full,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {"version": "1.6.2", "url": tar_url, "zip_size": len(tar_bytes), "etag": "ms162", "expected_sha256": tar_sha, "archive_format": "tar_gz"}
                        if v == "1.6.2"
                        else None
                    ),
                ),
            ):
                sc_full.scan(backfill=True, skip_discord=True)
            saved_full = json.loads(bl_file.read_text(encoding="utf-8"))
        s_full = saved_full["acp_releases"]["1.6.2"]
        self.assertTrue(s_full["inspection_complete"])
        self.assertEqual(s_full["inspection_mode"], "complete_elf_multi_section")
        self.assertEqual(s_full["coverage_ratio"], 1.0)
        self.assertEqual(s_full["proto_count"], 3)
        self.assertIn("google/acp/ro.proto", s_full["proto_files"])
        self.assertIn("google/acp/noptr.proto", s_full["proto_files"])
        self.assertIn("google/acp/data.proto", s_full["proto_files"])
        self.assertIn("gemini-4-neon-high", s_full["models"])
        self.assertIn("claude-1m_840k", s_full["models"])
        self.assertEqual(saved_full["acp_health"]["coverage_completeness"], 1.0)
        self.assertEqual(saved_full["acp_health"]["health_status"], "healthy")
        self.assertNotIn("acp_partial_inspection", saved_full["acp_health"]["anomalies"])

        # 2. Expired budget (0.0s) -> preserves Phase 1 .rodata, honestly marks partial & degraded
        sc_part = scanners.AntigravityAcpScanner(
            fetcher=ConditionalFetcher(transport=_transport),
            deep_inspection_budget_seconds=0.0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(base_bl), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "_http_get_json", return_value=registry_doc),
                patch.object(
                    sc_part,
                    "_head_release",
                    side_effect=lambda v, override_url="": (
                        {"version": "1.6.2", "url": tar_url, "zip_size": len(tar_bytes), "etag": "ms162", "expected_sha256": tar_sha, "archive_format": "tar_gz"}
                        if v == "1.6.2"
                        else None
                    ),
                ),
            ):
                sc_part.scan(backfill=True, skip_discord=True)
            saved_part = json.loads(bl_file.read_text(encoding="utf-8"))
        s_part = saved_part["acp_releases"]["1.6.2"]
        self.assertFalse(s_part["inspection_complete"])
        self.assertEqual(s_part["inspection_mode"], "rodata_fast_path_partial")
        self.assertLess(s_part["coverage_ratio"], 1.0)
        self.assertIn("google/acp/ro.proto", s_part["proto_files"])
        self.assertNotIn("google/acp/noptr.proto", s_part["proto_files"])
        self.assertLess(saved_part["acp_health"]["coverage_completeness"], 1.0)
        self.assertIn("acp_partial_inspection", saved_part["acp_health"]["anomalies"])
        self.assertEqual(saved_part["acp_health"]["health_status"], "degraded")


class TestImp02DesktopScanner(unittest.TestCase):
    def test_full_rodata_exceeds_legacy_3_5mb_cap(self) -> None:
        tail_marker = b"gemini-4-cobalt-preview\x00"
        rodata = (b"\x00" * 4_200_000) + tail_marker
        elf = _build_elf64_with_rodata(rodata)
        build = {
            "version": "1.0.20261229999999 (Insiders)",
            "channel": "insiders",
            "binary_url": "https://storage.googleapis.com/antigravity-public/test/ls",
        }
        scanner = scanners.AntigravityDesktopScanner()
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanners, "fetch_range", side_effect=lambda u, s, e, timeout=30: elf[s : e + 1]),
            ):
                got = scanner.get_rodata_for_build(build)
                models = scanner.get_models_for_build(build)
        self.assertGreater(len(got), 4_200_000)
        self.assertIn(tail_marker, got)
        self.assertIn("gemini-4-cobalt-preview", models)

    def test_metadata_only_vs_functional_and_archive_diffs(self) -> None:
        scanner = scanners.AntigravityDesktopScanner()
        base_js = b'const cfg = { "clientModelConfigs": [{"id": "gemini-4-neon", "label": "Neon"}] };'
        meta_zip1 = _build_zip({"frontend.zip": _build_zip({"app.js": base_js}), "META-INF/SIG.SF": b"sig1"})
        meta_zip2 = _build_zip({"frontend.zip": _build_zip({"app.js": base_js}), "META-INF/SIG.SF": b"sig2"})
        func_zip = _build_zip({
            "frontend.zip": _build_zip({
                "app.js": base_js + b'\nconst reasoning_effort = "xhigh";\n',
                "i18n/en.json": json.dumps({"commands": [{"command": "antigravity.browser.capture"}]}).encode(),
            }),
        })
        asar_old = _build_asar({"package.json": json.dumps({"version": "2.43.0"}).encode()})
        asar_new = _build_asar({"package.json": json.dumps({"version": "2.43.1", "commands": ["agy.newCmd"]}).encode()})

        s1 = extract_structured_artifact_snapshot(meta_zip1, name="bundle.zip", version="1")
        s2 = extract_structured_artifact_snapshot(meta_zip2, name="bundle.zip", version="1")
        s3 = extract_structured_artifact_snapshot(func_zip, name="bundle.zip", version="2")

        meta_diff = scanner.diff_structured_snapshots(s1, s2)
        self.assertTrue(meta_diff["is_metadata_only_change"])
        self.assertFalse(meta_diff["has_functional_changes"])

        func_diff = scanner.diff_structured_snapshots(s1, s3)
        self.assertTrue(func_diff["has_functional_changes"])
        self.assertFalse(func_diff["is_metadata_only_change"])
        self.assertTrue(func_diff["archive_diff"]["frontend_zip_changed"])
        self.assertTrue(func_diff["archive_diff"]["i18n_changed"])
        self.assertIn("reasoning_effort", func_diff["reasoning_controls"]["added"])

        a_old = extract_structured_artifact_snapshot(asar_old, name="app.asar", version="2.43.0")
        a_new = extract_structured_artifact_snapshot(asar_new, name="app.asar", version="2.43.1")
        asar_diff = scanner.diff_structured_snapshots(a_old, a_new)
        self.assertTrue(asar_diff["archive_diff"]["asar_changed"])
        self.assertIn("agy.newCmd", asar_diff["commands"]["added"])

    def test_desktop_structured_snapshot_compresses_proto_ast_to_json_gz(self) -> None:
        fd_old = _build_proto_fd(name="google/ag/a.proto", enum_vals=((1, "MODEL_A"),))
        fd_new = _build_proto_fd(name="google/ag/a.proto", enum_vals=((1, "MODEL_A"), (2, "MODEL_B")))
        b_old = {"version": "2.43.0", "channel": "stable", "binary_url": "https://ex/old"}
        b_new = {"version": "2.43.1", "channel": "stable", "binary_url": "https://ex/new"}
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = pathlib.Path(tmp) / "cache"
            with patch.object(scanners, "CACHE_DIR", cache_dir):
                scanner = scanners.AntigravityDesktopScanner()
                with patch.object(scanner, "get_full_rodata_for_build", side_effect=[fd_old, fd_new]):
                    snap_old = scanner.get_structured_snapshot_for_build(b_old)
                    snap_new = scanner.get_structured_snapshot_for_build(b_new)
                self.assertEqual(snap_old["protos"], {})
                self.assertTrue(snap_old.get("proto_ast_sha256"))
                self.assertEqual(snap_old["proto_count"], 1)
                self.assertLess(len(json.dumps(snap_old)), 250_000)
                diff = scanner.diff_structured_snapshots(snap_old, snap_new)
                self.assertTrue(diff["has_functional_changes"])
                added_enum_names = [e["name"] for e in diff["proto_diff"]["added_enum_values"]]
                self.assertIn("MODEL_B", added_enum_names)
                self.assertGreaterEqual(len(list((cache_dir / "artifacts").rglob("*.json.gz"))), 2)


class TestImp03CliAndChangelogAttribution(unittest.TestCase):
    def test_exact_semver_changelog_matching_never_cross_attributes_164_and_165(self) -> None:
        changelog_md = """
## [v1.6.5] - 2026-12-29

- Added `agy telemetry export` for OpenTelemetry traces and metrics export.
- Improved `--effort` controls with `xhigh` for long-horizon tasks.

## 1.6.3

- Added `/diff` to `--remote-agent` sessions for viewing remote changes.
"""
        # Exact match for 1.6.5 succeeds; 1.6.4 MUST return None / unmatched!
        self.assertIsNotNone(cli_insights.extract_changelog_section_for_version(changelog_md, "1.6.5"))
        self.assertIsNone(cli_insights.extract_changelog_section_for_version(changelog_md, "1.6.4"))
        self.assertEqual(cli_insights.match_changelog_version(cli_insights.extract_markdown_changelog_sections(changelog_md), "1.6.4"), ("", []))

        # Prefix collision guard: 1.6.4 must NOT match 1.6.40 or 1.6.4-beta.1
        tricky = "## 1.6.40\n\n- Added wrong feature for forty.\n\n## 1.6.4-beta.1\n\n- Added beta feature.\n"
        self.assertIsNone(cli_insights.extract_changelog_section_for_version(tricky, "1.6.4"))

        # Embedded binary changelog with target_version returns {} when target is missing
        fake_bin = b"\x00\x00" + changelog_md.encode("utf-8") + b"\x00\x00\x00\x00"
        self.assertEqual(cli_insights.extract_agy_embedded_changelog(fake_bin, target_version="1.6.4"), {})
        got_165 = cli_insights.extract_agy_embedded_changelog(fake_bin, target_version="1.6.5")
        self.assertIn("1.6.5", got_165)

    def test_cli_diff_separates_rollout_promotion_from_dev_sighting_and_unmatched_notes(self) -> None:
        scanner = scanners.AntigravityCliScanner()
        old_b = {"version": "1.6.3", "execution_id": "100", "archive_url": "https://x/163.tgz", "feed_url": "https://x/rel"}
        b_164 = {"version": "1.6.4", "execution_id": "101", "archive_url": "https://x/164.tgz", "feed_url": "https://x/rel"}
        b_165 = {"version": "1.6.5", "execution_id": "102", "archive_url": "https://x/165.tgz", "feed_url": "https://x/rel"}

        snaps = {
            "1.6.3": {
                "version": "1.6.3",
                "execution_id": "100",
                "detected_at": "2026-12-22T00:00:00+00:00",
                "models": ["gemini-4-neon"],
                "feature_rpcs": {},
                "changelog_sections": {"1.6.3": ["Added `/diff` for remote sessions."]},
                "cli_features": {"subcommands": [], "slash_commands": [], "flags": []},
            },
            "1.6.4": {
                "version": "1.6.4",
                "execution_id": "101",
                "detected_at": "2026-12-24T00:00:00+00:00",
                "models": ["gemini-4-neon", "gemini-4-xenon-preview"],
                # Deliberately carries adjacent 1.6.3 & 1.6.5 notes — MUST NOT misattribute to 1.6.4!
                "changelog_sections": {
                    "1.6.3": ["Added `/diff` for remote sessions."],
                    "1.6.5": ["Added `agy otel` OpenTelemetry controls."],
                },
                "feature_rpcs": {},
                "cli_features": {"subcommands": [], "slash_commands": [], "flags": []},
            },
            "1.6.5": {
                "version": "1.6.5",
                "execution_id": "102",
                "detected_at": "2026-12-29T00:00:00+00:00",
                "models": ["gemini-4-neon", "gemini-4-xenon-preview", "gemini-4-krypton-preview"],
                "changelog_sections": {"1.6.5": ["Added `agy otel` OpenTelemetry export support for traces."]},
                "feature_rpcs": {},
                "cli_features": {"subcommands": [], "slash_commands": [], "flags": []},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp)),
                patch.object(scanner, "get_snapshot_for_build", side_effect=lambda b: snaps[b["version"]]),
                patch.object(scanner, "list_available_builds", return_value=[b_165, b_164, old_b]),
            ):
                # 1.6.4 at 50% rollout -> dev_binary_sighting, and NO misattributed 1.6.3/1.6.5 insights card!
                c164 = scanner.diff_two_builds(
                    old_b,
                    b_164,
                    include_feature_rpcs=True,
                    rollout_status={"version": "1.6.4", "rollout_percent": 50.0, "is_full_rollout": False},
                )
                model_card_164 = next(c for c in c164 if c["category"] == "cli-diff")
                self.assertEqual(model_card_164["availability_stage"], "dev_binary_sighting")
                self.assertEqual([c for c in c164 if c.get("cli_insights")], [])

                # 1.6.5 at 100% rollout -> confirmed_public_release + exact 1.6.5 matched changelog!
                c165 = scanner.diff_two_builds(
                    b_164,
                    b_165,
                    include_feature_rpcs=True,
                    rollout_status={"version": "1.6.5", "rollout_percent": 100.0, "is_full_rollout": True},
                )
                model_card_165 = next(c for c in c165 if c["category"] == "cli-diff")
                self.assertEqual(model_card_165["availability_stage"], "confirmed_public_release")
                ins_card_165 = next(c for c in c165 if c.get("cli_insights"))
                self.assertEqual(ins_card_165["changelog_match_status"], "matched_embedded")
                self.assertIn("otel", json.dumps(ins_card_165["cli_insights"]).lower())


class TestImp04IdeScanner(unittest.TestCase):
    def test_ide_stall_fix_advances_both_channels_and_preserves_baseline_on_failure(self) -> None:
        scanner = scanners.AntigravityIdeScanner()
        b_ins = {"version": "1.0.20261229122038 (IDE Insiders)", "channel": "insiders", "execution_id": "20261229", "archive_url": "https://ex/ins.tgz", "feed_url": "https://ex/ins"}
        b_s210 = {"version": "2.10.0", "channel": "stable", "execution_id": "210", "archive_url": "https://ex/210.tgz", "feed_url": "https://ex/rel"}
        b_s209 = {"version": "2.9.0", "channel": "stable", "execution_id": "209", "archive_url": "https://ex/209.tgz", "feed_url": "https://ex/rel"}

        snap_map = {
            b_ins["version"]: {"version": b_ins["version"], "channel": "insiders", "complete": True, "models": ["gemini-4-neon"], "upcoming_rpcs": ["RpcA"], "upcoming_flags": ["FLAG_A"], "model_enums": [], "config_messages": [], "detected_at": "2026-12-29T12:20:00+00:00"},
            b_s210["version"]: {"version": b_s210["version"], "channel": "stable", "complete": True, "models": ["gemini-4-neon"], "upcoming_rpcs": ["RpcA"], "upcoming_flags": ["FLAG_A"], "model_enums": [], "config_messages": [], "detected_at": "2026-12-28T00:00:00+00:00"},
            b_s209["version"]: {"version": b_s209["version"], "channel": "stable", "complete": True, "models": ["gemini-4-neon"], "upcoming_rpcs": ["RpcA"], "upcoming_flags": ["FLAG_A"], "model_enums": [], "config_messages": [], "detected_at": "2026-12-20T00:00:00+00:00"},
        }
        initial_bl = {
            "ag_ide_insiders_seen_features": {
                "latest_version": "1.0.20261212120050-6650174123147264 (IDE Insiders)",
                "tokens": ["AGY_CLI_CDE_AUTH_ACTION"],
            }
        }

        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps(initial_bl), encoding="utf-8")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanner, "list_available_builds", return_value=[b_ins, b_s210, b_s209]),
                patch.object(scanner, "get_snapshot_for_build", side_effect=lambda b: snap_map[b["version"]]),
            ):
                # Clean scan with 0 fresh tokens MUST still advance both Insiders (fixing Dec 12 stall!) and Stable!
                scanner.scan(max_stable=2, backfill=True, skip_discord=True)

            saved = json.loads(bl_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["ag_ide_insiders_seen_features"]["latest_version"], b_ins["version"])
            self.assertEqual(saved["ag_ide_stable_seen_features"]["latest_version"], "2.10.0")
            self.assertEqual(saved["ag_ide_health"]["last_successfully_processed_version"], b_ins["version"])
            self.assertEqual(saved["ag_ide_health"]["health_status"], "healthy")

            # Subsequent failed scan MUST NOT advance baseline or report healthy!
            b_ins_new = dict(b_ins, version="1.0.20261230000000 (IDE Insiders)", execution_id="20261230")
            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(scanner, "list_available_builds", return_value=[b_ins_new, b_s210]),
                patch.object(scanner, "get_snapshot_for_build", side_effect=ValueError("[truncated_download] cut off")),
            ):
                scanner.scan(max_stable=1)

            saved2 = json.loads(bl_file.read_text(encoding="utf-8"))
            self.assertEqual(saved2["ag_ide_insiders_seen_features"]["latest_version"], b_ins["version"])
            self.assertEqual(saved2["ag_ide_health"]["last_successfully_processed_version"], b_ins["version"])
            self.assertEqual(saved2["ag_ide_health"]["error_category"], "truncated_download")
            self.assertEqual(saved2["ag_ide_health"]["health_status"], "degraded")
            self.assertEqual(saved2["ag_ide_health"]["consecutive_failures"], 1)
            self.assertTrue(saved2["ag_ide_health"]["metadata_check_ok"])
            self.assertTrue(saved2["ag_ide_health"]["deep_inspection_required"])
            self.assertFalse(saved2["ag_ide_health"]["deep_inspection_ok"])
            self.assertLessEqual(saved2["ag_ide_health"]["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", saved2["ag_ide_health"]["anomalies"])

    def test_ide_extracts_base64_filedesc_protos_with_resumable_download_retry(self) -> None:
        fd = _build_proto_fd(
            name="google/ide/model_cfg.proto",
            msg_name="IdeFallbackConfig",
            field_name="thinking_budget",
            enum_vals=((1, "MODEL_IDE_TEST"),),
        )
        b64 = base64.b64encode(fd).decode("ascii")
        js = f'export const desc = fileDesc("{b64}");'.encode("utf-8")
        gz = gzip.compress(js)
        build = {
            "version": "2.10.0",
            "channel": "stable",
            "execution_id": "5643",
            "archive_url": "https://edgedl.me.gvt1.com/test/ide.tar.gz",
        }
        dl_state = {"dropped_once": False}

        def resumable_ide_transport(req, timeout, ctx):
            if req.get_method() == "HEAD":
                return _fake_http_resp(
                    b"",
                    200,
                    {"Content-Length": str(len(gz)), "Accept-Ranges": "bytes", "ETag": '"e210"', "Last-Modified": "Mon, 28 Dec 2026 00:00:00 GMT"},
                )
            if not dl_state["dropped_once"]:
                dl_state["dropped_once"] = True
                raise TimeoutError("simulated transient IDE reset")
            rng = req.get_header("Range") or f"bytes=0-{len(gz)-1}"
            _, span = rng.split("=")
            s_str, e_str = span.split("-")
            s, e = int(s_str), int(e_str)
            chunk = gz[s : e + 1]
            return _fake_http_resp(
                chunk,
                206,
                {"Content-Range": f"bytes {s}-{e}/{len(gz)}", "Content-Length": str(len(chunk)), "ETag": '"e210"'},
            )

        scanner = scanners.AntigravityIdeScanner(fetcher=ConditionalFetcher(transport=resumable_ide_transport, sleep_fn=lambda _s: None))
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"),
                patch.object(scanner, "_head_build", return_value={"etag": "e210", "last_modified": "Mon, 28 Dec 2026 00:00:00 GMT", "content_length": len(gz)}),
            ):
                snap = scanner.get_snapshot_for_build(build)
                # Second call hits conditional cache with zero archive re-download!
                with patch.object(scanner.fetcher, "download_resumable_verified", side_effect=AssertionError("should skip 196 MB download on matching ETag")):
                    snap2 = scanner.get_snapshot_for_build(build)
        self.assertTrue(dl_state["dropped_once"])
        self.assertIn("google/ide/model_cfg.proto", snap["proto_files"])
        self.assertIn("MODEL_IDE_TEST", snap["model_enums"])
        self.assertIn("IdeFallbackConfig", snap["config_messages"])
        self.assertIn("thinking_budget", snap["reasoning_controls"])
        self.assertEqual(snap2["proto_files"], snap["proto_files"])


class TestImp13CrossPlatformAndImp14Apt(unittest.TestCase):
    def test_cross_platform_detects_rollout_skew_without_downloading_installers(self) -> None:
        responses = {
            scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["x64-linux"]: b"version: 1.0.20261229110707\n",
            scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["arm64-mac"]: b"version: 1.0.20261229010649\n",
            scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["x64-mac"]: b"version: 1.0.20261229010649\n",
            scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["x64-win"]: b"version: 1.0.20261229010649\n",
            scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["arm64-win"]: b"version: 1.0.20261229010649\n",
            scanners.ANTIGRAVITY_HUB_UPDATER_ROOT: b"Stable Version: 2.43.1. Rolled out to 100%",
            scanners.ANTIGRAVITY_RELEASES_URL: json.dumps([{"version": "2.43.1", "execution_id": "4643"}]).encode(),
            scanners.ANTIGRAVITY_HUB_MANIFEST_URL: b"version: 2.43.1\n",
        }

        def fake_transport(req, timeout, ctx):
            return _fake_http_resp(responses[req.full_url], 200, {"ETag": '"v1"'})

        scanner = scanners.AntigravityCrossPlatformScanner(fetcher=ConditionalFetcher(transport=fake_transport))
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with patch.object(scanners, "BASELINES_FILE", bl_file):
                # Initial silent seed -> 0 alerts
                self.assertEqual(scanner.scan(), [])
                # Linux advances ahead of mac/win -> skew alert emitted!
                responses[scanners.ANTIGRAVITY_INSIDERS_PLATFORM_YMLS["x64-linux"]] = b"version: 1.0.20261230010000\n"
                cards = scanner.scan()
            self.assertEqual(len(cards), 1)
            self.assertTrue(cards[0]["has_skew"])
            self.assertEqual(cards[0]["platform_versions"]["x64-linux"], "1.0.20261230010000")
            self.assertEqual(cards[0]["platform_versions"]["arm64-mac"], "1.0.20261229010649")
            self.assertEqual(cards[0]["hub_rollout"]["rollout_percent"], 100.0)
            self.assertEqual(scanner.last_health.health_status, "healthy")  # type: ignore[union-attr]

    def test_apt_scanner_304_dormant_healthy_and_reactivation(self) -> None:
        class _FakeFetcher:
            def __init__(self) -> None:
                self.next_resp: FetchResponse | None = None
                self.calls = 0

            def get_conditional(self, url, *, etag=None, last_modified=None, headers=None):
                self.calls += 1
                assert self.next_resp is not None
                return self.next_resp

        ff = _FakeFetcher()
        scanner = scanners.AntigravityAptScanner(fetcher=ff, poll_interval_seconds=604800)  # type: ignore[arg-type]
        pkg_v1 = b"Package: antigravity\nVersion: 1.23.2-1776332190\n\n"
        pkg_v2 = b"Package: antigravity\nVersion: 1.24.0-1800000000\n\n"

        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with patch.object(scanners, "BASELINES_FILE", bl_file):
                # 1. Initial seed at t=1000
                ff.next_resp = FetchResponse(url=scanners.ANTIGRAVITY_APT_PACKAGES_URL, status=200, body=pkg_v1, etag="e1", last_modified="Thu, 16 Apr 2026 20:48:19 GMT", ok=True)
                self.assertEqual(scanner.scan(now_epoch=1000.0), [])
                self.assertEqual(scanner.last_health.health_status, "healthy")  # type: ignore[union-attr]

                # 2. Within weekly window -> skipped cleanly, 0 HTTP calls
                calls_before = ff.calls
                self.assertEqual(scanner.scan(now_epoch=2000.0), [])
                self.assertEqual(ff.calls, calls_before)
                self.assertEqual(scanner.last_health.health_status, "healthy")  # type: ignore[union-attr]

                # 3. After 1 week, HTTP 304 -> dormant & healthy, 0 alerts
                ff.next_resp = FetchResponse(url=scanners.ANTIGRAVITY_APT_PACKAGES_URL, status=304, not_modified=True, etag="e1", last_modified="Thu, 16 Apr 2026 20:48:19 GMT", ok=True)
                self.assertEqual(scanner.scan(now_epoch=1000.0 + 604801.0), [])
                self.assertEqual(scanner.last_health.health_status, "healthy")  # type: ignore[union-attr]

                # 4. Surprise reactivation -> emits alert card!
                ff.next_resp = FetchResponse(url=scanners.ANTIGRAVITY_APT_PACKAGES_URL, status=200, body=pkg_v2, etag="e2", last_modified="Tue, 29 Dec 2026 18:00:00 GMT", ok=True)
                cards = scanner.scan(now_epoch=1000.0 + 2 * 604801.0)
                self.assertEqual(len(cards), 1)
                self.assertTrue(cards[0]["reactivated"])
                self.assertEqual(cards[0]["new_version"], "1.24.0-1800000000")


class TestGemma4AudioModelPrGuard(unittest.TestCase):
    def test_suppresses_arch_classes_and_bugfixes_while_allowing_real_new_checkpoint(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        fake_prs = [
            {
                "number": 5001,
                "title": "Add Gemma4AudioModel support for multimodal audio",
                "body": "Implements google/Gemma4AudioModel and Qwen/Qwen4VisionModel plus meta-llama/Llama5ForCausalLM.",
                "state": "open",
                "html_url": "https://github.com/vllm-project/vllm/pull/5001",
                "created_at": "2026-12-29T12:00:00Z",
            },
            {
                "number": 5002,
                "title": "Fix crash in google/gemma-4-31b-it audio loader",
                "body": "Resolves crash when loading existing google/gemma-4-31b-it weights.",
                "state": "open",
                "html_url": "https://github.com/vllm-project/vllm/pull/5002",
                "created_at": "2026-12-29T12:05:00Z",
            },
            {
                "number": 5003,
                "title": "Add day-0 support for deepseek-ai/DeepSeek-V5",
                "body": "Adds checkpoint loader and config for deepseek-ai/DeepSeek-V5.",
                "state": "open",
                "html_url": "https://github.com/vllm-project/vllm/pull/5003",
                "created_at": "2026-12-29T12:10:00Z",
            },
        ]
        baselines = {
            "engine_seen_prs": {"vllm-project/vllm": [4999]},
            "engine_seen_model_slugs": [],
        }
        known_canon = {
            scanners._canonical_model_slug("gemma-4"),
            scanners._canonical_model_slug("gemma-4-31b-it"),
        }
        with (
            patch.object(scanner, "ENGINE_PR_REPOS", [("vllm-project/vllm", "vLLM")]),
            patch.object(scanner, "_hf_repo_public_since", return_value=False),
            patch.object(scanners, "_http_get_json", return_value=fake_prs),
        ):
            cards, _ = scanner._scan_inference_engine_prs(baselines, known_canon)

        emitted_models = [m["id"] for c in cards for m in c["models"]]
        self.assertEqual(len(cards), 1)
        self.assertEqual(emitted_models, ["deepseek-ai/DeepSeek-V5"])
        self.assertNotIn("google/Gemma4AudioModel", emitted_models)
        self.assertNotIn("Qwen/Qwen4VisionModel", emitted_models)
        self.assertNotIn("meta-llama/Llama5ForCausalLM", emitted_models)
        self.assertNotIn("google/gemma-4-31b-it", emitted_models)


if __name__ == "__main__":
    unittest.main()
