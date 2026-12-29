"""Deterministic unit tests for tracker.artifact_extractor."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import ssl
import struct
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import zipfile
import zlib

from tracker.artifact_extractor import (
    ArtifactCacheManager,
    ConditionalFetcher,
    FetchResponse,
    MetricsRecorder,
    decode_file_descriptor,
    diff_artifact_snapshots,
    diff_proto_asts,
    extract_all_protos_from_bytes,
    extract_base64_js_protos,
    extract_elf_non_exec_sections,
    extract_elf_rodata_full,
    extract_gzip_zlib_protos,
    extract_raw_protos,
    extract_structured_artifact_snapshot,
    inspect_asar_bytes,
    inspect_tar_gz_stream,
    inspect_zip_bytes,
    scan_overlap_lock,
)


def _varint(val: int) -> bytes:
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


def _ld(fn: int, data: bytes) -> bytes:
    return _varint((fn << 3) | 2) + _varint(len(data)) + data


def _vi(fn: int, val: int) -> bytes:
    return _varint((fn << 3) | 0) + _varint(val)


def _build_field(name: str, number: int, label: int = 1, ftype: int = 9, type_name: str = "", json_name: str = "") -> bytes:
    parts = [_ld(1, name.encode()), _vi(3, number), _vi(4, label), _vi(5, ftype)]
    if type_name:
        parts.append(_ld(6, type_name.encode()))
    if json_name:
        parts.append(_ld(10, json_name.encode()))
    return b"".join(parts)


def _build_enum(name: str, values: list[tuple[str, int]]) -> bytes:
    parts = [_ld(1, name.encode())]
    for vname, vnum in values:
        ev = _ld(1, vname.encode()) + _vi(2, vnum)
        parts.append(_ld(2, ev))
    return b"".join(parts)


def _build_msg(name: str, fields: list[bytes], nested: list[bytes] = (), enums: list[bytes] = ()) -> bytes:
    parts = [_ld(1, name.encode())]
    for f in fields:
        parts.append(_ld(2, f))
    for n in nested:
        parts.append(_ld(3, n))
    for e in enums:
        parts.append(_ld(4, e))
    return b"".join(parts)


def _build_service(name: str, methods: list[tuple[str, str, str]]) -> bytes:
    parts = [_ld(1, name.encode())]
    for mname, inp, outp in methods:
        m = _ld(1, mname.encode()) + _ld(2, inp.encode()) + _ld(3, outp.encode())
        parts.append(_ld(2, m))
    return b"".join(parts)


def _build_fd(
    name: str,
    package: str,
    messages: list[bytes] = (),
    enums: list[bytes] = (),
    services: list[bytes] = (),
    syntax: str = "proto3",
) -> bytes:
    parts = [_ld(1, name.encode()), _ld(2, package.encode())]
    for m in messages:
        parts.append(_ld(4, m))
    for e in enums:
        parts.append(_ld(5, e))
    for s in services:
        parts.append(_ld(6, s))
    if syntax:
        parts.append(_ld(12, syntax.encode()))
    return b"".join(parts)


def _build_elf64_with_rodata(rodata: bytes) -> bytes:
    # Header (64) + shstrtab + rodata + 3 section headers (NULL, .shstrtab, .rodata)
    shstrtab = b"\x00.shstrtab\x00.rodata\x00"
    shstr_off = 64
    rodata_off = shstr_off + len(shstrtab)
    shoff = rodata_off + len(rodata)

    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)

    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_ro = struct.pack("<IIQQQQIIQQ", 11, 1, 2, 0, rodata_off, len(rodata), 0, 0, 1, 0)
    return bytes(ehdr) + shstrtab + rodata + sh_null + sh_str + sh_ro


def _build_asar(files: dict[str, bytes]) -> bytes:
    table: dict[str, object] = {}
    body = bytearray()
    offset = 0
    for name, raw in files.items():
        table[name] = {"offset": str(offset), "size": len(raw)}
        body.extend(raw)
        offset += len(raw)
    hdr_json = json.dumps({"files": table}).encode("utf-8")
    pad = (-len(hdr_json)) % 4
    padded_hdr = hdr_json + (b"\x00" * pad)
    hdr_pickle_size = 4 + len(padded_hdr)
    header_size = 4 + hdr_pickle_size
    prefix = struct.pack("<IIII", 4, header_size, hdr_pickle_size, len(hdr_json))
    return prefix + padded_hdr + bytes(body)


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None, chunk_size: int = 65536) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}
        self._chunk_size = chunk_size

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            return self._buf.read()
        return self._buf.read(min(amt, self._chunk_size))

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class ProtoExtractionAndDiffTests(unittest.TestCase):
    def test_decode_and_extract_raw_gzip_zlib_and_b64_js(self) -> None:
        raw_fd = _build_fd(
            "google/example/config.proto",
            "google.example",
            messages=[
                _build_msg(
                    "ModelFallbackConfig",
                    [_build_field("min_remaining_quota_percent", 1, ftype=5, json_name="minRemainingQuotaPercent")],
                )
            ],
            enums=[_build_enum("ModelSelectionMode", [("MODEL_UNSPECIFIED", 0), ("MODEL_ALPHA", 1)])],
            services=[_build_service("ConfigService", [("GetConfig", ".google.example.Req", ".google.example.Resp")])],
        )
        decoded = decode_file_descriptor(raw_fd)
        self.assertEqual(decoded["name"], "google/example/config.proto")
        self.assertEqual(decoded["package"], "google.example")
        self.assertEqual(decoded["messages"][0]["name"], "ModelFallbackConfig")
        self.assertEqual(decoded["enums"][0]["values"], [(0, "MODEL_UNSPECIFIED"), (1, "MODEL_ALPHA")])
        self.assertEqual(decoded["services"][0]["methods"][0]["name"], "GetConfig")

        # Raw carving inside noisy binary
        raw_hits = extract_raw_protos(b"\x00\xffjunk" + raw_fd + b"\x00\x00noise")
        self.assertIn("google/example/config.proto", raw_hits)

        # Gzip + zlib extraction
        gz_fd = _build_fd("google/example/gz.proto", "gzpkg", messages=[_build_msg("GzMsg", [_build_field("a", 1)])])
        zl_fd = _build_fd("google/example/zl.proto", "zlpkg", messages=[_build_msg("ZlMsg", [_build_field("b", 1)])])
        blob = b"PAD" + gzip.compress(gz_fd) + b"MID" + zlib.compress(zl_fd) + b"END"
        comp_hits = extract_gzip_zlib_protos(blob)
        self.assertIn("google/example/gz.proto", comp_hits)
        self.assertIn("google/example/zl.proto", comp_hits)
        self.assertEqual(comp_hits["google/example/gz.proto"]["_encoding"], "gzip")
        self.assertEqual(comp_hits["google/example/zl.proto"]["_encoding"], "zlib")

        # Base64 JS extraction (fileDesc pattern)
        js_fd = _build_fd("google/example/js.proto", "jspkg", messages=[_build_msg("JsMsg", [_build_field("x", 1)])])
        b64 = base64.b64encode(js_fd).decode("ascii")
        js_text = f'export const file_js = fileDesc("{b64}");'
        js_hits = extract_base64_js_protos(js_text)
        self.assertIn("google/example/js.proto", js_hits)
        self.assertEqual(js_hits["google/example/js.proto"]["_encoding"], "base64_js")

        # Combined extractor picks up all four
        combined = extract_all_protos_from_bytes(blob + b" " + raw_fd + b" " + js_text.encode("utf-8"))
        self.assertEqual(
            set(combined.keys()),
            {"google/example/config.proto", "google/example/gz.proto", "google/example/zl.proto", "google/example/js.proto"},
        )

    def test_malformed_bytes_handled_safely(self) -> None:
        with self.assertRaises(ValueError):
            decode_file_descriptor(b"")
        with self.assertRaises(ValueError):
            decode_file_descriptor(b"\x0a\x99\x99")
        self.assertEqual(extract_raw_protos(b"\x0a\x10fake.proto\xff\xff"), {})
        self.assertEqual(extract_gzip_zlib_protos(b"\x1f\x8b\x08badgzip\x78\x9cbadzlib"), {})
        self.assertEqual(extract_base64_js_protos('fileDesc("%%%invalid%%%")'), {})

    def test_diff_proto_asts_ignores_metadata_keys_and_detects_additions(self) -> None:
        fd_old = _build_fd(
            "acme/v1/api.proto",
            "acme.v1",
            messages=[_build_msg("TaskConfig", [_build_field("id", 1)])],
            enums=[_build_enum("Mode", [("MODEL_ONE", 1)])],
        )
        fd_new = _build_fd(
            "acme/v1/api.proto",
            "acme.v1",
            messages=[_build_msg("TaskConfig", [_build_field("id", 1), _build_field("fallback_model", 2)])],
            enums=[_build_enum("Mode", [("MODEL_ONE", 1), ("MODEL_TWO", 2)])],
        )
        old_d = decode_file_descriptor(fd_old)
        old_d["_offset"] = 100
        old_d["_encoding"] = "raw"
        same_d = decode_file_descriptor(fd_old)
        same_d["_offset"] = 999
        same_d["_encoding"] = "gzip"
        self.assertFalse(diff_proto_asts({"acme/v1/api.proto": old_d}, {"acme/v1/api.proto": same_d})["has_changes"])

        new_d = decode_file_descriptor(fd_new)
        diff = diff_proto_asts({"acme/v1/api.proto": old_d}, {"acme/v1/api.proto": new_d})
        self.assertTrue(diff["has_changes"])
        self.assertEqual(diff["modified_files"], ["acme/v1/api.proto"])
        self.assertEqual(diff["added_fields"][0]["field"], "fallback_model")
        self.assertEqual(diff["added_enum_values"][0]["name"], "MODEL_TWO")


class SnapshotAndArchiveTests(unittest.TestCase):
    def test_structured_snapshot_diff_and_metadata_only_separation(self) -> None:
        base_js = (
            'const clientModelConfigs = [{"id":"gemini-4-argon","maxTokens":128000}];\n'
            'const flags = {supports_tools: true, reasoning_effort: "high"};\n'
            'const mode = "MODEL_ALPHA_TEST";\n'
            'const policy = "ModelFallbackConfig";\n'
            '// --enable-stream\n'
        ).encode("utf-8")
        snap1 = extract_structured_artifact_snapshot(base_js, name="app.js", version="1.0.0", is_js=True)
        snap1_meta_bump = extract_structured_artifact_snapshot(base_js, name="app.js", version="1.0.1", is_js=True)
        meta_diff = diff_artifact_snapshots(snap1, snap1_meta_bump)
        self.assertTrue(meta_diff["has_any_change"])
        self.assertFalse(meta_diff["has_functional_changes"])
        self.assertTrue(meta_diff["is_metadata_only_change"])

        updated_js = base_js + b'const nextModel = "gemini-4-zirconium";\nconst extra = "MODEL_BETA_TEST";\n'
        snap2 = extract_structured_artifact_snapshot(updated_js, name="app.js", version="1.0.2", is_js=True)
        func_diff = diff_artifact_snapshots(snap1, snap2)
        self.assertTrue(func_diff["has_functional_changes"])
        self.assertFalse(func_diff["is_metadata_only_change"])
        self.assertIn("gemini-4-zirconium", func_diff["models"]["added"])
        self.assertIn("MODEL_BETA_TEST", func_diff["model_enums"]["added"])

    def test_malformed_client_model_configs_json_does_not_crash(self) -> None:
        bad = b'const x = {"clientModelConfigs": [{"id": "broken", ]};'
        snap = extract_structured_artifact_snapshot(bad, name="bad.js", is_js=True)
        self.assertEqual(snap["client_model_configs"], {})

    def test_archive_inspectors_zip_targz_asar_and_truncation(self) -> None:
        # ZIP with nested frontend.zip + i18n
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w") as iz:
            iz.writestr("ui.js", b'const m = "gemini-4-zirconium";')
        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w") as oz:
            oz.writestr("frontend.zip", inner_buf.getvalue())
            oz.writestr("i18n/en.json", b'{"title": "Hello"}')
            oz.writestr("package.json", json.dumps({
                "version": "2.0.0",
                "contributes": {
                    "commands": [{"command": "agy.run"}],
                    "configuration": {"properties": {"agy.model": {"type": "string"}}},
                },
            }).encode("utf-8"))
        zinfo = inspect_zip_bytes(outer_buf.getvalue(), include_content=True)
        self.assertTrue(zinfo["ok"])
        self.assertEqual(zinfo["member_count"], 3)
        snap = extract_structured_artifact_snapshot(outer_buf.getvalue(), name="ext.vsix")
        self.assertIn("agy.run", snap["commands"])
        self.assertIn("agy.model", snap["settings"])
        self.assertIn("gemini-4-zirconium", snap["models"])
        self.assertIn("i18n/en.json", snap["i18n_hashes"])

        # Corrupted ZIP
        self.assertFalse(inspect_zip_bytes(b"PK\x03\x04truncated")["ok"])

        # tar.gz streaming + size bound truncation
        tgz_buf = io.BytesIO()
        with tarfile.open(fileobj=tgz_buf, mode="w:gz") as tf:
            payload = b"A" * 1024
            ti = tarfile.TarInfo("dir/file.txt")
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        ok_tgz = inspect_tar_gz_stream(tgz_buf.getvalue(), max_uncompressed_bytes=4096)
        self.assertTrue(ok_tgz["ok"])
        self.assertEqual(ok_tgz["total_bytes"], 1024)
        cut_tgz = inspect_tar_gz_stream(tgz_buf.getvalue(), max_uncompressed_bytes=200)
        self.assertFalse(cut_tgz["ok"])
        self.assertTrue(cut_tgz["truncated"])
        self.assertFalse(inspect_tar_gz_stream(b"\x1f\x8bcorrupt")["ok"])

        # ASAR delegation + corrupt ASAR
        asar_bytes = _build_asar({"main.js": b'console.log("gemini-4-zirconium");'})
        ainfo = inspect_asar_bytes(asar_bytes)
        self.assertTrue(ainfo["ok"])
        self.assertIn("main.js", ainfo["members"])
        self.assertFalse(inspect_asar_bytes(b"bad-asar")["ok"])

    def test_extract_elf_rodata_full_local_and_remote_range(self) -> None:
        rodata = b"header\x00" + (b"x" * 5_000_000) + b"\x00gemini-4-zirconium\x00"
        elf = _build_elf64_with_rodata(rodata)
        metrics = MetricsRecorder()
        extracted = extract_elf_rodata_full(elf, max_bytes=32_000_000, metrics=metrics)
        self.assertEqual(extracted, rodata)
        self.assertIn(b"gemini-4-zirconium", extracted)

        # Remote range fetch exceeds legacy 3.5 MB cap
        def fake_range(_url: str, start: int, end: int) -> bytes:
            return elf[start : end + 1]

        remote_metrics = MetricsRecorder()
        remote_data = extract_elf_rodata_full(
            "https://example.invalid/bin",
            max_bytes=10_000_000,
            metrics=remote_metrics,
            range_fetch=fake_range,
        )
        self.assertEqual(len(remote_data), len(rodata))
        self.assertIn(b"gemini-4-zirconium", remote_data)
        self.assertGreater(remote_metrics.requests, 0)
        self.assertGreater(remote_metrics.bytes_downloaded, 5_000_000)

        # Capped fetch records skipped bytes
        cap_metrics = MetricsRecorder()
        capped = extract_elf_rodata_full(elf, max_bytes=100, metrics=cap_metrics)
        self.assertEqual(len(capped), 100)
        self.assertEqual(cap_metrics.bytes_skipped, len(rodata) - 100)


class CacheFetcherAndLockTests(unittest.TestCase):
    def test_cache_manager_put_get_age_and_size_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ArtifactCacheManager(Path(tmp), max_bytes=200, max_age_days=7)
            d1 = cache.put(b"1" * 100, meta={"name": "one"})
            d2 = cache.put(b"2" * 100, meta={"name": "two"})
            self.assertEqual(cache.get(d1), b"1" * 100)
            self.assertEqual(cache.get(d2), b"2" * 100)
            self.assertIsNone(cache.get("../escape"))
            self.assertEqual(cache.stats()["files"], 2)

            # Force d1 older than d2, then add d3 (100 B) -> d1 evicted by max_bytes=200
            p1 = cache.blobs_dir / f"{d1}.bin"
            p2 = cache.blobs_dir / f"{d2}.bin"
            import os
            now = time.time()
            os.utime(p1, (now - 1000, now - 1000))
            os.utime(p2, (now - 100, now - 100))
            d3 = cache.put(b"3" * 100)
            self.assertIsNone(cache.get(d1))
            self.assertIsNotNone(cache.get(d2))
            self.assertIsNotNone(cache.get(d3))

            # Deterministic age cleanup
            future = now + 10 * 86400
            res = cache.cleanup(now=future)
            self.assertEqual(res["removed_age"], 2)
            self.assertEqual(res["remaining_files"], 0)
            self.assertEqual(cache.stats()["total_bytes"], 0)

    def test_conditional_fetcher_304_retry_size_limit_truncation_and_tls(self) -> None:
        metrics = MetricsRecorder()
        seen_ctx: list[ssl.SSLContext] = []
        sleeps: list[float] = []
        calls = 0

        def transport(req, timeout, ctx):
            nonlocal calls
            calls += 1
            seen_ctx.append(ctx)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            if req.get_header("If-none-match") == '"v1"':
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {"ETag": '"v1"'}, None)
            if "retry" in req.full_url and calls < 3:
                raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", {}, None)
            if "trunc" in req.full_url:
                return _FakeHTTPResponse(b"abc", status=200, headers={"Content-Length": "10"})
            if "huge" in req.full_url:
                return _FakeHTTPResponse(b"x" * 200, status=200, headers={"Content-Length": "200"})
            return _FakeHTTPResponse(b"hello", status=200, headers={"ETag": '"v2"'})

        fetcher = ConditionalFetcher(
            timeout=5.0,
            max_retries=3,
            max_bytes=50,
            metrics=metrics,
            transport=transport,
            sleep_fn=sleeps.append,
        )

        r304 = fetcher.get_conditional("https://example.com/a", etag='"v1"')
        self.assertTrue(r304.ok)
        self.assertTrue(r304.not_modified)
        self.assertEqual(r304.status, 304)
        self.assertEqual(metrics.hits_304, 1)

        calls = 0
        r_retry = fetcher.get_conditional("https://example.com/retry")
        self.assertTrue(r_retry.ok)
        self.assertEqual(r_retry.body, b"hello")
        self.assertEqual(r_retry.etag, '"v2"')
        self.assertEqual(sleeps, [0.5, 1.0])

        r_trunc = fetcher.get_conditional("https://example.com/trunc")
        self.assertFalse(r_trunc.ok)
        self.assertTrue(r_trunc.truncated)
        self.assertEqual(r_trunc.error_category, "truncated_download")

        r_huge = fetcher.get_conditional("https://example.com/huge")
        self.assertFalse(r_huge.ok)
        self.assertTrue(r_huge.truncated)
        self.assertEqual(r_huge.error_category, "size_limit")

        r_bad_scheme = fetcher.get_conditional("file:///etc/passwd")
        self.assertFalse(r_bad_scheme.ok)
        self.assertEqual(r_bad_scheme.error_category, "invalid_url")
        self.assertIsInstance(FetchResponse(url="x").to_dict(), dict)

    def test_conditional_fetcher_does_not_retry_tls_or_auth_errors(self) -> None:
        attempts = 0

        def transport(req, timeout, ctx):
            nonlocal attempts
            attempts += 1
            if "tls" in req.full_url:
                raise ssl.SSLCertVerificationError("bad cert")
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)

        fetcher = ConditionalFetcher(max_retries=3, transport=transport, sleep_fn=lambda _: None)
        rtls = fetcher.get_conditional("https://example.com/tls")
        self.assertFalse(rtls.ok)
        self.assertEqual(rtls.error_category, "tls_error")
        self.assertEqual(attempts, 1)

        attempts = 0
        rauth = fetcher.get_conditional("https://example.com/auth")
        self.assertFalse(rauth.ok)
        self.assertEqual(rauth.error_category, "auth_error")
        self.assertEqual(attempts, 1)

    def test_scan_overlap_lock_serializes_access(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "state.json"
            events: list[str] = []
            entered = threading.Event()

            def worker1() -> None:
                with scan_overlap_lock(target, scope="test"):
                    events.append("w1_in")
                    entered.set()
                    time.sleep(0.15)
                    events.append("w1_out")

            def worker2() -> None:
                entered.wait(timeout=2.0)
                with scan_overlap_lock(target, scope="test"):
                    events.append("w2_in")
                    events.append("w2_out")

            t1 = threading.Thread(target=worker1)
            t2 = threading.Thread(target=worker2)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertEqual(events, ["w1_in", "w1_out", "w2_in", "w2_out"])

    def test_cache_manager_json_gz_hit_missing_corrupt_and_evicted(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            cache = ArtifactCacheManager(Path(tmp), max_bytes=1_000_000, max_age_days=7)
            payload = {"b": [1, 2, 3], "a": "hello"}
            info = cache.put_json_gz(payload, meta={"source": "docs"})
            self.assertEqual(info["content_type"], "application/json+gzip")
            digest = info["sha256"]
            expected_path = Path(tmp) / digest[:2] / f"{digest}.json.gz"
            self.assertTrue(expected_path.exists())
            self.assertEqual(Path(info["path"]), expected_path)

            # Canonical hit
            self.assertEqual(cache.get_json_gz(digest), payload)
            self.assertEqual(cache.last_cache_error, "")
            self.assertEqual(cache.stats()["files"], 1)

            # Missing entry
            missing_sha = "0" * 64
            self.assertIsNone(cache.get_json_gz(missing_sha))
            self.assertIn("missing", cache.last_cache_error)

            # Corrupt gzip payload
            expected_path.write_bytes(b"not-valid-gzip")
            self.assertIsNone(cache.get_json_gz(digest))
            self.assertIn("corrupt", cache.last_cache_error)

            # Valid gzip but tampered JSON (SHA-256 mismatch)
            expected_path.write_bytes(gzip.compress(b'{"tampered":true}'))
            self.assertIsNone(cache.get_json_gz(digest))
            self.assertIn("integrity_mismatch", cache.last_cache_error)

            # Restore valid entry, test age eviction
            cache.put_json_gz(payload)
            now = time.time()
            os.utime(expected_path, (now - 10 * 86400, now - 10 * 86400))
            res = cache.cleanup(now=now)
            self.assertEqual(res["removed_age"], 1)
            self.assertEqual(res["remaining_files"], 0)
            self.assertIsNone(cache.get_json_gz(digest))

            # Size eviction includes .json.gz entries (set max_bytes strictly between 1 and 2 compressed sizes)
            tiny_cache = ArtifactCacheManager(Path(tmp) / "tiny", max_bytes=10_000, max_age_days=14)
            p1_info = tiny_cache.put_json_gz({"k": " ".join(f"{i:03d}" for i in range(60)), "id": 1})
            tiny_cache.max_bytes = p1_info["gz_bytes"] + 10
            p1_path = Path(p1_info["path"])
            os.utime(p1_path, (now - 500, now - 500))
            p2_info = tiny_cache.put_json_gz({"k": " ".join(f"{i:03d}" for i in range(60)), "id": 2})
            self.assertEqual(tiny_cache.stats()["files"], 1)
            self.assertIsNone(tiny_cache.get_json_gz(p1_info["sha256"]))
            self.assertEqual(tiny_cache.get_json_gz(p2_info["sha256"])["id"], 2)

    def test_expected_fallback_statuses_separate_from_errors(self) -> None:
        metrics = MetricsRecorder()

        def transport(req, timeout, ctx):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

        fetcher = ConditionalFetcher(metrics=metrics, transport=transport, sleep_fn=lambda _: None)
        resp = fetcher.get_conditional(
            "https://dl.google.com/agy/content.xml",
            expected_fallback_statuses={404},
        )
        self.assertFalse(resp.ok)
        self.assertEqual(resp.status, 404)
        self.assertEqual(resp.error_category, "expected_fallback")
        self.assertEqual(metrics.errors, 0)
        self.assertEqual(metrics.fallback_events, 1)
        self.assertEqual(metrics.to_dict()["fallback_events"], 1)
        self.assertEqual(metrics.to_dict()["errors"], 0)

    def test_download_resumable_verified_range_retry_sha_truncation_and_size_guard(self) -> None:
        payload = bytes((i * 37) % 256 for i in range(1000))
        good_sha = hashlib.sha256(payload).hexdigest()

        class _PartialThenResetResp:
            def __init__(self, chunk: bytes, fail_after: int, headers: dict[str, str], status: int = 206) -> None:
                self._chunk = chunk
                self._pos = 0
                self._fail_after = fail_after
                self.status = status
                self.headers = headers

            def read(self, amt: int = -1) -> bytes:
                if self._pos >= self._fail_after:
                    raise TimeoutError("simulated mid-chunk reset")
                end = min(len(self._chunk), self._fail_after, self._pos + (amt if amt > 0 else len(self._chunk)))
                out = self._chunk[self._pos : end]
                self._pos = end
                return out

            def getcode(self) -> int:
                return self.status

            def __enter__(self) -> "_PartialThenResetResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        # 1. Resumable Range retry succeeds and verifies SHA-256 + saves atomically to dest_path
        seen_ranges: list[str] = []
        failed_once = False
        sleeps: list[float] = []

        def range_transport(req, timeout, ctx):
            nonlocal failed_once
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            if req.get_method() == "HEAD":
                return _FakeHTTPResponse(
                    b"",
                    status=200,
                    headers={"Content-Length": str(len(payload)), "Accept-Ranges": "bytes"},
                )
            rng = req.get_header("Range") or ""
            seen_ranges.append(rng)
            start_s, end_s = rng.replace("bytes=", "").split("-")
            s, e = int(start_s), int(end_s)
            if s == 0 and not failed_once:
                failed_once = True
                return _PartialThenResetResp(
                    payload[s : e + 1],
                    fail_after=150,
                    headers={"Content-Range": f"bytes {s}-{e}/{len(payload)}"},
                )
            return _FakeHTTPResponse(
                payload[s : e + 1],
                status=206,
                headers={"Content-Range": f"bytes {s}-{e}/{len(payload)}"},
            )

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "artifact.bin"
            metrics = MetricsRecorder()
            fetcher = ConditionalFetcher(metrics=metrics, transport=range_transport, sleep_fn=sleeps.append)
            res = fetcher.download_resumable_verified(
                "https://example.com/artifact.bin",
                dest_path=dest,
                expected_sha256=good_sha,
                chunk_bytes=400,
                max_bytes=2000,
                max_retries=3,
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.sha256, good_sha)
            self.assertEqual(res.bytes_read, len(payload))
            self.assertEqual(dest.read_bytes(), payload)
            self.assertEqual(seen_ranges[0], "bytes=0-399")
            self.assertEqual(seen_ranges[1], "bytes=150-549")
            self.assertEqual(sleeps, [0.5])

            # 2. SHA-256 mismatch discards partial/target file
            bad_dest = Path(tmp) / "bad_sha.bin"
            bad_res = fetcher.download_resumable_verified(
                "https://example.com/artifact.bin",
                dest_path=bad_dest,
                expected_sha256="f" * 64,
                chunk_bytes=400,
                max_bytes=2000,
            )
            self.assertFalse(bad_res.ok)
            self.assertEqual(bad_res.error_category, "checksum_mismatch")
            self.assertFalse(bad_dest.exists())
            self.assertEqual(list(Path(tmp).glob("*.part")), [])

            # 3. HEAD max_bytes guard rejects before GET
            get_called = False

            def huge_transport(req, timeout, ctx):
                nonlocal get_called
                if req.get_method() == "HEAD":
                    return _FakeHTTPResponse(
                        b"",
                        status=200,
                        headers={"Content-Length": "50000", "Accept-Ranges": "bytes"},
                    )
                get_called = True
                return _FakeHTTPResponse(b"x", status=200)

            huge_fetcher = ConditionalFetcher(transport=huge_transport, sleep_fn=lambda _: None)
            huge_res = huge_fetcher.download_resumable_verified(
                "https://example.com/huge.bin",
                max_bytes=1024,
            )
            self.assertFalse(huge_res.ok)
            self.assertTrue(huge_res.truncated)
            self.assertEqual(huge_res.error_category, "size_limit")
            self.assertFalse(get_called)

            # 4. HEAD 405 graceful fallback + truncation detection
            def trunc_no_head_transport(req, timeout, ctx):
                if req.get_method() == "HEAD":
                    raise urllib.error.HTTPError(req.full_url, 405, "Method Not Allowed", {}, None)
                return _FakeHTTPResponse(
                    b"short",
                    status=200,
                    headers={"Content-Length": "100"},
                )

            tm = MetricsRecorder()
            tf = ConditionalFetcher(metrics=tm, transport=trunc_no_head_transport, sleep_fn=lambda _: None)
            trunc_dest = Path(tmp) / "trunc.bin"
            trunc_res = tf.download_resumable_verified(
                "https://example.com/trunc.bin",
                dest_path=trunc_dest,
                max_bytes=1000,
            )
            self.assertFalse(trunc_res.ok)
            self.assertTrue(trunc_res.truncated)
            self.assertEqual(trunc_res.error_category, "truncated_download")
            self.assertEqual(tm.fallback_events, 1)
            self.assertFalse(trunc_dest.exists())
            self.assertEqual(list(Path(tmp).glob("*.part")), [])

    def test_extract_elf_non_exec_sections_and_overlay_truncation(self) -> None:
        def build_multi_section_elf(overlay: bytes = b"") -> bytes:
            sec_defs = [
                (".shstrtab", 3, 0, b""),
                (".text", 1, 0x6, b"EXEC_CODE_BYTES"),
                (".rodata", 1, 0x2, b"RODATA_BYTES"),
                (".noptrdata", 1, 0x3, b"NOPTRDATA_PROTO_BYTES"),
                (".data", 1, 0x3, b"DATA_CLAUDE_1M_840K"),
                (".bss", 8, 0x3, b""),
                (".debug_info", 1, 0x0, b"DEBUG_DWARF"),
            ]
            # Build shstrtab
            shstr = bytearray(b"\x00")
            name_offs: list[int] = []
            for sname, _, _, _ in sec_defs:
                name_offs.append(len(shstr))
                shstr.extend(sname.encode("ascii") + b"\x00")
            sec_defs[0] = (".shstrtab", 3, 0, bytes(shstr))

            body = bytearray()
            hdr_entries = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
            cursor = 64
            for (sname, stype, sflags, sdata), noff in zip(sec_defs, name_offs):
                if stype == 8:
                    hdr_entries.append(struct.pack("<IIQQQQIIQQ", noff, stype, sflags, 0, cursor, 4096, 0, 0, 1, 0))
                else:
                    hdr_entries.append(struct.pack("<IIQQQQIIQQ", noff, stype, sflags, 0, cursor, len(sdata), 0, 0, 1, 0))
                    body.extend(sdata)
                    cursor += len(sdata)
            shoff = cursor
            ehdr = bytearray(64)
            ehdr[0:6] = b"\x7fELF\x02\x01"
            ehdr[6] = 1
            struct.pack_into("<Q", ehdr, 40, shoff)
            struct.pack_into("<HHH", ehdr, 58, 64, len(hdr_entries), 1)
            return bytes(ehdr) + bytes(body) + b"".join(hdr_entries) + overlay

        overlay = b"TRAILING_OVERLAY_SIG"
        elf = build_multi_section_elf(overlay=overlay)
        res = extract_elf_non_exec_sections(elf)
        self.assertTrue(res["ok"])
        self.assertFalse(res["truncated"])
        self.assertEqual(res["elf_total_bytes"], len(elf))
        self.assertEqual(res["overlay_bytes"], len(overlay))
        self.assertIn(".noptrdata", res["included_sections"])
        self.assertIn(".data", res["included_sections"])
        self.assertIn("__overlay__", res["included_sections"])
        self.assertEqual(res["sections"][".noptrdata"], b"NOPTRDATA_PROTO_BYTES")
        self.assertEqual(res["sections"][".data"], b"DATA_CLAUDE_1M_840K")
        self.assertEqual(res["sections"]["__overlay__"], overlay)
        for skipped in (".text", ".rodata", ".bss", ".debug_info"):
            self.assertNotIn(skipped, res["sections"])
            self.assertIn(skipped, res["omitted_sections"])

        # max_total_bytes truncation prioritizes .data/.noptrdata over .rela.dyn/.lrodata
        metrics = MetricsRecorder()
        capped = extract_elf_non_exec_sections(elf, max_total_bytes=30, metrics=metrics)
        self.assertTrue(capped["ok"])
        self.assertTrue(capped["truncated"])
        self.assertLessEqual(capped["total_bytes"], 30)
        self.assertIn(".data", capped["included_sections"])
        self.assertGreater(metrics.bytes_skipped, 0)

        # Priority check: giant .lrodata earlier in table must not starve later protodesc_cold / .noptrdata
        prio_defs = [
            (".shstrtab", 3, 0, b""),
            (".lrodata", 1, 0x2, b"L" * 200),
            ("protodesc_cold", 1, 0x2, b"PROTO"),
            (".noptrdata", 1, 0x3, b"NOPTR"),
        ]
        shstr = bytearray(b"\x00")
        noffs = []
        for sname, _, _, _ in prio_defs:
            noffs.append(len(shstr))
            shstr.extend(sname.encode("ascii") + b"\x00")
        prio_defs[0] = (".shstrtab", 3, 0, bytes(shstr))
        pbody = bytearray()
        phdrs = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
        pcur = 64
        for (sname, stype, sflags, sdata), noff in zip(prio_defs, noffs):
            phdrs.append(struct.pack("<IIQQQQIIQQ", noff, stype, sflags, 0, pcur, len(sdata), 0, 0, 1, 0))
            pbody.extend(sdata)
            pcur += len(sdata)
        pehdr = bytearray(64)
        pehdr[0:6] = b"\x7fELF\x02\x01"
        pehdr[6] = 1
        struct.pack_into("<Q", pehdr, 40, pcur)
        struct.pack_into("<HHH", pehdr, 58, 64, len(phdrs), 1)
        p_res = extract_elf_non_exec_sections(bytes(pehdr) + bytes(pbody) + b"".join(phdrs), max_total_bytes=80)
        self.assertTrue(p_res["ok"])
        self.assertTrue(p_res["truncated"])
        self.assertIn("protodesc_cold", p_res["included_sections"])
        self.assertIn(".noptrdata", p_res["included_sections"])
        self.assertIn(".lrodata", p_res["omitted_sections"])

        # Invalid payload fails cleanly
        bad = extract_elf_non_exec_sections(b"not-an-elf")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["sections"], {})

    def test_archive_partial_content_flags_oversized_members(self) -> None:
        # ZIP oversized member
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("small.txt", b"ok")
            zf.writestr("big.bin", b"X" * 500)
        zres = inspect_zip_bytes(zbuf.getvalue(), include_content=True, max_content_bytes=100)
        self.assertTrue(zres["ok"])
        self.assertTrue(zres["partial_content"])
        self.assertIn("small.txt", zres["contents"])
        self.assertNotIn("big.bin", zres["contents"])
        self.assertEqual(len(zres["omitted_oversized_members"]), 1)
        self.assertEqual(zres["omitted_oversized_members"][0]["path"], "big.bin")
        self.assertEqual(zres["omitted_oversized_members"][0]["size"], 500)

        # tar.gz oversized member
        tbuf = io.BytesIO()
        with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
            for name, data in (("small.txt", b"ok"), ("big.bin", b"Y" * 500)):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        tres = inspect_tar_gz_stream(tbuf.getvalue(), include_content=True, max_content_bytes=100)
        self.assertTrue(tres["ok"])
        self.assertTrue(tres["partial_content"])
        self.assertIn("small.txt", tres["contents"])
        self.assertNotIn("big.bin", tres["contents"])
        self.assertEqual(len(tres["omitted_oversized_members"]), 1)
        self.assertEqual(tres["omitted_oversized_members"][0]["path"], "big.bin")
        self.assertEqual(tres["omitted_oversized_members"][0]["size"], 500)


if __name__ == "__main__":
    unittest.main()
