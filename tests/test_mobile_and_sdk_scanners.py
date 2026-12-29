"""Deterministic offline unit tests for IMP-05 (Mobile Storefronts) and IMP-06 (Antigravity Python SDK)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import pathlib
import ssl
import tempfile
import unittest
import urllib.error
import zipfile
from unittest.mock import patch

from tracker.antigravity_sdk import (
    AntigravitySdkScanner,
    GITHUB_CHANGELOG_URL,
    GITHUB_TAGS_URL,
    GITHUB_TREE_URL,
    PYPI_PACKAGE_URL,
    inspect_wheel_bytes,
    parse_pb2_source,
    parse_python_definitions,
    select_manylinux_x86_64_wheel,
)
from tracker.native_distributions import (
    ANTIGRAVITY_ANDROID_PLAY_URL,
    ANTIGRAVITY_IOS_REGIONS,
    NativeDistributionScanner,
    PYPI_SDK_PACKAGES,
    _make_verified_ssl_context,
    parse_google_play_listing,
    parse_itunes_lookup,
)
from tracker.novelty_db import load_novelty_db
from tracker.probe_reliability import ConditionalHttpClient, ProbeState

REQUIRED_HEALTH_FIELDS = (
    "last_attempted_check",
    "last_successful_check",
    "last_meaningful_change",
    "current_observed_version",
    "last_successfully_processed_version",
    "consecutive_failures",
    "error_category",
    "coverage_completeness",
    "baseline_age_seconds",
    "health_status",
    "metadata_check_ok",
    "deep_inspection_ok",
    "deep_inspection_required",
    "fallback_events",
)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args) -> None:
        return None


def _build_play_html(
    *,
    title: str = "Google Antigravity - Apps on Google Play",
    title_attrs: str = ' id="main-title"',
    updated_on: str = "Dec 21, 2026",
    version_hint: str = "1.1.0",
    description: str = "Mission control for agents.&nbsp;Build anywhere.",
    whats_new: str = "Bug fixes &amp; speed improvements.",
    padding: int = 600,
) -> bytes:
    ver_block = f'[[["{version_hint}"]]]' if version_hint else ""
    wn_block = f'<div data-g-id="whats_new">{whats_new}</div>' if whats_new else ""
    html_text = (
        f'<!doctype html><html><head><title{title_attrs}>{title}</title>'
        f'<script type="application/ld+json">'
        f'{{"@context":"https://schema.org","@type":"SoftwareApplication","name":"Google Antigravity"}}'
        f'</script></head><body>'
        f'<div>Updated on</div><div class="xg1aie">{updated_on}</div>'
        f'<div data-g-id="description" inert>{description}</div>'
        f'{wn_block}{ver_block}'
        + (" " * padding)
        + "</body></html>"
    )
    return html_text.encode("utf-8")


def _build_ios_payload(
    *,
    version: str = "1.1",
    release_date: str = "2026-12-21T18:17:28Z",
    release_notes: str = "Bug Fixes & Improvements",
    minimum_os_version: str = "26.0",
    file_size_bytes: str = "111918080",
    description: str = "Google Antigravity iOS app.",
) -> bytes:
    return json.dumps({
        "resultCount": 1,
        "results": [{
            "trackId": 6825611661,
            "bundleId": "com.google.Antigravity",
            "version": version,
            "releaseDate": "2026-12-21T08:00:00Z",
            "currentVersionReleaseDate": release_date,
            "releaseNotes": release_notes,
            "minimumOsVersion": minimum_os_version,
            "fileSizeBytes": file_size_bytes,
            "sellerName": "Google LLC",
            "trackViewUrl": "https://apps.apple.com/us/app/google-antigravity/id6825611661",
            "description": description,
        }],
    }).encode("utf-8")


def _build_wheel(
    *,
    pb2_code: bytes,
    models_py: bytes,
    config_py: bytes,
    localharness: bytes,
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("google/antigravity/__init__.py", b"")
        zf.writestr("google/antigravity/models.py", models_py)
        zf.writestr("google/antigravity/config.py", config_py)
        zf.writestr("google/antigravity/proto/localharness_pb2.py", pb2_code)
        zf.writestr("google/antigravity/bin/localharness", localharness)
        for k, v in (extra_files or {}).items():
            zf.writestr(k, v)
    return buf.getvalue()


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _pb_bytes_field(field_no: int, val: bytes) -> bytes:
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(val)) + val


def _minimal_file_descriptor(name: str, msg_name: str, field_name: str, enum_name: str, enum_val: str) -> bytes:
    field_proto = _pb_bytes_field(1, field_name.encode()) + _encode_varint((3 << 3) | 0) + _encode_varint(1)
    msg_proto = _pb_bytes_field(1, msg_name.encode()) + _pb_bytes_field(2, field_proto)
    ev_proto = _pb_bytes_field(1, enum_val.encode()) + _encode_varint((2 << 3) | 0) + _encode_varint(1)
    enum_proto = _pb_bytes_field(1, enum_name.encode()) + _pb_bytes_field(2, ev_proto)
    return (
        _pb_bytes_field(1, name.encode())
        + _pb_bytes_field(4, msg_proto)
        + _pb_bytes_field(5, enum_proto)
    )


class TestMobileStorefrontHardening(unittest.TestCase):
    def test_pypi_sdk_packages_contains_google_antigravity(self) -> None:
        names = [row[0] for row in PYPI_SDK_PACKAGES]
        self.assertIn("google-antigravity", names)

    def test_ios_regions_cover_all_12_public_regions(self) -> None:
        expected = {"us", "in", "gb", "de", "pl", "jp", "au", "ca", "fr", "kr", "sg", "br"}
        self.assertTrue(expected.issubset(set(ANTIGRAVITY_IOS_REGIONS)))

    def test_verified_ssl_context_enforced(self) -> None:
        ctx = _make_verified_ssl_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_play_store_title_with_attributes_and_rich_metadata(self) -> None:
        raw = _build_play_html(
            title="Google Antigravity - Apps on Google Play",
            title_attrs=' id="main-title" data-test="1"',
            updated_on="Dec 21, 2026",
            version_hint="1.2.3",
            description="Line 1<br><br>Line 2 &amp; more.",
            whats_new="Added&nbsp;background sync &amp; fixes.",
        )
        parsed = parse_google_play_listing(raw)
        self.assertTrue(parsed["listed"])
        self.assertEqual(parsed["title"], "Google Antigravity - Apps on Google Play")
        self.assertEqual(parsed["updated_on"], "Dec 21, 2026")
        self.assertEqual(parsed["version_hint"], "1.2.3")
        self.assertEqual(parsed["description"], "Line 1\nLine 2 & more.")
        self.assertEqual(parsed["whats_new"], "Added\xa0background sync & fixes.")

    def test_play_store_not_found_vs_truncated_or_malformed_html(self) -> None:
        nf = parse_google_play_listing(b"<html><body>We're sorry, the requested URL was not found</body></html>")
        self.assertFalse(nf["listed"])

        with self.assertRaises(ValueError):
            parse_google_play_listing(b"<html><head><title id='main-title'>Trunc")
        with self.assertRaises(ValueError):
            parse_google_play_listing(b"not html at all {{{garbage")
        with self.assertRaises(ValueError):
            parse_google_play_listing(b"")

    def test_itunes_lookup_rich_fields_and_malformed_json(self) -> None:
        parsed = parse_itunes_lookup(_build_ios_payload())
        self.assertTrue(parsed["listed"])
        self.assertEqual(parsed["version"], "1.1")
        self.assertEqual(parsed["release_notes"], "Bug Fixes & Improvements")
        self.assertEqual(parsed["release_date"], "2026-12-21T18:17:28Z")
        self.assertEqual(parsed["minimum_os_version"], "26.0")
        self.assertEqual(parsed["file_size_bytes"], 111918080)
        self.assertIn("id6825611661", parsed["track_view_url"])

        with self.assertRaises(ValueError):
            parse_itunes_lookup(b"{broken json")
        with self.assertRaises(ValueError):
            parse_itunes_lookup(json.dumps({"resultCount": 1, "results": []}).encode("utf-8"))
        with self.assertRaises(ValueError):
            parse_itunes_lookup(json.dumps({"results": ["bad"]}).encode("utf-8"))

    def test_ios_retry_backoff_and_verified_https_default(self) -> None:
        attempts = {"n": 0}
        sleeps: list[float] = []
        now = [datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)]

        def opener(req, timeout=20.0):
            if "itunes.apple.com" in req.full_url:
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    raise urllib.error.URLError("_ssl.c:994: The handshake operation timed out")
                return _FakeResponse(_build_ios_payload(version="1.2"), 200)
            return _FakeResponse(_build_play_html(), 200)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener, now_fn=lambda: now[0])
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(
                http_client=client,
                baseline_store=state,
                mobile_timeout=20.0,
                mobile_max_retries=3,
                mobile_backoff_base=0.5,
                sleep_fn=sleeps.append,
                now_fn=lambda: now[0],
            )
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us",))
            self.assertEqual(attempts["n"], 3)
            self.assertEqual(sleeps, [0.5, 1.0])
            h = state["mobile_storefronts_health"]["antigravity_ios:us"]
            self.assertEqual(h["health_status"], "healthy")
            self.assertEqual(h["metadata_status"], "updated")
            self.assertEqual(h["consecutive_failures"], 0)
            self.assertEqual(h["last_successfully_processed_version"], "1.2")
            for f in REQUIRED_HEALTH_FIELDS:
                self.assertIn(f, h)

    def test_unchanged_vs_unavailable_and_state_preserved_on_failure(self) -> None:
        mode = {"ios": "ok_v1", "play": "ok_v1"}
        now = [datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)]

        def opener(req, timeout=20.0):
            if "itunes.apple.com" in req.full_url:
                if mode["ios"] == "ok_v1":
                    return _FakeResponse(_build_ios_payload(version="1.1"), 200)
                if mode["ios"] == "bad_json":
                    return _FakeResponse(b'{"resultCount": 1, "results": [', 200)
                raise TimeoutError("read timed out")
            if req.full_url == ANTIGRAVITY_ANDROID_PLAY_URL:
                if mode["play"] == "ok_v1":
                    return _FakeResponse(_build_play_html(version_hint="1.1.0", updated_on="Dec 21, 2026"), 200)
                if mode["play"] == "truncated":
                    return _FakeResponse(b"<html><head><title id='main-title'>Half", 200)
                raise TimeoutError("play timeout")
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener, now_fn=lambda: now[0])
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(
                http_client=client,
                baseline_store=state,
                mobile_max_retries=2,
                mobile_backoff_base=0.0,
                sleep_fn=lambda _s: None,
                now_fn=lambda: now[0],
            )

            # Cycle 1: seed -> updated & healthy
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us",))
            t1 = now[0].isoformat()
            ios_h1 = state["mobile_storefronts_health"]["antigravity_ios:us"]
            play_h1 = state["mobile_storefronts_health"]["antigravity_android_play"]
            self.assertEqual(ios_h1["metadata_status"], "updated")
            self.assertEqual(play_h1["metadata_status"], "updated")
            self.assertEqual(ios_h1["last_successful_check"], t1)
            self.assertEqual(play_h1["last_successful_check"], t1)

            # Cycle 2: identical payloads -> unchanged & healthy (last_meaningful_change preserved)
            now[0] = now[0] + timedelta(minutes=10)
            t2 = now[0].isoformat()
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us",))
            ios_h2 = state["mobile_storefronts_health"]["antigravity_ios:us"]
            play_h2 = state["mobile_storefronts_health"]["antigravity_android_play"]
            self.assertEqual(ios_h2["metadata_status"], "unchanged")
            self.assertEqual(play_h2["metadata_status"], "unchanged")
            self.assertEqual(ios_h2["last_successful_check"], t2)
            self.assertEqual(ios_h2["last_meaningful_change"], t1)
            self.assertEqual(play_h2["last_meaningful_change"], t1)

            # Cycle 3: malformed iOS JSON + truncated Play HTML -> unavailable, state preserved, failures == 1
            now[0] = now[0] + timedelta(minutes=10)
            t3 = now[0].isoformat()
            mode["ios"] = "bad_json"
            mode["play"] = "truncated"
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us",))
            ios_h3 = state["mobile_storefronts_health"]["antigravity_ios:us"]
            play_h3 = state["mobile_storefronts_health"]["antigravity_android_play"]
            self.assertEqual(ios_h3["metadata_status"], "unavailable")
            self.assertEqual(play_h3["metadata_status"], "unavailable")
            self.assertEqual(ios_h3["error_category"], "parse_error")
            self.assertEqual(play_h3["error_category"], "truncated")
            self.assertIs(ios_h3["metadata_check_ok"], True)
            self.assertIs(ios_h3["deep_inspection_ok"], False)
            self.assertIs(ios_h3["deep_inspection_required"], True)
            self.assertEqual(ios_h3["health_status"], "degraded")
            self.assertLessEqual(ios_h3["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", ios_h3["anomalies"])
            self.assertIs(play_h3["metadata_check_ok"], True)
            self.assertIs(play_h3["deep_inspection_ok"], False)
            self.assertEqual(play_h3["health_status"], "degraded")
            self.assertLessEqual(play_h3["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", play_h3["anomalies"])
            self.assertEqual(ios_h3["last_attempted_check"], t3)
            self.assertEqual(ios_h3["last_successful_check"], t2)  # NOT advanced!
            self.assertEqual(ios_h3["last_successfully_processed_version"], "1.1")
            self.assertEqual(play_h3["last_successful_check"], t2)  # NOT advanced!
            self.assertEqual(state["mobile_storefronts"]["antigravity_ios_regions"]["us"]["version"], "1.1")
            self.assertEqual(state["mobile_storefronts"]["antigravity_android_play"]["title"], "Google Antigravity - Apps on Google Play")
            self.assertEqual(ios_h3["consecutive_failures"], 1)
            self.assertEqual(play_h3["consecutive_failures"], 1)

            # Cycle 4: timeout failure increments logical consecutive_failures by 1 (not 2 per retry)
            now[0] = now[0] + timedelta(hours=1)
            mode["ios"] = "timeout"
            mode["play"] = "timeout"
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us",))
            ios_h4 = state["mobile_storefronts_health"]["antigravity_ios:us"]
            self.assertEqual(ios_h4["metadata_status"], "unavailable")
            self.assertEqual(ios_h4["error_category"], "timeout")
            self.assertEqual(ios_h4["consecutive_failures"], 2)
            self.assertEqual(ios_h4["last_successful_check"], t2)
            self.assertEqual(state["mobile_storefronts_health"]["antigravity_ios"]["coverage_completeness"], 0.0)


class TestAntigravitySdkScanner(unittest.TestCase):
    def _make_pypi_json(self, version: str, wheel_bytes: bytes, *, declared_size: int | None = None, sha_override: str = "") -> bytes:
        wname = f"google_antigravity-{version}-py3-none-manylinux_2_17_x86_64.musllinux_1_1_x86_64.whl"
        wurl = f"https://files.pythonhosted.org/packages/{wname}"
        sha = sha_override or hashlib.sha256(wheel_bytes).hexdigest()
        size = len(wheel_bytes) if declared_size is None else declared_size
        return json.dumps({
            "info": {"name": "google-antigravity", "version": version, "summary": "Antigravity SDK"},
            "urls": [
                {
                    "packagetype": "bdist_wheel",
                    "filename": f"google_antigravity-{version}-py3-none-macosx_11_0_arm64.whl",
                    "url": f"https://files.pythonhosted.org/packages/mac-{version}.whl",
                    "size": 100,
                    "digests": {"sha256": "0" * 64},
                },
                {
                    "packagetype": "bdist_wheel",
                    "filename": wname,
                    "url": wurl,
                    "size": size,
                    "digests": {"sha256": sha},
                    "upload_time_iso_8601": "2026-12-29T00:00:00Z",
                },
                {
                    "packagetype": "sdist",
                    "filename": f"google_antigravity-{version}.tar.gz",
                    "url": f"https://files.pythonhosted.org/packages/sdist-{version}.tar.gz",
                    "size": 50,
                    "digests": {"sha256": "1" * 64},
                },
            ],
        }).encode("utf-8")

    def test_select_manylinux_wheel_and_pb2_py_inspection(self) -> None:
        fd_bytes = _minimal_file_descriptor(
            "google/antigravity/proto/localharness.proto",
            "HarnessConfig",
            "default_model",
            "ModelId",
            "MODEL_GEMINI_4_NEON",
        )
        pb2 = (
            b"# source: google/antigravity/proto/localharness.proto\n"
            b"DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(" + repr(fd_bytes).encode("ascii") + b")\n"
            b"MODEL_GEMINI_4_NEON = 1\n"
        )
        models_py = b'DEFAULT_MODEL = "gemini-4-neon"\nclass ModelSpec:\n    pass\n'
        config_py = b'MAX_RETRIES = 3\n'
        localharness = b"\x7fELF\x02\x01\x00MODEL_HELIUM_ALPHA\x00gemini-4-helium\x00third_party/jetski/config_pb/config.proto\x00"
        whl = _build_wheel(pb2_code=pb2, models_py=models_py, config_py=config_py, localharness=localharness)

        doc = json.loads(self._make_pypi_json("0.1.24", whl))
        picked = select_manylinux_x86_64_wheel(doc, "0.1.24")
        self.assertIsNotNone(picked)
        self.assertIn("manylinux", picked["filename"])
        self.assertIn("x86_64", picked["filename"])

        parsed_pb2 = parse_pb2_source("google/antigravity/proto/localharness_pb2.py", pb2)
        self.assertEqual(parsed_pb2["descriptor_count"], 1)
        self.assertTrue(parsed_pb2["ast_decoded"])
        self.assertEqual(parsed_pb2["source_proto"], "google/antigravity/proto/localharness.proto")
        self.assertIn("HarnessConfig", parsed_pb2["messages"])
        self.assertIn("HarnessConfig.default_model", parsed_pb2["fields"])
        self.assertIn("MODEL_GEMINI_4_NEON", parsed_pb2["model_enums"])

        parsed_py = parse_python_definitions("google/antigravity/models.py", models_py)
        self.assertIn("ModelSpec", parsed_py["classes"])
        self.assertIn("DEFAULT_MODEL", parsed_py["constants"])
        self.assertIn("gemini-4-neon", parsed_py["models"])

        snap = inspect_wheel_bytes(whl, version="0.1.24", filename=picked["filename"])
        self.assertEqual(snap["pb2_count"], 1)
        self.assertIn("google/antigravity/proto/localharness_pb2.py", snap["pb2_files"])
        self.assertIsNotNone(snap["localharness"])
        self.assertIn("MODEL_HELIUM_ALPHA", snap["model_enums"])
        self.assertIn("gemini-4-helium", snap["models"])
        self.assertIn("gemini-4-neon", snap["models"])

    def test_silent_seed_304_skip_cache_hit_and_post_baseline_diff(self) -> None:
        pb2_v1 = (
            b"# source: google/antigravity/proto/localharness.proto\n"
            b"MODEL_GEMINI_4_NEON = 1\n"
        )
        pb2_v2 = (
            b"# source: google/antigravity/proto/localharness.proto\n"
            b"MODEL_GEMINI_4_NEON = 1\nMODEL_GEMINI_5_FLASH = 2\n"
        )
        whl_v1 = _build_wheel(
            pb2_code=pb2_v1,
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"CFG_VER = 1\n",
            localharness=b"\x7fELF\x00MODEL_GEMINI_4_NEON\x00",
        )
        whl_v2 = _build_wheel(
            pb2_code=pb2_v2,
            models_py=b'DEFAULT = "gemini-5-flash"\n',
            config_py=b"CFG_VER = 2\n",
            localharness=b"\x7fELF\x00MODEL_GEMINI_5_FLASH\x00",
        )

        phase = {"ver": "0.1.24", "etag": '"v1"', "not_mod": False, "tags": [{"name": "v0.1.24", "commit": {"sha": "aaa"}}]}
        seen_headers: dict[str, dict] = {}
        wheel_hits = {"n": 0}

        def opener(req, timeout=20.0):
            u = req.full_url
            seen_headers[u] = {k.lower(): v for k, v in req.header_items()}
            if u == PYPI_PACKAGE_URL:
                if phase["not_mod"] and seen_headers[u].get("if-none-match") == '"v1"':
                    raise urllib.error.HTTPError(u, 304, "Not Modified", {}, None)
                body = self._make_pypi_json("0.1.24", whl_v1) if phase["ver"] == "0.1.24" else self._make_pypi_json("0.1.25", whl_v2)
                return _FakeResponse(body, 200, {"ETag": phase["etag"]})
            if u.endswith(".whl"):
                if getattr(req, "method", "GET") != "HEAD":
                    wheel_hits["n"] += 1
                return _FakeResponse(whl_v1 if "0.1.24" in u else whl_v2, 200)
            if u == GITHUB_CHANGELOG_URL:
                return _FakeResponse(b"# Changelog\n## 0.1.24\n" if phase["ver"] == "0.1.24" else b"# Changelog\n## 0.1.25\n", 200, {"ETag": f'"cl-{phase["ver"]}"'})
            if u == GITHUB_TAGS_URL:
                return _FakeResponse(json.dumps(phase["tags"]).encode("utf-8"), 200, {"ETag": f'"tg-{phase["ver"]}"'})
            if u == GITHUB_TREE_URL:
                tree = [{"path": "proto/harness.proto", "sha": "p1", "size": 100}]
                if phase["ver"] == "0.1.25":
                    tree.append({"path": "proto/next.proto", "sha": "p2", "size": 200})
                return _FakeResponse(json.dumps({"tree": tree}).encode("utf-8"), 200, {"ETag": f'"tr-{phase["ver"]}"'})
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=root / "sdk_state.json",
                novelty_db_path=root / "novelty.json",
                skip_discord=True,
                backfill=True,
                sleep_fn=lambda _s: None,
            )

            # Cycle 1: silent historical baseline seed -> 0 alerts
            r1 = scanner.scan()
            self.assertEqual(r1["status"], "healthy")
            self.assertEqual(r1["version"], "0.1.24")
            self.assertEqual(len(r1["alerts"]), 0)
            self.assertEqual(wheel_hits["n"], 1)
            for k in ("pypi:google-antigravity", "github:google-antigravity/antigravity-sdk-python", "antigravity_sdk"):
                for f in REQUIRED_HEALTH_FIELDS:
                    self.assertIn(f, r1["health"][k])

            # Cycle 2: HTTP 304 unchanged -> skips wheel download entirely
            phase["not_mod"] = True
            r2 = scanner.scan(backfill=False)
            self.assertEqual(r2["health"]["pypi:google-antigravity"]["metadata_status"], "unchanged")
            self.assertEqual(wheel_hits["n"], 1)
            self.assertEqual(r2["metrics"]["hits_304"], 1)
            self.assertEqual(len(r2["alerts"]), 0)

            # Cycle 3: genuine 0.1.25 bump -> inspects new wheel, emits diff alerts with skip_discord=True
            phase["not_mod"] = False
            phase["ver"] = "0.1.25"
            phase["etag"] = '"v2"'
            phase["tags"] = [{"name": "v0.1.24", "commit": {"sha": "aaa"}}, {"name": "v0.1.25", "commit": {"sha": "bbb"}}]
            r3 = scanner.scan(backfill=False)
            self.assertEqual(r3["version"], "0.1.25")
            self.assertEqual(wheel_hits["n"], 2)
            self.assertGreaterEqual(len(r3["alerts"]), 1)
            self.assertTrue(all(a["skip_discord"] is True for a in r3["alerts"]))
            pypi_alert = next(a for a in r3["alerts"] if a["category"] == "new_unannounced_model")
            self.assertIn("MODEL_GEMINI_5_FLASH", pypi_alert["diff"]["added_model_enums"])
            self.assertIn("gemini-5-flash", pypi_alert["diff"]["added_models"])

    def test_size_guard_sha_mismatch_and_corrupt_wheel_preserve_baseline(self) -> None:
        whl_ok = _build_wheel(
            pb2_code=b"MODEL_GEMINI_4_NEON = 1\n",
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"X = 1\n",
            localharness=b"\x7fELF\x00",
        )
        mode = {"case": "ok"}

        def opener(req, timeout=20.0):
            u = req.full_url
            if u == PYPI_PACKAGE_URL:
                if mode["case"] == "ok":
                    return _FakeResponse(self._make_pypi_json("0.1.24", whl_ok), 200)
                if mode["case"] == "declared_big":
                    return _FakeResponse(self._make_pypi_json("0.1.25", whl_ok, declared_size=200_000_000), 200)
                if mode["case"] == "stream_big":
                    return _FakeResponse(self._make_pypi_json("0.1.25", b"Z" * 4096, declared_size=100), 200)
                if mode["case"] == "bad_sha":
                    return _FakeResponse(self._make_pypi_json("0.1.25", whl_ok, sha_override="f" * 64), 200)
                if mode["case"] == "corrupt_zip":
                    bad = b"not a zip archive"
                    return _FakeResponse(self._make_pypi_json("0.1.25", bad), 200)
            if u.endswith(".whl"):
                if mode["case"] == "stream_big":
                    return _FakeResponse(b"Z" * 4096, 200)
                if mode["case"] == "corrupt_zip":
                    return _FakeResponse(b"not a zip archive", 200)
                return _FakeResponse(whl_ok, 200)
            if u == GITHUB_CHANGELOG_URL:
                return _FakeResponse(b"# CL\n", 200)
            if u == GITHUB_TAGS_URL:
                return _FakeResponse(b'[{"name":"v0.1.24","commit":{"sha":"1"}}]', 200)
            if u == GITHUB_TREE_URL:
                return _FakeResponse(b'{"tree":[]}', 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=root / "sdk_state.json",
                novelty_db_path=root / "novelty.json",
                max_wheel_bytes=2048,
                sleep_fn=lambda _s: None,
            )
            r0 = scanner.scan()
            self.assertEqual(r0["version"], "0.1.24")
            t0 = r0["health"]["pypi:google-antigravity"]["last_successful_check"]

            for idx, (case, expected_cat) in enumerate((
                ("declared_big", "size_limit"),
                ("stream_big", "size_limit"),
                ("bad_sha", "checksum_mismatch"),
                ("corrupt_zip", "parse_error"),
            ), start=1):
                mode["case"] = case
                rc = scanner.scan()
                hp = rc["health"]["pypi:google-antigravity"]
                self.assertEqual(hp["metadata_status"], "unavailable", msg=case)
                self.assertEqual(hp["error_category"], expected_cat, msg=case)
                self.assertIs(hp["metadata_check_ok"], True, msg=case)
                self.assertIs(hp["deep_inspection_ok"], False, msg=case)
                self.assertIs(hp["deep_inspection_required"], True, msg=case)
                self.assertEqual(hp["health_status"], "degraded" if idx < 3 else "unavailable", msg=case)
                self.assertLessEqual(hp["coverage_completeness"], 0.5, msg=case)
                self.assertIn("deep_inspection_failed", hp["anomalies"], msg=case)
                self.assertEqual(hp["last_successfully_processed_version"], "0.1.24", msg=case)
                self.assertEqual(hp["last_successful_check"], t0, msg=case)
                self.assertEqual(rc["version"], "0.1.24", msg=case)
            # No leaked .part files left in cache dir
            self.assertEqual(list((root / "cache").rglob("*.part")), [])

    def test_resumable_chunked_download_retry_and_cache_size_and_corruption(self) -> None:
        whl = _build_wheel(
            pb2_code=b"MODEL_GEMINI_4_NEON = 1\n",
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"CFG = 1\n",
            localharness=b"\x7fELF\x00" + (b"MODEL_GEMINI_4_NEON\x00" * 400),
        )
        ranges_seen: list[str] = []
        fail_once = {"done": False}
        pypi_mode = {"not_mod": False}
        now = [datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)]

        def opener(req, timeout=20.0):
            u = req.full_url
            if u == PYPI_PACKAGE_URL:
                if pypi_mode["not_mod"]:
                    raise urllib.error.HTTPError(u, 304, "Not Modified", {}, None)
                return _FakeResponse(self._make_pypi_json("0.1.24", whl), 200, {"ETag": '"etag-1"'})
            if u.endswith(".whl"):
                if getattr(req, "method", "GET") == "HEAD":
                    return _FakeResponse(b"", 200, {"Content-Length": str(len(whl)), "Accept-Ranges": "bytes"})
                rng = req.get_header("Range")
                ranges_seen.append(str(rng))
                start_s, end_s = str(rng).replace("bytes=", "").split("-")
                s, e = int(start_s), int(end_s)
                if s > 0 and not fail_once["done"]:
                    fail_once["done"] = True
                    raise TimeoutError("transient chunk drop")
                chunk = whl[s:e + 1]
                return _FakeResponse(
                    chunk,
                    206,
                    {"Content-Range": f"bytes {s}-{e}/{len(whl)}", "Content-Length": str(len(chunk))},
                )
            if u == GITHUB_CHANGELOG_URL:
                return _FakeResponse(b"# CL\n", 200)
            if u == GITHUB_TAGS_URL:
                return _FakeResponse(b'[{"name":"v0.1.24","commit":{"sha":"1"}}]', 200)
            if u == GITHUB_TREE_URL:
                return _FakeResponse(b'{"tree":[]}', 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            state_path = root / "sdk_state.json"
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=state_path,
                novelty_db_path=root / "novelty.json",
                wheel_chunk_bytes=max(256, len(whl) // 3),
                max_retries=3,
                backoff_base=0.0,
                now_fn=lambda: now[0],
                sleep_fn=lambda _s: None,
            )
            r1 = scanner.scan()
            self.assertEqual(r1["status"], "healthy")
            self.assertTrue(fail_once["done"])
            self.assertGreaterEqual(len(ranges_seen), 3)
            # Compact state JSON (< 250 KB) with compressed .cache/ pointer (no inline AST)
            self.assertLess(state_path.stat().st_size, 250_000)
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("latest_snapshot", saved["pypi"])
            ast_sha = saved["pypi"]["ast_cache_sha256"]
            gz_path = root / "cache" / ast_sha[:2] / f"{ast_sha}.json.gz"
            self.assertTrue(gz_path.is_file())

            # Corrupt the cached .json.gz and verify 304 pass degrades safely without crashing
            gz_path.write_bytes(b"corrupted gzip bytes")
            pypi_mode["not_mod"] = True
            now[0] = now[0] + timedelta(minutes=10)
            r2 = scanner.scan()
            hp2 = r2["health"]["pypi:google-antigravity"]
            self.assertEqual(hp2["health_status"], "degraded")
            self.assertIs(hp2["metadata_check_ok"], True)
            self.assertIs(hp2["deep_inspection_ok"], False)
            self.assertIs(hp2["deep_inspection_required"], True)
            self.assertLessEqual(hp2["coverage_completeness"], 0.5)
            self.assertGreaterEqual(hp2["fallback_events"], 1)
            self.assertIn("deep_inspection_failed", hp2["anomalies"])
            self.assertIn("snapshot_cache_corrupt", hp2["anomalies"])

            # Evict the corrupt cache file and verify 200 pass heals cleanly (0 alerts)
            gz_path.unlink()
            pypi_mode["not_mod"] = False
            now[0] = now[0] + timedelta(minutes=10)
            r3 = scanner.scan()
            hp3 = r3["health"]["pypi:google-antigravity"]
            self.assertEqual(hp3["health_status"], "healthy")
            self.assertIn("snapshot_cache_recovered", hp3["anomalies"])
            self.assertEqual(len(r3["alerts"]), 0)

    def test_legacy_inline_snapshot_auto_migrates_to_compressed_cache(self) -> None:
        whl = _build_wheel(
            pb2_code=b"MODEL_GEMINI_4_NEON = 1\n",
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"CFG = 1\n",
            localharness=b"\x7fELF\x00",
        )
        legacy_snap = inspect_wheel_bytes(whl, version="0.1.24", filename="legacy.whl")
        legacy_snap["localharness"]["structured_snapshot"] = {"padding": "x" * 20_000}

        def opener(req, timeout=20.0):
            u = req.full_url
            if u == PYPI_PACKAGE_URL:
                raise urllib.error.HTTPError(u, 304, "Not Modified", {}, None)
            if u == GITHUB_CHANGELOG_URL:
                return _FakeResponse(b"# CL\n", 200)
            if u == GITHUB_TAGS_URL:
                return _FakeResponse(b'[{"name":"v0.1.24","commit":{"sha":"1"}}]', 200)
            if u == GITHUB_TREE_URL:
                return _FakeResponse(b'{"tree":[]}', 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            state_path = root / "sdk_state.json"
            state_path.write_text(json.dumps({
                "pypi": {
                    "etag": '"old"',
                    "observed_version": "0.1.24",
                    "processed_version": "0.1.24",
                    "baseline_seeded": True,
                    "latest_snapshot": legacy_snap,
                },
                "health": {},
            }), encoding="utf-8")
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=state_path,
                novelty_db_path=root / "novelty.json",
                sleep_fn=lambda _s: None,
            )
            r = scanner.scan()
            self.assertEqual(r["health"]["pypi:google-antigravity"]["health_status"], "healthy")
            migrated = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("latest_snapshot", migrated["pypi"])
            self.assertIn("ast_cache_sha256", migrated["pypi"])
            self.assertLess(state_path.stat().st_size, 250_000)

    def test_wheel_cache_hit_and_malformed_github_preserves_baseline(self) -> None:
        whl = _build_wheel(
            pb2_code=b"MODEL_GEMINI_4_NEON = 1\n",
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"CFG = 1\n",
            localharness=b"\x7fELF\x00",
        )
        wheel_hits = {"n": 0}
        gh_mode = {"bad": False}
        ver_state = {"ver": "0.1.24"}
        now = [datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)]

        def opener(req, timeout=20.0):
            u = req.full_url
            if u == PYPI_PACKAGE_URL:
                # Both 0.1.24 and 0.1.25 reference the exact same wheel SHA-256 -> cache hit!
                return _FakeResponse(self._make_pypi_json(ver_state["ver"], whl), 200)
            if u.endswith(".whl"):
                if getattr(req, "method", "GET") != "HEAD":
                    wheel_hits["n"] += 1
                return _FakeResponse(whl, 200)
            if u == GITHUB_CHANGELOG_URL:
                return _FakeResponse(b"# CL\n", 200)
            if u == GITHUB_TAGS_URL:
                return _FakeResponse(b"{bad" if gh_mode["bad"] else b'[{"name":"v0.1.24","commit":{"sha":"1"}}]', 200)
            if u == GITHUB_TREE_URL:
                return _FakeResponse(b'{"tree":[{"path":"a.proto","sha":"s1","size":10}]}', 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=root / "sdk_state.json",
                novelty_db_path=root / "novelty.json",
                now_fn=lambda: now[0],
                sleep_fn=lambda _s: None,
            )
            r1 = scanner.scan()
            t1 = r1["health"]["github:google-antigravity/antigravity-sdk-python"]["last_successful_check"]
            self.assertEqual(wheel_hits["n"], 1)
            self.assertEqual(r1["health"]["github:google-antigravity/antigravity-sdk-python"]["health_status"], "healthy")

            # Cycle 2: version bumps to 0.1.25 with identical SHA-256 wheel + malformed GitHub tags JSON
            now[0] = now[0] + timedelta(minutes=15)
            ver_state["ver"] = "0.1.25"
            gh_mode["bad"] = True
            r2 = scanner.scan()
            self.assertEqual(wheel_hits["n"], 1)  # served from SHA-256 cache!
            self.assertGreaterEqual(r2["metrics"]["cache_hits"], 1)
            gh = r2["health"]["github:google-antigravity/antigravity-sdk-python"]
            self.assertEqual(gh["health_status"], "degraded")
            self.assertEqual(gh["error_category"], "parse_error")
            self.assertLess(gh["coverage_completeness"], 1.0)
            self.assertEqual(gh["last_successful_check"], t1)
            self.assertEqual(gh["last_successfully_processed_version"], "v0.1.24")

    def test_optional_changelog_404_500_transition_and_pypi_independence(self) -> None:
        whl = _build_wheel(
            pb2_code=b"MODEL_GEMINI_4_NEON = 1\n",
            models_py=b'DEFAULT = "gemini-4-neon"\n',
            config_py=b"CFG = 1\n",
            localharness=b"\x7fELF\x00",
        )
        mode = {"cl": "404", "tags": "ok"}
        now = [datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)]

        def opener(req, timeout=20.0):
            u = req.full_url
            if u == PYPI_PACKAGE_URL:
                return _FakeResponse(self._make_pypi_json("0.1.24", whl), 200, {"ETag": '"p1"'})
            if u.endswith(".whl"):
                if getattr(req, "method", "GET") == "HEAD":
                    return _FakeResponse(b"", 200, {"Content-Length": str(len(whl)), "Accept-Ranges": "bytes"})
                return _FakeResponse(whl, 200)
            if u == GITHUB_CHANGELOG_URL:
                if mode["cl"] == "404":
                    raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)
                if mode["cl"] == "500":
                    raise urllib.error.HTTPError(u, 500, "Server Error", {}, None)
                if mode["cl"] == "timeout":
                    raise TimeoutError("changelog timeout")
                return _FakeResponse(b"# Changelog\n## 0.1.24\n", 200, {"ETag": '"cl-1"'})
            if u == GITHUB_TAGS_URL:
                if mode["tags"] == "503":
                    raise urllib.error.HTTPError(u, 503, "Service Unavailable", {}, None)
                return _FakeResponse(b'[{"name":"v0.1.24","commit":{"sha":"1"}}]', 200, {"ETag": '"t1"'})
            if u == GITHUB_TREE_URL:
                return _FakeResponse(b'{"tree":[{"path":"a.proto","sha":"s1","size":10}]}', 200, {"ETag": '"tr1"'})
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            scanner = AntigravitySdkScanner(
                opener=opener,
                cache_dir=root / "cache",
                state_path=root / "sdk_state.json",
                novelty_db_path=root / "novelty.json",
                backoff_base=0.0,
                sleep_fn=lambda _s: None,
                now_fn=lambda: now[0],
                backfill=True,
                skip_discord=True,
            )

            # 1. CHANGELOG.md 404 + healthy PyPI/tags/proto_tree -> all 3 healthy/1.0/changelog_present=False
            r1 = scanner.scan()
            t1 = now[0].isoformat()
            gh1 = r1["health"]["github:google-antigravity/antigravity-sdk-python"]
            pp1 = r1["health"]["pypi:google-antigravity"]
            ag1 = r1["health"]["antigravity_sdk"]
            self.assertEqual(pp1["health_status"], "healthy")
            self.assertEqual(pp1["coverage_completeness"], 1.0)
            self.assertEqual(gh1["health_status"], "healthy")
            self.assertEqual(gh1["coverage_completeness"], 1.0)
            self.assertEqual(gh1["consecutive_failures"], 0)
            self.assertEqual(gh1["error_category"], "")
            self.assertIs(gh1["changelog_present"], False)
            self.assertEqual(gh1["optional_endpoints"], {"changelog": "absent_404"})
            self.assertNotIn("changelog:http_404", gh1["anomalies"])
            self.assertEqual(ag1["health_status"], "healthy")
            self.assertEqual(ag1["coverage_completeness"], 1.0)
            self.assertEqual(ag1["consecutive_failures"], 0)
            self.assertEqual(ag1["error_category"], "")
            self.assertIs(ag1["changelog_present"], False)
            self.assertEqual(r1["metrics"]["errors"], 0)
            self.assertEqual(len(r1["alerts"]), 0)

            # 2. Direct 404 -> 200 CHANGELOG.md transition tracked + alert emitted (skip_discord=True)
            mode["cl"] = "200"
            now[0] = now[0] + timedelta(minutes=5)
            r2_tr = scanner.scan(backfill=False)
            gh2_tr = r2_tr["health"]["github:google-antigravity/antigravity-sdk-python"]
            self.assertEqual(gh2_tr["health_status"], "healthy")
            self.assertEqual(gh2_tr["coverage_completeness"], 1.0)
            self.assertIs(gh2_tr["changelog_present"], True)
            self.assertEqual(gh2_tr["optional_endpoints"], {"changelog": "present"})
            self.assertEqual(len(r2_tr["alerts"]), 1)
            self.assertIn("changelog_sha256", r2_tr["alerts"][0]["changes"])
            self.assertIs(r2_tr["alerts"][0]["skip_discord"], True)

            # 3a. CHANGELOG.md HTTP 500 -> degraded (NOT masked)
            mode["cl"] = "500"
            now[0] = now[0] + timedelta(minutes=5)
            r3 = scanner.scan(backfill=False)
            gh3 = r3["health"]["github:google-antigravity/antigravity-sdk-python"]
            self.assertEqual(gh3["health_status"], "degraded")
            self.assertLess(gh3["coverage_completeness"], 1.0)
            self.assertEqual(gh3["optional_endpoints"], {"changelog": "error"})
            self.assertEqual(gh3["error_category"], "http_500")
            self.assertTrue(any(a.startswith("changelog:") for a in gh3["anomalies"]))
            self.assertEqual(gh3["last_successful_check"], r2_tr["health"]["github:google-antigravity/antigravity-sdk-python"]["last_successful_check"])
            self.assertEqual(r3["health"]["pypi:google-antigravity"]["health_status"], "healthy")
            self.assertEqual(r3["health"]["antigravity_sdk"]["health_status"], "degraded")

            # 3b. CHANGELOG.md timeout -> degraded (NOT masked)
            mode["cl"] = "timeout"
            now[0] = now[0] + timedelta(minutes=5)
            r3b = scanner.scan(backfill=False)
            gh3b = r3b["health"]["github:google-antigravity/antigravity-sdk-python"]
            self.assertEqual(gh3b["health_status"], "degraded")
            self.assertEqual(gh3b["error_category"], "timeout")
            self.assertEqual(gh3b["optional_endpoints"], {"changelog": "error"})

            # 4. PyPI healthy + GitHub tags 503 -> PyPI stays healthy/1.0, aggregate degraded w/ http_503 visible
            mode["cl"] = "404"
            mode["tags"] = "503"
            now[0] = now[0] + timedelta(minutes=5)
            t_prev_agg = r2_tr["health"]["antigravity_sdk"]["last_successful_check"]
            r4 = scanner.scan(backfill=False)
            pp4 = r4["health"]["pypi:google-antigravity"]
            gh4 = r4["health"]["github:google-antigravity/antigravity-sdk-python"]
            ag4 = r4["health"]["antigravity_sdk"]
            self.assertEqual(pp4["health_status"], "healthy")
            self.assertEqual(pp4["coverage_completeness"], 1.0)
            self.assertEqual(gh4["consecutive_failures"], 3)
            self.assertEqual(gh4["health_status"], "unavailable")
            self.assertEqual(gh4["error_category"], "http_503")
            self.assertEqual(ag4["health_status"], "degraded")
            self.assertEqual(ag4["error_category"], "http_503")
            self.assertLess(ag4["coverage_completeness"], 1.0)
            self.assertEqual(ag4["last_successful_check"], t_prev_agg)

    def test_default_sdk_opener_uses_verified_ssl_context(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            scanner = AntigravitySdkScanner(cache_dir=pathlib.Path(td), state_path=None)
            self.assertIsNotNone(scanner._ssl_ctx)
            self.assertTrue(scanner._ssl_ctx.check_hostname)
            self.assertEqual(scanner._ssl_ctx.verify_mode, ssl.CERT_REQUIRED)
            with patch("tracker.antigravity_sdk.urllib.request.urlopen", return_value=_FakeResponse(b"{}", 200)) as mock_open:
                resp = scanner._fetch_conditional("https://pypi.org/pypi/google-antigravity/json")
                self.assertTrue(resp.ok)
                self.assertIs(mock_open.call_args.kwargs.get("context"), scanner._ssl_ctx)


if __name__ == "__main__":
    unittest.main()
