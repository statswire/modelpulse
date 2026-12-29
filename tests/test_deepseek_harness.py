"""Offline unit tests for DeepSeekHarnessScanner."""

from __future__ import annotations

from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import pathlib
import tarfile
import tempfile
import unittest
import urllib.error

from tracker.deepseek_harness import (
    AGGREGATE_HEALTH_KEY,
    GITHUB_HEALTH_KEY,
    GITHUB_RELEASES_URL,
    NPM_HEALTH_KEY,
    NPM_REGISTRY_URL,
    DeepSeekHarnessScanner,
    inspect_dsh_tarball,
    parse_dsh_version,
)
from tracker.novelty_db import load_novelty_db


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
)


class _FakeHttpResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def getcode(self) -> int:
        return self.status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *args) -> None:
        return None


def _build_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _make_gh_releases(*items: tuple[str, str, str]) -> bytes:
    rels = []
    for tag, pub_at, body in items:
        rels.append({
            "tag_name": tag,
            "name": tag,
            "published_at": pub_at,
            "prerelease": ("-" in tag),
            "draft": False,
            "html_url": f"https://github.com/deepseek-ai/deepseek-harness/releases/tag/{tag}",
            "body": body,
        })
    return json.dumps(rels).encode("utf-8")


def _make_npm_doc(dist_tags: dict, versions: list[str], tar_map: dict[str, tuple[str, str]] | None = None) -> bytes:
    tar_map = tar_map or {}
    ver_obj = {}
    time_obj = {"created": "2026-08-17T12:00:00Z", "modified": "2026-12-29T12:00:00Z"}
    for idx, v in enumerate(versions):
        turl, integ = tar_map.get(v, (f"https://registry.npmjs.org/@deepseek-ai/dsh/-/dsh-{v}.tgz", ""))
        ver_obj[v] = {
            "name": "@deepseek-ai/dsh",
            "version": v,
            "dist": {
                "tarball": turl,
                "integrity": integ,
                "unpackedSize": 1000 + idx,
                "fileCount": 5,
            },
        }
        time_obj[v] = f"2026-12-{10 + min(idx, 19):02d}T12:00:00Z"
    return json.dumps({
        "name": "@deepseek-ai/dsh",
        "dist-tags": dist_tags,
        "versions": ver_obj,
        "time": time_obj,
    }).encode("utf-8")


class TestDeepSeekHarnessScanner(unittest.TestCase):
    def _make_scanner(self, tmp: pathlib.Path, transport, **kwargs) -> DeepSeekHarnessScanner:
        return DeepSeekHarnessScanner(
            state_path=tmp / "data" / "deepseek_harness_state.json",
            cache_dir=tmp / "cache" / "deepseek_harness",
            novelty_db_path=tmp / "data" / "novelty_db.json",
            transport=transport,
            now_fn=lambda: datetime(2026, 12, 29, 17, 0, 0, tzinfo=timezone.utc),
            **kwargs,
        )

    def test_version_parser(self) -> None:
        p1 = parse_dsh_version("dsh-v0.4.0-rc.2")
        self.assertTrue(p1["valid"])
        self.assertEqual(p1["channel"], "rc")
        self.assertEqual(p1["base_version"], "0.4.0")
        self.assertEqual(p1["prerelease_num"], 2)

        p2 = parse_dsh_version("0.0.0-stage.1")
        self.assertEqual(p2["channel"], "stage")
        self.assertEqual(p2["prerelease_num"], 1)

        p3 = parse_dsh_version("dsh-v0.4.1-alpha.1")
        self.assertEqual(p3["channel"], "alpha")
        self.assertEqual(p3["prerelease_num"], 1)

        p4 = parse_dsh_version("0.4.0")
        self.assertEqual(p4["channel"], "stable")
        self.assertIsNone(p4["prerelease_num"])
        self.assertLess(p1["sort_key"], p4["sort_key"])
        self.assertLess(p1["sort_key"], p3["sort_key"])

    def test_silent_initial_backfill_emits_zero_alerts(self) -> None:
        gh_body = _make_gh_releases(
            ("dsh-v0.3.0-rc.1", "2026-12-12T12:06:13Z", "Initial rc.1 note #1001"),
            ("dsh-v0.4.0-rc.1", "2026-12-26T16:14:27Z", "Supports deepseek-v4.1-flash provider config #11100"),
            ("dsh-v0.4.1-alpha.1", "2026-12-29T13:06:03Z", "Alpha updates #11355"),
        )
        npm_body = _make_npm_doc(
            {"latest": "0.4.0-rc.1", "next": "0.4.0-rc.1", "alpha": "0.4.1-alpha.1", "stage": "0.0.0-stage.1"},
            ["0.0.0-stage.1", "0.3.0-rc.1", "0.4.0-rc.1", "0.4.1-alpha.1"],
        )

        def transport(req, timeout, ctx):
            if req.full_url == GITHUB_RELEASES_URL:
                return _FakeHttpResponse(gh_body, 200, {"ETag": '"gh-1"'})
            if req.full_url == NPM_REGISTRY_URL:
                return _FakeHttpResponse(npm_body, 200, {"ETag": '"npm-1"'})
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner = self._make_scanner(tmp, transport)
            res = scanner.scan(skip_discord=True, backfill=True)

            self.assertEqual(res["alerts"], [])
            self.assertEqual(res["status"], "healthy")
            self.assertEqual(res["latest_rc"]["tag"], "dsh-v0.4.0-rc.1")
            self.assertEqual(res["latest_release"]["tag"], "dsh-v0.4.1-alpha.1")
            self.assertEqual(len(res["rc_releases"]), 2)
            self.assertLess(res["metrics"]["state_bytes"], 250_000)

            for key in (GITHUB_HEALTH_KEY, NPM_HEALTH_KEY, AGGREGATE_HEALTH_KEY):
                h = res["health"][key]
                for f in REQUIRED_HEALTH_FIELDS:
                    self.assertIn(f, h)
                self.assertEqual(h["health_status"], "healthy")
                self.assertEqual(h["coverage_completeness"], 1.0)

            db = load_novelty_db(tmp / "data" / "novelty_db.json")
            self.assertIn("deepseek-harness:release:dsh-v0.4.0-rc.1", db["findings"])
            self.assertEqual(
                db["findings"]["deepseek-harness:release:dsh-v0.4.0-rc.1"]["classification"],
                "NEWLY_DISCOVERED_HISTORICAL",
            )
            self.assertEqual(
                db["findings"]["deepseek-harness:npm-dist-tag:latest"]["classification"],
                "NEWLY_DISCOVERED_HISTORICAL",
            )

    def test_new_rc_detection_and_dist_tag_promotion(self) -> None:
        gh_v1 = _make_gh_releases(
            ("dsh-v0.4.0-rc.1", "2026-12-26T16:14:27Z", "Baseline notes with deepseek-v4.1-flash #11100"),
        )
        npm_v1 = _make_npm_doc(
            {"latest": "0.4.0-rc.1", "next": "0.4.0-rc.1"},
            ["0.4.0-rc.1"],
        )

        gh_v2 = _make_gh_releases(
            ("dsh-v0.4.0-rc.1", "2026-12-26T16:14:27Z", "Baseline notes with deepseek-v4.1-flash #11100"),
            (
                "dsh-v0.4.0-rc.2",
                "2026-12-29T11:27:05Z",
                "Added deepseek-v4.2-flash reasoning_effort controls and pi-ai provider plugin #11439",
            ),
        )
        npm_v2 = _make_npm_doc(
            {"latest": "0.4.0-rc.2", "next": "0.4.0-rc.2"},
            ["0.4.0-rc.1", "0.4.0-rc.2"],
        )

        gh_v3 = _make_gh_releases(
            ("dsh-v0.4.0-rc.1", "2026-12-26T16:14:27Z", "Baseline notes with deepseek-v4.1-flash #11100"),
            (
                "dsh-v0.4.0-rc.2",
                "2026-12-29T11:27:05Z",
                "Added deepseek-v4.2-flash reasoning_effort controls and pi-ai provider plugin #11439",
            ),
            ("dsh-v0.4.0-rc.3", "2026-12-29T15:00:00Z", "Fix file permissions 0644 and fork button UI #11500"),
        )
        npm_v3 = _make_npm_doc(
            {"latest": "0.4.0-rc.3", "next": "0.4.0-rc.3"},
            ["0.4.0-rc.1", "0.4.0-rc.2", "0.4.0-rc.3"],
        )

        phase = {"n": 1}

        def transport(req, timeout, ctx):
            if req.full_url == GITHUB_RELEASES_URL:
                body = gh_v1 if phase["n"] == 1 else (gh_v2 if phase["n"] == 2 else gh_v3)
                return _FakeHttpResponse(body, 200, {"ETag": f'"gh-{phase["n"]}"'})
            if req.full_url == NPM_REGISTRY_URL:
                body = npm_v1 if phase["n"] == 1 else (npm_v2 if phase["n"] == 2 else npm_v3)
                return _FakeHttpResponse(body, 200, {"ETag": f'"npm-{phase["n"]}"'})
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner = self._make_scanner(tmp, transport)
            seed = scanner.scan(skip_discord=True, backfill=False)
            self.assertEqual(seed["alerts"], [])

            phase["n"] = 2
            res = scanner.scan(skip_discord=True, backfill=False)
            self.assertTrue(res["changed"])
            self.assertEqual(res["latest_rc"]["tag"], "dsh-v0.4.0-rc.2")

            rc_alerts = [a for a in res["alerts"] if a["category"] == "deepseek_harness_rc"]
            self.assertEqual(len(rc_alerts), 1)
            rc_a = rc_alerts[0]
            self.assertTrue(rc_a["skip_discord"])
            self.assertTrue(rc_a["model_leak_eligible"])
            self.assertEqual(rc_a["previous_tag"], "dsh-v0.4.0-rc.1")
            self.assertEqual(rc_a["tag"], "dsh-v0.4.0-rc.2")
            self.assertIn("deepseek-v4.2-flash", [m["id"] for m in rc_a["models"]])
            self.assertIn("reasoning_effort", rc_a["signal_diff"]["reasoning_controls"]["added"])
            self.assertIn("#11439", rc_a["signal_diff"]["pr_refs"]["added"])
            self.assertIn("pi-ai", rc_a["signal_diff"]["provider_config_keywords"]["added"])

            tag_alerts = [a for a in res["alerts"] if a["category"] == "deepseek_harness_dist_tag"]
            self.assertEqual({a["dist_tag"] for a in tag_alerts}, {"latest", "next"})
            self.assertTrue(all(a["version"] == "0.4.0-rc.2" and a["previous_version"] == "0.4.0-rc.1" for a in tag_alerts))

            # Phase 3: Bare RC bump with zero new models must NEVER be eligible for model-leak Discord alerts
            phase["n"] = 3
            res3 = scanner.scan(skip_discord=False, backfill=False)
            rc3_alerts = [a for a in res3["alerts"] if a["category"] == "deepseek_harness_rc"]
            self.assertEqual(len(rc3_alerts), 1)
            self.assertEqual(rc3_alerts[0]["tag"], "dsh-v0.4.0-rc.3")
            self.assertEqual(rc3_alerts[0]["models"], [])
            self.assertFalse(rc3_alerts[0]["model_leak_eligible"])
            self.assertTrue(rc3_alerts[0]["skip_discord"])

    def test_warm_304_downloads_zero_bytes(self) -> None:
        gh_body = _make_gh_releases(("dsh-v0.4.0-rc.2", "2026-12-29T11:27:05Z", "Fix 0644 perms #11265"))
        npm_body = _make_npm_doc({"latest": "0.4.0-rc.2"}, ["0.4.0-rc.2"])
        phase = {"n": 1}
        seen_headers: dict[str, dict[str, str]] = {}

        def transport(req, timeout, ctx):
            hdrs = {k.lower(): v for k, v in req.header_items()}
            seen_headers[req.full_url] = hdrs
            if phase["n"] == 1:
                if req.full_url == GITHUB_RELEASES_URL:
                    return _FakeHttpResponse(gh_body, 200, {"ETag": '"gh-etag-1"', "Last-Modified": "Tue, 29 Dec 2026 11:27:05 GMT"})
                return _FakeHttpResponse(npm_body, 200, {"ETag": '"npm-etag-1"'})
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner = self._make_scanner(tmp, transport)
            seed = scanner.scan(skip_discord=True)
            self.assertGreater(seed["metrics"]["bytes_downloaded"], 0)

            phase["n"] = 2
            warm = scanner.scan(skip_discord=True)
            self.assertEqual(warm["alerts"], [])
            self.assertFalse(warm["changed"])
            self.assertEqual(warm["metrics"]["bytes_downloaded"], 0)
            self.assertEqual(warm["metrics"]["hits_304"], 2)
            self.assertTrue(warm["metrics"]["github_not_modified"])
            self.assertTrue(warm["metrics"]["npm_not_modified"])
            self.assertEqual(warm["status"], "healthy")
            self.assertEqual(seen_headers[GITHUB_RELEASES_URL].get("if-none-match"), '"gh-etag-1"')
            self.assertEqual(seen_headers[NPM_REGISTRY_URL].get("if-none-match"), '"npm-etag-1"')

    def test_failures_do_not_advance_baseline(self) -> None:
        gh_body = _make_gh_releases(("dsh-v0.4.0-rc.1", "2026-12-26T16:14:27Z", "rc1"))
        npm_body = _make_npm_doc({"latest": "0.4.0-rc.1"}, ["0.4.0-rc.1"])
        mode = {"kind": "ok"}

        def transport(req, timeout, ctx):
            k = mode["kind"]
            if k == "ok":
                if req.full_url == GITHUB_RELEASES_URL:
                    return _FakeHttpResponse(gh_body, 200, {"ETag": '"gh-1"'})
                return _FakeHttpResponse(npm_body, 200, {"ETag": '"npm-1"'})
            if k == "malformed":
                return _FakeHttpResponse(b"{not-json", 200, {})
            if k == "http500":
                raise urllib.error.HTTPError(req.full_url, 500, "Server Error", {}, None)
            if k == "http429":
                raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, None)
            if k == "timeout":
                raise TimeoutError("timed out")
            raise AssertionError(k)

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner = self._make_scanner(tmp, transport, max_retries=1)
            ok_res = scanner.scan(skip_discord=True)
            self.assertEqual(ok_res["health"][GITHUB_HEALTH_KEY]["last_successfully_processed_version"], "dsh-v0.4.0-rc.1")
            self.assertEqual(ok_res["health"][NPM_HEALTH_KEY]["last_successfully_processed_version"], "0.4.0-rc.1")

            for fail_kind, exp_cat in [
                ("malformed", "parse_error"),
                ("http500", "http_5xx"),
                ("http429", "rate_limited"),
                ("timeout", "timeout"),
            ]:
                mode["kind"] = fail_kind
                fail_res = scanner.scan(skip_discord=True)
                self.assertEqual(fail_res["alerts"], [])
                self.assertNotEqual(fail_res["status"], "healthy")
                gh_h = fail_res["health"][GITHUB_HEALTH_KEY]
                npm_h = fail_res["health"][NPM_HEALTH_KEY]
                self.assertEqual(gh_h["last_successfully_processed_version"], "dsh-v0.4.0-rc.1")
                self.assertEqual(npm_h["last_successfully_processed_version"], "0.4.0-rc.1")
                self.assertEqual(gh_h["error_category"], exp_cat)
                self.assertEqual(npm_h["error_category"], exp_cat)
                self.assertGreaterEqual(gh_h["consecutive_failures"], 1)

    def test_tarball_inspection_extracts_signals_and_enforces_bounds(self) -> None:
        pkg_json = json.dumps({
            "name": "@deepseek-ai/dsh",
            "version": "0.4.0-rc.2",
            "bin": {"dsh": "dist/cli.js"},
            "dependencies": {"@deepseek-ai/cordis": "1.0.0"},
        }).encode("utf-8")
        cli_js = (
            b'export const URL="https://api.deepseek.com/v1";'
            b'export const MODEL="deepseek-v4.1-flash";'
            b'export const CFG={reasoningEffort:"high",provider:"deepseek"};'
        )
        tgz = _build_tar_gz({
            "package/package.json": pkg_json,
            "package/dist/cli.js": cli_js,
            "package/node_modules/ignored/index.js": b'const x="gpt-9-fake";',
        })
        parsed = inspect_dsh_tarball(tgz)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["package"]["name"], "@deepseek-ai/dsh")
        self.assertEqual(parsed["package"]["version"], "0.4.0-rc.2")
        self.assertIn("deepseek-v4.1-flash", parsed["models"])
        self.assertNotIn("gpt-9-fake", parsed["models"])
        self.assertIn("https://api.deepseek.com/v1", parsed["endpoints"])
        self.assertIn("reasoningeffort", parsed["reasoning_controls"])

        # Bounds check: uncompressed size ceiling triggers truncated/not ok
        bounded = inspect_dsh_tarball(tgz, max_uncompressed_bytes=50)
        self.assertFalse(bounded["ok"])
        self.assertTrue(bounded["truncated"])

        # Scanner integration with tarball integrity + max_tarball_bytes check
        gh_body = _make_gh_releases(("dsh-v0.4.0-rc.2", "2026-12-29T11:27:05Z", "rc2"))
        import base64
        integ = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode("ascii")
        tar_url = "https://registry.npmjs.org/@deepseek-ai/dsh/-/dsh-0.4.0-rc.2.tgz"
        npm_body = _make_npm_doc({"latest": "0.4.0-rc.2"}, ["0.4.0-rc.2"], {
            "0.4.0-rc.2": (tar_url, integ),
        })

        def transport(req, timeout, ctx):
            if req.full_url == GITHUB_RELEASES_URL:
                return _FakeHttpResponse(gh_body, 200, {})
            if req.full_url == NPM_REGISTRY_URL:
                return _FakeHttpResponse(npm_body, 200, {})
            if req.full_url == tar_url:
                return _FakeHttpResponse(tgz, 200, {})
            raise AssertionError(req.full_url)

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner = self._make_scanner(tmp, transport, inspect_tarball=True)
            res = scanner.scan(skip_discord=True)
            self.assertEqual(res["status"], "healthy")
            self.assertIsNotNone(res["tarball_inspection"])
            self.assertIn("deepseek-v4.1-flash", res["tarball_inspection"]["models"])

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            scanner_small = self._make_scanner(tmp, transport, inspect_tarball=True, max_tarball_bytes=64)
            res_small = scanner_small.scan(skip_discord=True)
            self.assertEqual(res_small["health"][NPM_HEALTH_KEY]["health_status"], "degraded")
            self.assertFalse(res_small["health"][NPM_HEALTH_KEY]["deep_inspection_ok"])
            self.assertEqual(res_small["health"][NPM_HEALTH_KEY]["last_successfully_processed_version"], "")


if __name__ == "__main__":
    unittest.main()
