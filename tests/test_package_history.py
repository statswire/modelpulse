import base64
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from tracker.package_history import (
    append_releases,
    bisect_package_versions,
    build_package_history,
    extract_identifiers_from_archive,
    fetch_public_releases,
)


def _tgz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class PackageHistoryTests(unittest.TestCase):
    def test_public_fetcher_preserves_publication_and_exact_version(self):
        manifest = json.dumps({
            "info": {"name": "openai"},
            "releases": {"2.1.0": [{
                "upload_time_iso_8601": "2026-12-18T01:00:00Z",
                "digests": {"sha256": "a" * 64},
            }]},
        }).encode()
        response = Mock(status=200)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read = Mock(return_value=manifest)
        with patch("tracker.package_history.urllib.request.urlopen", return_value=response):
            releases = fetch_public_releases(limit_per_package=1)
        openai = next(r for r in releases if r["name"] == "openai-python")
        self.assertEqual(openai["version"], "2.1.0")
        self.assertEqual(openai["digest"], "a" * 64)
        self.assertTrue(openai["published_at"].endswith("Z"))

    def test_npm_sha512_digest_archive_extraction_and_bisection(self):
        tar_old = _tgz({"package/resources/messages/messages.d.ts": b"export type Model = 'claude-opus-4-7';"})
        tar_new = _tgz({"package/resources/messages/messages.d.ts": b"export type Model = 'claude-opus-4-7' | 'claude-mythos-5-2';"})
        npm_manifest = json.dumps({
            "name": "@anthropic-ai/sdk",
            "time": {"1.21.0": "2026-12-01T00:00:00Z", "1.22.0": "2026-12-15T00:00:00Z"},
            "versions": {
                "1.21.0": {
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@anthropic-ai/sdk/-/sdk-1.21.0.tgz",
                        "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tar_old).digest()).decode(),
                    }
                },
                "1.22.0": {
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@anthropic-ai/sdk/-/sdk-1.22.0.tgz",
                        "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tar_new).digest()).decode(),
                    }
                },
            },
        }).encode()
        resp = Mock(status=200)
        resp.__enter__ = Mock(return_value=resp)
        resp.__exit__ = Mock(return_value=False)
        resp.read = Mock(return_value=npm_manifest)
        with patch("tracker.package_history.urllib.request.urlopen", return_value=resp):
            all_rels = fetch_public_releases(limit_per_package=2)
        ant = [r for r in all_rels if r["name"] == "anthropic-node"]
        self.assertEqual(len(ant), 2)
        self.assertEqual(ant[0]["digest_algorithm"], "sha512")
        self.assertEqual(len(ant[0]["digest"]), 128)

        ids_old = extract_identifiers_from_archive(
            "anthropic-node", ant[1]["archive_url"], tar_old,
            expected_digest=ant[1]["digest"], digest_algorithm="sha512",
        )
        ids_new = extract_identifiers_from_archive(
            "anthropic-node", ant[0]["archive_url"], tar_new,
            expected_digest=ant[0]["digest"], digest_algorithm="sha512",
        )
        self.assertEqual(ids_old, ["claude-opus-4-7"])
        self.assertEqual(ids_new, ["claude-mythos-5-2", "claude-opus-4-7"])

        ant[1]["identifiers"] = ids_old
        ant[1]["identifiers_inspected"] = True
        ant[0]["identifiers"] = ids_new
        ant[0]["identifiers_inspected"] = True
        history = build_package_history(ant)
        first = history["identifier_first_seen"]
        self.assertEqual(first["claude-opus-4-7"]["first_appeared_version"], "1.21.0")
        self.assertEqual(first["claude-mythos-5-2"]["first_appeared_version"], "1.22.0")

        # Binary-search bisection locates exact introduction version
        found = bisect_package_versions(
            [
                {"name": "anthropic-node", "version": "1.20.0", "published_at": "2026-11-01T00:00:00Z"},
                {"name": "anthropic-node", "version": "1.21.0", "published_at": "2026-12-01T00:00:00Z"},
                {"name": "anthropic-node", "version": "1.22.0", "published_at": "2026-12-15T00:00:00Z"},
            ],
            "claude-mythos-5-2",
            lambda r: ["claude-opus-4-7"] if r["version"] != "1.22.0" else ["claude-opus-4-7", "claude-mythos-5-2"],
        )
        self.assertEqual(found["version"], "1.22.0")
    def test_publication_hash_and_exact_version_survive_deduplication(self):
        releases = [{
            "name": "openai",
            "version": "2.0.0",
            "published_at": "2026-12-18T01:00:00Z",
            "digest": "sha256:" + "a" * 64,
            "digest_algorithm": "sha256",
            "source_url": "https://pypi.org/pypi/openai/json",
        }]
        payload = build_package_history(releases + releases)
        package, = payload["packages"]
        self.assertEqual(len(package["versions"]), 1)
        self.assertEqual(package["earliest_version"]["version"], "2.0.0")
        self.assertEqual(package["earliest_version"]["digest"].split(":")[0], "sha256")

    def test_append_preserves_first_seen_and_does_not_promote_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "packages.json"
            first = append_releases(path, [{
                "name": "openai-go", "version": "v1.2.3",
                "published_at": "", "digest": "sha256:go",
                "source_url": "https://proxy.golang.org/",
            }])
            second = append_releases(path, [{
                "name": "openai-go", "version": "v1.2.3",
                "published_at": "", "digest": "sha256:go",
                "source_url": "https://proxy.golang.org/",
            }])
            self.assertEqual(first["packages"][0]["versions"], second["packages"][0]["versions"])
            self.assertEqual(json.loads(path.read_text())["mode"], "observation_only")
