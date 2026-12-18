import json
import tempfile
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from tracker.package_history import append_releases, build_package_history, fetch_public_releases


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
