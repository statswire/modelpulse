import hashlib
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import server
from tracker import scanners


class FrontendHealthTests(unittest.TestCase):
    def setUp(self):
        self.router = scanners.KimiCodeAndRouterScanner()
        self.state = {}
        self.primary = {"data": [{"id": f"lab/live-{i}"} for i in range(60)]}
        self.front = {"data": [{"slug": f"lab/staged-{i}"} for i in range(60)]}

    def scan(self, frontend, minute=0):
        with patch.object(scanners, "_http_get_json", side_effect=[self.primary, frontend]) as get:
            cards = self.router._scan_openrouter(self.state, f"2026-12-18T00:0{minute}:00Z")
        get.assert_called_with(self.router.OPENROUTER_FRONTEND_URL, timeout=10)
        self.assertEqual(self.router.source_health["primary"]["status"], "ok")
        return cards

    def test_denial_preserves_seed_and_frontend_evidence_time(self):
        self.state["openrouter_frontend_models"] = []
        self.assertEqual(self.scan(self.front), [])
        seed = list(self.state["openrouter_frontend_models"])
        for error, reason in [
            (HTTPError(self.router.OPENROUTER_FRONTEND_URL, 403, "Forbidden", {}, None), "HTTP 403"),
            (URLError("Tunnel connection failed: 403 Forbidden"), "proxy_tunnel_403"),
        ]:
            self.assertEqual(self.scan(error, 1), [])
            self.assertEqual(self.router.source_health["frontend"], {"status": "failed", "reason": reason})
            self.assertEqual(self.state["openrouter_frontend_models"], seed)
        self.front["data"].extend([{"slug": "lab/live-1"}, {"slug": "lab/future"}])
        cards = self.scan(self.front, 2)
        self.assertEqual([c["build_transition"] for c in cards], ["lab/future"])
        self.assertEqual(cards[0]["prior_absent_at"], "2026-12-18T00:00:00Z")

    def test_retired_frontend_endpoint_is_disabled_not_failed(self):
        retired = HTTPError(self.router.OPENROUTER_FRONTEND_URL, 404, "Not Found", {}, None)
        self.assertEqual(self.scan(retired, 3), [])
        self.assertEqual(self.router.source_health["frontend"],
                         {"status": "disabled", "reason": "retired_endpoint"})

    def test_id_only_and_duplicate_catalogs_cannot_seed(self):
        for bad in (self.primary, {"data": [{"slug": "lab/one"}] * 60}):
            self.assertEqual(self.scan(bad), [])
            self.assertNotIn("openrouter_frontend_models", self.state)
            self.assertEqual(self.router.source_health["frontend"]["status"], "failed")
        self.assertEqual(self.scan(self.front), [])
        self.assertEqual(len(self.state["openrouter_frontend_models"]), 60)

    def test_status_manifest_matches_exact_blob(self):
        raw = '{\r\n "generated_at":"now", "stats":{"total_cards":3}, "title":"Δ"\r\n}\r\n'.encode()
        files = server._heartbeat_files(raw)
        manifest = json.loads(files["feed-manifest.json"])
        self.assertEqual(files["feed.json"], raw)
        self.assertEqual(manifest["hash"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(manifest["bytes"], len(raw))
        self.assertEqual(manifest["cards"], 3)
        self.assertEqual(json.loads(files["status.json"])["last_scan"], manifest["generated_at"])
