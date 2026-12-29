"""Deterministic unit tests for IMP-08 (Antigravity Marketplace) & IMP-09 (Antigravity Docs)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import pathlib
import tempfile
import unittest

from tracker import antigravity_docs as docs_mod
from tracker import antigravity_marketplace as mp_mod


def _make_plugin(
    name: str,
    *,
    display_name: str = "",
    version: str = "1.0.0",
    description: str = "Connects workflow tools to Antigravity.",
    logo_v: str = "abc123",
    capabilities: list[str] | None = None,
    integrations: list[str] | None = None,
    keywords: list[str] | None = None,
) -> dict:
    entry: dict = {
        "name": name,
        "displayName": display_name or name.replace("-", " ").title(),
        "version": version,
        "description": description,
        "logo": f"https://www.gstatic.com/antigravity/plugins/{name}/assets/logo.svg?v={logo_v}",
        "suggestedPrompts": ["Inspect workspace status"],
        "author": {"name": "Google LLC"},
        "source": {"type": "archive", "url": f"https://www.gstatic.com/antigravity/plugins/{name}.zip"},
    }
    if capabilities is not None:
        entry["capabilities"] = capabilities
    if integrations is not None:
        entry["integrations"] = integrations
    if keywords is not None:
        entry["keywords"] = keywords
    return entry


def _make_marketplace_json(
    plugins: list[dict],
    *,
    name: str = "antigravity-plugins-official",
    renames: dict[str, str] | None = None,
) -> bytes:
    payload: dict = {"name": name, "description": "Catalog", "plugins": plugins}
    if renames:
        payload["extensions"] = {"com.google.antigravity": {"renames": renames}}
    return json.dumps(payload).encode("utf-8")


def _make_docs_html(entries: list[dict]) -> bytes:
    ld_json = json.dumps({"@context": "https://schema.org", "@type": "TechArticle", "headline": "Marketplace"})
    catalog_json = json.dumps(entries)
    html = (
        f'<html><head><script nonce="rAnD0m1" type="application/ld+json">{ld_json}</script></head>'
        f'<body><script src="/_astro/page.Ab12Cd34.js" integrity="sha384-xyz"></script>'
        f'<script type="application/json" nonce="n0nc3">{catalog_json}</script></body></html>'
    )
    return html.encode("utf-8")


def _make_177_catalog() -> tuple[list[dict], list[dict], list[dict], list[str]]:
    official = [_make_plugin(f"official-{i:02d}") for i in range(39)]
    partner = [_make_plugin(f"partner-{i:03d}") for i in range(138)]
    combined = official + partner
    feed_only_names = [f"official-{i:02d}" for i in range(35, 39)] + [f"partner-{i:03d}" for i in range(130, 138)]
    feed_only_set = set(feed_only_names)
    docs_entries = [
        {
            "pluginId": p["name"],
            "marketplace": "antigravity-plugins-official" if p["name"].startswith("official-") else "antigravity-plugins-partners",
            "source": "google" if p["name"].startswith("official-") else "partner",
            "shelf": "featured",
            "name": p["displayName"],
            "description": p["description"],
            "author": "Google LLC",
            "logo": p["logo"],
            "keywords": ["workflow"],
        }
        for p in combined
        if p["name"] not in feed_only_set
    ]
    assert len(official) == 39
    assert len(partner) == 138
    assert len(docs_entries) == 165
    assert len(feed_only_names) == 12
    return official, partner, docs_entries, sorted(feed_only_names)


class AntigravityMarketplaceTests(unittest.TestCase):
    def _assert_health_contract(self, health: dict) -> None:
        for field in mp_mod.REQUIRED_HEALTH_FIELDS:
            self.assertIn(field, health, f"Missing required health field: {field}")
        self.assertIn(health["health_status"], ("healthy", "degraded", "stale", "unavailable"))
        self.assertIsInstance(health["anomalies"], list)

    def test_177_plugin_silent_baseline_seed_and_165_docs_reconciliation(self) -> None:
        official, partner, docs_entries, feed_only = _make_177_catalog()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        routes = {
            mp_mod.OFFICIAL_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_marketplace_json(official), etag='"off-1"'
            ),
            mp_mod.PARTNER_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_marketplace_json(partner, name="antigravity-plugins-partners"), etag='"par-1"'
            ),
            mp_mod.DOCS_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_docs_html(docs_entries), etag='"doc-1"'
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            scanner = mp_mod.AntigravityMarketplaceScanner(
                state_path=pathlib.Path(tmp) / "mp_state.json",
                fetcher=lambda url, **_: routes[url],
                now_fn=lambda: t0,
            )
            res = scanner.scan()

            self.assertTrue(res["seeded"])
            self.assertEqual(res["events"], [])
            self.assertEqual(res["cards"], [])
            self.assertEqual(res["counts"], {
                "official": 39,
                "partner": 138,
                "combined": 177,
                "docs": 165,
                "feed_only": 12,
                "docs_only": 0,
            })
            rec = res["reconciliation"]
            self.assertEqual(rec["feed_total"], 177)
            self.assertEqual(rec["docs_total"], 165)
            self.assertEqual(rec["feed_only_count"], 12)
            self.assertEqual(rec["feed_only_ids"], feed_only)
            self.assertEqual(rec["confirmed_published_in_docs"], [])
            self.assertEqual(rec["newly_discovered_in_feed"], [])
            self._assert_health_contract(res["health"])
            self.assertEqual(res["health"]["health_status"], "healthy")
            self.assertEqual(res["health"]["coverage_completeness"], 1.0)
            self.assertEqual(res["health"]["consecutive_failures"], 0)

    def test_plugin_add_remove_version_capabilities_integrations_description_and_docs_promotion(self) -> None:
        official, partner, docs_entries, feed_only = _make_177_catalog()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        now_box = [t0]

        def make_routes(off, par, docs):
            return {
                mp_mod.OFFICIAL_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                    ok=True, status=200, body=_make_marketplace_json(off, renames={"official-01": "official-01-v2"}), etag='"o"'
                ),
                mp_mod.PARTNER_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                    ok=True, status=200, body=_make_marketplace_json(par, name="antigravity-plugins-partners"), etag='"p"'
                ),
                mp_mod.DOCS_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                    ok=True, status=200, body=_make_docs_html(docs), etag='"d"'
                ),
            }

        state_routes = [make_routes(official, partner, docs_entries)]
        with tempfile.TemporaryDirectory() as tmp:
            scanner = mp_mod.AntigravityMarketplaceScanner(
                state_path=pathlib.Path(tmp) / "mp_state.json",
                fetcher=lambda url, **_: state_routes[0][url],
                now_fn=lambda: now_box[0],
            )
            seed_res = scanner.scan()
            self.assertEqual(seed_res["events"], [])

            # Modify official + partner + docs:
            # - Remove official-00
            # - Rename official-01 -> official-01-v2 (alias handled cleanly!)
            # - Update official-02 version, capabilities, integrations, description
            # - Add official-new-feed (NOT in docs -> newly_discovered_in_feed)
            # - Add partner-new-docs (IN docs -> confirmed_published_in_docs)
            # - Promote previously feed-only plugin into /docs/marketplace/
            # - Bump ONLY logo ?v= hash on official-03 (must emit NO event!)
            off2 = [p for p in official if p["name"] not in ("official-00", "official-01")]
            off2.append(_make_plugin("official-01-v2", display_name="Official 01 V2"))
            for i, p in enumerate(off2):
                if p["name"] == "official-02":
                    off2[i] = _make_plugin(
                        "official-02",
                        version="2.1.0",
                        description="Updated public description with SSO support.",
                        capabilities=["mcp", "hooks"],
                        integrations=["jira", "slack"],
                    )
                elif p["name"] == "official-03":
                    off2[i] = _make_plugin("official-03", logo_v="new_hash_999")
            off2.append(_make_plugin("official-new-feed", display_name="Stealth Plugin"))

            par2 = list(partner) + [_make_plugin("partner-new-docs", display_name="Public Partner")]
            promoted_id = feed_only[0]
            docs2 = list(docs_entries) + [
                {"pluginId": "partner-new-docs", "marketplace": "antigravity-plugins-partners", "name": "Public Partner"},
                {"pluginId": promoted_id, "marketplace": "antigravity-plugins-official", "name": promoted_id},
            ]

            now_box[0] = t0 + timedelta(minutes=15)
            state_routes[0] = make_routes(off2, par2, docs2)
            res = scanner.scan()

            self.assertFalse(res["seeded"])
            ev_types = {(e["event_type"], e["plugin_id"]) for e in res["events"]}
            self.assertIn(("plugin_removed", "official-00"), ev_types)
            self.assertIn(("plugin_renamed", "official-01-v2"), ev_types)
            self.assertNotIn(("plugin_removed", "official-01"), ev_types)
            self.assertIn(("plugin_version_changed", "official-02"), ev_types)
            self.assertIn(("plugin_capabilities_changed", "official-02"), ev_types)
            self.assertIn(("plugin_integrations_changed", "official-02"), ev_types)
            self.assertIn(("plugin_description_changed", "official-02"), ev_types)
            self.assertIn(("plugin_added_feed_only", "official-new-feed"), ev_types)
            self.assertIn(("plugin_added_docs_confirmed", "partner-new-docs"), ev_types)
            self.assertIn(("plugin_confirmed_in_docs", promoted_id), ev_types)
            self.assertFalse(any(e["plugin_id"] == "official-03" for e in res["events"]))

            self.assertEqual(res["changes"]["newly_discovered_in_feed"], ["official-new-feed"])
            self.assertEqual(sorted(res["changes"]["confirmed_published_in_docs"]), sorted(["partner-new-docs", promoted_id]))
            self.assertEqual(res["reconciliation"]["newly_discovered_in_feed"], ["official-new-feed"])
            self.assertEqual(res["reconciliation"]["confirmed_published_in_docs"], ["partner-new-docs"])

            feed_card = next(c for c in res["cards"] if c["plugin_id"] == "official-new-feed")
            self.assertEqual(feed_card["publication_status"], "newly_discovered_in_feed")
            self.assertEqual(feed_card["classification"], "staged_feature")
            self.assertIn("not yet confirmed in /docs/marketplace/", feed_card["summary"])
            self.assertEqual(res["health"]["health_status"], "healthy")
            self.assertEqual(res["health"]["anomalies"], [])

    def test_304_not_modified_and_failure_preserves_baseline_and_prevents_false_removals(self) -> None:
        official, partner, docs_entries, _ = _make_177_catalog()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        now_box = [t0]
        seen_headers: list[tuple[str, str, str]] = []

        mode = ["seed"]

        def fetcher(url: str, *, etag: str = "", last_modified: str = "") -> mp_mod.ConditionalFetchResult:
            seen_headers.append((url, etag, last_modified))
            if mode[0] == "seed":
                if url == mp_mod.OFFICIAL_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=True, status=200, body=_make_marketplace_json(official), etag='"o1"')
                if url == mp_mod.PARTNER_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=True, status=200, body=_make_marketplace_json(partner, name="antigravity-plugins-partners"), etag='"p1"')
                return mp_mod.ConditionalFetchResult(ok=True, status=200, body=_make_docs_html(docs_entries), etag='"d1"')
            if mode[0] == "304":
                return mp_mod.ConditionalFetchResult(ok=True, status=304, not_modified=True, etag=etag)
            if mode[0] == "bad_official_json":
                if url == mp_mod.OFFICIAL_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=True, status=200, body=b"{broken json")
                if url == mp_mod.PARTNER_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=True, status=304, not_modified=True, etag='"p1"')
                return mp_mod.ConditionalFetchResult(ok=True, status=304, not_modified=True, etag='"d1"')
            if mode[0] == "truncated_and_net_err":
                if url == mp_mod.OFFICIAL_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=False, status=200, body=b'{"plugins":[]', truncated=True, error_category="truncated_payload")
                if url == mp_mod.PARTNER_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=False, status=0, error_category="network_error", error="boom")
                return mp_mod.ConditionalFetchResult(ok=True, status=200, body=b"<html>no catalog</html>")
            if mode[0] == "empty_catalog":
                if url == mp_mod.OFFICIAL_MARKETPLACE_URL:
                    return mp_mod.ConditionalFetchResult(ok=True, status=200, body=_make_marketplace_json([]))
                return mp_mod.ConditionalFetchResult(ok=True, status=304, not_modified=True, etag=etag)
            raise AssertionError(mode[0])

        with tempfile.TemporaryDirectory() as tmp:
            state_path = pathlib.Path(tmp) / "mp_state.json"
            scanner = mp_mod.AntigravityMarketplaceScanner(
                state_path=state_path, fetcher=fetcher, now_fn=lambda: now_box[0]
            )
            r0 = scanner.scan()
            processed_v0 = r0["health"]["last_successfully_processed_version"]
            success_t0 = r0["health"]["last_successful_check"]

            mode[0] = "304"
            now_box[0] = t0 + timedelta(minutes=5)
            r_304 = scanner.scan()
            self.assertEqual(r_304["events"], [])
            self.assertEqual(r_304["health"]["health_status"], "healthy")
            self.assertEqual(r_304["counts"]["combined"], 177)
            self.assertTrue(any(u == mp_mod.OFFICIAL_MARKETPLACE_URL and e == '"o1"' for u, e, _ in seen_headers[3:]))

            mode[0] = "bad_official_json"
            now_box[0] = t0 + timedelta(minutes=10)
            r_bad = scanner.scan()
            self.assertEqual(r_bad["events"], [])
            self.assertEqual(r_bad["counts"]["official"], 39)
            self.assertEqual(r_bad["health"]["health_status"], "degraded")
            self.assertEqual(r_bad["health"]["consecutive_failures"], 1)
            self.assertIn("official:parse_error", r_bad["health"]["anomalies"])
            self.assertEqual(r_bad["health"]["last_successfully_processed_version"], processed_v0)

            mode[0] = "empty_catalog"
            now_box[0] = t0 + timedelta(minutes=12)
            r_empty = scanner.scan()
            self.assertEqual(r_empty["events"], [])
            self.assertEqual(r_empty["counts"]["official"], 39)
            self.assertIn("official:unexpected_empty_catalog", r_empty["health"]["anomalies"])

            mode[0] = "truncated_and_net_err"
            now_box[0] = t0 + timedelta(minutes=15)
            r_fail = scanner.scan()
            self.assertEqual(r_fail["events"], [])
            self.assertEqual(r_fail["counts"]["combined"], 177)
            self.assertEqual(r_fail["health"]["health_status"], "unavailable")
            self.assertEqual(r_fail["health"]["coverage_completeness"], 0.0)
            self.assertEqual(r_fail["health"]["consecutive_failures"], 3)
            self.assertEqual(r_fail["health"]["last_successfully_processed_version"], processed_v0)
            self.assertEqual(r_fail["health"]["last_successful_check"], r_empty["health"]["last_successful_check"])
            self.assertEqual(
                r_fail["health"]["subsources"]["official"]["last_successful_check"],
                r_304["health"]["subsources"]["official"]["last_successful_check"],
            )
            self.assertNotEqual(r_fail["health"]["last_successful_check"], success_t0)

    def test_compact_state_under_250kb_and_metadata_ok_deep_failure_clamping(self) -> None:
        official, partner, docs_entries, _ = _make_177_catalog()
        t0 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        routes = {
            mp_mod.OFFICIAL_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_marketplace_json(official), etag='"o1"'
            ),
            mp_mod.PARTNER_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_marketplace_json(partner, name="antigravity-plugins-partners"), etag='"p1"'
            ),
            mp_mod.DOCS_MARKETPLACE_URL: mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=_make_docs_html(docs_entries), etag='"d1"'
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            state_path = pathlib.Path(tmp) / "mp_state.json"
            scanner = mp_mod.AntigravityMarketplaceScanner(
                state_path=state_path,
                fetcher=lambda url, **_: routes[url],
                now_fn=lambda: t0,
            )
            r0 = scanner.scan()
            self.assertLess(state_path.stat().st_size, 250_000)
            self.assertTrue(r0["health"]["metadata_check_ok"])
            self.assertTrue(r0["health"]["deep_inspection_ok"])
            self.assertTrue(r0["health"]["deep_inspection_required"])
            self.assertEqual(r0["health"]["fallback_events"], 0)

            # Docs returns HTTP 200 HTML without embedded catalog JSON -> metadata ok, deep inspection failed!
            routes[mp_mod.DOCS_MARKETPLACE_URL] = mp_mod.ConditionalFetchResult(
                ok=True, status=200, body=b"<html><body><h1>Marketplace</h1></body></html>"
            )
            r1 = scanner.scan()
            docs_h = r1["health"]["subsources"]["docs"]
            self.assertTrue(docs_h["metadata_check_ok"])
            self.assertFalse(docs_h["deep_inspection_ok"])
            self.assertTrue(docs_h["deep_inspection_required"])
            self.assertEqual(docs_h["health_status"], "degraded")
            self.assertLessEqual(docs_h["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", docs_h["anomalies"])

            agg = r1["health"]
            self.assertFalse(agg["deep_inspection_ok"])
            self.assertEqual(agg["health_status"], "degraded")
            self.assertLessEqual(agg["coverage_completeness"], 0.5)
            self.assertIn("deep_inspection_failed", agg["anomalies"])


class AntigravityDocsTests(unittest.TestCase):
    def _assert_health_contract(self, health: dict) -> None:
        for field in docs_mod.REQUIRED_HEALTH_FIELDS:
            self.assertIn(field, health, f"Missing required health field: {field}")
        self.assertIn(health["health_status"], ("healthy", "degraded", "stale", "unavailable"))
        self.assertIsInstance(health["anomalies"], list)

    def test_hyphenated_learning_index_enforced_and_slash_variant_rejected(self) -> None:
        self.assertEqual(docs_mod.LEARNING_INDEX_URL, "https://antigravity.google/api/learning-index.json")
        urls = [t["url"] for t in docs_mod.DEFAULT_DOC_TARGETS]
        self.assertIn("https://antigravity.google/api/learning-index.json", urls)
        self.assertNotIn("https://antigravity.google/api/learning/index.json", urls)
        with self.assertRaises(ValueError):
            docs_mod.validate_doc_url("https://antigravity.google/api/learning/index.json")
        with self.assertRaises(ValueError):
            docs_mod.validate_doc_url("http://antigravity.google/docs/models.md")

    def test_silent_seed_snapshot_archiving_and_noise_suppression(self) -> None:
        targets = [
            {"key": "sitemap", "url": "https://antigravity.google/sitemap.xml", "kind": "sitemap_xml", "category": "index"},
            {"key": "learning_index", "url": docs_mod.LEARNING_INDEX_URL, "kind": "learning_index_json", "category": "index"},
            {"key": "shortcuts_doc", "url": "https://antigravity.google/docs/cli/shortcuts.md", "kind": "markdown_doc", "category": "docs"},
            {"key": "product_app", "url": "https://antigravity.google/product/antigravity-2/", "kind": "html_page", "category": "product"},
        ]

        sitemap_v1 = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            b'<url><loc>https://antigravity.google/docs/models/</loc><lastmod>2026-12-28</lastmod></url>'
            b'<url><loc>https://antigravity.google/docs/old-page/</loc><lastmod>2026-12-20</lastmod></url>'
            b'</urlset>'
        )
        # Only <lastmod> bumped + CRLF!
        sitemap_v2 = (
            b'<?xml version="1.0" encoding="UTF-8"?>\r\n'
            b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\r\n'
            b'<url><loc>https://antigravity.google/docs/models/</loc><lastmod>2026-12-29</lastmod></url>\r\n'
            b'<url><loc>https://antigravity.google/docs/old-page/</loc><lastmod>2026-12-29</lastmod></url>\r\n'
            b'</urlset>\r\n'
        )
        li_v1 = json.dumps({
            "contentHash": "sha256:aaa",
            "endpoints": {"releases": "/api/releases.json"},
            "docs": [{"id": "apps", "title": "Apps", "description": "Deploy", "section": "App", "url": "/docs/apps/", "markdownUrl": "/docs/apps.md", "surfaces": ["app"]}],
        }).encode("utf-8")
        li_v2 = json.dumps({
            "contentHash": "sha256:bbb",
            "endpoints": {"releases": "/api/releases.json"},
            "docs": [{"id": "apps", "title": "Apps", "description": "Deploy", "section": "App", "url": "/docs/apps/", "markdownUrl": "/docs/apps.md", "surfaces": ["app"]}],
        }).encode("utf-8")
        md_v1 = (
            "### Keyboard Shortcuts\n\n"
            "| Action | Shortcut |\n"
            "| --- | --- |\n"
            "| Command Palette | <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>P</kbd> |\n"
            "\n*   Fast navigation\n"
        ).encode("utf-8")
        # Astro heading level tweak (### -> ####), CRLF, padding, table separator width, shortcut reflow, bullet style.
        md_v2 = (
            "#### Keyboard Shortcuts   \r\n\r\n\r\n"
            "|  Action           |  Shortcut         |\r\n"
            "| :---------------- | :---------------- |\r\n"
            "| Command Palette   | `Ctrl+Shift+P`    |\r\n"
            "\r\n-   Fast navigation   \r\n"
        ).encode("utf-8")
        html_v1 = (
            b'<html><body><script nonce="AAA" src="/_astro/app.1111aaaa.js"></script>'
            b'<h2>Antigravity App</h2><p data-astro-cid-abc123="1">Build faster.</p></body></html>'
        )
        html_v2 = (
            b'<html><body><script nonce="BBB" integrity="sha384-zzz" src="/_astro/app.9999zzzz.js?v=42"></script>'
            b'<!-- build 2026-12-29T12:00Z --><h3>Antigravity App</h3><p data-astro-cid-def456="1">Build   faster.</p></body></html>'
        )

        payloads = {
            "sitemap": sitemap_v1,
            "learning_index": li_v1,
            "shortcuts_doc": md_v1,
            "product_app": html_v1,
        }
        url_to_key = {t["url"]: t["key"] for t in targets}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            state_path = tmp_path / "docs_state.json"
            snap_dir = tmp_path / "snaps"
            scanner = docs_mod.AntigravityDocsScanner(
                targets=targets,
                state_path=state_path,
                snapshot_dir=snap_dir,
                fetcher=lambda url, **_: docs_mod.DocFetchResult(ok=True, status=200, body=payloads[url_to_key[url]]),
                now_fn=lambda: datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc),
            )
            seed = scanner.scan()
            self.assertEqual(seed["events"], [])
            self.assertEqual(seed["cards"], [])
            self.assertEqual(seed["seeded_targets"], ["learning_index", "product_app", "shortcuts_doc", "sitemap"])
            self.assertEqual(len(seed["snapshots_written"]), 4)
            # Content-addressed gzipped snapshot is readable back verbatim.
            loaded = scanner.load_snapshot(seed["snapshots_written"][0])
            self.assertTrue(len(loaded) > 0)
            self._assert_health_contract(seed["health"])

            # Pure noise edits must produce ZERO alerts!
            payloads["sitemap"] = sitemap_v2
            payloads["learning_index"] = li_v2
            payloads["shortcuts_doc"] = md_v2
            payloads["product_app"] = html_v2
            res_noise = scanner.scan()
            self.assertEqual(res_noise["events"], [])
            self.assertEqual(res_noise["cards"], [])
            self.assertEqual(res_noise["health"]["health_status"], "healthy")

    def test_detects_301_consolidation_deletion_features_models_pricing_and_enterprise_policy_reversal(self) -> None:
        targets = [
            {"key": "sitemap", "url": "https://antigravity.google/sitemap.xml", "kind": "sitemap_xml", "category": "index"},
            {"key": "models_doc", "url": "https://antigravity.google/docs/models.md", "kind": "markdown_doc", "category": "models"},
            {"key": "plans_doc", "url": "https://antigravity.google/docs/plans.md", "kind": "markdown_doc", "category": "pricing"},
            {
                "key": "enterprise_admin_console",
                "url": "https://antigravity.google/docs/business/gemini-admin-console.md",
                "kind": "markdown_doc",
                "category": "enterprise_policy",
            },
        ]
        url_to_key = {t["url"]: t["key"] for t in targets}

        v1 = {
            "sitemap": (
                b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                b'<url><loc>https://antigravity.google/docs/moved-page/</loc></url>'
                b'<url><loc>https://antigravity.google/docs/gone-page/</loc></url>'
                b'</urlset>'
            ),
            "models_doc": b"# Models\n- Gemini 3.1 Pro\n- `/model`\n",
            "plans_doc": b"# Plans\nTeam Standard: $20/month with 1,000 credits.\n",
            "enterprise_admin_console": (
                b"# Gemini Admin Console\n"
                b"## Third-party models\n"
                b"Anthropic Claude 5.5 is disabled by default during free trials.\n"
            ),
        }
        v2 = {
            "sitemap": (
                b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                b'<url><loc>https://antigravity.google/docs/new-swarm/</loc></url>'
                b'</urlset>'
            ),
            "models_doc": b"# Models\n- Gemini 3.1 Pro\n- Gemini 4 Neon\n- `/model`\n- `/effort` and `--thinking-level`\n",
            "plans_doc": b"# Plans\nTeam Standard: $30/month with 2,500 credits.\n",
            "enterprise_admin_console": (
                b"# Gemini Admin Console\n"
                b"## Plug-ins\n"
                b"Manage marketplace plug-ins centrally.\n"
                b"## Third-party models\n"
                b"Anthropic Claude 5.5 is opt-in and enabled for eligible workspaces.\n"
            ),
        }
        current = [v1]

        def redirect_checker(url: str) -> docs_mod.RedirectCheckResult:
            if url.endswith("/moved-page/"):
                return docs_mod.RedirectCheckResult(
                    status=301,
                    location="https://antigravity.google/docs/new-swarm/",
                    is_redirect=True,
                )
            return docs_mod.RedirectCheckResult(status=404, is_deleted=True)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            scanner = docs_mod.AntigravityDocsScanner(
                targets=targets,
                state_path=tmp_path / "docs_state.json",
                snapshot_dir=tmp_path / "snaps",
                fetcher=lambda url, **_: docs_mod.DocFetchResult(ok=True, status=200, body=current[0][url_to_key[url]]),
                redirect_checker=redirect_checker,
                now_fn=lambda: datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(scanner.scan()["events"], [])

            current[0] = v2
            res = scanner.scan()
            by_type: dict[str, list[dict]] = {}
            for ev in res["events"]:
                by_type.setdefault(ev["event_type"], []).append(ev)

            self.assertIn("page_added", by_type)
            self.assertEqual(by_type["page_added"][0]["page_url"], "https://antigravity.google/docs/new-swarm/")
            self.assertIn("page_consolidated_redirect", by_type)
            self.assertEqual(by_type["page_consolidated_redirect"][0]["redirect_status"], 301)
            self.assertEqual(by_type["page_consolidated_redirect"][0]["redirect_target"], "https://antigravity.google/docs/new-swarm/")
            self.assertIn("page_removed", by_type)
            self.assertEqual(by_type["page_removed"][0]["page_url"], "https://antigravity.google/docs/gone-page/")

            self.assertIn("model_availability_changed", by_type)
            self.assertIn("gemini 4 neon", by_type["model_availability_changed"][0]["added_models"])

            self.assertIn("feature_or_command_added", by_type)
            self.assertIn("/effort", by_type["feature_or_command_added"][0]["added_commands"])
            self.assertIn("--thinking-level", by_type["feature_or_command_added"][0]["added_commands"])

            self.assertIn("pricing_or_quota_changed", by_type)
            self.assertIn("$30/month", by_type["pricing_or_quota_changed"][0]["added_terms"])

            self.assertIn("enterprise_policy_reversal", by_type)
            signals = by_type["enterprise_policy_reversal"][0]["signals"]
            sig_names = {s["signal"] for s in signals}
            self.assertIn("policy_qualifier_removed", sig_names)
            self.assertIn("new_policy_section", sig_names)
            self.assertIn("policy_polarity_flip", sig_names)
            self.assertTrue(any(s["phrase"] == "during free trials" for s in signals))
            self.assertTrue(any("plug-ins" in s["phrase"].lower() for s in signals))

    def test_malformed_xml_json_and_network_failure_preserve_docs_baseline(self) -> None:
        targets = [
            {"key": "sitemap", "url": "https://antigravity.google/sitemap.xml", "kind": "sitemap_xml", "category": "index"},
            {"key": "learning_index", "url": docs_mod.LEARNING_INDEX_URL, "kind": "learning_index_json", "category": "index"},
        ]
        url_to_key = {t["url"]: t["key"] for t in targets}
        good = {
            "sitemap": b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://antigravity.google/</loc></url></urlset>',
            "learning_index": json.dumps({"docs": [{"id": "a", "title": "A", "url": "/docs/a/"}]}).encode("utf-8"),
        }
        mode = ["good"]

        def fetcher(url: str, **_: str) -> docs_mod.DocFetchResult:
            key = url_to_key[url]
            if mode[0] == "good":
                return docs_mod.DocFetchResult(ok=True, status=200, body=good[key])
            if mode[0] == "malformed":
                if key == "sitemap":
                    return docs_mod.DocFetchResult(ok=True, status=200, body=b"<!DOCTYPE foo><urlset>")
                return docs_mod.DocFetchResult(ok=True, status=200, body=b"{not valid json")
            return docs_mod.DocFetchResult(ok=False, status=0, error_category="network_error", error="timeout")

        with tempfile.TemporaryDirectory() as tmp:
            state_path = pathlib.Path(tmp) / "docs_state.json"
            scanner = docs_mod.AntigravityDocsScanner(
                targets=targets,
                state_path=state_path,
                snapshot_dir=pathlib.Path(tmp) / "snaps",
                fetcher=fetcher,
                now_fn=lambda: datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc),
            )
            r0 = scanner.scan()
            state_before = json.loads(state_path.read_text(encoding="utf-8"))
            v0 = r0["health"]["last_successfully_processed_version"]

            mode[0] = "malformed"
            r1 = scanner.scan()
            self.assertEqual(r1["events"], [])
            self.assertEqual(r1["health"]["health_status"], "degraded")
            self.assertTrue(r1["health"]["metadata_check_ok"])
            self.assertFalse(r1["health"]["deep_inspection_ok"])
            self.assertLessEqual(r1["health"]["coverage_completeness"], 0.5)
            self.assertEqual(r1["health"]["last_successfully_processed_version"], v0)
            self.assertIn("sitemap:parse_error", r1["health"]["anomalies"])
            self.assertIn("learning_index:parse_error", r1["health"]["anomalies"])
            self.assertIn("deep_inspection_failed", r1["health"]["anomalies"])

            mode[0] = "net_err"
            r2 = scanner.scan()
            self.assertEqual(r2["events"], [])
            self.assertEqual(r2["health"]["health_status"], "unavailable")
            self.assertFalse(r2["health"]["metadata_check_ok"])
            self.assertFalse(r2["health"]["deep_inspection_ok"])
            self.assertEqual(r2["health"]["coverage_completeness"], 0.0)
            self.assertEqual(r2["health"]["consecutive_failures"], 2)
            self.assertEqual(r2["health"]["last_successfully_processed_version"], v0)

            state_after = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(
                state_after["targets"]["sitemap"]["semantic_hash"],
                state_before["targets"]["sitemap"]["semantic_hash"],
            )
            self.assertEqual(
                state_after["targets"]["learning_index"]["semantic_hash"],
                state_before["targets"]["learning_index"]["semantic_hash"],
            )
            self.assertEqual(
                state_after["targets"]["sitemap"]["urls"],
                ["https://antigravity.google/"],
            )

    def test_default_snapshot_dir_under_gitignored_cache(self) -> None:
        parts = docs_mod.DEFAULT_SNAPSHOT_DIR.parts
        self.assertIn(".cache", parts)
        self.assertNotIn("data", parts)
        self.assertEqual(docs_mod.DEFAULT_SNAPSHOT_DIR.name, "antigravity_docs_snapshots")

    def test_missing_and_corrupted_gzip_snapshots_degrade_and_self_heal(self) -> None:
        import gzip

        targets = [
            {"key": "models_doc", "url": "https://antigravity.google/docs/models.md", "kind": "markdown_doc", "category": "models"},
        ]
        url = targets[0]["url"]
        mode = ["v1"]
        bodies = {
            "v1": b"# Models\n- Gemini 3.1 Pro\n",
            "v2": b"# Models\n- Gemini 3.1 Pro\n- Gemini 4 Neon\n",
            "v3": b"# Models\n- Gemini 3.1 Pro\n- Gemini 4 Neon\n- Gemini 4 Helium\n",
        }

        def fetcher(_url: str, **_: str) -> docs_mod.DocFetchResult:
            if mode[0] == "304":
                return docs_mod.DocFetchResult(ok=True, status=304, not_modified=True, etag='"e1"')
            return docs_mod.DocFetchResult(ok=True, status=200, body=bodies[mode[0]], etag=f'"{mode[0]}"')

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            state_path = tmp_path / "docs_state.json"
            snap_dir = tmp_path / "snaps"
            scanner = docs_mod.AntigravityDocsScanner(
                targets=targets,
                state_path=state_path,
                snapshot_dir=snap_dir,
                fetcher=fetcher,
                now_fn=lambda: datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc),
            )
            r0 = scanner.scan()
            self.assertEqual(r0["health"]["health_status"], "healthy")
            self.assertTrue(r0["health"]["metadata_check_ok"])
            self.assertTrue(r0["health"]["deep_inspection_ok"])
            self.assertTrue(r0["health"]["deep_inspection_required"])
            self.assertEqual(r0["health"]["fallback_events"], 0)
            self.assertLess(state_path.stat().st_size, 250_000)

            state0 = json.loads(state_path.read_text(encoding="utf-8"))
            sem_hash_v1 = state0["targets"]["models_doc"]["semantic_hash"]
            snap_path_v1 = snap_dir / sem_hash_v1[:2] / f"{sem_hash_v1}.gz"
            self.assertTrue(snap_path_v1.exists())

            # 1. Evict/delete snapshot file, then hit 304 -> degrades cleanly without crashing!
            snap_path_v1.unlink()
            mode[0] = "304"
            r_miss = scanner.scan()
            self.assertEqual(r_miss["events"], [])
            self.assertTrue(r_miss["health"]["metadata_check_ok"])
            self.assertFalse(r_miss["health"]["deep_inspection_ok"])
            self.assertEqual(r_miss["health"]["health_status"], "degraded")
            self.assertLessEqual(r_miss["health"]["coverage_completeness"], 0.5)
            self.assertIn("models_doc:snapshot_missing", r_miss["health"]["anomalies"])
            self.assertIn("deep_inspection_failed", r_miss["health"]["anomalies"])

            # 2. Write corrupted gzip bytes, then fetch v2 -> degrades cleanly, suppresses bogus diff storm, self-heals!
            snap_path_v1.parent.mkdir(parents=True, exist_ok=True)
            snap_path_v1.write_bytes(b"not-a-valid-gzip-stream")
            mode[0] = "v2"
            r_corrupt = scanner.scan()
            self.assertEqual(r_corrupt["events"], [])
            self.assertTrue(r_corrupt["health"]["metadata_check_ok"])
            self.assertFalse(r_corrupt["health"]["deep_inspection_ok"])
            self.assertEqual(r_corrupt["health"]["health_status"], "degraded")
            self.assertLessEqual(r_corrupt["health"]["coverage_completeness"], 0.5)
            self.assertIn("models_doc:snapshot_corrupt", r_corrupt["health"]["anomalies"])
            self.assertIn("deep_inspection_failed", r_corrupt["health"]["anomalies"])

            # 3. Also test valid gzip with mismatched SHA-256 content!
            state2 = json.loads(state_path.read_text(encoding="utf-8"))
            sem_hash_v2 = state2["targets"]["models_doc"]["semantic_hash"]
            snap_path_v2 = snap_dir / sem_hash_v2[:2] / f"{sem_hash_v2}.gz"
            snap_path_v2.write_bytes(gzip.compress(b"tampered payload"))
            _, err_kind = scanner.snapshots.try_load(sem_hash_v2)
            self.assertEqual(err_kind, "corrupt")
            # Storing authentic v2 content self-heals the corrupt blob cleanly.
            mode[0] = "v2"
            r_heal = scanner.scan()
            self.assertEqual(r_heal["health"]["health_status"], "degraded")
            self.assertEqual(scanner.snapshots.try_load(sem_hash_v2)[1], "")

            # 4. Subsequent scan v3 recovers cleanly to healthy!
            mode[0] = "v3"
            r_ok = scanner.scan()
            self.assertEqual(r_ok["health"]["health_status"], "healthy")
            self.assertTrue(r_ok["health"]["deep_inspection_ok"])
            self.assertEqual(r_ok["health"]["coverage_completeness"], 1.0)
            self.assertTrue(any(e["event_type"] == "model_availability_changed" for e in r_ok["events"]))


if __name__ == "__main__":
    unittest.main()
