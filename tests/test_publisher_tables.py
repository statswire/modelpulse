"""Offline tests for the reviewed publisher-table parsers."""

import unittest

from tracker.publisher_tables import TABLES, parse_table


FIXTURES = {
    "p16": b"""# Mercury 3

| Model | Context | Max output tokens | Reasoning effort | Promotional input price (USD/1M tokens) | Regular output price (USD/1M tokens) |
|---|---|---:|---|---:|---:|
| `mercury-3` | 1M | 131,072 | instant, low, medium, high | $0.10 | $0.70 |
""",
    "s13": b"""<html><body>
<h2>Supported models</h2>
<table><thead><tr><th>Model</th><th>VS Code</th><th>Copilot CLI</th><th>Cloud agent</th><th>1M context</th><th>Configurable reasoning</th></tr></thead>
<tbody><tr><td>Claude Sonnet 4.6</td><td>Supported</td><td>Supported</td><td>Supported</td><td>Yes</td><td>Yes</td></tr></tbody></table>
</body></html>""",
    "s11": b"""### Gemini Developer API pricing

| Model | Tier | Free tier | Standard input price | Standard output price | Batch input price | Batch output price | Cache-write effective date |
|---|---|---|---:|---:|---:|---:|---|
| `gemini-4-carbon` | Paid | None | USD 4 / 1M tokens | USD 20 / 1M tokens | USD 2 / 1M tokens | USD 10 / 1M tokens | 2027-01-12 |
""",
    "s08": b"""<html><body>
<h2>Global endpoint</h2><h3>Provisioned Throughput</h3>
<table><thead><tr><th>Model</th><th>Endpoint</th><th>Availability</th></tr></thead><tbody>
<tr><td><code>gemini-omni-1.1-flash-preview</code></td><td>Global</td><td>Preview</td></tr>
<tr><td><code>gemini-3.1-pro-preview</code></td><td>Global</td><td>Preview</td></tr>
<tr><td><code>gemini-4-argon</code></td><td>Global</td><td>Available</td></tr>
<tr><td><code>gemini-4-argon</code></td><td>Global</td><td>Available</td></tr>
</tbody></table></body></html>""",
    "s05": b"""<html><body><h2>Model retirement schedule</h2>
<table><thead><tr><th>Model</th><th>Version</th><th>Status</th><th>Release date</th><th>Retirement date</th><th>Replacement</th></tr></thead><tbody>
<tr><td>gpt-4o-mini-tts</td><td>2025-03-20</td><td>Preview</td><td>2025-03-20</td><td>2027-01-20</td><td>gpt-4o-mini-tts</td></tr>
<tr><td>gpt-4o-mini-tts</td><td>2025-12-15</td><td>GA</td><td>2025-12-15</td><td>2027-06-15</td><td>gpt-4o-mini-tts</td></tr>
</tbody></table></body></html>""",
    "s09": b"""## Gemini API deprecations

| Model | Release date | Earliest shutdown | Suggested replacements |
|---|---|---|---|
| `gemini-3.1-flash-tts-preview` | 2026-02-26 | 2026-12-18 | `gemini-3.8-flash-tts`, `gemini-3.8-flash-lite-tts` |
""",
    "p03": b"""<html><body><h2>NIM 2.1.7 support matrix</h2>
<table><thead><tr><th>Model</th><th>NIM version</th><th>Maximum context</th><th>Reasoning output</th><th>Tool calling</th><th>Profile</th><th>GPU</th><th>Precision</th><th>Tensor parallel</th></tr></thead><tbody>
<tr><td><code>reflection/beam-1-0-501b-a23b</code></td><td>2.1.7</td><td>1,048,576</td><td>Enabled</td><td>Enabled by default</td><td>B200 NVFP4 TP4</td><td>B200</td><td>NVFP4</td><td>TP4</td></tr>
</tbody></table></body></html>""",
    "p18": b"""# Arcee Platform pricing

| Model | Input price (USD / 1M tokens) | Output price (USD / 1M tokens) | Cached input price (USD / 1M tokens) |
|---|---:|---:|---:|
| `moonshotai/kimi-k3.1-pro` | $2.00 | $10.00 | $0.20 |
""",
    "p17": b"""<html><body><h2>Complete model library</h2>
<table><thead><tr><th>Model</th><th>Modality</th><th>Context window</th><th>Weights</th></tr></thead><tbody>
<tr><td><code>LFM3-1.7B</code></td><td>Text and agents</td><td>256K</td><td>Download</td></tr>
<tr><td><code>LFM3-VL-2B</code></td><td>Images and video</td><td>128K</td><td>Download</td></tr>
</tbody></table></body></html>""",
    "s07": b"""## Global Standard quotas

| Model | Deployment type | Tier | Version | Requests per minute per 1,000 tokens per minute |
|---|---|---|---|---:|
| `gpt-chat-latest` | Global | Standard | 2026-05-05, 2026-05-28, 2026-06-24 | 10 |
| `gpt-chat-latest` | Global | Standard | 2026-08-06, 2026-10-07 | 1 |
""",
}


class PublisherTablesTests(unittest.TestCase):
    def test_corrected_dates_keep_the_same_lifecycle_identity(self):
        table = b"| Model | Release date | Shutdown date |\n|---|---|---|\n| gemini-a | Jan 1 | May 1 |"
        old, = parse_table("s09", table)
        new, = parse_table("s09", table.replace(b"Jan 1", b"Jan 2"))
        self.assertEqual(old["scope"], new["scope"])
        self.assertNotEqual(old["metadata"], new["metadata"])

    def test_studio_price_header_does_not_consume_first_rate(self):
        from html import escape
        text = """## Gemini Preview {#gemini-preview}
Standard
<table><thead><tr><th>Feature</th><th>Paid Tier, USD</th></tr></thead>
<tbody><tr><th>Input price</th><th>$1.00</th></tr></tbody></table>"""
        price, = parse_table("s11", escape(text).encode())
        self.assertEqual((price["id"], price["kind"]), ("gemini-preview", "pricing"))
        self.assertIn("$1.00", price["metadata"].values())
        changed, = parse_table("s11", escape(text.replace("$1.00", "$2.00")).encode())
        self.assertEqual(price["scope"], changed["scope"])

    EXPECTED_KINDS = {
        "p16": {"pricing", "capability"},
        "s13": {"availability", "capability"},
        "s11": {"pricing"},
        "s08": {"availability"},
        "s05": {"lifecycle"},
        "s09": {"lifecycle"},
        "p03": {"capability", "integration"},
        "p18": {"pricing"},
        "p17": {"capability", "weights"},
        "s07": {"quota"},
    }

    def test_source_registry_is_complete_and_uses_reported_intervals(self) -> None:
        self.assertEqual(
            TABLES,
            {
                "p16": ("https://docs.inceptionlabs.ai/get-started/models", 12),
                "s13": ("https://docs.github.com/en/copilot/reference/ai-models/supported-models", 6),
                "s11": ("https://aistudio.google.com/docs/pricing", 12),
                "s08": ("https://docs.cloud.google.com/gemini/platform/resources/locations", 12),
                "s05": ("https://learn.microsoft.com/en-us/azure/foundry/openai/concepts/model-retirement-schedule", 24),
                "s09": ("https://aistudio.google.com/docs/deprecations", 24),
                "p03": ("https://docs.nvidia.com/nim/large-language-models/reference/support-matrix", 24),
                "p18": ("https://docs.arcee.ai/get-started/pricing.md", 24),
                "p17": ("https://docs.liquid.ai/lfm/models/complete-library", 24),
                "s07": ("https://learn.microsoft.com/en-us/azure/foundry/openai/quotas-limits", 24),
            },
        )

    def test_each_publisher_fixture_has_model_scoped_structured_records(self) -> None:
        for source, payload in FIXTURES.items():
            with self.subTest(source=source):
                records = parse_table(source, payload)
                self.assertTrue(records)
                self.assertTrue(self.EXPECTED_KINDS[source].issubset({r["kind"] for r in records}))
                self.assertTrue(
                    all(set(record) == {"id", "scope", "kind", "metadata"} for record in records)
                )
                self.assertTrue(all(isinstance(record["metadata"], dict) for record in records))
                keys = [(record["id"], record["scope"], record["kind"]) for record in records]
                self.assertEqual(len(keys), len(set(keys)))

    def test_multirow_html_headers_and_rowspans_are_expanded(self) -> None:
        payload = b"""<html><body>
<table><thead>
<tr><th rowspan="2">Model</th><th colspan="2">Deployment</th></tr>
<tr><th>Endpoint</th><th>Availability</th></tr>
</thead><tbody><tr><td>gemini-4-argon</td><td>Global</td><td>Available</td></tr></tbody></table>
</body></html>"""
        row = parse_table("s08", payload)[0]
        self.assertEqual(row["id"], "gemini-4-argon")
        self.assertEqual(row["metadata"]["deployment_endpoint"], "Global")
        self.assertEqual(row["metadata"]["deployment_availability"], "Available")

    def test_inception_pricing_and_reasoning_values_are_preserved(self) -> None:
        records = parse_table("p16", FIXTURES["p16"])
        pricing = next(record for record in records if record["kind"] == "pricing")
        capability = next(record for record in records if record["kind"] == "capability")
        self.assertEqual(pricing["id"], "mercury-3")
        self.assertEqual(pricing["metadata"]["promotional_input_price_usd_1m_tokens"], "$0.10")
        self.assertEqual(capability["metadata"]["context"], "1M")
        self.assertEqual(capability["metadata"]["max_output_tokens"], "131,072")
        self.assertEqual(capability["metadata"]["reasoning_effort"], "instant, low, medium, high")

    def test_client_support_matrix_and_endpoint_context(self) -> None:
        copilot = parse_table("s13", FIXTURES["s13"])
        self.assertIn("availability", {record["kind"] for record in copilot})
        self.assertIn("capability", {record["kind"] for record in copilot})
        support = next(record for record in copilot if record["kind"] == "availability")
        self.assertIn("section=Supported models", support["scope"])
        self.assertEqual(support["metadata"]["copilot_cli"], "Supported")

        locations = parse_table("s08", FIXTURES["s08"])
        self.assertEqual(len(locations), 3)
        argon = next(record for record in locations if record["id"] == "gemini-4-argon")
        self.assertIn("Global endpoint", argon["scope"])
        self.assertIn("Provisioned Throughput", argon["scope"])

    def test_lifecycle_and_quota_rows_keep_version_and_units(self) -> None:
        retirement = parse_table("s05", FIXTURES["s05"])
        self.assertEqual(len(retirement), 2)
        self.assertTrue(all(row["kind"] == "lifecycle" for row in retirement))
        self.assertEqual(
            {row["metadata"]["status"] for row in retirement},
            {"Preview", "GA"},
        )
        self.assertEqual(
            {row["metadata"]["retirement_date"] for row in retirement},
            {"2027-01-20", "2027-06-15"},
        )

        quotas = parse_table("s07", FIXTURES["s07"])
        self.assertEqual({row["kind"] for row in quotas}, {"quota"})
        self.assertEqual(
            {row["metadata"]["requests_per_minute_per_1_000_tokens_per_minute"] for row in quotas},
            {"10", "1"},
        )
        self.assertEqual({row["metadata"]["tier"] for row in quotas}, {"Standard"})

    def test_pricing_checkpoint_and_nim_profile_fields_are_structured(self) -> None:
        arcee = next(row for row in parse_table("p18", FIXTURES["p18"]) if row["kind"] == "pricing")
        self.assertEqual(arcee["id"], "moonshotai/kimi-k3.1-pro")
        self.assertEqual(arcee["metadata"]["cached_input_price_usd_1m_tokens"], "$0.20")

        liquid = parse_table("p17", FIXTURES["p17"])
        self.assertEqual({row["id"] for row in liquid}, {"LFM3-1.7B", "LFM3-VL-2B"})
        self.assertEqual(
            {row["metadata"]["context_window"] for row in liquid if row["kind"] == "capability"},
            {"256K", "128K"},
        )
        self.assertIn("weights", {row["kind"] for row in liquid})

        nim = parse_table("p03", FIXTURES["p03"])
        self.assertIn("capability", {row["kind"] for row in nim})
        integration = next(row for row in nim if row["kind"] == "integration")
        self.assertIn("version=2.1.7", integration["scope"])
        self.assertIn("profile=B200 NVFP4 TP4", integration["scope"])

    def test_duplicate_rows_are_deduplicated_and_unrelated_tables_ignored(self) -> None:
        rows = parse_table("s08", FIXTURES["s08"])
        argon = [row for row in rows if row["id"] == "gemini-4-argon"]
        self.assertEqual(len(argon), 1)

        unrelated = b"| Product | Notes |\n|---|---|\n| model alpha | unrelated |\n"
        with self.assertRaisesRegex(ValueError, "no recognizable model rows"):
            parse_table("p18", unrelated)

    def test_malformed_responses_and_unknown_sources_fail_loudly(self) -> None:
        for payload in (b"", b"not a table", b"\xff"):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    parse_table("p16", payload)
        with self.assertRaisesRegex(ValueError, "malformed Markdown table row"):
            parse_table("p18", b"| Model | Price |\n|---|---|\n| alpha | $1 | extra |\n")
        with self.assertRaisesRegex(ValueError, "malformed HTML table row"):
            parse_table(
                "s08",
                b"<table><tr><th>Model</th><th>Availability</th></tr><tr><td>alpha</td></tr></table>",
            )
        with self.assertRaisesRegex(ValueError, "unclosed table"):
            parse_table("s08", b"<table><tr><th>Model</th><th>Status</th></tr>")
        with self.assertRaisesRegex(ValueError, "unknown publisher table source"):
            parse_table("unknown", FIXTURES["p16"])
        with self.assertRaises(TypeError):
            parse_table("p16", "not bytes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
