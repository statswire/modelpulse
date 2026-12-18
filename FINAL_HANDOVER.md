# ModelPulse — Operational Handover

**Repository:** `statswire/modelpulse`  
**Scope:** Early-discovery intelligence, observation adapter promotion, deterministic verification, Discord alert routing, Cloud Billing checkpoint durability, and scanner performance.  
**Last Updated:** 2026-12-18 UTC

---

## 1. Completed & Deployed Capabilities

### Core Feed, Intelligence & Editorial Pipeline
- Exact source-linked model intelligence directory ([docs/intelligence.html](docs/intelligence.html)) and structured exports ([docs/data/model-intelligence.json](docs/data/model-intelligence.json)).
- Editorial exports ([docs/data/editorial/editorial-discoveries.json](docs/data/editorial/editorial-discoveries.json), [daily-releases.json](docs/data/editorial/daily-releases.json), [historical-chart-data.json](docs/data/editorial/historical-chart-data.json), [follow-ups.json](docs/data/editorial/follow-ups.json)).
- Deterministic 10-class subject verification (`official_release`, `official_announcement`, `technical_pre_release`, `unconfirmed_signal`, `model_alias`, `model_family`, `capability_change`, `pricing_change`, `availability_change`, `hosted_offer`) in `tracker/model_intelligence.py`.
- Cross-source identity ledger (`IdentityLedger` + `tracker/publisher_evidence.py`) with AWS Bedrock inference-profile parsing and GCP quota dimension tracking (`limit_kinds`, `token_types`, `serving_modes`, `regions_changed`).

### Early-Discovery Observation Adapters (`tracker/technical_artifacts.py`, `tracker/publisher_tables.py`)
- Repaired previously failing adapters (`ValueError` from HTML/duplicate keys):
  - `xai-releases` -> `https://docs.grok.com/developers/release-notes.md`
  - `mistral-releases` -> `https://docs.mistral.ai/llms/resources/release-notes/llms.txt`
- Added 5 new direct primary-source adapters:
  - `xai-models` (`https://docs.grok.com/developers/models.md` — Grok context windows, long-context tiers & pricing)
  - `mistral-models` (`https://docs.mistral.ai/llms/models/llms.txt` — Mistral model IDs, aliases, context windows & MoE parameter metadata)
  - `anthropic-js-models` (`anthropics/anthropic-sdk-typescript` `Model` union — cross-language TS parity)
  - `xai-ts-models` (`xai-org/xai-sdk-ts` `KnownModelId` union)
  - `google-genai-js` (`@google/genai` npm tarball — `ThinkingLevel` enum + `gemini-*` literals, SHA-512 verified without code execution)

### Historical SDK Package Backfill & Bisection (`tracker/package_history.py`)
- Expanded from 4 to **9 official SDK packages**: `openai-python`, `anthropic-python`, `google-genai-python`, `xai-sdk-python`, `mistralai-python`, `openai-node`, `anthropic-node`, `google-genai-node`, `mistralai-node`.
- Preserves real npm SHA-512 / SHA-1 digests alongside PyPI SHA-256 digests and tarball URLs.
- Includes safe static archive identifier extraction (`extract_identifiers_from_archive()`), chronological `identifier_first_seen` index (`first_appeared_at`, `first_appeared_version`, `first_appeared_digest`), and $O(\log N)$ binary-search version bisection (`bisect_package_versions()`).

### Durable Observation History & Promotion Bridge (`tracker/observe.py`, `tracker/engine.py`, `tracker/notifiers.py`)
- Tracks every live poll attempt (including HTTP 304 and unchanged 200 responses) and latency in SQLite `poll_runs`.
- Persists cumulative SQLite state to deterministic Git-tracked `data/history/observations_archive.json.gz` via `--restore-archive` / `--archive` in `.github/workflows/observations.yml` so GitHub Actions cache eviction cannot lose cycle history.
- Enforces per-source `SOURCE_DISCOVERY_PROFILES` across all **30 observation adapters** (**23 `alert_candidate`**, **5 `enrichment_only`**, **2 `observation_only`**):
  - `alert_candidate` (`anthropic-models`, `anthropic-js-models`, `openai-chat`, `openai-responses`, `openai-go-chat`, `openai-js-chat`, `openai-reasoning`, `google-genai-js`, `edge-gallery`, `genkit`, `xai-models`, `xai-releases`, `xai-ts-models`, `mistral-models`, `mistral-releases`, `meta-models`, `s05`, `s08`, `s09`, `s11`, `p16`, `p17`, `p18`) promote to `alert_enabled` automatically once `status == 'ok'`, `observing_hours >= 3` (spanning 3 distinct live hours), `real_changes >= 1` (`event IN ('first_observed', 'changed')`, never `'seed'`), and independent card corroboration are met. Only post-seed deltas enter `promotable_events` -> `TrackerEngine._load_promoted_observation_cards()`.
  - `enrichment_only` (`bedrock-cdk`, `workers`, `s07`, `s13`, `p03`) remain non-alerting enrichment to avoid multi-tenant reseller churn.
  - `observation_only` (`tiktoken`, `whisper`) remain non-model reference mappings (tokenizer/checkpoint tables).
- Wired `notify_verified_follow_ups()` with anti-flood migration marker (`alerts:followups:v1`) and category-specific Discord embeds (`build_verified_follow_up_embed`) + suppressed duplicate Discord re-alerts when an already-released story (`#release` + model marks seen) gains secondary aggregator cards.

### Cloud Billing Durability & Scanner Performance (`tracker/scanners.py`, `tracker/intelligence.py`, `.github/workflows/model-tracker.yml`)
- Extended keyless public Cloud Billing checkpoint retention (`4h -> 12h`), raised production page budget (`32 -> 64` per cycle while keeping default `32` in unit-test helper), and added `public-billing-checkpoint` artifact restore/upload (`if: always()`) in `.github/workflows/model-tracker.yml` so push cancellations preserve collected billing pages instead of resetting to page 32. Fail-closed verification (`checksum`, page-0 `head` validation, `verify_only` pass) remains strictly enforced.
- Added parsed `.rodata` memoization in `AntigravityDesktopScanner`, 30-min negative 404 cache + 8-worker `HEAD` concurrency in `AntigravityAcpScanner`, parallel `ThreadPoolExecutor` fetches + SHA-256 parse skip in `DocsAndGlobalRegistryScanner`, and ZIP central-directory CRC/size `.toml` caching in `ModelsDevGitScanner`.

---

## 2. Measured Verification & Benchmarks (Pre-Push)
- **Full Regression Test Suites:**
  - `node --test tests/feed-selection.test.js`: **1/1 passed** (`0` failed, `0` skipped).
  - `python -m unittest discover -s tests`: **380 tests run**, **379 passed**, **0 failures**, **1 skipped** (`tests/test_intelligence.py` line 512 opt-in `MODEL_TRACKER_REPLAY=1`).
- **Live Adapter Smoke Check (isolated temp DB, 7 fixed/new sources):**
  - `xai-releases` (`28` records, `2.36s`), `mistral-releases` (`110` records, `2.08s`), `xai-models` (`21` records, `6.99s`), `mistral-models` (`120` records, `1.19s`), `anthropic-js-models` (`19` records, `1.94s`), `xai-ts-models` (`9` records, `1.28s`), `google-genai-js` (`8` records, `5.48s`) — all `status: ok`.
- **Live Package History Check:** 9 SDKs fetched, 27 latest releases, 12/12 npm releases with SHA-512 digests, 139 identifiers indexed.
- **Micro-benchmarks:**
  - `AntigravityDesktopScanner` 8x 3.5 MB `.rodata` extraction: `5.502s` uncached -> `0.0060s` warm cached.
  - `ModelsDevGitScanner` 1,500-TOML ZIP parse: `0.205s` cold -> `0.065s` CRC/size warm cache (skips `tomllib.loads()` on unchanged files).

---

## 3. Remaining Backlog & External Blockers

| Item | Priority | Status | Notes |
| :--- | :---: | :--- | :--- |
| Public Cloud Billing `public_complete_at` convergence | P0 | **Monitoring in CI** | Checkpoint durability & `always()` artifact persistence deployed; needs live CI cycles to finish remaining pages cleanly without `catalog_changed`. |
| Authenticated GCP Cloud Billing Catalog API (`cloudbilling.googleapis.com`) | P0 | **External blocker** | `SERVICE_DISABLED` / permission error on configured GCP project; requires enabling Cloud Billing API on the authorized GCP project. |
| Promoted adapter live transition | P1 | **Waiting on 3h cycle accumulation** | Promotion bridge deployed; healthy `alert_candidate` adapters need 3 distinct live hours + 1 post-seed delta in CI `observations.yml` (backed by `observations_archive.json.gz`). |
| Full historical SDK archive backfill (older than latest 25 releases) | P2 | **Incremental** | `observations.yml` progressively inspects uninspected tarballs (`--inspect-archives --max-archives 12` per cycle). |
