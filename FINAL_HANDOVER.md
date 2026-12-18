# ModelPulse — Operational Handover

**Repository:** `statswire/modelpulse`  
**Scope:** Early-discovery intelligence, observation adapter promotion, deterministic verification, Discord alert routing, Cloud Billing checkpoint durability, and scanner performance.  
**Last Updated:** 2026-12-18 UTC

---

## 1. Completed & Deployed Capabilities

### Production Publishing Fix, Discovery Reconciliation & Forensic Lifecycle (`server.py`, `tracker/scanners.py`, `data/antigravity_forensic_lifecycle.json`)
- **Isolated Worktree Rebase & Path Ownership (`server.py`):** Replaced in-place `git rebase origin/main` in `_safe_rebase_push()` with an isolated detached temporary `git worktree` (no `--autostash`, no force-push to `main`), resolving the production stall caused by tracked unstaged `data/feed-manifest.json` and concurrent dual-lane writes.
  - `_publish_if_needed()` now explicitly stages `data/feed-manifest.json` and daemon-only daily history files (`data/history/{benchmarks,openrouter,pricing}_daily.jsonl`), excludes all `observations.yml`-owned files (`_is_observation_owned()`), checks `git commit` return codes, and keeps `state["pending_publish"] = True` on commit/push failure.
  - `_resolve_rebased_conflict_file()` enforces `--ours` upstream preservation for observation-owned paths (`docs/data/observations.json`, `data/history/observations_archive.json.gz`, `docs/data/editorial/*`, `docs/data/model-intelligence.json`, `docs/intelligence.html`, `docs/data/package-history.json`) and performs structured JSON merges for `data/seen_ids.json`, `data/discord_receipts.json`, `data/feed.json`, `docs/data/feed.json`, `data/source_baselines.json`, and daemon `.jsonl` history files.
- **Pending Discovery Reconciliation (`origin/status` -> `main`):** Reconciled `865` cards (`552` stories, `generated_at` `2026-12-18T08:23:46Z`) onto `main`, including 8 authenticated Cloud Billing discoveries (`cloud-billing-vertex-750ab832` Gemini Helium `36` Vertex AI SKUs, Titanium, Neon/Carbon/Argon Cyber Permissive, 3.8 Flash Cyber, and Embedding/Embedding 2 Memory Bank) while preserving `269/269` existing Discord receipts and adding their `_story_alert_marks` into `data/seen_ids.json` so restart emits zero duplicate Discord alerts.
- **Antigravity Forensic Lifecycle & Branch-Cut Guard (`data/antigravity_forensic_lifecycle.json`, `tracker/scanners.py`):** Recorded exact build hashes, `autorun.resolveModelKey` addresses (`0x99651f5` in `010050`, `0x99f2a23` in `110709`, `0x99874e0` in `v2.42.0`), 29-entry `geminimodels.Catalog` placeholder bindings (`M465..M468` -> Neon), full 81-SKU public Helium pricing breakdown (`Global \$1.50 / \$7.50`, `Regional \$1.65 / \$8.25`, `CodeMender Gemini Helium` SKUs, parity with `Gemini 4 Hydrogen`), and cross-surface checks (CLI `1.6.0` PE `.rdata`, IDE Insiders `1.0.20261217120800`, ACP `1.5.32`, SDK `0.1.24`, Marketplace `161` plugins). Added `_record_channel_removals()`, branch-cut divergence guards, and disk-memoized embedded-JSON config extraction/diffing (`extract_antigravity_embedded_config()`, `diff_antigravity_embedded_configs()`, `get_embedded_config_for_build()`) in `AntigravityDesktopScanner` so future `MODEL_PLACEHOLDER_M*` slots, profile changes, and high-signal agent/routing flags emit structured `Model Slot Config` / `Feature Config` insight bullets cleanly.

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
- Expanded to **10 official SDK packages**: `openai-python`, `anthropic-python`, `google-genai-python`, `xai-sdk-python`, `mistralai-python`, `openai-node`, `anthropic-node`, `google-genai-node`, `mistralai-node`, and `google-antigravity`.
- Preserves real npm SHA-512 / SHA-1 digests alongside PyPI SHA-256 digests and tarball/wheel URLs.
- Includes safe static archive identifier extraction (`extract_identifiers_from_archive()`), HTTP `Range` ZIP extraction (`_extract_wheel_members_via_range()`, fetching ~101 KB of `.py` modules out of ~43 MB `.whl` binaries with CRC-32 checks), chronological `identifier_first_seen` index, and $O(\log N)$ binary-search version bisection (`bisect_package_versions()`).

### Deep Antigravity Intelligence (`tracker/scanners.py`, `tracker/stories.py`, `tracker/notifiers.py`, `tracker/changelog_watcher.py`)
- **Verified Helium (`gemini-helium-medium`) & `v2.42.0` Binary Findings:**
  - `v2.41.3` (`2026-12-17T20:06:47Z`, `.rodata` `13,218,752` B, `sha256[:16]=1c05c90f7634d26d`): NO `gemini-helium-medium`.
  - `v2.42.0` (`2026-12-17T21:43:10Z`, `.rodata` `13,391,104` B, `sha256[:16]=a4b3c52f832b06d3`): `gemini-helium-medium` appears as a Go string literal in `.rodata`; no hardcoded context window, output limit, pricing, or named `MODEL_*` enum (`358` named `MODEL_*` enums unchanged).
  - `1.0.20261217110709` Insiders (`2026-12-17T17:07:39Z`, `sha256[:16]=3756a84d9aaeb3dd`): `gemini-helium-medium` absent in mid-day build (present in early `03:27 UTC` Insiders and Stable `v2.42.0`).
  - `GDP_HELIUM` and `GOOGLE_ONE_HELIUM` exist across all three builds as subscription tier enums (not model capabilities).
- **`THINKING_LEVEL_MAX` Public Graduation & New Protos (`v2.42.0`):**
  - In `v2.41.3`, `THINKING_LEVEL_MAX` was gated inside `"GOOGLE_INTERNAL,THINKING_LEVEL_MAX"`; in `v2.42.0`, it promoted out of `GOOGLE_INTERNAL` into the public `ThinkingLevel` enum (`MINIMAL`, `LOW`, `MEDIUM`, `HIGH`, `XHIGH`, `MAX`). Added 5 clean `.proto` files including `learning/genai/api/interactions/proto/interaction_config_update.proto` and `third_party/oneharness/internal/tasks/*`.
- **Historical Antigravity Lead-Time Backtest (43 available builds `v2.15.0`–`v2.42.0`):**
  - `gemini-4-argon`: First Stable `v2.23.0` (`2026-10-12 19:28 UTC`, absent `v2.22.0`) vs launch `2026-10-13` (~1 day pre-launch).
  - `gemini-4-carbon`: Earliest ACP `v1.4.3` (`2026-10-23 19:51 UTC`, 18 days pre-launch); First Stable `v2.31.2` (`2026-11-11 22:01 UTC`, absent `v2.31.1`) vs launch `2026-11-10`.
  - `THINKING_LEVEL_XHIGH`: First Stable `v2.32.0` (`2026-11-13 00:31 UTC`, absent `v2.31.2`) vs Neon `Extra`/`xhigh` launch `2026-11-18` (5 days pre-launch — historical precedent for `THINKING_LEVEL_MAX`).
  - `gemini-4-hydrogen`: First Stable `v2.32.1` (`2026-11-13 23:00 UTC`, absent `v2.32.0`) vs launch `2026-11-12`.
  - `gemini-4-neon`: First Stable `v2.33.1` (`2026-11-20 01:40 UTC`, absent `v2.33.0`) vs launch `2026-11-18`.
  - `gemini-helium-medium`: Insiders `2026-12-17 03:27 UTC` -> Stable `v2.42.0` `2026-12-17 21:43 UTC` (detected `22:56 UTC`; 18h 16m pub delta / 19h 29m detect delta); unannounced.
- **Deployed Antigravity Capabilities:**
  - `extract_antigravity_proto_signals()` (gates `GOOGLE_INTERNAL,*` tokens and `MODEL_PLACEHOLDER_*`, captures public `ThinkingLevel`, named `MODEL_*`, tier enums, and `.proto` paths) + SHA-256 disk memoization for upcoming features & proto signals.
  - Channel-progression lifecycle tracking (`antigravity_lifecycle` in baselines): detects `Insiders -> Stable` graduations, emits dedicated `ag-grad-*` cards & `story-graduation-*` Discord embeds (`alerts:ag-graduation:v1`), and preserves original Insiders leak stories.
  - Official `antigravity-changelog` (`https://antigravity.google/docs/changelog.md`) watcher with cross-tab deduplication.
  - Public observation adapters `antigravity-releases` (`https://antigravity.google/api/releases.json`) and `antigravity-models` (`https://antigravity.google/docs/models.md`).

### Durable Observation History & Promotion Bridge (`tracker/observe.py`, `tracker/engine.py`, `tracker/notifiers.py`)
- Tracks every live poll attempt (including HTTP 304 and unchanged 200 responses) and latency in SQLite `poll_runs`.
- Persists cumulative SQLite state to deterministic Git-tracked `data/history/observations_archive.json.gz` via `--restore-archive` / `--archive` in `.github/workflows/observations.yml` so GitHub Actions cache eviction cannot lose cycle history.
- Enforces per-source `SOURCE_DISCOVERY_PROFILES` across all **32 observation adapters** (**25 `alert_candidate`**, **5 `enrichment_only`**, **2 `observation_only`**):
  - `alert_candidate` (`anthropic-models`, `anthropic-js-models`, `openai-chat`, `openai-responses`, `openai-go-chat`, `openai-js-chat`, `openai-reasoning`, `google-genai-js`, `edge-gallery`, `genkit`, `antigravity-releases`, `antigravity-models`, `xai-models`, `xai-releases`, `xai-ts-models`, `mistral-models`, `mistral-releases`, `meta-models`, `s05`, `s08`, `s09`, `s11`, `p16`, `p17`, `p18`) promote to `alert_enabled` automatically once `status == 'ok'`, `observing_hours >= 3` (spanning 3 distinct live hours), `real_changes >= 1` (`event IN ('first_observed', 'changed')`, never `'seed'`), and independent card corroboration are met. Only post-seed deltas enter `promotable_events` -> `TrackerEngine._load_promoted_observation_cards()`.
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
  - `python -m unittest discover -s tests`: **394 tests run**, **393 passed**, **0 failures**, **1 skipped** (`tests/test_intelligence.py` line 512 opt-in `MODEL_TRACKER_REPLAY=1`). Includes 5 new real-git regression tests in [tests/test_server_publish.py](tests/test_server_publish.py) and 3 new forensic/branch-cut/embedded-config tests in [tests/test_antigravity_intelligence.py](tests/test_antigravity_intelligence.py).
- **Live Antigravity Isolated Smoke Verification:**
  - `antigravity-releases` (`status: ok`, `20` records, `1.75s`), `antigravity-models` (`status: ok`, `11` records, `1.05s`), `antigravity.google/docs/changelog.md` (`HTTP 200`, `60` unique entries across 5 surfaces), `google-antigravity` `0.1.24` Range `.whl` extraction (`101,250` bytes `.py` fetched, extracted `gemini-4-hydrogen`, `gemini-3.1-flash-lite-image`, `ThinkingLevel:{MINIMAL,LOW,MEDIUM,HIGH,EXTRA_HIGH}`).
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
| Authenticated GCP Cloud Billing & Quotas APIs (`cloudbilling`, `cloudquotas`) | P0 | **Monitoring in CI** | User enabled both APIs on GCP project; waiting on active `ModelPulse Automated Diff Scanner` CI cycle to confirm `HTTP 200` convergence. |
| Promoted adapter live transition | P1 | **Waiting on 3h cycle accumulation** | Promotion bridge deployed; healthy `alert_candidate` adapters need 3 distinct live hours + 1 post-seed delta in CI `observations.yml` (backed by `observations_archive.json.gz`). |
| Full historical SDK archive backfill (older than latest 25 releases) | P2 | **Incremental** | `observations.yml` progressively inspects uninspected tarballs (`--inspect-archives --max-archives 12` per cycle). |
