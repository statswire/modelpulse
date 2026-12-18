"""Regression tests for isolated worktree rebase/push in server._safe_rebase_push."""

import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import server


def _git(cwd: pathlib.Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=60,
        check=check,
    )


def _setup_repos(base: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    origin = base / "origin.git"
    origin.mkdir(parents=True, exist_ok=True)
    _git(origin, "init", "--bare", "-q")

    seed = base / "seed"
    _git(base, "clone", "-q", str(origin), str(seed))
    _git(seed, "checkout", "-b", "main", "-q", check=False)
    _git(seed, "config", "user.name", "Seed Bot")
    _git(seed, "config", "user.email", "seed@example.com")

    (seed / "data" / "history").mkdir(parents=True, exist_ok=True)
    (seed / "docs" / "data" / "editorial").mkdir(parents=True, exist_ok=True)
    (seed / "tracker").mkdir(parents=True, exist_ok=True)

    (seed / "data" / "feed.json").write_text(
        json.dumps({"cards": [{"id": "base-card", "detected_at": "2026-12-17T00:00:00+00:00"}], "stories": [], "stats": {"total_cards": 1, "stories": 0}}),
        encoding="utf-8",
    )
    (seed / "docs" / "data" / "feed.json").write_text(
        (seed / "data" / "feed.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (seed / "data" / "feed-manifest.json").write_text('{"sha256":"base"}', encoding="utf-8")
    (seed / "docs" / "data" / "feed-manifest.json").write_text('{"sha256":"base"}', encoding="utf-8")
    (seed / "data" / "seen_ids.json").write_text('["base-card"]', encoding="utf-8")
    (seed / "data" / "discord_receipts.json").write_text('{"001":{"item_id":"story-base"}}', encoding="utf-8")
    (seed / "data" / "source_baselines.json").write_text(
        json.dumps({
            "cloud_billing_skus": {
                "seen_model_families": ["gemini-4-neon"],
                "skus": {"SKU-0": {"description": "base"}},
                "sku_counts": {"gemini-4-neon": 1},
            },
            "antigravity_lifecycle": {},
        }),
        encoding="utf-8",
    )
    (seed / "data" / "history" / "observations_archive.json.gz").write_bytes(b"ARCHIVE-V1")
    (seed / "docs" / "data" / "observations.json").write_text('{"cycle":1}', encoding="utf-8")
    (seed / "docs" / "data" / "editorial" / "daily-releases.json").write_text('{"days":1}', encoding="utf-8")
    (seed / "tracker" / "engine.py").write_text("VERSION = 1\n", encoding="utf-8")

    _git(seed, "add", ".")
    _git(seed, "commit", "-q", "-m", "init")
    _git(seed, "push", "-q", "-u", "origin", "main")
    _git(origin, "symbolic-ref", "HEAD", "refs/heads/main")

    obs = base / "obs"
    daemon = base / "daemon"
    _git(base, "clone", "-q", "-b", "main", str(origin), str(obs))
    _git(base, "clone", "-q", "-b", "main", str(origin), str(daemon))
    for repo, name in ((obs, "Obs Bot"), (daemon, "Daemon Bot")):
        _git(repo, "config", "user.name", name)
        _git(repo, "config", "user.email", f"{name.lower().replace(' ', '')}@example.com")

    return origin, obs, daemon


class ServerPublishTests(unittest.TestCase):
    def test_dirty_worktree_and_concurrent_observation_commit_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, obs, daemon = _setup_repos(pathlib.Path(tmp))

            # Concurrent observation workflow pushes upstream commit
            (obs / "docs" / "data" / "observations.json").write_text('{"cycle":2}', encoding="utf-8")
            (obs / "data" / "history" / "observations_archive.json.gz").write_bytes(b"ARCHIVE-V2")
            _git(obs, "add", "docs/data/observations.json", "data/history/observations_archive.json.gz")
            _git(obs, "commit", "-q", "-m", "data: publish source-linked observation export")
            _git(obs, "push", "-q", "origin", "main")

            # Daemon commits feed update locally
            (daemon / "data" / "feed.json").write_text(
                json.dumps({"cards": [{"id": "base-card", "detected_at": "2026-12-17T00:00:00+00:00"}, {"id": "daemon-card", "detected_at": "2026-12-18T08:00:00+00:00"}], "stories": [], "stats": {"total_cards": 2, "stories": 0}}),
                encoding="utf-8",
            )
            _git(daemon, "add", "data/feed.json")
            _git(daemon, "commit", "-q", "-m", "chore(feed): update detected model diffs")

            # Unstaged tracked manifest + concurrent background scan write to feed.json sit in worktree!
            (daemon / "data" / "feed-manifest.json").write_text('{"sha256":"unstaged-dirty"}', encoding="utf-8")
            (daemon / "data" / "feed.json").write_text('{"cards":[{"id":"live-scan-dirty"}],"stories":[]}', encoding="utf-8")

            ok = server._safe_rebase_push(daemon)
            self.assertTrue(ok)

            # Dirty unstaged writes in daemon worktree remained completely untouched
            self.assertEqual((daemon / "data" / "feed-manifest.json").read_text(encoding="utf-8"), '{"sha256":"unstaged-dirty"}')
            self.assertIn("live-scan-dirty", (daemon / "data" / "feed.json").read_text(encoding="utf-8"))
            # Clean upstream observation export synced into daemon worktree
            self.assertEqual((daemon / "docs" / "data" / "observations.json").read_text(encoding="utf-8"), '{"cycle":2}')

            # Both upstream observation commit and daemon commit live linearly on origin/main
            log_out = _git(daemon, "log", "-n", "3", "--format=%s", "origin/main").stdout.splitlines()
            self.assertEqual(log_out[:2], ["chore(feed): update detected model diffs", "data: publish source-linked observation export"])

            # Temp worktree was cleanly removed
            wt_lines = [ln for ln in _git(daemon, "worktree", "list", "--porcelain").stdout.splitlines() if ln.startswith("worktree ")]
            self.assertEqual(len(wt_lines), 1)

    def test_concurrent_feed_seen_ids_and_receipts_merge_preserves_both_sides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, obs, daemon = _setup_repos(pathlib.Path(tmp))

            # Upstream side advances feed, seen_ids, discord_receipts, and baselines
            (obs / "data" / "seen_ids.json").write_text(json.dumps(["base-card", "up-card"]), encoding="utf-8")
            (obs / "data" / "discord_receipts.json").write_text(
                json.dumps({"001": {"item_id": "story-base"}, "111": {"item_id": "story-up"}}),
                encoding="utf-8",
            )
            (obs / "data" / "feed.json").write_text(
                json.dumps({
                    "cards": [
                        {"id": "up-card", "detected_at": "2026-12-18T05:00:00+00:00", "discord_alerted_at": "2026-12-18T05:01:00+00:00"},
                        {"id": "base-card", "detected_at": "2026-12-17T00:00:00+00:00"},
                    ],
                    "stories": [{"id": "story-up", "discord_alerted_at": "2026-12-18T05:01:00+00:00"}],
                    "stats": {"total_cards": 2, "stories": 1},
                }),
                encoding="utf-8",
            )
            (obs / "data" / "source_baselines.json").write_text(
                json.dumps({
                    "cloud_billing_skus": {
                        "seen_model_families": ["gemini-4-neon", "gemini-titanium"],
                        "skus": {"SKU-0": {"description": "base"}, "SKU-UP": {"description": "tit"}},
                        "sku_counts": {"gemini-4-neon": 1, "gemini-titanium": 8},
                    },
                    "antigravity_lifecycle": {},
                }),
                encoding="utf-8",
            )
            _git(obs, "add", "data/")
            _git(obs, "commit", "-q", "-m", "upstream feed batch")
            _git(obs, "push", "-q", "origin", "main")

            # Daemon commits independent updates to the same JSON files
            (daemon / "data" / "seen_ids.json").write_text(json.dumps(["base-card", "loc-card"]), encoding="utf-8")
            (daemon / "data" / "discord_receipts.json").write_text(
                json.dumps({"001": {"item_id": "story-base"}, "222": {"item_id": "story-loc"}}),
                encoding="utf-8",
            )
            (daemon / "data" / "feed.json").write_text(
                json.dumps({
                    "cards": [
                        {"id": "loc-card", "detected_at": "2026-12-18T08:00:00+00:00", "discord_alerted_at": "2026-12-18T08:01:00+00:00"},
                        {"id": "base-card", "detected_at": "2026-12-17T00:00:00+00:00"},
                    ],
                    "stories": [{"id": "story-loc", "discord_alerted_at": "2026-12-18T08:01:00+00:00"}],
                    "stats": {"total_cards": 2, "stories": 1},
                }),
                encoding="utf-8",
            )
            (daemon / "data" / "source_baselines.json").write_text(
                json.dumps({
                    "cloud_billing_skus": {
                        "seen_model_families": ["gemini-4-neon", "gemini-helium"],
                        "skus": {"SKU-0": {"description": "base"}, "SKU-LOC": {"description": "he"}},
                        "sku_counts": {"gemini-4-neon": 1, "gemini-helium": 36},
                    },
                    "antigravity_lifecycle": {},
                }),
                encoding="utf-8",
            )
            _git(daemon, "add", "data/")
            _git(daemon, "commit", "-q", "-m", "chore(feed): update detected model diffs")

            self.assertTrue(server._safe_rebase_push(daemon))

            seen_pushed = set(json.loads(_git(daemon, "show", "origin/main:data/seen_ids.json").stdout))
            self.assertEqual(seen_pushed, {"base-card", "up-card", "loc-card"})

            receipts_pushed = json.loads(_git(daemon, "show", "origin/main:data/discord_receipts.json").stdout)
            self.assertEqual(set(receipts_pushed.keys()), {"001", "111", "222"})

            feed_pushed = json.loads(_git(daemon, "show", "origin/main:data/feed.json").stdout)
            self.assertEqual([c["id"] for c in feed_pushed["cards"]], ["loc-card", "up-card", "base-card"])
            self.assertEqual({s["id"] for s in feed_pushed["stories"]}, {"story-up", "story-loc"})

            bl_pushed = json.loads(_git(daemon, "show", "origin/main:data/source_baselines.json").stdout)
            cb = bl_pushed["cloud_billing_skus"]
            self.assertEqual(cb["seen_model_families"], ["gemini-4-neon", "gemini-helium", "gemini-titanium"])
            self.assertEqual(set(cb["skus"].keys()), {"SKU-0", "SKU-UP", "SKU-LOC"})

    def test_observation_owned_conflict_keeps_upstream_ours(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, obs, daemon = _setup_repos(pathlib.Path(tmp))

            (obs / "docs" / "data" / "observations.json").write_text('{"cycle":99,"owner":"observations"}', encoding="utf-8")
            (obs / "data" / "history" / "observations_archive.json.gz").write_bytes(b"ARCHIVE-UPSTREAM")
            _git(obs, "add", "docs/data/observations.json", "data/history/observations_archive.json.gz")
            _git(obs, "commit", "-q", "-m", "obs export")
            _git(obs, "push", "-q", "origin", "main")

            # Simulate accidental conflicting change to observation-owned files in daemon commit
            (daemon / "docs" / "data" / "observations.json").write_text('{"cycle":1,"owner":"stale-daemon"}', encoding="utf-8")
            (daemon / "data" / "history" / "observations_archive.json.gz").write_bytes(b"ARCHIVE-STALE")
            (daemon / "data" / "feed.json").write_text('{"cards":[{"id":"daemon-win"}],"stories":[]}', encoding="utf-8")
            _git(daemon, "add", "docs/data/observations.json", "data/history/observations_archive.json.gz", "data/feed.json")
            _git(daemon, "commit", "-q", "-m", "daemon overlapping commit")

            self.assertTrue(server._safe_rebase_push(daemon))
            self.assertEqual(
                _git(daemon, "show", "origin/main:docs/data/observations.json").stdout,
                '{"cycle":99,"owner":"observations"}',
            )
            arch_bytes = subprocess.check_output(
                ["git", "show", "origin/main:data/history/observations_archive.json.gz"],
                cwd=str(daemon),
            )
            self.assertEqual(arch_bytes, b"ARCHIVE-UPSTREAM")
            self.assertIn("daemon-win", _git(daemon, "show", "origin/main:data/feed.json").stdout)

    def test_code_conflict_aborts_cleanly_without_force_push_and_remains_recoverable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, obs, daemon = _setup_repos(pathlib.Path(tmp))

            (obs / "tracker" / "engine.py").write_text("VERSION = 2\n", encoding="utf-8")
            _git(obs, "add", "tracker/engine.py")
            _git(obs, "commit", "-q", "-m", "upstream code edit")
            _git(obs, "push", "-q", "origin", "main")
            origin_sha = _git(obs, "rev-parse", "origin/main").stdout.strip()

            (daemon / "tracker" / "engine.py").write_text("VERSION = 999\n", encoding="utf-8")
            _git(daemon, "add", "tracker/engine.py")
            _git(daemon, "commit", "-q", "-m", "conflicting local code edit")

            self.assertFalse(server._safe_rebase_push(daemon))
            _git(daemon, "fetch", "-q", "origin", "main")
            self.assertEqual(_git(daemon, "rev-parse", "origin/main").stdout.strip(), origin_sha)
            wt_lines = [ln for ln in _git(daemon, "worktree", "list", "--porcelain").stdout.splitlines() if ln.startswith("worktree ")]
            self.assertEqual(len(wt_lines), 1)
            self.assertFalse((daemon / ".git" / "rebase-merge").exists())

    def test_push_retry_recovers_after_concurrent_remote_advance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, obs, daemon = _setup_repos(pathlib.Path(tmp))

            (obs / "docs" / "data" / "observations.json").write_text('{"cycle":2}', encoding="utf-8")
            _git(obs, "add", "docs/data/observations.json")
            _git(obs, "commit", "-q", "-m", "obs 1")
            _git(obs, "push", "-q", "origin", "main")

            (daemon / "data" / "feed.json").write_text('{"cards":[{"id":"c-retry"}],"stories":[]}', encoding="utf-8")
            _git(daemon, "add", "data/feed.json")
            _git(daemon, "commit", "-q", "-m", "daemon feed commit")

            real_run = subprocess.run
            pushed_race = {"done": False}

            def racing_run(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and cmd[:2] == ["git", "push"] and not pushed_race["done"]:
                    pushed_race["done"] = True
                    # Upstream races ahead right before daemon's first push hits origin!
                    (obs / "docs" / "data" / "editorial" / "daily-releases.json").write_text('{"days":2}', encoding="utf-8")
                    _git(obs, "add", "docs/data/editorial/daily-releases.json")
                    _git(obs, "commit", "-q", "-m", "obs 2 race")
                    _git(obs, "push", "-q", "origin", "main")
                return real_run(cmd, *args, **kwargs)

            with patch("server.subprocess.run", side_effect=racing_run):
                ok = server._safe_rebase_push(daemon, attempts=3)

            self.assertTrue(ok)
            self.assertTrue(pushed_race["done"])
            msgs = _git(daemon, "log", "-n", "3", "--format=%s", "origin/main").stdout.splitlines()
            self.assertEqual(msgs, ["daemon feed commit", "obs 2 race", "obs 1"])


if __name__ == "__main__":
    unittest.main()
