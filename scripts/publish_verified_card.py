"""Inject a primary-source verified model card into ModelPulse UI feed & optionally dispatch to Discord."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import pathlib
import sys
from typing import Any, Dict, List

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tracker import engine as engine_mod
from tracker import novelty as novelty_mod
from tracker import stories as story_mod
from tracker.feeds import write_syndication_feeds
from tracker.model_pages import write_feed_manifest, write_model_pages, write_outcomes_page
from tracker.notifiers import build_story_embed
from tracker.pricing import get_pricing_catalog


def _csv_list(raw: str) -> List[str]:
    return [x.strip().lower() for x in (raw or "").split(",") if x.strip()]


def build_verified_card(args: argparse.Namespace) -> Dict[str, Any]:
    now_iso = (args.detected_at or "").strip() or datetime.now(timezone.utc).isoformat()
    sig = hashlib.sha256(f"{args.provider_slug}:{args.model_id}".encode("utf-8")).hexdigest()[:8]
    card_id = f"verified-{args.provider_slug}-{sig}"
    card: Dict[str, Any] = {
        "id": card_id,
        "category": "official-release" if args.kind == "release" else "cli-sdk-diff",
        "scanner": "docs-radar",
        "card_headline": args.headline.strip(),
        "header": f"{args.source_label.upper()} · {args.provider_name.upper()}",
        "title": args.headline.strip(),
        "subtitle": f"Verified via {args.source_label}",
        "build_label": args.source_label,
        "build_transition": "+1 new identifier",
        "models": [{"id": args.model_id.strip(), "name": args.model_name.strip()}],
        "evidence": args.evidence.strip(),
        "source_text": f"verified {args.source_label}.",
        "disclaimer_1": "",
        "disclaimer_2": "",
        "provider_name": args.provider_name.strip().upper(),
        "provider_slug": args.provider_slug.strip().lower(),
        "accent_color": args.accent_color.strip() or "#06b6d4",
        "links": [{"label": args.source_label, "url": args.link_url.strip()}],
        "detected_at": now_iso,
        "first_seen": now_iso,
        "updated_at": now_iso,
        "manual_verified": True,
    }
    if args.context_length and int(args.context_length) > 0:
        card["context_length"] = int(args.context_length)
    in_mods = _csv_list(args.input_modalities)
    out_mods = _csv_list(args.output_modalities)
    if in_mods:
        card["input_modalities"] = in_mods
    if out_mods:
        card["output_modalities"] = out_mods
    if args.note and args.note.strip():
        card["card_notes"] = [args.note.strip()]
    return card


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-id", required=True)
    ap.add_argument("--model-name", required=True)
    ap.add_argument("--provider-slug", required=True)
    ap.add_argument("--provider-name", required=True)
    ap.add_argument("--accent-color", default="#06b6d4")
    ap.add_argument("--headline", default="")
    ap.add_argument("--source-label", default="Official API News")
    ap.add_argument("--evidence", default="")
    ap.add_argument("--link-url", default="")
    ap.add_argument("--kind", default="leak", choices=["leak", "release"])
    ap.add_argument("--context-length", type=int, default=0)
    ap.add_argument("--input-modalities", default="text")
    ap.add_argument("--output-modalities", default="text")
    ap.add_argument("--note", default="")
    ap.add_argument("--detected-at", default="")
    ap.add_argument("--send-discord", action="store_true")
    args = ap.parse_args()

    if not args.headline.strip():
        args.headline = f"New {args.provider_name.strip()} Model"

    card = build_verified_card(args)
    feed_path = engine_mod.FEED_FILE
    docs_feed_path = engine_mod.DOCS_FEED_FILE
    if not feed_path.exists():
        raise FileNotFoundError(f"Missing {feed_path}")

    feed = json.loads(feed_path.read_text(encoding="utf-8"))
    previous_stories = feed.get("stories") or []
    all_cards: List[Dict[str, Any]] = [c for c in (feed.get("cards") or []) if c.get("id") != card["id"]]
    all_cards.insert(0, card)

    now = datetime.now(timezone.utc)
    catalog = novelty_mod.get_catalog()
    pricing_catalog = get_pricing_catalog()
    stories = story_mod.build_stories(all_cards, catalog, now=now, pricing_catalog=pricing_catalog)

    deliveries = {s["id"]: s["discord_alerted_at"] for s in previous_stories if s.get("discord_alerted_at")}
    target_story = None
    for s in stories:
        if s["id"] in deliveries:
            s["discord_alerted_at"] = deliveries[s["id"]]
        s["x_post_text"] = story_mod.story_x_text(s)
        if card["id"] in (s.get("card_ids") or []) or any(
            (m.get("id") or "").lower() == args.model_id.strip().lower() for m in (s.get("models") or [])
        ):
            target_story = s

    if target_story is None:
        raise RuntimeError(f"Failed to locate built story for {args.model_id}")

    # Preserve our verified specs/notes/headline on the built story so PNG & Discord card render crisply
    target_story["card_headline"] = card["card_headline"]
    if card.get("context_length"):
        target_story["context_length"] = card["context_length"]
    if card.get("input_modalities"):
        target_story["input_modalities"] = card["input_modalities"]
    if card.get("output_modalities"):
        target_story["output_modalities"] = card["output_modalities"]
    if card.get("card_notes"):
        target_story["card_notes"] = card["card_notes"]

    engine = engine_mod.ModelTrackerEngine(github_user=os.environ.get("GITHUB_USER", "statswire"))
    seen_ids = engine.load_seen_ids()
    marks = engine_mod._story_alert_marks(target_story)
    discord_sent = False
    if args.send_discord and os.environ.get("DISCORD_WEBHOOK_URL"):
        if not (marks <= seen_ids):
            discord_sent = engine._deliver_item(target_story, marks, build_story_embed)
            if discord_sent:
                card["discord_alerted_at"] = target_story.get("discord_alerted_at")
                seen_ids.add(card["id"])
                seen_ids |= marks
                engine.save_seen_ids(seen_ids)
        else:
            print(f"[publish_verified_card] Already alerted for {target_story['id']} — skipping duplicate Discord post.")
    else:
        seen_ids.add(card["id"])
        seen_ids |= marks
        engine.save_seen_ids(seen_ids)

    day_ago = (now - timedelta(hours=24)).isoformat()
    feed["generated_at"] = now.isoformat()
    feed["scan_completed_at"] = now.isoformat()
    feed["stories"] = stories
    feed["cards"] = all_cards
    stats = feed.get("stats") or {}
    stats["stories"] = len(stories)
    stats["leaks"] = sum(1 for s in stories if s.get("kind") == "leak")
    stats["releases"] = sum(1 for s in stories if s.get("kind") == "release")
    stats["stories_24h"] = sum(1 for s in stories if (s.get("updated_at") or "") >= day_ago)
    stats["total_cards"] = len(all_cards)
    feed["stats"] = stats

    feed_json = json.dumps(feed, indent=2, ensure_ascii=False)
    feed_path.write_text(feed_json, encoding="utf-8", newline="\n")
    docs_feed_path.write_text(feed_json, encoding="utf-8", newline="\n")
    write_syndication_feeds(feed, engine_mod.DOCS_DATA_DIR.parent)
    write_feed_manifest(
        feed_json.encode("utf-8"),
        feed,
        [engine_mod.DOCS_DATA_DIR / "feed-manifest.json", engine_mod.DATA_DIR / "feed-manifest.json"],
    )
    write_model_pages(stories, engine_mod.DOCS_DATA_DIR.parent)
    write_outcomes_page(stories, engine_mod.DOCS_DATA_DIR.parent)

    print(
        f"[publish_verified_card] Published story={target_story['id']} card={card['id']} "
        f"model={args.model_id} discord_sent={discord_sent}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
