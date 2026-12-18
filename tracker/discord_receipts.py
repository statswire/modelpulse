"""Durable, token-free delivery records shared by the scanner and moderator CLI."""

import json
from pathlib import Path
from tracker.state import exclusive, replace_text


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def write_json(path: Path, value) -> None:
    replace_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def record_delivery(path, message_id, item, marks, delivered_at):
    receipt = {
        "item_id": item["id"],
        "evidence_ids": list(item.get("card_ids", [item["id"]])),
        "marks": sorted(marks),
        "delivered_at": delivered_at,
    }
    if item.get("artifact_sha256"):
        receipt["artifact_sha256"] = item["artifact_sha256"]
    with exclusive(path):
        records = read_json(path, {})
        records[message_id] = receipt
        write_json(path, records)
