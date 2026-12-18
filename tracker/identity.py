"""Typed evidence and reversible, publisher-scoped release associations."""
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable
from urllib.parse import urlparse

from tracker.health import timestamp
from tracker.publisher_evidence import ANNOUNCEMENTS, PUBLIC_LINKS, PUBLISHER_HOSTS


NON_MODELS = frozenset({"model_family", "reasoning_capability", "feature_flag",
                        "subscription_identifier", "product_release"})
SUBJECTS = NON_MODELS | {"model", "model_variant", "weight_repository", "hosted_offer"}


def subject(card: dict[str, Any], model: dict[str, Any]) -> str:
    explicit = model.get("subject_type") or card.get("subject_type")
    if explicit in SUBJECTS:
        return explicit
    scanner = card.get("scanner")
    mid = str(model.get("id") or "").lower()
    cid = str(card.get("id") or "")
    if (cid.startswith("google-schema-thinking-") or mid.startswith("thinking-level-")
            or (cid.startswith("chatgpt-workspace-cap-") and ".reasoning." in mid)):
        return "reasoning_capability"
    if (card.get("is_feature_rpc") or card.get("category") == "feature-rpc-diff"
            or cid.startswith("chatgpt-workspace-cap-") or scanner == "codex-features-insights"):
        return "feature_flag"
    if model.get("subscription_id") or mid.startswith(("subscription:", "subscription/", "subscription-")):
        return "subscription_identifier"
    if card.get("cli_insights") or card.get("category") == "product-release":
        return "product_release"
    if scanner in {"huggingface", "modelscope"}:
        return "weight_repository"
    if scanner in {"openrouter", "gateway-radar", "zai-gateway", "cloud-catalog"}:
        return "hosted_offer"
    return "model"


@dataclass(frozen=True)
class Association:
    provider: str
    resource: str
    variant: str
    proof: str
    observed_at: str
    relation: str = "weights_of"
    valid_from: str = ""
    valid_until: str = ""
    revoked_at: str = ""


def publisher_links(rows: Iterable[dict], hosts: dict[str, set[str]]) -> tuple[Association, ...]:
    """Import reviewed publisher links. Untrusted feed content cannot self-approve."""
    edges = []
    for row in rows:
        proof = urlparse(row["proof"])
        if proof.scheme != "https" or proof.hostname not in hosts.get(row["provider"], set()):
            raise ValueError("Unreviewed publisher host")
        for relation in ("weights_of", "alias_of", "offered_as"):
            for resource in row.get(relation, []):
                if relation == "weights_of":
                    link = urlparse(resource)
                    resource = link.path.strip("/")
                    if (link.scheme != "https" or link.hostname != "huggingface.co"
                            or resource.count("/") != 1 or not all(resource.split("/"))):
                        raise ValueError("Expected exact publisher-linked weight repository")
                edges.append(Association(row["provider"], resource, row["variant"], row["proof"],
                                         row["observed_at"], relation, row.get("valid_from", ""),
                                         row.get("valid_until", ""), row.get("revoked_at", "")))
    return tuple(edges)


REVIEWED = publisher_links(PUBLIC_LINKS, PUBLISHER_HOSTS)


def announcement(provider: str, group: str, now: datetime) -> dict | None:
    matches = []
    for row in ANNOUNCEMENTS:
        if row["provider"] != provider or row["subject"] != group:
            continue
        url = urlparse(row["url"])
        published = timestamp(row["published_at"])
        if (url.scheme != "https" or url.hostname not in PUBLISHER_HOSTS.get(provider, set())
                or not published or published > now):
            continue
        matches.append(dict(row, reviewed=True))
    return matches[0] if len(matches) == 1 else None


def associations(now: datetime, records: Iterable[Association]) -> dict[tuple[str, str], Association]:
    active: dict[tuple[str, str], Association] = {}
    conflicts = set()
    for edge in records:
        proof = urlparse(edge.proof)
        if (edge.relation not in {"weights_of", "alias_of", "offered_as"}
                or not edge.provider or not edge.variant or not edge.resource
                or proof.scheme != "https" or not proof.hostname):
            raise ValueError("Invalid identity decision")
        start = timestamp(edge.observed_at)
        end = timestamp(edge.revoked_at)
        since, until = timestamp(edge.valid_from), timestamp(edge.valid_until)
        if (not start or (edge.revoked_at and not end) or (edge.valid_from and not since)
                or (edge.valid_until and not until) or (since and until and since >= until)):
            raise ValueError("Invalid identity review time")
        if start > now or (end and end <= now):
            continue
        key = (edge.provider, edge.resource.casefold())
        if key in active and active[key] != edge:
            conflicts.add(key)
        else:
            active[key] = edge
    return {key: value for key, value in active.items() if key not in conflicts}


def resolve(cards: list[dict], now: datetime, decisions: Iterable[Association]) -> list[dict]:
    """Project associations without altering card IDs or the original payload."""
    index = associations(now, decisions)
    repos: dict[str, set[str]] = {}
    for c in cards:
        if c.get("scanner") == "huggingface" and c.get("provider_slug"):
            for m in c.get("models") or []:
                if m.get("id"):
                    repos.setdefault(str(m["id"]).casefold(), set()).add(c["provider_slug"])
    projected = []
    for card in cards:
        models = []
        for item in card.get("models") or []:
            mid = str(item.get("id") or "").casefold()
            role = subject(card, item)
            provider = item.get("publisher_slug") or card.get("provider_slug")
            if card.get("scanner") == "engine-pr-leak" and len(repos.get(mid, ())) == 1:
                provider = next(iter(repos[mid]))
                role = "weight_repository"
            edge = index.get((provider, mid))
            m = dict(item, subject_type=role)
            if (edge and role not in NON_MODELS and not card.get("is_metadata_diff")
                    and card.get("scanner") != "cloud-billing"
                    and (edge.relation != "weights_of" or role == "weight_repository")
                    and (edge.relation != "offered_as" or role == "hosted_offer")):
                at = timestamp(card.get("tracker_observed_at") or card.get("detected_at"))
                since, until = timestamp(edge.valid_from), timestamp(edge.valid_until)
                if (not edge.valid_from or since and at and since <= at) and (
                        not edge.valid_until or until and at and at < until):
                    m.update(release_identity=edge.variant, identity_proof=edge.proof, identity_reviewed_at=edge.observed_at,
                             identity_relation=edge.relation, identity_provider=edge.provider)
            models.append(m)
        projected.append(dict(card, models=models) if models else card)
    return projected
