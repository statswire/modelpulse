"""Typed evidence and reversible, publisher-scoped release associations."""
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable
from urllib.parse import urlparse

from tracker.health import timestamp
from tracker.publisher_evidence import ANNOUNCEMENTS, PUBLIC_LINKS, PUBLISHER_HOSTS


NON_MODEL_UPDATES = frozenset({
    "doc_update",
    "release_metadata",
    "sdk_update",
    "extension_update",
    "marketplace_plugin",
    "web_bundle_update",
    "security_news",
    "help_center_update",
})
NON_MODELS = frozenset({"model_family", "reasoning_capability", "feature_flag",
                        "subscription_identifier", "product_release"}) | NON_MODEL_UPDATES
SUBJECTS = NON_MODELS | {"model", "model_variant", "weight_repository", "hosted_offer"}


def _has_real_models(card: dict[str, Any]) -> bool:
    models = card.get("models") or []
    return any(
        isinstance(m, dict)
        and not m.get("_synthetic_non_model")
        and bool(str(m.get("id") or m.get("name") or "").strip())
        for m in models
    )


def non_model_subject_type(card: dict[str, Any]) -> str:
    """Return a NON_MODEL_UPDATES role when card is a non-model update, else ''."""
    if not isinstance(card, dict):
        return ""
    explicit = str(card.get("subject_type") or "").strip()
    if explicit in NON_MODEL_UPDATES:
        return explicit
    if (
        card.get("cli_insights")
        or card.get("leaderboard_top20")
        or card.get("is_billing")
        or card.get("is_feature_rpc")
        or card.get("is_channel_graduation")
    ):
        return ""
    scanner = str(card.get("scanner") or "").strip().lower()
    category = str(card.get("category") or "").strip().lower()
    channel = str(card.get("channel") or "").strip().lower()
    ev_type = str(card.get("event_type") or "").strip().lower()
    cls_name = str(card.get("classification") or "").strip().lower()
    ctype = str(card.get("type") or "").strip().lower()
    has_models = _has_real_models(card)

    if ctype == "help-center-update" or scanner == "official-help-centers" or category == "help-center-update":
        return "help_center_update"
    if scanner == "ai-security-corporate-news" or category == "ai-security-corporate-news":
        return "security_news"
    if scanner == "antigravity-docs" or category == "antigravity-docs":
        if ev_type == "releases_updated":
            return "release_metadata"
        if has_models and cls_name == "new_model_checkpoint":
            return ""
        return "doc_update"
    if scanner == "antigravity-marketplace" or category == "antigravity-marketplace":
        if has_models and cls_name == "new_model_checkpoint":
            return ""
        return "marketplace_plugin"
    if scanner in {"antigravity-extensions", "antigravity-jetbrains", "antigravity-eclipse"} or channel == "extensions":
        if (
            has_models
            and (card.get("should_alert_new_model") is True or cls_name == "new_model_checkpoint")
            and not card.get("is_metadata_only_change")
            and not card.get("schema_only")
        ):
            return ""
        return "extension_update"
    if scanner == "antigravity-web" or channel == "web_public_shell":
        if (
            has_models
            and (card.get("should_alert_new_model") is True or cls_name == "new_model_checkpoint")
            and not card.get("is_metadata_only_change")
            and not card.get("schema_only")
        ):
            return ""
        return "web_bundle_update"
    if scanner == "antigravity-sdk" or category in {"sdk_wheel_change", "sdk_github_change"}:
        if has_models and (category == "new_unannounced_model" or cls_name == "new_model_checkpoint"):
            return ""
        return "sdk_update"
    if scanner == "deepseek-harness" or category.startswith("deepseek_harness_"):
        if has_models and card.get("model_leak_eligible") is not False:
            return ""
        return "sdk_update"
    if scanner in {"antigravity-cross-platform", "antigravity-apt-legacy"} and not has_models:
        return "release_metadata"
    if not has_models:
        if category in {"product-release", "releases", "release-metadata"} or ev_type == "releases_updated":
            return "release_metadata"
        return "doc_update"
    return ""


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
    nm = non_model_subject_type(card)
    if nm:
        return nm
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
