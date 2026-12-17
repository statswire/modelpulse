"""Official Frontier API Changelog Watcher (`OfficialChangelogScanner`).

Monitors clean official Markdown API changelogs and emits structured dark-mode
cards (dashboard + Discord PNG) whenever a lab publishes a new model launch,
GA promotion, deprecation, shutdown, pricing/limit update, or major API feature:
  1. Google AI Studio / Gemini API Changelog (`aistudio.google.com/docs/changelog.md`)
  2. OpenAI API Changelog (`developers.openai.com/api/docs/changelog.md`)
  3. Anthropic / Claude Platform Release Notes (`platform.claude.com/docs/en/release-notes/overview.md`)

Uses ETag caching, silent initial baseline seeding (no historical spam),
typo-tolerant per-entry deduplication, and atomic locked baseline persistence.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from tracker.cli_insights import build_cli_insights_card
from tracker.scanners import _load_baselines, _save_baselines


OFFICIAL_API_CHANGELOGS: List[Dict[str, str]] = [
    {
        "key": "google-aistudio-changelog",
        "parser": "aistudio",
        "url": "https://aistudio.google.com/docs/changelog.md",
        "page_url": "https://aistudio.google.com/docs/changelog",
        "tool_slug": "google-aistudio-changelog",
        "tool_name": "Google AI Studio Changelog",
        "provider_slug": "google",
        "provider_name": "Google",
        "icon_slug": "google",
        "accent_color": "#4285F4",
        "evidence": "aistudio.google.com/docs/changelog.md",
        "source_text": "official Google AI Studio / Gemini API changelog.",
        "link_label": "Google AI Studio Changelog",
    },
    {
        "key": "openai-api-changelog",
        "parser": "openai",
        "url": "https://developers.openai.com/api/docs/changelog.md",
        "page_url": "https://developers.openai.com/api/docs/changelog",
        "tool_slug": "openai-api-changelog",
        "tool_name": "OpenAI API Changelog",
        "provider_slug": "openai",
        "provider_name": "OpenAI",
        "icon_slug": "openai",
        "accent_color": "#10A37F",
        "evidence": "developers.openai.com/api/docs/changelog.md",
        "source_text": "official OpenAI API changelog.",
        "link_label": "OpenAI API Changelog",
    },
    {
        "key": "anthropic-api-changelog",
        "parser": "anthropic",
        "url": "https://platform.claude.com/docs/en/release-notes/overview.md",
        "page_url": "https://platform.claude.com/docs/en/release-notes/overview",
        "tool_slug": "anthropic-api-changelog",
        "tool_name": "Anthropic API Changelog",
        "provider_slug": "anthropic",
        "provider_name": "Anthropic",
        "icon_slug": "anthropic",
        "accent_color": "#D97757",
        "evidence": "platform.claude.com/docs/en/release-notes/overview.md",
        "source_text": "official Claude Platform release notes.",
        "link_label": "Claude Platform Release Notes",
    },
]

_TOPIC_PRIORITY = {
    "Shutdown": 0,
    "Deprecation": 1,
    "GA Launch": 2,
    "New Launch": 3,
    "Pricing / Limits": 4,
    "API Update": 5,
}

_SHUTDOWN_RE = re.compile(
    r"\b(?:shut\s*down|shutdown|no longer available|end of life|\beol\b|discontinued|"
    r"turned off|permanently removed|removed from the api|sunsetted)\b",
    re.I,
)
_DEPRECATION_RE = re.compile(
    r"\b(?:deprecat(?:ed|ion|ing)|retir(?:ed|ing|ement)|sunset(?:ting)?|scheduled for removal|"
    r"will be removed|migration required)\b",
    re.I,
)
_GA_RE = re.compile(
    r"\b(?:generally available|\(ga\)|now ga\b|out of beta|graduated from beta|general availability)\b",
    re.I,
)
_LAUNCH_RE = re.compile(
    r"(?:\b(?:released|introducing|launched|now available|is available in|public beta|private beta|"
    r"in beta|preview|new model)\b|\bmodel:\s*\S+)",
    re.I,
)
_PRICING_RE = re.compile(
    r"\b(?:pricing|price change|prices?|rate limits?|quotas?|billing|free tier|paid tier|"
    r"prompt caching|cost)\b",
    re.I,
)
_NEGATED_LIFECYCLE_RE = re.compile(
    r"\b(?:no\s+(?:announced\s+|planned\s+)?(?:shutdown|deprecation|retirement)|"
    r"not\s+(?:deprecated|shut\s*down|removed)|remains\s+active)\b",
    re.I,
)

# Matches markdown links: [text](url), including backticked link text [`foo`](url)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_WS_RE = re.compile(r"\s+")


def _http_get_text_etag(
    url: str,
    *,
    etag: str = "",
    timeout: int = 18,
) -> Tuple[int, str, str]:
    headers = {
        "User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)",
        "Accept": "text/markdown, text/plain;q=0.9, */*;q=0.8",
    }
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            new_etag = str(resp.headers.get("ETag") or "").strip()
            return resp.status, raw, new_etag
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, "", etag
        raise


def _clean_markdown(text: str) -> str:
    """Strip Markdown links/bold/italics while preserving inline `code` spans."""
    s = _MD_LINK_RE.sub(r"\1", text or "")
    s = s.replace("**", "").replace("__", "")
    # Remove trailing "See ..." cross-reference sentences to keep bullets punchy
    s = re.sub(r"\s+See\s+(?:the\s+)?[^.]{1,120}\.\s*$", ".", s)
    s = _WS_RE.sub(" ", s).strip()
    return s


def _truncate_bullet(text: str, max_len: int = 185) -> str:
    s = text.strip()
    if len(s) <= max_len:
        return s
    # Prefer cutting at the end of the first sentence if it is reasonably informative
    sent_end = s.find(". ")
    if 45 <= sent_end <= max_len - 1:
        return s[: sent_end + 1]
    cut = s[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-")
    # Balance backticks if we truncated inside an inline code span
    if cut.count("`") % 2 == 1:
        last_bt = cut.rfind("`")
        if last_bt > 20:
            cut = cut[:last_bt].rstrip(" ,;:-")
    return cut + "…"


def _norm_key(text: str) -> str:
    s = re.sub(r"`([^`]+)`", r"\1", text or "").lower()
    s = re.sub(r"[^a-z0-9]+", " ", s).strip()
    return s[:96]


def _make_entry_id(date_label: str, title: str, body: str) -> str:
    basis = f"{date_label.strip().lower()}|{_norm_key(title or body[:90])}"
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def classify_changelog_entry(title: str, body: str, tag: str = "") -> str:
    """Assign a high-signal category label for Discord/dashboard rendering."""
    title_str = f"{tag} {title}".strip()
    clean_body = _NEGATED_LIFECYCLE_RE.sub("", body or "")

    # 1. Explicit title/tag signals always win over incidental body mentions
    if title_str:
        if _SHUTDOWN_RE.search(title_str):
            return "Shutdown"
        if _DEPRECATION_RE.search(title_str):
            return "Deprecation"
        if _GA_RE.search(title_str):
            return "GA Launch"
        if _PRICING_RE.search(title_str):
            return "Pricing / Limits"
        if _LAUNCH_RE.search(title_str):
            return "New Launch"

    # 2. Fall back to negated-safe body signals
    if _SHUTDOWN_RE.search(clean_body):
        return "Shutdown"
    if _DEPRECATION_RE.search(clean_body):
        return "Deprecation"
    if _GA_RE.search(clean_body):
        return "GA Launch"
    if _LAUNCH_RE.search(clean_body):
        return "New Launch"
    if _PRICING_RE.search(clean_body):
        return "Pricing / Limits"
    return "API Update"


def _collect_markdown_bullets(section_text: str) -> List[str]:
    """Collect top-level Markdown list items (* or -) with wrapped continuation lines."""
    bullets: List[str] = []
    cur: List[str] = []
    for raw_line in section_text.splitlines():
        line = raw_line.rstrip()
        if re.match(r"^(?:\*|-)\s+", line):
            if cur:
                bullets.append("\n".join(cur).strip())
            cur = [re.sub(r"^(?:\*|-)\s+", "", line, count=1).strip()]
        elif cur:
            if not line.strip():
                bullets.append("\n".join(cur).strip())
                cur = []
            elif re.match(r"^\s+\S", raw_line):
                cur.append(line.strip())
            else:
                bullets.append("\n".join(cur).strip())
                cur = []
    if cur:
        bullets.append("\n".join(cur).strip())
    return [b for b in bullets if b]


def parse_aistudio_changelog(md_text: str, max_sections: int = 10) -> List[Dict[str, str]]:
    """Parse dated sections and bullets from aistudio.google.com/docs/changelog.md."""
    entries: List[Dict[str, str]] = []
    heading_re = re.compile(
        r"(?m)^##\s+([A-Z][a-z]+\s+\d{1,2},\s+20\d{2})(?:\s+\{#([^}]+)\})?\s*$"
    )
    matches = list(heading_re.finditer(md_text or ""))
    for idx, m in enumerate(matches[:max_sections]):
        date_label = m.group(1).strip()
        anchor = (m.group(2) or "").strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md_text)
        section_body = md_text[start:end]

        for raw_bullet in _collect_markdown_bullets(section_body):
            # Typical format: **Gemini 4 Argon deprecation**: `gemini-4-argon` is ...
            m_bold = re.match(r"^\*\*([^*]+)\*\*\s*:?\s*(.*)$", raw_bullet, re.S)
            if m_bold:
                title = _clean_markdown(m_bold.group(1))
                body = _clean_markdown(m_bold.group(2))
            else:
                title = ""
                body = _clean_markdown(raw_bullet)
            if not (title or body):
                continue
            combined = f"{title} — {body}" if (title and body) else (title or body)
            entries.append(
                {
                    "id": _make_entry_id(date_label, title, body),
                    "norm_title": _norm_key(title or body[:90]),
                    "date": date_label,
                    "anchor": anchor,
                    "title": title,
                    "body": body,
                    "topic": classify_changelog_entry(title, body),
                    "text": _truncate_bullet(combined, max_len=185),
                }
            )
    return entries


def parse_openai_changelog(md_text: str, max_sections: int = 12) -> List[Dict[str, str]]:
    """Parse dated entries from developers.openai.com/api/docs/changelog.md."""
    entries: List[Dict[str, str]] = []
    lines = (md_text or "").splitlines()
    cur_year = str(datetime.now(timezone.utc).year)
    blocks: List[Tuple[str, List[str]]] = []
    cur_date = ""
    cur_lines: List[str] = []

    for line in lines:
        m_month = re.match(r"^##\s+[A-Z][a-z]+,\s+(20\d{2})\s*$", line.strip())
        if m_month:
            if cur_date and cur_lines:
                blocks.append((cur_date, cur_lines))
                cur_date, cur_lines = "", []
            cur_year = m_month.group(1)
            continue
        m_day = re.match(r"^###\s+([A-Z][a-z]{2,8}\s+\d{1,2})\s*$", line.strip())
        if m_day:
            if cur_date and cur_lines:
                blocks.append((cur_date, cur_lines))
            cur_date = f"{m_day.group(1)}, {cur_year}"
            cur_lines = []
            continue
        if cur_date:
            cur_lines.append(line)

    if cur_date and cur_lines:
        blocks.append((cur_date, cur_lines))

    for date_label, blines in blocks[:max_sections]:
        # Separate paragraphs by blank lines
        paras: List[str] = []
        buf: List[str] = []
        for ln in blines:
            if ln.strip():
                buf.append(ln.strip())
            elif buf:
                paras.append(" ".join(buf))
                buf = []
        if buf:
            paras.append(" ".join(buf))
        if not paras:
            continue

        tag_line = ""
        body_paras = paras
        if "·" in paras[0] or re.match(r"^(?:Feature|Update|Deprecation|Fix|Model|Breaking)\b", paras[0], re.I):
            tag_line = _clean_markdown(paras[0])
            body_paras = paras[1:]
        body = _clean_markdown(" ".join(body_paras[:2]))
        if not body and not tag_line:
            continue

        # Build concise title from tag metadata (e.g., Model: gpt-6.3-astra / API: v1/fine_tuning)
        parts = [p.strip() for p in tag_line.split("·") if p.strip()]
        kind_tag = parts[0] if parts else ""
        scope_parts = parts[1:3]
        scope_str = ", ".join(f"`{p.split(':', 1)[1].strip()}`" if ":" in p else p for p in scope_parts)
        combined = f"{scope_str} — {body}" if (scope_str and body) else (body or tag_line)
        entries.append(
            {
                "id": _make_entry_id(date_label, tag_line, body[:90]),
                "norm_title": _norm_key(f"{tag_line} {body[:65]}"),
                "date": date_label,
                "anchor": "",
                "title": tag_line,
                "body": body,
                "topic": classify_changelog_entry(tag_line, body, tag=kind_tag),
                "text": _truncate_bullet(combined, max_len=185),
            }
        )
    return entries


def parse_anthropic_changelog(md_text: str, max_sections: int = 8) -> List[Dict[str, str]]:
    """Parse dated release note bullets from platform.claude.com/docs/en/release-notes/overview.md."""
    entries: List[Dict[str, str]] = []
    heading_re = re.compile(r"(?m)^###\s+([A-Z][a-z]+\s+\d{1,2},\s+20\d{2})\s*$")
    matches = list(heading_re.finditer(md_text or ""))
    for idx, m in enumerate(matches[:max_sections]):
        date_label = m.group(1).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md_text)
        section_body = md_text[start:end]

        for raw_bullet in _collect_markdown_bullets(section_body):
            body = _clean_markdown(raw_bullet)
            if len(body) < 16:
                continue
            entries.append(
                {
                    "id": _make_entry_id(date_label, "", body[:100]),
                    "norm_title": _norm_key(body[:95]),
                    "date": date_label,
                    "anchor": "",
                    "title": "",
                    "body": body,
                    "topic": classify_changelog_entry("", body),
                    "text": _truncate_bullet(body, max_len=185),
                }
            )
    return entries


_PARSERS = {
    "aistudio": parse_aistudio_changelog,
    "openai": parse_openai_changelog,
    "anthropic": parse_anthropic_changelog,
}


class OfficialChangelogScanner:
    """Scans official Markdown API changelogs for new launches, deprecations, and platform updates."""

    def __init__(self, targets: Optional[Sequence[Dict[str, str]]] = None) -> None:
        self.targets = list(targets) if targets is not None else list(OFFICIAL_API_CHANGELOGS)

    def _scan_one(
        self,
        cfg: Dict[str, str],
        state: Dict[str, Any],
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        key = cfg["key"]
        entry_state: Dict[str, Any] = state.setdefault(key, {})
        prev_card = entry_state.get("latest_card")
        cached_etag = str(entry_state.get("etag") or "")

        status, md_text, new_etag = _http_get_text_etag(cfg["url"], etag=cached_etag, timeout=18)
        if status == 304:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        parser_fn = _PARSERS[cfg["parser"]]
        parsed = parser_fn(md_text)
        if not parsed:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        seen_ids: Set[str] = set(entry_state.get("seen_ids") or [])
        seen_titles: Set[str] = set(entry_state.get("seen_titles") or [])
        curr_ids = [e["id"] for e in parsed]
        curr_titles = [e["norm_title"] for e in parsed if e.get("norm_title")]

        # First run: silently seed baseline so historical changelog entries never spam Discord
        if not seen_ids:
            entry_state["seen_ids"] = sorted(set(curr_ids))
            entry_state["seen_titles"] = sorted(set(curr_titles))
            if new_etag:
                entry_state["etag"] = new_etag
            entry_state["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        new_entries = [
            e
            for e in parsed
            if e["id"] not in seen_ids and (not e.get("norm_title") or e["norm_title"] not in seen_titles)
        ]

        changed = bool(new_entries) or (bool(new_etag) and new_etag != cached_etag)
        if new_etag:
            entry_state["etag"] = new_etag
        if new_entries:
            # Never-forget union (capped reasonably to last 500 entries so baseline stays compact)
            all_ids = sorted(seen_ids | set(curr_ids))[-500:]
            all_titles = sorted(seen_titles | set(curr_titles))[-500:]
            entry_state["seen_ids"] = all_ids
            entry_state["seen_titles"] = all_titles

            # Prioritize the newest date's entries, ordered by signal priority
            newest_date = new_entries[0]["date"]
            batch = [e for e in new_entries if e["date"] == newest_date]
            if len(batch) < 4:
                extras = [e for e in new_entries if e["date"] != newest_date]
                batch.extend(extras[: 4 - len(batch)])
            batch.sort(key=lambda e: _TOPIC_PRIORITY.get(e["topic"], 9))
            selected = batch[:4]

            insights = [{"topic": e["topic"], "text": e["text"]} for e in selected]
            batch_sig = hashlib.sha1("|".join(e["id"] for e in selected).encode("utf-8")).hexdigest()[:8]
            anchor = selected[0].get("anchor") or ""
            deep_url = f"{cfg['page_url']}#{anchor}" if anchor else cfg["page_url"]
            now_iso = datetime.now(timezone.utc).isoformat()

            card = build_cli_insights_card(
                tool_slug=cfg["tool_slug"],
                tool_name=cfg["tool_name"],
                provider_slug=cfg["provider_slug"],
                provider_name=cfg["provider_name"],
                accent_color=cfg["accent_color"],
                old_version="",
                new_version=newest_date,
                insights=insights,
                evidence=cfg["evidence"],
                source_text=cfg["source_text"],
                links=[{"label": f"{cfg['link_label']} ({newest_date})", "url": deep_url}],
                detected_at=now_iso,
                icon_slug=cfg["icon_slug"],
                scanner_name="official-changelogs",
                custom_title=cfg["tool_name"],
                build_label="Published",
                insights_subtitle="API Changelog",
                card_id_suffix=batch_sig,
            )
            entry_state["latest_card"] = card
            entry_state["last_updated"] = now_iso
            return card, True

        return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), changed

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state: Dict[str, Any] = baselines.setdefault("official_api_changelogs", {})
        cards: List[Dict[str, Any]] = []
        any_changed = False

        for cfg in self.targets:
            try:
                card, changed = self._scan_one(cfg, state)
                if changed:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[OfficialChangelog] warning ({cfg['key']}): {exc}")

        if any_changed:
            _save_baselines(baselines)
        return cards
