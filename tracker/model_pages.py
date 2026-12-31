"""Static model pages, directory index, leak outcomes, sitemap, feed manifest.

Adapted from the AI Tracker model-page pattern (per-model evidence pages) and
the models.dev v2 distribution pattern (hash manifest + incremental polling):

- ``write_feed_manifest`` — sha256 manifest of feed.json so the site can poll
  cheaply and only download the full feed when it changed.
- ``write_model_pages`` — one static HTML page per story under docs/models/,
  a month-grouped directory index, and docs/sitemap.xml.
- ``write_outcomes_page`` — signed source propagation and verified announcements.

All outputs are deterministic functions of the feed payload: unchanged
stories produce byte-identical pages, so bot publishes stay minimal.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import statistics
from urllib.parse import urlparse
from tracker.health import timestamp
from tracker.identity import NON_MODELS, subject
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

_CSS = """
:root{--bg:#1a1b1e;--panel:#232428;--border:#2f3136;--text:#f2f3f5;--muted:#949ba4;--link:#7aa2f7;--accent:#5865f2;--green:#23a55a;--amber:#f0b232}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:Inter,-apple-system,'Segoe UI',Roboto,sans-serif;line-height:1.5}
.wrap{max-width:920px;margin:0 auto;padding:28px 18px 64px}
a{color:var(--link)}nav{display:flex;gap:16px;align-items:center;margin-bottom:22px;font-size:.9rem}
nav .brand{font-weight:800;color:var(--text);text-decoration:none}
h1{font-size:2rem;margin:.2rem 0 .4rem;word-break:break-word}
.sub{color:var(--muted);margin-bottom:18px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:.72rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;background:rgba(88,101,242,.18);color:#a5b4fc}
.badge.leak{background:rgba(240,178,50,.16);color:#f0b232}.badge.release{background:rgba(35,165,90,.16);color:#3dd68c}
.badge.registry{background:rgba(148,163,184,.16);color:#cbd5e1}.badge.diff{background:rgba(168,85,247,.16);color:#c084fc}
.correction{background:rgba(240,178,50,.12);border:1px solid rgba(240,178,50,.45);border-radius:10px;padding:12px 14px;margin:16px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin:16px 0}
.spec{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.spec .k{font-size:.68rem;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.spec .v{font-weight:700;margin-top:4px;word-break:break-word}
h2{margin:28px 0 10px;font-size:1.15rem}
ul{padding-left:18px}li{margin:4px 0}
.mono{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:.86rem}
pre{background:#111214;border:1px solid var(--border);border-radius:10px;padding:12px;overflow-x:auto;font-size:.8rem}
table{border-collapse:collapse;width:100%;font-size:.92rem}
th,td{border-bottom:1px solid var(--border);padding:8px 10px;text-align:left;vertical-align:top}
th{color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.06em}
.pill{display:inline-block;background:#18191c;border:1px solid var(--border);border-radius:8px;padding:3px 9px;margin:2px;font-family:'JetBrains Mono',monospace;font-size:.82rem}
footer{margin-top:40px;color:var(--muted);font-size:.85rem;border-top:1px solid var(--border);padding-top:16px}
input[type=search]{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:#111214;color:var(--text);margin:14px 0 18px;font-size:1rem}
.month{color:var(--muted);font-size:.78rem;letter-spacing:.08em;text-transform:uppercase;margin:22px 0 6px}
.row{display:flex;gap:12px;align-items:baseline;padding:9px 10px;border-bottom:1px solid var(--border);text-decoration:none;color:var(--text)}
.row:hover{background:var(--panel)}.row .date{color:var(--muted);font-size:.82rem;white-space:nowrap}
.row .prov{color:var(--muted);font-size:.85rem}
"""


def _esc(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def slugify_group(text: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", str(text or "").lower()).strip("-")[:80]
    return slug or "model"


def _site_url(site_url: str = "") -> str:
    if site_url:
        return site_url.rstrip("/")
    owner = "statswire"
    repo_name = (os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse").split("/")[-1] or "modelpulse").strip()
    return f"https://{owner}.github.io/{repo_name}"


_NON_MODEL_GENERIC_SLUGS: Set[str] = {
    "auto", "dashboard", "delaware", "edit", "exact", "exr",
    "fallback-generalizations", "false-negative-filter", "iowa",
    "kentucky", "maryland", "model", "speed", "split", "sun",
    "toolcall", "voice",
}


def _is_model_directory_story(story: Any) -> bool:
    if not isinstance(story, dict) or story.get("shadow_only") or story.get("kind") == "update" or not _models_of(story):
        return False
    if story.get("kind") == "signal" or all(subject(story, m) in NON_MODELS for m in _models_of(story)):
        return False
    sid = str(story.get("id") or "").lower()
    grp = str(story.get("group") or "").lower()
    scn = str(story.get("scanner") or "").lower()
    cat = str(story.get("category") or "").lower()
    if (
        story.get("is_cli_insights")
        or story.get("is_eval_leaderboard")
        or story.get("is_billing")
        or story.get("is_feature_rpc")
        or scn in {"eval-leaderboards", "openrouter-diff"}
        or scn.endswith("-insights")
        or cat in {"cli-insights", "eval-leaderboard", "billing-sku", "feature-rpc-diff"}
        or sid.startswith(("story-cli-insights-", "story-eval-lb-", "story-billing-", "story-diff-"))
        or grp.startswith(("cli-insights-", "eval-lb-", "billing-", "diff-"))
    ):
        return False
    base = slugify_group(str(story.get("group") or story.get("id") or "model"))
    if re.fullmatch(r"\d+(?:-\d+)?", base) or base in _NON_MODEL_GENERIC_SLUGS:
        return False
    return True


def _build_story_slugs(usable: List[Dict[str, Any]]) -> Dict[str, str]:
    taken: Dict[str, str] = {}
    slugs: Dict[str, str] = {}
    for story in usable:
        sid = str(story.get("id") or "")
        base = slugify_group(str(story.get("group") or sid or "model"))
        slug, n = base, 2
        while slug in taken and taken[slug] != sid:
            slug = f"{base}-{n}"
            n += 1
        taken[slug] = sid
        slugs[sid] = slug
    return slugs


def _models_of(story: Dict[str, Any]) -> List[Dict[str, Any]]:
    ms = story.get("observed_models") or story.get("models") or []
    return [m for m in ms if isinstance(m, dict)]


def _first_id(story: Dict[str, Any]) -> str:
    for m in _models_of(story):
        mid = str(m.get("id") or m.get("name") or "").strip().lstrip("~")
        if mid:
            return mid
    return str(story.get("title") or story.get("group") or story.get("id") or "model").lstrip("~")


def _fmt_date(iso: str) -> str:
    s = str(iso or "")
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if not m:
        return s[:10]
    try:
        dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
    except ValueError:
        return s[:10]
    return dt.strftime("%b %d, %Y").replace(" 0", " ")


def _parse_date(iso: str) -> Optional[datetime]:
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", str(iso or ""))
    if not m:
        return None
    try:
        return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
    except ValueError:
        return None


def _spec_rows(story: Dict[str, Any]) -> List[Tuple[str, str]]:
    rows: List[Tuple[str, str]] = []
    models = _models_of(story)
    m0 = next((m for m in models if m.get("model_type") or m.get("knowledge") or m.get("context_limit") or m.get("cost_input") is not None), {})
    if story.get("maker_name"):
        rows.append(("Maker", str(story["maker_name"])))
    if story.get("provider_name"):
        rows.append(("Lab / Provider", str(story["provider_name"])))
    if m0.get("model_type"):
        rows.append(("Model Type", str(m0["model_type"])))
    if m0.get("knowledge"):
        rows.append(("Knowledge Cutoff", str(m0["knowledge"])))
    caps = []
    if m0.get("reasoning") is True:
        caps.append("reasoning")
    if m0.get("tool_call") is True:
        caps.append("tool calling")
    if m0.get("attachment") is True:
        caps.append("file attachment")
    if m0.get("open_weights") is True:
        caps.append("open weights")
    if caps:
        rows.append(("Capabilities", " · ".join(caps)))
    ctx = story.get("context_length") or m0.get("context_limit")
    if ctx:
        rows.append(("Context Window", f"{int(ctx):,} tokens"))
    if m0.get("output_limit"):
        rows.append(("Max Output", f"{int(m0['output_limit']):,} tokens"))
    if story.get("pricing"):
        rows.append(("Pricing", str(story["pricing"])))
    cache_bits = []
    if m0.get("cost_cache_read") is not None:
        cache_bits.append(f"cache read ${m0['cost_cache_read']}")
    if m0.get("cost_cache_write") is not None:
        cache_bits.append(f"cache write ${m0['cost_cache_write']}")
    if cache_bits:
        rows.append(("Cache Pricing (/1M)", " · ".join(cache_bits)))
    if story.get("input_modalities"):
        rows.append(("Input Modalities", ", ".join(str(x) for x in story["input_modalities"])))
    if story.get("output_modalities"):
        rows.append(("Output Modalities", ", ".join(str(x) for x in story["output_modalities"])))
    if story.get("released_on"):
        rows.append(("Catalog / identifier date", str(story["released_on"])))
    if story.get("codenames"):
        rows.append(("Codenames", ", ".join(str(c) for c in story["codenames"])))
    return rows


def _previous_version(stories: List[Dict[str, Any]], story: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    grp = str(story.get("group") or "")
    first_tok = grp.split("-")[0] if grp else ""
    detected = str(story.get("detected_at") or "")
    best: Optional[Dict[str, Any]] = None
    for other in stories:
        if other is story or other.get("id") == story.get("id"):
            continue
        if str(other.get("provider_slug") or "") != str(story.get("provider_slug") or ""):
            continue
        if not (str(other.get("detected_at") or "") < detected):
            continue
        if not (other.get("pricing") or other.get("context_length")):
            continue
        og = str(other.get("group") or "")
        if first_tok and not (og == first_tok or og.startswith(first_tok + "-")):
            continue
        if best is None or str(other.get("detected_at") or "") > str(best.get("detected_at") or ""):
            best = other
    return best


def _model_page_html(
    story: Dict[str, Any],
    prev: Optional[Dict[str, Any]],
    maker_stories: List[Dict[str, Any]],
    slug: str,
    base_url: str,
    slugs: Optional[Dict[str, str]] = None,
) -> str:
    title_id = _first_id(story)
    headline = str(story.get("card_headline") or story.get("title") or title_id)
    kind = str(story.get("kind") or "")
    models = _models_of(story)
    specs = "".join(
        f'<div class="spec"><div class="k">{_esc(k)}</div><div class="v">{_esc(v)}</div></div>' for k, v in _spec_rows(story)
    )
    pills = "".join(f'<span class="pill">{_esc(str(m.get("id") or m.get("name") or "").lstrip("~"))}</span>' for m in models[:30])
    if len(models) > 30:
        pills += f'<span class="pill">+{len(models) - 30} more</span>'
    src_rows = ""
    for src in sorted(story.get("sources") or [], key=lambda s: str(s.get("detected_at") or "")):
        if not isinstance(src, dict):
            continue
        label = _esc(src.get("label") or src.get("scanner") or "Source")
        url = str(src.get("url") or "")
        label_html = f'<a href="{_esc(url)}" target="_blank" rel="noopener">{label} ↗</a>' if url.startswith("http") else label
        src_rows += f"<tr><td>{label_html}</td><td>{_esc(_fmt_date(str(src.get('detected_at') or '')))}</td></tr>"
    evidence = story.get("evidence_diffs") or []
    evidence_html = ""
    if evidence:
        lines: List[str] = []
        for entry in evidence:
            text = str(entry or "").strip()
            if not text:
                continue
            parsed: Any = None
            if text.startswith("{"):
                try:
                    import ast as _ast

                    parsed = _ast.literal_eval(text)
                except Exception:
                    parsed = None
            if isinstance(parsed, dict):
                label = str(parsed.get("source") or parsed.get("label") or parsed.get("scanner") or "source")
                when = _fmt_date(str(parsed.get("detected_at") or ""))
                lines.append(f"{label} · {when}" if when else label)
            else:
                lines.append(text)
        joined = "\n".join(lines)[:4000]
        if joined:
            evidence_html = f"<h2>Evidence</h2><pre>{_esc(joined)}</pre>"
    correction_html = ""
    if story.get("correction"):
        correction_html = f'<div class="correction"><strong>Correction:</strong> {_esc(story["correction"])}</div>'
    compare_html = ""
    if prev is not None:
        rows = []
        p_ctx, c_ctx = prev.get("context_length"), story.get("context_length")
        if p_ctx or c_ctx:
            rows.append(f"<tr><td>Context</td><td>{_esc(f'{int(p_ctx):,}' if p_ctx else '—')}</td><td>{_esc(f'{int(c_ctx):,}' if c_ctx else '—')}</td></tr>")
        p_price, c_price = prev.get("pricing"), story.get("pricing")
        if p_price or c_price:
            rows.append(f"<tr><td>Pricing</td><td>{_esc(p_price or '—')}</td><td>{_esc(c_price or '—')}</td></tr>")
        if rows:
            compare_html = (
                f"<h2>Compared with earlier version ({_esc(_first_id(prev))})</h2>"
                f"<table><tr><th>Metric</th><th>Earlier</th><th>Current</th></tr>{''.join(rows)}</table>"
            )
    more_html = ""
    if maker_stories:
        slug_map = slugs or {}
        links = "".join(
            f'<li><a href="./{_esc(slug_map.get(str(s.get("id") or ""), slugify_group(str(s.get("group") or s.get("id") or ""))))}.html">{_esc(_first_id(s))}</a> · {_esc(_fmt_date(str(s.get("detected_at") or "")))}</li>'
            for s in maker_stories[:8]
        )
        more_html = f"<h2>More from {_esc(story.get('provider_name') or 'this lab')}</h2><ul>{links}</ul>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{_esc(title_id)} · Stats Wire Model Tracker</title>
<meta name="description" content="{_esc(headline)} — sights, sources and evidence tracked by Stats Wire Model Tracker." />
<link rel="canonical" href="{_esc(base_url)}/models/{_esc(slug)}.html" />
<style>{_CSS}</style></head>
<body><div class="wrap">
<nav><a class="brand" href="../">Stats Wire Model Tracker</a><a href="../">Live feed</a><a href="./">Model directory</a><a href="../outcomes.html">Leak outcomes</a></nav>
<div><span class="badge {_esc(kind)}">{_esc(kind or 'model')}</span></div>
<h1>{_esc(title_id)}</h1>
<div class="sub">{_esc(headline)} · first seen {_esc(_fmt_date(str(story.get('detected_at') or '')))} · <a href="../">Live feed ↗</a></div>
{correction_html}
<div class="grid">{specs}</div>
{pills and f"<h2>Identifiers</h2><div>{pills}</div>"}
{compare_html}
{evidence_html}
<h2>Where listed — sightings timeline</h2>
<table>{src_rows or '<tr><td>No source records retained.</td></tr>'}</table>
{more_html}
<footer>Tracked by <a href="https://x.com/StatsWire" target="_blank" rel="noopener">@StatsWire</a> · Join Discord: <a href="https://discord.gg/UAxbnVZBTV" target="_blank" rel="noopener">discord.gg/UAxbnVZBTV</a> · <a href="../corrections.html">Correction history</a> · Generated {_esc(_fmt_date(str(story.get('updated_at') or story.get('detected_at') or '')))}</footer>
</div></body></html>
"""


def write_feed_manifest(feed_bytes: bytes, payload: Dict[str, Any], out_paths: List[Path]) -> Dict[str, Any]:
    stats = payload.get("stats") if isinstance(payload.get("stats"), dict) else {}
    manifest = {
        "version": 1,
        "hash": hashlib.sha256(feed_bytes).hexdigest(),
        "bytes": len(feed_bytes),
        "generated_at": payload.get("generated_at"),
        "scan_completed_at": payload.get("scan_completed_at"),
        "stories": stats.get("stories"),
        "cards": stats.get("total_cards"),
    }
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    for path in out_paths:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        except Exception:
            pass
    return manifest


def _write_if_changed(path: Path, content: str) -> bool:
    try:
        if path.is_file() and path.read_text(encoding="utf-8") == content:
            return False
    except Exception:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    return True


def write_model_pages(stories: List[Dict[str, Any]], docs_dir: Path, site_url: str = "") -> int:
    base_url = _site_url(site_url)
    models_dir = docs_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    usable = [s for s in stories if _is_model_directory_story(s)]
    slugs = _build_story_slugs(usable)
    by_provider: Dict[str, List[Dict[str, Any]]] = {}
    for s in usable:
        by_provider.setdefault(str(s.get("provider_slug") or ""), []).append(s)
    written = 0
    for story in usable:
        slug = slugs[str(story.get("id") or "")]
        prev = _previous_version(usable, story)
        maker_stories = [s for s in by_provider.get(str(story.get("provider_slug") or ""), []) if s.get("id") != story.get("id")]
        maker_stories.sort(key=lambda s: str(s.get("detected_at") or ""), reverse=True)
        content = _model_page_html(story, prev, maker_stories, slug, base_url, slugs=slugs)
        if _write_if_changed(models_dir / f"{slug}.html", content):
            written += 1
    # Remove pages for stories no longer in the feed.
    keep = {f"{slug}.html" for slug in slugs.values()}
    redirects: Dict[str, Set[str]] = {}
    for story in usable:
        for old in story.get("previous_groups", []):
            legacy = slugify_group(old)
            if legacy and legacy != "index" and f"{legacy}.html" not in keep:
                redirects.setdefault(legacy, set()).add(slugs[story["id"]])
    for legacy, targets in redirects.items():
        path = models_dir / f"{legacy}.html"
        if path.is_file():
            keep.add(path.name)
            links = " ".join(f'<a href="./{_esc(t)}.html">{_esc(t)}</a>' for t in sorted(targets))
            _write_if_changed(path, f'<meta charset="utf-8"><p>Related model variants: {links}</p>')
    for story in stories:
        if story.get("kind") == "signal" and story.get("previous_group"):
            legacy = slugify_group(str(story.get("previous_group") or ""))
            if legacy and legacy != "index" and (models_dir / f"{legacy}.html").exists() and f"{legacy}.html" not in keep:
                keep.add(f"{legacy}.html")
                _write_if_changed(models_dir / f"{legacy}.html",
                                  '<meta charset="utf-8"><p>Correction: technical setting, not a model. '
                                  '<a href="../">See the evidence feed</a>.</p>')
    for existing in models_dir.glob("*.html"):
        if existing.name != "index.html" and existing.name not in keep:
            try:
                existing.unlink()
            except Exception:
                pass
    # Directory index, grouped by month (newest first).
    rows_by_month: Dict[str, List[str]] = {}
    for story in sorted(usable, key=lambda s: str(s.get("detected_at") or ""), reverse=True):
        slug = slugs[str(story.get("id") or "")]
        month = str(story.get("detected_at") or "")[:7] or "unknown"
        kind = str(story.get("kind") or "")
        label = _esc(_first_id(story))
        prov = _esc(story.get("provider_name") or slug)
        search = _esc(f"{label} {prov} {kind} {' '.join(str(m.get('id') or '') for m in _models_of(story))}".lower())
        rows_by_month.setdefault(month, []).append(
            f'<a class="row" data-search="{search}" href="./{slug}.html"><span class="date">{_esc(_fmt_date(str(story.get("detected_at") or "")))}</span>'
            f"<span><strong>{label}</strong> · {prov}</span><span class=\"badge {_esc(kind)}\">{_esc(kind)}</span></a>"
        )
    groups = "".join(
        f'<div class="month">{_esc(m)}</div>' + "".join(rows_by_month[m]) for m in sorted(rows_by_month, reverse=True)
    )
    index_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Model directory · Stats Wire Model Tracker</title>
<meta name="description" content="Every model caught by the Stats Wire Model Tracker, with evidence and sighting timelines." />
<link rel="canonical" href="{_esc(base_url)}/models/" />
<style>{_CSS}</style></head>
<body><div class="wrap">
<nav><a class="brand" href="../">Stats Wire Model Tracker</a><a href="../">Live feed</a><a href="../outcomes.html">Leak outcomes</a></nav>
<h1>Model directory</h1>
<div class="sub">{len(usable)} models tracked, newest first.</div>
<input type="search" id="q" placeholder="Search models, labs, IDs…" aria-label="Search models" />
<div id="rows">{groups}</div>
<script>document.getElementById('q').addEventListener('input',e=>{{const q=e.target.value.toLowerCase();document.querySelectorAll('.row').forEach(r=>{{r.style.display=r.dataset.search.includes(q)?'':'none'}});}});</script>
<footer>Tracked by <a href="https://x.com/StatsWire" target="_blank" rel="noopener">@StatsWire</a> · Join Discord: <a href="https://discord.gg/UAxbnVZBTV" target="_blank" rel="noopener">discord.gg/UAxbnVZBTV</a></footer>
</div></body></html>
"""
    _write_if_changed(models_dir / "index.html", index_html)
    # Sitemap.
    urls = [f"{base_url}/", f"{base_url}/models/", f"{base_url}/outcomes.html", f"{base_url}/corrections.html"]
    url_entries = "".join(f"<url><loc>{_esc(u)}</loc></url>" for u in urls)
    for story in usable:
        slug = slugs[str(story.get("id") or "")]
        lastmod = str(story.get("updated_at") or story.get("detected_at") or "")[:10]
        lm = f"<lastmod>{lastmod}</lastmod>" if re.match(r"^\d{4}-\d{2}-\d{2}$", lastmod) else ""
        url_entries += f"<url><loc>{_esc(base_url)}/models/{slug}.html</loc>{lm}</url>"
    sitemap = f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{url_entries}</urlset>\n'
    _write_if_changed(docs_dir / "sitemap.xml", sitemap)
    return written


_LEAK_SOURCE_SCANNERS: Set[str] = {
    "npm", "docs-radar", "ide-build-diff", "engine-pr-leak", "web-bundle-diff",
    "antigravity", "antigravity-cli", "antigravity-ide", "provider-openapi",
    "openai-spec", "git-forensics",
}
_OFFICIAL_SOURCE_SCANNERS: Set[str] = {
    "openrouter", "huggingface", "modelscope", "gateway-radar", "pricing-radar",
    "artificial-analysis", "newsroom-rss", "official-changelog", "cloud-catalog",
    "media-labs", "benchmark-radar", "live-api-diff", "zai-gateway",
}


def _parse_iso(value: str) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _fmt_lead(hours: float) -> str:
    if hours and hours % 24 == 0:
        return f"{hours / 24:g}d"
    if hours and abs(hours) < 1/60:
        return f"{hours * 3600:g}s"
    return f"{hours * 60:g}m"


def announcement_hours(story: Dict[str, Any]) -> Optional[float]:
    proof = story.get("verified_announcement") or {}
    if (not isinstance(proof, dict) or proof.get("reviewed") is not True or not story.get("group")
            or proof.get("subject") != story["group"] or proof.get("provider") != story.get("provider_slug")):
        return None
    url = urlparse(str(proof.get("url") or ""))
    if url.scheme != "https" or not url.hostname:
        return None
    published = timestamp(proof.get("published_at"))
    observations = [at for s in story.get("observations", [])
                    if not s.get("backfill") and not s.get("timestamp_invalid")
                    and (at := timestamp(s.get("tracker_observed_at")))]
    return (published - min(observations)).total_seconds() / 3600 if published and observations else None


def write_outcomes_page(stories: List[Dict[str, Any]], docs_dir: Path, site_url: str = "") -> int:
    base_url = _site_url(site_url)
    rows: List[Tuple[float, Dict[str, Any], datetime, datetime, Dict[str, Any]]] = []
    usable = [s for s in stories if _is_model_directory_story(s)]
    announcements = []
    legacy_pairs = 0
    for story in usable:
        verified = announcement_hours(story)
        if verified is not None:
            announcements.append(verified)
        srcs = []
        sources = story.get("observations") or story.get("sources") or []
        clock = "tracker_observed_at" if any(s.get("tracker_observed_at") for s in sources) else "detected_at"
        for src in sources:
            if not isinstance(src, dict) or src.get("backfill") or src.get("timestamp_invalid"):
                continue
            dt = timestamp(src.get(clock))
            if dt is not None:
                srcs.append((dt, str(src.get("scanner") or "").lower(), src))
        if len(srcs) < 2:
            continue
        leak_srcs = [x for x in srcs if x[1] in _LEAK_SOURCE_SCANNERS]
        official_srcs = [x for x in srcs if x[1] in _OFFICIAL_SOURCE_SCANNERS]
        if not leak_srcs or not official_srcs:
            continue
        first_leak = min(leak_srcs, key=lambda x: x[0])
        first_official = min(official_srcs, key=lambda x: x[0])
        lead_hours = (first_official[0] - first_leak[0]).total_seconds() / 3600.0
        legacy_pairs += int(clock == "detected_at")
        rows.append((lead_hours, story, first_leak[0], first_official[0], first_leak[2]))
    rows.sort(key=lambda r: (-r[0], str(r[1].get("detected_at") or "")))
    leads = sorted(r[0] for r in rows)
    median_lead = statistics.median(leads) if leads else None
    verified_label = _fmt_lead(statistics.median(announcements)) if announcements else "unavailable"
    slugs = _build_story_slugs(usable)
    body_rows = ""
    for lead_hours, story, first_seen, official_at, first_src in rows:
        sid = str(story.get("id") or "")
        slug = slugs.get(sid)
        title = _esc(_first_id(story))
        model_cell = f'<a href="./models/{_esc(slug)}.html">{title}</a>' if slug else title
        body_rows += (
            f"<tr><td>{model_cell}</td>"
            f"<td>{_esc(story.get('maker_name') or story.get('provider_name') or '')}</td>"
            f"<td>{_esc(first_seen.isoformat())}</td>"
            f"<td>{_esc(official_at.isoformat())}</td>"
            f"<td>{_fmt_lead(lead_hours)}</td>"
            f"<td>{_esc(first_src.get('label') or first_src.get('scanner') or '')}</td></tr>"
        )
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Source timing · Stats Wire Model Tracker</title>
<meta name="description" content="Signed time differences between source observations." />
<link rel="canonical" href="{_esc(base_url)}/outcomes.html" />
<style>{_CSS}</style></head>
<body><div class="wrap">
<nav><a class="brand" href="./">Stats Wire Model Tracker</a><a href="./">Live feed</a><a href="./models/">Model directory</a></nav>
<h1>Cross-source propagation</h1>
<div class="sub">{len(rows)} paired · {len(usable)-len(rows)} unpaired · signed median {_fmt_lead(median_lead) if median_lead is not None else 'unavailable'}</div>
<p>Listing minus technical signal, UTC. Positive: {sum(v > 0 for v in leads)}; tied: {leads.count(0)}; negative: {sum(v < 0 for v in leads)}.
{legacy_pairs} legacy pairs use source detection times. Listings include gateways and benchmarks, not necessarily publisher announcements.</p>
<p>Verified announcement lead (publication minus first tracker observation): {verified_label} ({len(announcements)} verified).</p>
<table><tr><th>Model</th><th>Maker</th><th>Technical signal</th><th>Listing</th><th>Interval</th><th>Signal source</th></tr>
{body_rows or '<tr><td colspan="6">No paired observations.</td></tr>'}
</table>
<footer>Tracked by <a href="https://x.com/StatsWire" target="_blank" rel="noopener">@StatsWire</a> · Join Discord: <a href="https://discord.gg/UAxbnVZBTV" target="_blank" rel="noopener">discord.gg/UAxbnVZBTV</a> · <a href="./corrections.html">Correction history</a></footer>
</div></body></html>
"""
    _write_if_changed(docs_dir / "outcomes.html", page)
    return len(rows)
