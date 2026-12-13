"""Daily historical snapshots (pricing, benchmarks, OpenRouter catalog) & outlier story discovery.

Appends at most one compact JSONL snapshot per UTC day under `data/history/` and writes
`docs/insights-outliers.json` surfacing:
  1. Verified API price drops (>=15%) and context/output limit jumps (>=1.5x)
  2. Cheaper-beats-expensive benchmark outliers ("Better price-to-performance")
  3. Lower-reasoning-effort beats higher-effort outliers ("Save your quota")
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import pathlib
import re
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HISTORY_DIR = REPO_ROOT / "data" / "history"
DOCS_DIR = REPO_ROOT / "docs"
PRICING_HISTORY_FILE = HISTORY_DIR / "pricing_daily.jsonl"
BENCHMARKS_HISTORY_FILE = HISTORY_DIR / "benchmarks_daily.jsonl"
OPENROUTER_HISTORY_FILE = HISTORY_DIR / "openrouter_daily.jsonl"
OUTLIERS_OUTPUT_FILE = DOCS_DIR / "insights-outliers.json"

# Canonical premier providers for compact daily pricing snapshots
_PREMIER_PROVIDERS = {
    "openai", "anthropic", "google", "xai", "deepseek", "moonshotai",
    "zhipuai", "zai", "alibaba", "minimax", "mistral", "meta", "nvidia",
}

_EFFORT_ORDER = {"none": 0, "minimal": 1, "low": 2, "medium": 3, "med": 3, "high": 4, "xhigh": 5, "extra high": 5, "max": 6}
_EFFORT_RE = re.compile(r"\((minimal|low|medium|med|high|xhigh|extra high|max)\)\s*$", re.I)


def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _read_jsonl(path: pathlib.Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except Exception:
            continue
    return rows


def _append_daily_jsonl(path: pathlib.Path, date_str: str, record: Dict[str, Any]) -> bool:
    """Append `record` to `path` only if `date_str` is not already recorded. Returns True if written."""
    existing = _read_jsonl(path)
    if any(r.get("date") == date_str for r in existing):
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"date": date_str, **record}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")
    return True


def _blended_price(inp: Optional[float], out: Optional[float]) -> Optional[float]:
    if inp is None or out is None:
        return None
    if inp < 0 or out < 0 or (inp == 0 and out == 0):
        return None
    # Standard 3:1 input-to-output blended cost per 1M tokens
    return round((3.0 * float(inp) + float(out)) / 4.0, 4)


def extract_pricing_snapshot(models_dev_api: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Build a compact `{provider/model_id: {in, out, cache_read, ctx, max_out, name}}` snapshot."""
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(models_dev_api, dict):
        return out
    for prov_id, prov in models_dev_api.items():
        if str(prov_id).lower() not in _PREMIER_PROVIDERS or not isinstance(prov, dict):
            continue
        models = prov.get("models")
        if not isinstance(models, dict):
            continue
        for mid, m in models.items():
            if not isinstance(m, dict):
                continue
            cost = m.get("cost") if isinstance(m.get("cost"), dict) else {}
            limit = m.get("limit") if isinstance(m.get("limit"), dict) else {}
            inp = cost.get("input")
            out_p = cost.get("output")
            ctx = limit.get("context")
            max_out = limit.get("output")
            if inp is None and out_p is None and ctx is None:
                continue
            entry: Dict[str, Any] = {"name": str(m.get("name") or mid)[:80]}
            if isinstance(inp, (int, float)):
                entry["in"] = round(float(inp), 5)
            if isinstance(out_p, (int, float)):
                entry["out"] = round(float(out_p), 5)
            if isinstance(cost.get("cache_read"), (int, float)):
                entry["cache_read"] = round(float(cost["cache_read"]), 5)
            if isinstance(ctx, (int, float)) and ctx > 0:
                entry["ctx"] = int(ctx)
            if isinstance(max_out, (int, float)) and max_out > 0:
                entry["max_out"] = int(max_out)
            out[f"{prov_id}/{mid}"] = entry
    return out


def extract_benchmark_snapshot(stories: Sequence[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Extract compact `{leaderboard_name: [{rank, model, score, unit}]}` from feed stories."""
    boards: Dict[str, List[Dict[str, Any]]] = {}
    for s in stories or []:
        top20 = s.get("leaderboard_top20")
        if not isinstance(top20, list) or not top20:
            continue
        board_name = str(s.get("leaderboard_source") or s.get("title") or "").strip()
        if not board_name:
            continue
        unit = str(s.get("leaderboard_unit") or "").strip()
        rows: List[Dict[str, Any]] = []
        for idx, row in enumerate(top20[:20], 1):
            if not isinstance(row, dict):
                continue
            model = str(row.get("model") or row.get("name") or "").strip()
            score = row.get("score")
            if model and isinstance(score, (int, float)):
                rows.append({"rank": int(row.get("rank") or idx), "model": model, "score": round(float(score), 3), "unit": unit})
        if rows:
            boards[board_name] = rows
    return boards


def extract_openrouter_snapshot(openrouter_models: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize public OpenRouter model catalog counts & provider distribution."""
    by_provider: Dict[str, int] = {}
    free_count = 0
    for m in openrouter_models or []:
        mid = str(m.get("id") or "")
        if "/" in mid:
            prov = mid.split("/", 1)[0].lower()
            by_provider[prov] = by_provider.get(prov, 0) + 1
        if mid.endswith(":free"):
            free_count += 1
    top_providers = dict(sorted(by_provider.items(), key=lambda kv: -kv[1])[:25])
    return {
        "total_models": len(openrouter_models or []),
        "free_models": free_count,
        "provider_counts": top_providers,
    }


def detect_pricing_and_context_changes(
    prev_models: Dict[str, Dict[str, Any]],
    curr_models: Dict[str, Dict[str, Any]],
    min_price_drop_pct: float = 15.0,
    min_ctx_multiplier: float = 1.5,
) -> List[Dict[str, Any]]:
    """Detect verified >=15% API price drops and >=1.5x context/output window jumps."""
    outliers: List[Dict[str, Any]] = []
    for key, curr in curr_models.items():
        prev = prev_models.get(key)
        if not isinstance(prev, dict):
            continue
        name = curr.get("name") or key
        for field, label in (("in", "Input price"), ("out", "Output price")):
            p0, p1 = prev.get(field), curr.get(field)
            if isinstance(p0, (int, float)) and isinstance(p1, (int, float)) and p0 > 0 and p1 > 0 and p1 < p0:
                drop_pct = ((p0 - p1) / p0) * 100.0
                if drop_pct >= min_price_drop_pct:
                    outliers.append(
                        {
                            "kind": "price_drop",
                            "model_key": key,
                            "model_name": name,
                            "field": field,
                            "old_value": p0,
                            "new_value": p1,
                            "drop_pct": round(drop_pct, 1),
                            "headline": f"{name}: {label} dropped {drop_pct:.0f}% (${p0:g} -> ${p1:g} / 1M)",
                        }
                    )
        for field, label in (("ctx", "Context window"), ("max_out", "Max output")):
            c0, c1 = prev.get(field), curr.get(field)
            if isinstance(c0, (int, float)) and isinstance(c1, (int, float)) and c0 >= 8192 and c1 >= c0 * min_ctx_multiplier:
                outliers.append(
                    {
                        "kind": "context_jump",
                        "model_key": key,
                        "model_name": name,
                        "field": field,
                        "old_value": int(c0),
                        "new_value": int(c1),
                        "multiplier": round(c1 / c0, 2),
                        "headline": f"{name}: {label} expanded {int(c0):,} -> {int(c1):,} tokens",
                    }
                )
    outliers.sort(key=lambda x: -(x.get("drop_pct") or (x.get("multiplier", 0) * 10)))
    return outliers[:20]


def _norm_model_name(name: str) -> str:
    s = re.sub(r"\([^)]*\)", "", name or "").strip().lower()
    return re.sub(r"[^a-z0-9]+", "", s)


def detect_benchmark_outliers(
    boards: Dict[str, List[Dict[str, Any]]],
    pricing_models: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Surface 'Save your quota' (lower effort beats higher) and 'Better price-to-performance' outliers."""
    outliers: List[Dict[str, Any]] = []

    # Map normalized model names to best blended cost per 1M
    price_by_norm: Dict[str, Tuple[float, str]] = {}
    for key, info in (pricing_models or {}).items():
        blended = _blended_price(info.get("in"), info.get("out"))
        if blended is None:
            continue
        for candidate in (info.get("name") or "", key.split("/", 1)[-1]):
            nk = _norm_model_name(candidate)
            if nk and (nk not in price_by_norm or blended < price_by_norm[nk][0]):
                price_by_norm[nk] = (blended, key)

    for board_name, rows in (boards or {}).items():
        # 1. Lower reasoning effort beats higher effort within the same model family
        by_base: Dict[str, List[Tuple[int, str, float, str]]] = {}
        for r in rows:
            m_name = str(r.get("model") or "")
            em = _EFFORT_RE.search(m_name)
            if not em:
                continue
            eff = em.group(1).lower()
            lvl = _EFFORT_ORDER.get(eff)
            if lvl is None:
                continue
            base = _EFFORT_RE.sub("", m_name).strip()
            by_base.setdefault(base.lower(), []).append((lvl, m_name, float(r["score"]), str(r.get("unit") or "")))

        for _, entries in by_base.items():
            if len(entries) < 2:
                continue
            entries.sort(key=lambda x: x[0])
            for i in range(len(entries)):
                for j in range(i + 1, len(entries)):
                    lo_lvl, lo_name, lo_score, unit = entries[i]
                    hi_lvl, hi_name, hi_score, _ = entries[j]
                    if lo_lvl < hi_lvl and lo_score >= hi_score:
                        outliers.append(
                            {
                                "kind": "lower_effort_beats_higher",
                                "board": board_name,
                                "winner": lo_name,
                                "winner_score": lo_score,
                                "runner_up": hi_name,
                                "runner_up_score": hi_score,
                                "unit": unit,
                                "headline": f"{board_name}: {lo_name} ({lo_score}{unit}) matches/beats {hi_name} ({hi_score}{unit}) — save quota",
                            }
                        )

        # 2. Cheaper model beats expensive model on the same leaderboard (>=40% cheaper)
        priced_rows: List[Tuple[int, str, float, float, str]] = []
        for r in rows[:15]:
            nk = _norm_model_name(str(r.get("model") or ""))
            if nk in price_by_norm:
                blended, _ = price_by_norm[nk]
                priced_rows.append((int(r["rank"]), str(r["model"]), float(r["score"]), blended, str(r.get("unit") or "")))
        for i in range(len(priced_rows)):
            r1, m1, s1, p1, unit = priced_rows[i]
            for j in range(i + 1, len(priced_rows)):
                r2, m2, s2, p2, _ = priced_rows[j]
                if s1 >= s2 and p2 > 0 and p1 <= p2 * 0.60:
                    savings_pct = round((1.0 - (p1 / p2)) * 100.0, 0)
                    outliers.append(
                        {
                            "kind": "cheaper_beats_expensive",
                            "board": board_name,
                            "winner": m1,
                            "winner_score": s1,
                            "winner_blended_usd": p1,
                            "runner_up": m2,
                            "runner_up_score": s2,
                            "runner_up_blended_usd": p2,
                            "savings_pct": savings_pct,
                            "unit": unit,
                            "headline": f"{board_name}: {m1} ({s1}{unit}, ${p1:.2f}/1M) beats {m2} ({s2}{unit}, ${p2:.2f}/1M) at {savings_pct:.0f}% lower cost",
                        }
                    )
                    break  # keep top 1 comparison per winner per board

    return outliers[:30]


def run_daily_history_snapshot(
    stories: Sequence[Dict[str, Any]],
    *,
    models_dev_api: Optional[Dict[str, Any]] = None,
    openrouter_models: Optional[Sequence[Dict[str, Any]]] = None,
    date_str: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Record today's compact JSONL snapshots (at most once per UTC day) and refresh
    `docs/insights-outliers.json`. Network fetches for models.dev / OpenRouter are
    only performed when today's snapshot has not yet been recorded.
    """
    today = date_str or _today_utc()
    wrote: Dict[str, bool] = {"pricing": False, "benchmarks": False, "openrouter": False}

    # 1. Pricing & context snapshot (models.dev)
    pricing_rows = _read_jsonl(PRICING_HISTORY_FILE)
    has_today_pricing = any(r.get("date") == today for r in pricing_rows)
    if not has_today_pricing:
        api_data = models_dev_api
        if api_data is None:
            try:
                req = urllib.request.Request("https://models.dev/api.json", headers={"User-Agent": "ModelPulse-History/1.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    api_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            except Exception as exc:
                print(f"[History] models.dev fetch warning: {exc}")
                api_data = None
        if isinstance(api_data, dict):
            snap = extract_pricing_snapshot(api_data)
            if snap:
                wrote["pricing"] = _append_daily_jsonl(PRICING_HISTORY_FILE, today, {"models": snap})
                if wrote["pricing"]:
                    pricing_rows.append({"date": today, "models": snap})

    # 2. Benchmarks snapshot (from live stories — zero network cost)
    bench_rows = _read_jsonl(BENCHMARKS_HISTORY_FILE)
    boards = extract_benchmark_snapshot(stories)
    if boards and not any(r.get("date") == today for r in bench_rows):
        wrote["benchmarks"] = _append_daily_jsonl(BENCHMARKS_HISTORY_FILE, today, {"boards": boards})
        if wrote["benchmarks"]:
            bench_rows.append({"date": today, "boards": boards})

    # 3. Public OpenRouter catalog snapshot (optional, gracefully skipped if blocked)
    or_rows = _read_jsonl(OPENROUTER_HISTORY_FILE)
    if not any(r.get("date") == today for r in or_rows):
        or_data = openrouter_models
        if or_data is None:
            try:
                req = urllib.request.Request("https://openrouter.ai/api/v1/models", headers={"User-Agent": "ModelPulse-History/1.0"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
                    or_data = parsed.get("data") if isinstance(parsed, dict) else None
            except Exception:
                or_data = None
        if isinstance(or_data, list) and or_data:
            or_snap = extract_openrouter_snapshot(or_data)
            wrote["openrouter"] = _append_daily_jsonl(OPENROUTER_HISTORY_FILE, today, or_snap)

    # 4. Discover outliers & write docs/insights-outliers.json
    pricing_changes: List[Dict[str, Any]] = []
    latest_pricing = pricing_rows[-1].get("models", {}) if pricing_rows else {}
    if len(pricing_rows) >= 2:
        pricing_changes = detect_pricing_and_context_changes(
            pricing_rows[-2].get("models", {}),
            latest_pricing,
        )
    bench_outliers = detect_benchmark_outliers(boards, latest_pricing)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "date": today,
        "history_days": {
            "pricing": len(pricing_rows),
            "benchmarks": len(bench_rows),
            "openrouter": len(_read_jsonl(OPENROUTER_HISTORY_FILE)),
        },
        "pricing_and_context_changes": pricing_changes,
        "benchmark_outliers": bench_outliers,
    }
    try:
        OUTLIERS_OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
        OUTLIERS_OUTPUT_FILE.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except Exception as exc:
        print(f"[History] Failed to write {OUTLIERS_OUTPUT_FILE}: {exc}")

    return {"wrote": wrote, "outliers_count": len(pricing_changes) + len(bench_outliers), "report": report}
