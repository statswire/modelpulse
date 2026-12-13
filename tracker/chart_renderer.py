"""On-demand 1200px dark-mode @StatsWire PNG chart renderer (bars & subscription comparisons).

Usage:
    python -m tracker.chart_renderer --subscriptions out_subs.png
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from PIL import Image, ImageDraw
except Exception:  # pragma: no cover
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]

from tracker.card_renderer import (
    _SANS_BOLD_FONTS,
    _SANS_REG_FONTS,
    _MONO_BOLD_FONTS,
    _load_font,
    _parse_hex_rgb,
)


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SUBSCRIPTIONS_FILE = REPO_ROOT / "data" / "subscriptions.json"

BG_OUTER = (18, 20, 24)
BG_CARD = (26, 29, 36)
BD_CARD = (48, 53, 64)
TEXT_WHITE = (242, 244, 248)
TEXT_MUTED = (148, 156, 170)
LINK_BLUE = (122, 162, 247)


def _draw_footer(draw: Any, width: int, y_foot: int) -> None:
    f_foot = _load_font(_SANS_BOLD_FONTS, 20)
    draw.line([(48, y_foot - 16), (width - 48, y_foot - 16)], fill=BD_CARD, width=1)
    parts = [
        ("Developed by ", TEXT_MUTED),
        ("@StatsWire", LINK_BLUE),
        (" on X · Join Discord: ", TEXT_MUTED),
        ("discord.gg/UAxbnVZBTV", LINK_BLUE),
    ]
    x = 48
    for txt, col in parts:
        draw.text((x, y_foot), txt, font=f_foot, fill=col)
        x += int(draw.textlength(txt, font=f_foot))


def render_bar_chart_png(
    title: str,
    subtitle: str,
    rows: Sequence[Dict[str, Any]],
    *,
    unit: str = "",
    source_note: str = "",
) -> Optional[bytes]:
    """Render a crisp 1200px dark-mode horizontal bar chart PNG for benchmarks or price-to-performance."""
    if Image is None or ImageDraw is None or not rows:
        return None
    items = list(rows)[:12]
    W = 1200
    row_h = 56
    header_h = 136
    footer_h = 84
    H = header_h + len(items) * row_h + footer_h

    img = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([(24, 20), (W - 24, H - 20)], radius=18, fill=BG_CARD, outline=BD_CARD, width=2)

    f_title = _load_font(_SANS_BOLD_FONTS, 34)
    f_sub = _load_font(_SANS_REG_FONTS, 20)
    f_lbl = _load_font(_SANS_BOLD_FONTS, 20)
    f_val = _load_font(_MONO_BOLD_FONTS, 20)
    f_meta = _load_font(_SANS_REG_FONTS, 17)

    draw.text((48, 42), title[:72], font=f_title, fill=TEXT_WHITE)
    sub_line = f"{subtitle}  ·  {source_note}".strip(" ·") if source_note else subtitle
    draw.text((48, 88), sub_line[:96], font=f_sub, fill=TEXT_MUTED)

    max_val = max((float(r.get("value") or r.get("score") or 0.0) for r in items), default=1.0) or 1.0
    lbl_x = 48
    bar_x0 = 390
    bar_x1 = W - 180
    bar_w = max(120, bar_x1 - bar_x0)

    y = header_h
    for idx, r in enumerate(items):
        name = str(r.get("label") or r.get("name") or "")[:30]
        val = float(r.get("value") or r.get("score") or 0.0)
        highlight = bool(r.get("highlight") or idx == 0)
        accent = _parse_hex_rgb(str(r.get("color") or ("#4285f4" if highlight else "#64748b")), (66, 133, 244))
        frac = max(0.03, min(1.0, val / max_val))
        fill_w = int(bar_w * frac)

        draw.text((lbl_x, y + 10), name, font=f_lbl, fill=TEXT_WHITE if highlight else (210, 215, 224))
        draw.rounded_rectangle([(bar_x0, y + 8), (bar_x1, y + 36)], radius=8, fill=(36, 40, 50))
        draw.rounded_rectangle([(bar_x0, y + 8), (bar_x0 + fill_w, y + 36)], radius=8, fill=accent)
        val_txt = f"{val:.2f}{unit}" if abs(val - round(val)) > 1e-4 else f"{int(round(val))}{unit}"
        extra = str(r.get("note") or "").strip()
        draw.text((bar_x1 + 16, y + 10), val_txt, font=f_val, fill=TEXT_WHITE)
        if extra:
            draw.text((bar_x0 + 12, y + 12), extra[:28], font=f_meta, fill=(245, 248, 255))
        y += row_h

    _draw_footer(draw, W, H - 56)
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def render_subscription_comparison_png(
    subs_data: Optional[Dict[str, Any]] = None,
    *,
    title: Optional[str] = None,
) -> Optional[bytes]:
    """Render a crisp 1200px dark-mode AI subscription comparison card from `data/subscriptions.json`."""
    if Image is None or ImageDraw is None:
        return None
    data = subs_data
    if data is None and SUBSCRIPTIONS_FILE.is_file():
        data = json.loads(SUBSCRIPTIONS_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("plans"):
        return None

    plans: List[Dict[str, Any]] = list(data["plans"])[:10]
    W = 1200
    row_h = 64
    header_h = 152
    footer_h = 84
    H = header_h + len(plans) * row_h + footer_h

    img = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([(24, 20), (W - 24, H - 20)], radius=18, fill=BG_CARD, outline=BD_CARD, width=2)

    f_title = _load_font(_SANS_BOLD_FONTS, 34)
    f_sub = _load_font(_SANS_REG_FONTS, 19)
    f_col = _load_font(_SANS_BOLD_FONTS, 17)
    f_plan = _load_font(_SANS_BOLD_FONTS, 20)
    f_price = _load_font(_MONO_BOLD_FONTS, 20)
    f_cell = _load_font(_SANS_REG_FONTS, 18)

    heading = title or str(data.get("title") or "AI Developer Subscriptions Comparison")
    upd = str(data.get("updated_at") or "")
    sub = f"Updated {upd}  ·  {data.get('subtitle') or ''}".strip(" ·")
    draw.text((48, 40), heading[:64], font=f_title, fill=TEXT_WHITE)
    draw.text((48, 84), sub[:96], font=f_sub, fill=TEXT_MUTED)

    cols = [(48, "PLAN"), (290, "PRICE"), (465, "MODELS & LIMITS"), (875, "DEV HARNESS")]
    for cx, clbl in cols:
        draw.text((cx, 122), clbl, font=f_col, fill=TEXT_MUTED)
    draw.line([(48, 146), (W - 48, 146)], fill=BD_CARD, width=1)

    y = header_h
    for idx, p in enumerate(plans):
        if idx % 2 == 1:
            draw.rounded_rectangle([(38, y - 4), (W - 38, y + row_h - 10)], radius=8, fill=(32, 36, 45))
        accent = _parse_hex_rgb(str(p.get("accent") or "#4285F4"), (66, 133, 244))
        draw.rounded_rectangle([(48, y + 8), (54, y + 40)], radius=3, fill=accent)
        draw.text((66, y + 12), str(p.get("plan") or "")[:20], font=f_plan, fill=TEXT_WHITE)
        draw.text((290, y + 13), str(p.get("price_usd") or "")[:14], font=f_price, fill=accent)
        draw.text((465, y + 14), str(p.get("flagship_models") or "")[:38], font=f_cell, fill=(224, 228, 236))
        draw.text((875, y + 14), str(p.get("coding_harness") or "")[:26], font=f_cell, fill=TEXT_MUTED)
        y += row_h

    _draw_footer(draw, W, H - 56)
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description="Render @StatsWire dark-mode PNG charts.")
    parser.add_argument("--subscriptions", type=str, help="Output PNG path for subscriptions comparison card")
    args = parser.parse_args()
    if args.subscriptions:
        png = render_subscription_comparison_png()
        if not png:
            raise SystemExit("Failed to render subscriptions chart")
        pathlib.Path(args.subscriptions).write_bytes(png)
        print(f"Wrote {args.subscriptions} ({len(png):,} bytes)")


if __name__ == "__main__":
    main()
