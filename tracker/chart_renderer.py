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
    LOGOS_DIR,
    STATSWIRE_LOGO_PATH,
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


def _blend_rgb(base: Tuple[int, int, int], top: Tuple[int, int, int], alpha: float) -> Tuple[int, int, int]:
    a = max(0.0, min(1.0, float(alpha)))
    return (
        int(round(base[0] * (1.0 - a) + top[0] * a)),
        int(round(base[1] * (1.0 - a) + top[1] * a)),
        int(round(base[2] * (1.0 - a) + top[2] * a)),
    )


def _draw_centered_multiline(
    draw: Any,
    cx: float,
    y_top: int,
    lines: Sequence[str],
    font: Any,
    fill: Tuple[int, int, int],
    line_gap: int = 4,
) -> int:
    y = y_top
    for ln in lines:
        w = draw.textlength(ln, font=font)
        draw.text((cx - w / 2.0, y), ln, font=font, fill=fill)
        bbox = draw.textbbox((0, 0), ln or "Ag", font=font)
        y += (bbox[3] - bbox[1]) + line_gap
    return y


def render_benchmark_table_png(
    title: str,
    subtitle: str,
    models: Sequence[Sequence[str]],
    rows: Sequence[Dict[str, Any]],
    *,
    provider_slug: str = "deepseek",
    accent_hex: str = "#38bdf8",
    delta_label: str = "",
    delta_base_col: Optional[int] = 1,
    footnote: str = "Bold = highest per row · higher is better",
    source_note: str = "",
) -> Optional[bytes]:
    """Render a 1600x900 16:9 dark-mode Retina @StatsWire benchmark comparison table PNG.

    Each item in `models` is a sequence of 1-2 header lines, e.g. `("DeepSeek-V4.1-", "Flash-1214")`.
    Each item in `rows` is `{"name": "Terminal-Bench 4.1", "scores": [61.1, 39.2, ...], "higher_is_better": True}`.
    Column 0 is highlighted as the focal model; when `delta_base_col` is set (default 1), a `+X.X vs <delta_label>`
    chip is rendered directly beneath each focal score.
    """
    if Image is None or ImageDraw is None or not models or not rows:
        return None

    W = 1600
    n_rows = len(rows)
    n_cols = len(models)
    row_h = 104 if delta_base_col is not None else 86
    header_area_h = 158
    col_head_h = 84
    table_pad_b = 20
    footer_area_h = 88
    H = max(900, header_area_h + col_head_h + n_rows * row_h + table_pad_b + footer_area_h)

    accent = _parse_hex_rgb(accent_hex, (56, 189, 248))
    bg_top = (11, 16, 30)
    bg_bot = (16, 21, 33)

    # Smooth dark gradient background + subtle radial ambient glow at top-center
    img = Image.new("RGBA", (W, H), bg_top + (255,))
    px = img.load()
    cx_glow, cy_glow = W * 0.5, 95.0
    max_r = W * 0.55
    for y in range(H):
        t = y / max(1, H - 1)
        base_row = _blend_rgb(bg_top, bg_bot, t)
        dy2 = (y - cy_glow) ** 2
        if y < int(H * 0.52):
            for x in range(W):
                dist = ((x - cx_glow) ** 2 + dy2) ** 0.5
                if dist < max_r:
                    g = ((1.0 - dist / max_r) ** 2.4) * 0.22
                    c = _blend_rgb(base_row, accent, g)
                    px[x, y] = (c[0], c[1], c[2], 255)
                else:
                    px[x, y] = (base_row[0], base_row[1], base_row[2], 255)
        else:
            for x in range(W):
                px[x, y] = (base_row[0], base_row[1], base_row[2], 255)

    draw = ImageDraw.Draw(img, "RGBA")

    f_title = _load_font(_SANS_BOLD_FONTS, 50)
    f_sub = _load_font(_SANS_REG_FONTS, 24)
    f_col_bold = _load_font(_SANS_BOLD_FONTS, 22)
    f_col_reg = _load_font(_SANS_BOLD_FONTS, 21)
    f_bench = _load_font(_SANS_BOLD_FONTS, 24)
    f_score_focal = _load_font(_SANS_BOLD_FONTS, 33)
    f_score_win = _load_font(_SANS_BOLD_FONTS, 31)
    f_score_reg = _load_font(_SANS_REG_FONTS, 30)
    f_chip = _load_font(_SANS_BOLD_FONTS, 16)
    f_foot = _load_font(_SANS_REG_FONTS, 19)
    f_brand = _load_font(_SANS_BOLD_FONTS, 21)

    # Header: optional provider logo beside centered title + subtitle
    title_w = draw.textlength(title, font=f_title)
    logo_path = LOGOS_DIR / f"{(provider_slug or 'opensource').lower()}.png"
    logo_sz = 52
    has_logo = logo_path.is_file()
    total_head_w = title_w + (logo_sz + 18 if has_logo else 0)
    head_x = int((W - total_head_w) / 2.0)
    if has_logo:
        try:
            lg = Image.open(logo_path).convert("RGBA")
            lg.thumbnail((logo_sz, logo_sz), Image.Resampling.LANCZOS)
            img.alpha_composite(lg, (head_x, 38 + (logo_sz - lg.height) // 2))
            head_x += logo_sz + 18
        except Exception:
            pass
    draw.text((head_x, 34), title, font=f_title, fill=(246, 248, 255, 255))
    sub_w = draw.textlength(subtitle, font=f_sub)
    draw.text(((W - sub_w) / 2.0, 102), subtitle, font=f_sub, fill=(162, 174, 198, 255))

    # Main frosted dark table card
    card_x0, card_y0 = 56, header_area_h
    card_x1 = W - 56
    card_y1 = card_y0 + col_head_h + n_rows * row_h + table_pad_b
    draw.rounded_rectangle(
        [(card_x0, card_y0), (card_x1, card_y1)],
        radius=24,
        fill=(20, 26, 40, 238),
        outline=(52, 65, 92, 220),
        width=2,
    )

    # Column geometry
    bench_col_w = 380
    data_x0 = card_x0 + bench_col_w
    data_w = (card_x1 - 24) - data_x0
    col_w = data_w / max(1, n_cols)
    col_centers = [data_x0 + col_w * (i + 0.5) for i in range(n_cols)]

    # Soft vertical spotlight band behind focal model column (col 0) — pre-blended solid RGB for crisp Pillow rendering
    card_bg_rgb = (20, 26, 40)
    focal_bg = _blend_rgb(card_bg_rgb, accent, 0.10) + (255,)
    focal_bd = _blend_rgb(card_bg_rgb, accent, 0.34) + (255,)
    fx0 = int(data_x0 + 6)
    fx1 = int(data_x0 + col_w - 6)
    draw.rounded_rectangle(
        [(fx0, card_y0 + 12), (fx1, card_y1 - 12)],
        radius=16,
        fill=focal_bg,
        outline=focal_bd,
        width=1,
    )
    # Top accent bar on focal column
    draw.rounded_rectangle(
        [(fx0 + 20, card_y0 + 12), (fx1 - 20, card_y0 + 16)],
        radius=2,
        fill=(accent[0], accent[1], accent[2], 255),
    )

    # Column headers
    for ci, header_lines in enumerate(models):
        lines = [header_lines] if isinstance(header_lines, str) else list(header_lines)
        is_focal = ci == 0
        f_use = f_col_bold if is_focal else f_col_reg
        col_fill = (min(255, accent[0] + 55), min(255, accent[1] + 45), min(255, accent[2] + 30), 255) if is_focal else (203, 213, 225, 255)
        y_start = card_y0 + (22 if len(lines) >= 2 else 34)
        _draw_centered_multiline(draw, col_centers[ci], y_start, lines, f_use, col_fill, line_gap=5)

    # Header divider
    y_div = card_y0 + col_head_h
    draw.line([(card_x0 + 28, y_div), (card_x1 - 28, y_div)], fill=(46, 57, 80, 210), width=1)

    # Data rows
    for ri, row in enumerate(rows):
        ry0 = y_div + ri * row_h
        ry_mid = ry0 + (row_h // 2)
        if ri > 0:
            draw.line([(card_x0 + 28, ry0), (card_x1 - 28, ry0)], fill=(38, 48, 68, 175), width=1)

        bname = str(row.get("name") or "")
        b_box = draw.textbbox((0, 0), bname or "Ag", font=f_bench)
        bh = b_box[3] - b_box[1]
        draw.text((card_x0 + 34, ry_mid - bh // 2 - 2), bname, font=f_bench, fill=(236, 240, 248, 255))

        scores = list(row.get("scores") or [])
        numeric_vals = [float(s) for s in scores if isinstance(s, (int, float))]
        higher_better = bool(row.get("higher_is_better", True))
        best_val = (max(numeric_vals) if higher_better else min(numeric_vals)) if numeric_vals else None

        for ci in range(min(n_cols, len(scores))):
            val = scores[ci]
            cx = col_centers[ci]
            if val is None:
                txt = "—"
                tw = draw.textlength(txt, font=f_score_reg)
                draw.text((cx - tw / 2.0, ry_mid - 16), txt, font=f_score_reg, fill=(100, 112, 134, 255))
                continue

            is_num = isinstance(val, (int, float))
            txt = f"{float(val):.1f}" if is_num else str(val)
            is_best = is_num and best_val is not None and abs(float(val) - best_val) < 1e-6
            is_focal = ci == 0

            # Compute y offset (shift focal value slightly up when a delta chip sits underneath)
            has_chip = (
                is_focal
                and delta_base_col is not None
                and 0 <= delta_base_col < len(scores)
                and is_num
                and isinstance(scores[delta_base_col], (int, float))
            )
            f_val = f_score_focal if is_focal else (f_score_win if is_best else f_score_reg)
            vb = draw.textbbox((0, 0), txt, font=f_val)
            vw, vh = vb[2] - vb[0], vb[3] - vb[1]
            # Anchor using actual ink bbox (vb[1]..vb[3]) so pills & text center with pixel accuracy
            if has_chip:
                ink_y0 = ry0 + 20
            else:
                ink_y0 = ry_mid - (vh // 2)
            vy = ink_y0 - vb[1]
            ink_y1 = ink_y0 + vh

            if is_best and is_focal:
                # Winner pill for focal model (subtle tinted fill + glowing accent ring)
                px0, py0 = int(cx - vw / 2 - 18), int(ink_y0 - 8)
                px1, py1 = int(cx + vw / 2 + 18), int(ink_y1 + 8)
                draw.rounded_rectangle(
                    [(px0, py0), (px1, py1)],
                    radius=11,
                    fill=_blend_rgb(card_bg_rgb, accent, 0.24) + (255,),
                    outline=(accent[0], accent[1], accent[2], 255),
                    width=2,
                )
                txt_col = (248, 252, 255, 255)
            elif is_best:
                # Crisp white pill for rival row leader
                px0, py0 = int(cx - vw / 2 - 16), int(ink_y0 - 9)
                px1, py1 = int(cx + vw / 2 + 16), int(ink_y1 + 9)
                draw.rounded_rectangle(
                    [(px0, py0), (px1, py1)],
                    radius=11,
                    fill=(242, 246, 255, 255),
                )
                txt_col = (15, 23, 42, 255)
            elif is_focal:
                txt_col = (min(255, accent[0] + 75), min(255, accent[1] + 55), min(255, accent[2] + 35), 255)
            else:
                txt_col = (196, 206, 224, 255)

            draw.text((cx - vw / 2.0 - vb[0], vy), txt, font=f_val, fill=txt_col)

            if has_chip:
                diff = float(val) - float(scores[delta_base_col])
                sign = "+" if diff >= 0 else ""
                lbl = f" {delta_label}" if delta_label else ""
                chip_txt = f"{sign}{diff:.1f}{lbl}"
                cb = draw.textbbox((0, 0), chip_txt, font=f_chip)
                cw, ch = cb[2] - cb[0], cb[3] - cb[1]
                chip_top = ink_y1 + (14 if is_best else 12)
                chip_pad_y = 6
                is_pos = (diff >= 0) if higher_better else (diff <= 0)
                c_fill = (16, 56, 48, 255) if is_pos else (68, 28, 36, 255)
                c_out = (52, 211, 153, 255) if is_pos else (248, 113, 113, 255)
                c_txt = (110, 231, 183, 255) if is_pos else (252, 165, 165, 255)
                draw.rounded_rectangle(
                    [(int(cx - cw / 2 - 12), int(chip_top)), (int(cx + cw / 2 + 12), int(chip_top + ch + chip_pad_y * 2))],
                    radius=12,
                    fill=c_fill,
                    outline=c_out,
                    width=1,
                )
                draw.text((cx - cw / 2.0 - cb[0], chip_top + chip_pad_y - cb[1]), chip_txt, font=f_chip, fill=c_txt)

    # Bottom bar: footnote on left + @StatsWire branding on right
    y_foot = card_y1 + 26
    foot_left = f"{footnote}  ·  {source_note}".strip(" ·") if source_note else footnote
    draw.text((card_x0 + 8, y_foot + 4), foot_left, font=f_foot, fill=(148, 160, 182, 255))

    brand_parts = [
        ("@StatsWire", (122, 162, 247, 255)),
        ("  ·  ", (100, 112, 134, 255)),
        ("discord.gg/UAxbnVZBTV", (122, 162, 247, 255)),
    ]
    bw_tot = sum(int(draw.textlength(t, font=f_brand)) for t, _ in brand_parts)
    sw_sz = 30
    bx = card_x1 - bw_tot - 8
    if STATSWIRE_LOGO_PATH.is_file():
        try:
            sw = Image.open(STATSWIRE_LOGO_PATH).convert("RGBA")
            sw.thumbnail((sw_sz, sw_sz), Image.Resampling.LANCZOS)
            bx -= sw_sz + 10
            img.alpha_composite(sw, (bx, y_foot + 1))
            bx += sw_sz + 10
        except Exception:
            pass
    for t, col in brand_parts:
        draw.text((bx, y_foot + 3), t, font=f_brand, fill=col)
        bx += int(draw.textlength(t, font=f_brand))

    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="PNG", optimize=True)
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
