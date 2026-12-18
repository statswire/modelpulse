"""Offline parsers for the ten reviewed publisher tables."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import html
import re
from typing import Any


TABLES: dict[str, tuple[str, int]] = {
    "p16": ("https://docs.inceptionlabs.ai/get-started/models", 12),
    "s13": ("https://docs.github.com/en/copilot/reference/ai-models/supported-models", 6),
    "s11": ("https://aistudio.google.com/docs/pricing", 12),
    "s08": ("https://docs.cloud.google.com/gemini/platform/resources/locations", 12),
    "s05": ("https://learn.microsoft.com/en-us/azure/foundry/openai/concepts/model-retirement-schedule", 24),
    "s09": ("https://aistudio.google.com/docs/deprecations", 24),
    "p03": ("https://docs.nvidia.com/nim/large-language-models/reference/support-matrix", 24),
    "p18": ("https://docs.arcee.ai/get-started/pricing.md", 24),
    "p17": ("https://docs.liquid.ai/lfm/models/complete-library", 24),
    "s07": ("https://learn.microsoft.com/en-us/azure/foundry/openai/quotas-limits", 24),
}


@dataclass(frozen=True)
class _Cell:
    text: str
    header: bool = False
    rowspan: int = 1
    colspan: int = 1


@dataclass
class _HTMLTable:
    rows: list[list[_Cell]] = field(default_factory=list)
    heading: str = ""
    caption: str = ""
    row: list[_Cell] | None = None
    cell_parts: list[str] | None = None
    cell_header: bool = False
    cell_rowspan: int = 1
    cell_colspan: int = 1
    caption_parts: list[str] | None = None


@dataclass(frozen=True)
class _Table:
    headers: list[str]
    rows: list[list[str]]
    context: str


def _plain_text(value: str) -> str:
    """Remove presentation markup while preserving the displayed value."""
    value = re.sub(r"<br\s*/?>", " ", value or "", flags=re.I)
    value = re.sub(r"</(?:p|div|li)\s*>", " ", value, flags=re.I)
    value = re.sub(r"<[^>]*>", "", value)
    value = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
    value = re.sub(r"`([^`]*)`", r"\1", value)
    value = re.sub(r"(?<!\w)(?:\*\*|__)(.+?)(?:\*\*|__)(?!\w)", r"\1", value)
    value = value.replace(r"\|", "|")
    return " ".join(html.unescape(value).split()).strip()


def _span(value: str, default: int = 1) -> int:
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return default


class _TableHTMLParser(HTMLParser):
    """Collect actual table cells, accessible labels, captions, and headings."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[_HTMLTable] = []
        self.current: _HTMLTable | None = None
        self.headings: dict[int, str] = {}
        self.heading_level: int | None = None
        self.heading_parts: list[str] = []
        self.hidden_depth = 0
        self.unclosed_table = False

    def _finish_cell(self) -> None:
        if self.current is None or self.current.cell_parts is None:
            return
        text = " ".join(" ".join(self.current.cell_parts).split()).strip()
        assert self.current.row is not None
        self.current.row.append(
            _Cell(text, self.current.cell_header, self.current.cell_rowspan, self.current.cell_colspan)
        )
        self.current.cell_parts = None

    def _finish_row(self) -> None:
        if self.current is None or self.current.row is None:
            return
        self._finish_cell()
        if self.current.row:
            self.current.rows.append(self.current.row)
        self.current.row = None

    def _finish_table(self) -> None:
        if self.current is None:
            return
        self._finish_row()
        if self.current.caption_parts:
            self.current.caption = " ".join(" ".join(self.current.caption_parts).split()).strip()
        self.tables.append(self.current)
        self.current = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        role = (attributes.get("role") or "").lower()

        if tag in ("script", "style", "noscript"):
            self.hidden_depth += 1
            return
        if self.hidden_depth:
            return

        if self.heading_level is None and tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.heading_level = int(tag[1])
            self.heading_parts = []

        if self.current is None and tag == "table":
            heading = " > ".join(self.headings[level] for level in sorted(self.headings))
            self.current = _HTMLTable(heading=heading)
            return
        if self.current is None:
            return

        if tag == "caption":
            self.current.caption_parts = []
        if tag == "tr" or role == "row":
            self._finish_row()
            self.current.row = []
        if tag in ("th", "td") or role in ("columnheader", "rowheader", "cell", "gridcell"):
            if self.current.row is None:
                self.current.row = []
            self._finish_cell()
            self.current.cell_parts = []
            self.current.cell_header = tag == "th" or role in ("columnheader", "rowheader")
            self.current.cell_rowspan = _span(attributes.get("rowspan", "1"))
            self.current.cell_colspan = _span(attributes.get("colspan", "1"))
        elif self.current.cell_parts is not None:
            if tag == "br":
                self.current.cell_parts.append(" ")
            label = attributes.get("aria-label") or attributes.get("alt")
            if label:
                self.current.cell_parts.append(label)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript") and self.hidden_depth:
            self.hidden_depth -= 1
            return
        if self.hidden_depth:
            return

        if self.heading_level is not None and tag == f"h{self.heading_level}":
            text = " ".join(" ".join(self.heading_parts).split()).strip()
            if text:
                self.headings[self.heading_level] = text
                self.headings = {
                    level: heading for level, heading in self.headings.items() if level <= self.heading_level
                }
            self.heading_level = None
            self.heading_parts = []

        if self.current is None:
            return
        if tag in ("th", "td"):
            self._finish_cell()
        elif tag == "tr":
            self._finish_row()
        elif tag == "caption":
            if self.current.caption_parts is not None:
                self.current.caption = " ".join(" ".join(self.current.caption_parts).split()).strip()
                self.current.caption_parts = None
        elif tag == "table":
            self._finish_table()

    def handle_data(self, data: str) -> None:
        if self.hidden_depth:
            return
        if self.heading_level is not None:
            self.heading_parts.append(data)
        if self.current is None:
            return
        if self.current.cell_parts is not None:
            self.current.cell_parts.append(data)
        elif self.current.caption_parts is not None:
            self.current.caption_parts.append(data)

    def close(self) -> None:
        super().close()
        self.unclosed_table = self.current is not None
        self._finish_table()


def _split_markdown_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith(r"\|"):
        line = line[:-1]
    cells: list[str] = []
    current: list[str] = []
    escaped = False
    for char in line:
        if char == "|" and not escaped:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        if char == "\\" and not escaped:
            escaped = True
        else:
            escaped = False
    cells.append("".join(current).strip())
    return cells


def _is_markdown_delimiter(line: str) -> bool:
    cells = _split_markdown_row(line)
    return len(cells) >= 2 and all(re.fullmatch(r":?-{3,}:?", cell.replace(" ", "")) for cell in cells)


def _markdown_tables(text: str) -> list[_Table]:
    lines = text.splitlines()
    tables: list[_Table] = []
    headings: dict[int, str] = {}
    index = 0
    while index < len(lines):
        heading = re.match(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$", lines[index])
        if heading:
            level = len(heading.group(1))
            headings[level] = _plain_text(heading.group(2))
            headings = {n: value for n, value in headings.items() if n <= level}
            index += 1
            continue
        if (
            index + 1 < len(lines)
            and "|" in lines[index]
            and "|" in lines[index + 1]
            and _is_markdown_delimiter(lines[index + 1])
        ):
            headers = [_plain_text(cell) for cell in _split_markdown_row(lines[index])]
            index += 2
            rows: list[list[str]] = []
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                cells = [_plain_text(cell) for cell in _split_markdown_row(lines[index])]
                if _is_markdown_delimiter(lines[index]):
                    index += 1
                    continue
                if len(cells) != len(headers):
                    raise ValueError("malformed Markdown table row: cell count differs from header")
                rows.append(cells)
                index += 1
            context = " > ".join(headings[n] for n in sorted(headings))
            tables.append(_Table(headers, rows, context))
            continue
        index += 1
    return tables


def _expand_html_rows(rows: list[list[_Cell]]) -> list[list[_Cell]]:
    expanded_rows: list[list[_Cell]] = []
    spans: dict[int, tuple[int, _Cell]] = {}
    for row in rows:
        expanded: dict[int, _Cell] = {}
        next_spans: dict[int, tuple[int, _Cell]] = {}
        for column, (remaining, cell) in spans.items():
            expanded[column] = cell
            if remaining > 1:
                next_spans[column] = (remaining - 1, cell)
        column = 0
        for cell in row:
            while column in expanded:
                column += 1
            for offset in range(cell.colspan):
                target = column + offset
                expanded[target] = cell
                if cell.rowspan > 1:
                    next_spans[target] = (cell.rowspan - 1, cell)
            column += cell.colspan
        spans = next_spans
        if expanded:
            expanded_rows.append([expanded.get(i, _Cell("")) for i in range(max(expanded) + 1)])
    return expanded_rows


def _html_table(table: _HTMLTable) -> _Table | None:
    rows = _expand_html_rows(table.rows)

    def is_header(row: list[_Cell]) -> bool:
        headed = [cell.text for cell in row if cell.header and cell.text]
        # Ignore a single spanning title row such as "Model pricing".
        if len(set(headed)) >= 2:
            return True
        plain = [cell.text for cell in row if cell.text]
        # Some publisher-rendered tables use bold td cells instead of th.
        return len(set(plain)) >= 2 and _looks_like_header(plain)

    start = next((index for index, row in enumerate(rows) if is_header(row)), None)
    if start is None:
        return None

    header_rows: list[list[_Cell]] = []
    for row in rows[start:]:
        if header_rows and (not is_header(row) or not all(cell.header for cell in row)):
            break
        header_rows.append(row)
    width = max(len(row) for row in header_rows)
    headers: list[str] = []
    for column in range(width):
        parts: list[str] = []
        for row in header_rows:
            if column < len(row) and row[column].text and row[column].text not in parts:
                parts.append(row[column].text)
        headers.append(" ".join(parts))
    normalized_rows: list[list[str]] = []
    for row in rows[start + len(header_rows):]:
        if not any(cell.text for cell in row):
            continue
        if all(cell.header for cell in row if cell.text):
            continue
        if len(row) != width:
            raise ValueError("malformed HTML table row: cell count differs from header")
        normalized_rows.append([_plain_text(cell.text) for cell in row])
    context = " > ".join(part for part in (table.heading, table.caption) if part)
    return _Table([_plain_text(value) for value in headers], normalized_rows, context)


def _looks_like_header(values: list[str]) -> bool:
    joined = " ".join(values).lower()
    return any(
        word in joined
        for word in ("model", "context", "price", "input", "output", "version", "status", "region", "tier", "limit")
    )


def _extract_tables(text: str) -> list[_Table]:
    parser = _TableHTMLParser()
    parser.feed(text)
    parser.close()
    if parser.unclosed_table:
        raise ValueError("malformed HTML response: unclosed table")
    html_tables = [table for raw in parser.tables if (table := _html_table(raw)) is not None]
    # Plain Markdown is the common response for .md URLs. In HTML responses, avoid
    # treating code examples and embedded source snippets as independent tables.
    if re.search(r"<\s*(?:!doctype|html|table|div|main|article)\b", text, re.I):
        return html_tables
    return html_tables + _markdown_tables(text)


def _header_key(header: str) -> str:
    key = _plain_text(header).lower()
    key = key.replace("&", " and ")
    return re.sub(r"[^a-z0-9]+", "_", key).strip("_")


def _field_map(table: _Table, row: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    occurrences: dict[str, int] = {}
    for header, value in zip(table.headers, row):
        key = _header_key(header)
        if not key or not value:
            continue
        occurrences[key] = occurrences.get(key, 0) + 1
        field_key = key if occurrences[key] == 1 else f"{key}_{occurrences[key]}"
        values[field_key] = value
    return values


def _model_index(headers: list[str], source: str) -> int | None:
    keys = [_header_key(header) for header in headers]
    aliases = {"model", "models", "model_id", "model_name", "model_identifier", "checkpoint"}
    for index, key in enumerate(keys):
        if key in aliases or key.startswith(("model_id_", "model_name_", "model_identifier_")):
            return index
    # A few model libraries label the model column simply "Name".
    if source in {"p17", "p16"}:
        for index, key in enumerate(keys):
            if key in {"name", "model_or_name"}:
                return index
    return None


def _scope(headers: list[str], row: list[str], table: _Table, model_column: int) -> str:
    scope_terms = (
        "region", "location", "endpoint", "deployment", "tier", "sku", "subscription",
        "plan", "product", "service", "version", "profile", "gpu", "hardware",
        "backend", "runtime", "client", "ide", "modality", "channel", "edition",
        "environment", "release", "zone", "provider",
    )
    parts: list[str] = []
    if table.context:
        parts.append(f"section={table.context}")
    for index, (header, value) in enumerate(zip(headers, row)):
        if index == model_column or not value:
            continue
        key = _header_key(header)
        if any(term in key for term in ("price", "cost", "per_1m", "free_tier", "paid_tier", "quota", "tokens_per_minute",
                                        "release_date", "supported_endpoints", "retirement_date")):
            continue
        if key in {"tp", "precision", "lora", "pp", "quantization"} or any(term in key for term in scope_terms):
            parts.append(f"{key}={value}")
    return " | ".join(dict.fromkeys(parts)) or "model"


def _classify(source: str, headers: list[str], fields: dict[str, str], context: str) -> list[str]:
    joined = " ".join([*headers, context]).lower()
    words = re.sub(r"[^a-z0-9]+", " ", joined).strip()
    keys = " ".join(_header_key(header) for header in headers)
    kinds: list[str] = []

    if any(
        re.search(rf"\b{re.escape(term)}", words)
        for term in ("retirement", "retire date", "shutdown", "deprecat", "replacement", "end of life")
    ):
        kinds.append("lifecycle")

    quota_headers = (
        "quota", "requests per minute", "request per minute", "tokens per minute",
        "token per minute", "rpm", "tpm", "per_1_000_tokens_per_minute",
    )
    if any(term in keys for term in quota_headers) or any(
        re.search(rf"\b{re.escape(term)}\b", words) for term in ("rpm", "tpm")
    ) or "requests/min" in joined or "tokens/min" in joined:
        kinds.append("quota")

    has_prices = any(
        re.search(rf"\b{re.escape(term)}\b", words)
        for term in ("pricing", "price", "cost", "cached input")
    )
    if not has_prices and any(value.startswith(("$", "USD ", "€", "£")) for value in fields.values()):
        has_prices = any("input" in key or "output" in key or "price" in key for key in fields)
    if has_prices:
        kinds.append("pricing")

    if any(
        re.search(rf"\b{re.escape(term)}\b", words)
        for term in (
            "reasoning", "thinking", "context window", "context length", "max context",
            "maximum context", "max output", "modality", "modalities", "tool calling",
            "tool use", "vision", "audio input", "video input", "effort level",
        )
    ):
        kinds.append("capability")

    if any(
        re.search(rf"\b{re.escape(term)}\b", words)
        for term in ("supported", "support", "availability", "available", "endpoint", "preview", "general availability")
    ):
        kinds.append("availability")
    if source == "s13" and any(term in keys for term in ("copilot", "vs_code", "vscode", "client", "cloud_agent")):
        kinds.append("availability")

    if any(
        re.search(rf"\b{re.escape(term)}\b", words)
        for term in ("profile", "gpu", "backend", "runtime", "tensor parallel", "serving configuration", "precision")
    ):
        kinds.append("integration")
    if any(
        re.search(rf"\b{re.escape(term)}\b", words)
        for term in ("weight file", "weights", "hugging face", "download size", "artifact")
    ):
        kinds.append("weights")

    # Release/effective dates without an explicit retirement column are lifecycle
    # facts only for the two lifecycle publishers, not launch announcements.
    if source in {"s05", "s09"} and any(term in keys for term in ("release_date", "effective_date")):
        kinds.append("lifecycle")

    return list(dict.fromkeys(kinds or ["metadata"]))


def _records(source: str, tables: list[_Table]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for table in tables:
        if not table.headers:
            continue
        model_column = _model_index(table.headers, source)
        if model_column is None:
            continue
        for row in table.rows:
            if model_column >= len(row):
                continue
            model_id = _plain_text(row[model_column])
            if not model_id or model_id.lower() in {"model", "models", "n/a", "na", "none", "-"}:
                continue
            if len(model_id) > 200 or re.match(
                r"^(?:note|footnote|warning|important|see also)\b", model_id, re.I
            ):
                continue
            metadata = _field_map(table, row)
            if len(metadata) < 2:
                continue
            scope = _scope(table.headers, row, table, model_column)
            for kind in _classify(source, table.headers, metadata, table.context):
                record = {"id": model_id, "scope": scope, "kind": kind, "metadata": dict(metadata)}
                key = (model_id, scope, kind)
                previous = seen.get(key)
                if previous is not None:
                    if previous["metadata"] != record["metadata"]:
                        raise ValueError(f"{source}: conflicting duplicate row for {key!r}")
                    continue
                seen[key] = record
                records.append(record)
    return records


def _studio_tables(source: str, text: str) -> list[_Table]:
    # AI Studio embeds escaped HTML tables in a Markdown article. Price rows
    # inherit the model and billing mode from the section, not the first cell.
    result = []
    text = html.unescape(text)
    offset = 0
    section = ""
    for match in re.finditer(r"<table\b.*?</table>", text, re.S | re.I):
        prefix = text[offset:match.start()]
        offset = match.end()
        headings = re.findall(r"^#{2,4}\s+(.+?)\s+\{#([^}]+)\}", prefix, re.M)
        if headings:
            section = headings[-1][1]
        # The first data row sometimes uses th for every cell, even in tbody.
        header, boundary, body = match.group().partition("</thead>")
        body = re.sub(r"(<\/?)th\b", r"\1td", body)
        for table in _extract_tables(header + boundary + body):
            if source == "s09" and _model_index(table.headers, source) is not None:
                result.append(_Table(table.headers, table.rows, section))
            elif source == "s11" and section and _header_key(table.headers[0]) in {"feature", "service"}:
                mode = prefix.strip().splitlines()[-1] if prefix.strip() else ""
                context = f"Pricing {mode}" if 0 < len(mode) < 60 else "Pricing"
                result.append(_Table(["Model", "SKU", *table.headers[1:]],
                                     [[section, *r] for r in table.rows if len(set(r)) > 1], context))
    return result


def parse_table(source: str, payload: bytes) -> list[dict]:
    """Parse a publisher response into deduplicated model-scoped table records."""
    if source not in TABLES:
        raise ValueError(f"unknown publisher table source: {source!r}")
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if not payload:
        raise ValueError(f"{source}: empty publisher response")
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{source}: response is not valid UTF-8") from exc
    if not text.strip():
        raise ValueError(f"{source}: empty publisher response")

    if source in {"s09", "s11"} and "&lt;table" in text:
        tables = _studio_tables(source, text)
    else:
        tables = _extract_tables(text)
    records = _records(source, tables)
    if not records:
        raise ValueError(f"{source}: no recognizable model rows in publisher response")
    return records


__all__ = ["TABLES", "parse_table"]
