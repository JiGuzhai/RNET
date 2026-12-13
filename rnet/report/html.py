"""自包含 HTML 任务报告渲染。

对应 ``report <task_id>`` 的默认导出。输出是**单个 HTML 字符串**：
CSS 内联、图表是内联 SVG，不引用任何外部资源（CDN / 外链 JS / 外部字体）。

安全约定：所有来自数据库/模型的文本一律先 HTML 转义再插入标签；报告正文里的
Markdown 只做最小渲染（标题 / 列表 / 代码块 / 行内 code / 粗体），同样逐段转义，
因此正文里出现 ``</script>`` 之类的文本也不会破坏结构。
"""

from __future__ import annotations

import html as _html
import json
import re
from datetime import datetime
from typing import Any

from .report import SEVERITY_RANK, TIME_FORMAT, nz

#: 严重度展示顺序（信息量从小到大之外的固定顺序）。
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
#: 严重度 → 展示名。
SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}
#: 严重度 → SVG/徽章颜色。
SEVERITY_COLORS: dict[str, str] = {
    "critical": "#b91c1c",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#6b7280",
}
#: 资产类型图表配色（按出现顺序循环）。
_ASSET_COLORS: tuple[str, ...] = (
    "#0f766e", "#0369a1", "#7c3aed", "#c2410c", "#4d7c0f", "#be185d",
)

_CSS = """
:root {
  color-scheme: light;
  --bg: #f4f6f9;
  --card: #ffffff;
  --ink: #17202b;
  --muted: #5b6776;
  --line: #dde3ea;
  --accent: #0f4c81;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px 48px;
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans SC",
    "Microsoft YaHei", sans-serif;
  font-size: 14px;
  line-height: 1.65;
}
.page { max-width: 1120px; margin: 0 auto; }
.hero {
  display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between;
  background: linear-gradient(135deg, #0f4c81, #1d6ea8);
  color: #fff; border-radius: 14px; padding: 26px 28px;
}
.eyebrow { font-size: 12px; letter-spacing: .12em; text-transform: uppercase; opacity: .82; }
.hero h1 { margin: 6px 0 10px; font-size: 25px; line-height: 1.35; font-weight: 650; }
.hero .goal { margin: 0; max-width: 760px; white-space: pre-wrap; opacity: .94; }
.hero-meta { display: flex; flex-direction: column; gap: 8px; align-items: flex-end; }
.pill {
  display: inline-block; padding: 4px 11px; border-radius: 999px;
  background: rgba(255,255,255,.16); border: 1px solid rgba(255,255,255,.28);
  font-size: 12px; white-space: nowrap;
}
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 18px 0; }
.kpi { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 15px 17px; }
.kpi .label { color: var(--muted); font-size: 12px; }
.kpi .value { font-size: 27px; font-weight: 700; color: var(--accent); line-height: 1.15; margin-top: 4px; }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; margin-bottom: 18px; }
.chart-card { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }
.chart { width: 100%; height: auto; display: block; }
.svg-title { font-size: 13px; font-weight: 650; fill: #17202b; }
.svg-label { font-size: 12px; fill: #5b6776; }
.svg-value { font-size: 12px; fill: #17202b; font-weight: 600; }
section.block { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 20px 22px; margin-bottom: 18px; }
section.block > h2 { margin: 0 0 14px; font-size: 18px; }
.muted { color: var(--muted); }
.finding { border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; margin-bottom: 16px; }
.finding:last-child { margin-bottom: 0; }
.finding-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px; }
.finding-head h3 { margin: 0; font-size: 16px; flex: 1 1 420px; }
.badge { display: inline-block; border-radius: 6px; padding: 2px 9px; color: #fff; font-size: 12px; font-weight: 650; letter-spacing: .03em; }
.meta { color: var(--muted); font-size: 12px; }
.summary { margin: 8px 0; }
.subhead { margin: 16px 0 6px; font-size: 13px; font-weight: 650; color: var(--muted); }
pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; }
pre { background: #0f1722; color: #e6edf5; border-radius: 8px; padding: 12px 14px; overflow-x: auto; font-size: 12.5px; line-height: 1.55; }
code { background: #eef2f7; border-radius: 4px; padding: 1px 5px; font-size: 12.5px; }
pre code { background: transparent; padding: 0; color: inherit; }
.report { border-top: 1px dashed var(--line); margin-top: 14px; padding-top: 12px; }
.report h3, .report h4, .report h5, .report h6 { margin: 14px 0 6px; line-height: 1.4; }
.report h3 { font-size: 15px; }
.report h4 { font-size: 14px; }
.report h5, .report h6 { font-size: 13px; }
.report ul, .report ol { margin: 6px 0; padding-left: 22px; }
.report li { margin: 3px 0; }
.report p { margin: 7px 0; }
.report hr { border: 0; border-top: 1px solid var(--line); margin: 12px 0; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.chip { background: #eef4f9; border: 1px solid #d5e2ee; border-radius: 999px; padding: 3px 11px; font-size: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: #f2f5f9; color: var(--muted); font-weight: 600; white-space: nowrap; }
td.mono, th.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.fact { border-left: 3px solid #0f766e; padding: 2px 0 2px 12px; margin: 10px 0; }
.fact .num { color: var(--muted); font-size: 12px; margin-right: 6px; }
.conf { display: inline-block; font-size: 11px; color: #0f766e; border: 1px solid #9fd3c7; border-radius: 999px; padding: 0 8px; margin-left: 6px; }
footer { color: var(--muted); font-size: 12px; text-align: center; padding: 8px 4px 0; }
@media (max-width: 640px) {
  .hero { padding: 20px; }
  .hero-meta { align-items: flex-start; }
  section.block { padding: 16px; }
}
"""


# -- 取值 / 转义 ------------------------------------------------------------
def _esc(value: Any) -> str:
    """HTML 转义（含引号），任何入库文本进入模板前都必须过这里。"""
    return _html.escape(str(value if value is not None else ""), quote=True)


def _g(obj: Any, key: str, default: Any = "") -> Any:
    """从 dataclass / dict 里取字段，缺失返回默认值。"""
    if isinstance(obj, dict):
        value = obj.get(key, default)
    else:
        value = getattr(obj, key, default)
    return default if value is None else value


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime(TIME_FORMAT)
    return str(value or "")


# -- Markdown 最小渲染 ------------------------------------------------------
def _inline_markdown(text: str) -> str:
    """行内格式：``code`` 与 **bold**。文本先转义，再插入我们自己的标签。"""
    pieces = re.split(r"(`[^`\n]+`)", text)
    out: list[str] = []
    for piece in pieces:
        if len(piece) > 2 and piece.startswith("`") and piece.endswith("`"):
            out.append("<code>" + _esc(piece[1:-1]) + "</code>")
            continue
        escaped = _esc(piece)
        escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
        out.append(escaped)
    return "".join(out)


_SEP_CELL = re.compile(r"^:?-{1,}:?$")


def _table_cells(line: str) -> list[str]:
    """把 ``| a | b |`` 拆成单元格文本（去掉首尾竖线）。"""
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|"):
        inner = inner[:-1]
    return [cell.strip() for cell in inner.split("|")]


def _table_alignment(cell: str) -> str:
    """``:---`` → left，``:--:`` → center，``---:`` → right，``---`` → 无。"""
    trimmed = cell.strip()
    left = trimmed.startswith(":")
    right = trimmed.endswith(":")
    if left and right:
        return "center"
    if left:
        return "left"
    if right:
        return "right"
    return ""


def _match_table(lines: list[str], start: int) -> tuple[list[str], list[str], list[list[str]], int] | None:
    """识别从 ``start`` 开始的 Markdown 表格块；不是表格返回 ``None``。

    结构：首行 ``| … |``、第二行分隔行（每格 ``:?-{1,}:?``）、其后连续 ``| … |`` 行。
    """
    if start + 1 >= len(lines):
        return None
    head_line = lines[start].strip()
    sep_line = lines[start + 1].strip()
    if not (head_line.startswith("|") and head_line.endswith("|")):
        return None
    if not (sep_line.startswith("|") and sep_line.endswith("|")):
        return None
    head_cells = _table_cells(head_line)
    sep_cells = _table_cells(sep_line)
    if not head_cells or len(sep_cells) != len(head_cells):
        return None
    compact = [cell.replace(" ", "") for cell in sep_cells]
    if not all(_SEP_CELL.match(cell) for cell in compact):
        return None
    aligns = [_table_alignment(cell) for cell in sep_cells]

    rows: list[list[str]] = []
    index = start + 2
    while index < len(lines):
        candidate = lines[index].strip()
        if not (candidate.startswith("|") and candidate.endswith("|")):
            break
        cells = _table_cells(candidate)
        # 列数按表头对齐：多截断、少补空，避免畸形行破坏表格结构
        cells = (cells + [""] * len(head_cells))[: len(head_cells)]
        rows.append(cells)
        index += 1
    return head_cells, aligns, rows, index


def _render_table(headers: list[str], aligns: list[str], rows: list[list[str]]) -> str:
    """渲染表格；单元格先转义再套行内 code/粗体，对齐标记转内联 style。"""

    def cell_html(tag: str, cell: str, index: int) -> str:
        align = aligns[index] if index < len(aligns) else ""
        style = ' style="text-align:%s"' % align if align else ""
        return "<%s%s>%s</%s>" % (tag, style, _inline_markdown(cell), tag)

    parts: list[str] = ["<table>", "<thead><tr>"]
    parts.extend(cell_html("th", cell, index) for index, cell in enumerate(headers))
    parts.append("</tr></thead>")
    parts.append("<tbody>")
    for row in rows:
        parts.append("<tr>")
        parts.extend(cell_html("td", cell, index) for index, cell in enumerate(row))
        parts.append("</tr>")
    parts.append("</tbody>")
    parts.append("</table>")
    return "".join(parts)


def markdown_to_html(markdown: str) -> str:
    """把报告正文（Markdown）渲染成安全的 HTML 片段。

    只处理 ``#`` 标题、``-`` / ``1.`` 列表、代码块、表格、行内 code 与粗体；
    其余按段落输出。所有文本先转义，结构标签由本函数生成。
    """
    lines = str(markdown or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    paragraph: list[str] = []
    list_kind = ""  # "ul" / "ol" / ""

    def flush_paragraph() -> None:
        if paragraph:
            out.append("<p>" + _inline_markdown(" ".join(paragraph).strip()) + "</p>")
            paragraph.clear()

    def close_list() -> None:
        nonlocal list_kind
        if list_kind:
            out.append("</%s>" % list_kind)
            list_kind = ""

    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        # 代码块
        if stripped.startswith("```"):
            flush_paragraph()
            close_list()
            index += 1
            code_lines: list[str] = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code_lines.append(lines[index])
                index += 1
            index += 1  # 跳过收尾的 ```
            out.append("<pre><code>" + _esc("\n".join(code_lines)) + "</code></pre>")
            continue

        # 标题
        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            flush_paragraph()
            close_list()
            level = min(6, len(heading.group(1)) + 2)  # # -> h3，避免和页面标题抢层级
            out.append("<h%d>%s</h%d>" % (level, _inline_markdown(heading.group(2)), level))
            index += 1
            continue

        # 表格（首行 | … |、第二行分隔行）
        table = _match_table(lines, index)
        if table is not None:
            flush_paragraph()
            close_list()
            headers, aligns, rows, next_index = table
            out.append(_render_table(headers, aligns, rows))
            index = next_index
            continue

        # 无序列表
        bullet = re.match(r"^\s*[-*+]\s+(.*)$", line)
        if bullet:
            flush_paragraph()
            if list_kind != "ul":
                close_list()
                out.append("<ul>")
                list_kind = "ul"
            out.append("<li>" + _inline_markdown(bullet.group(1)) + "</li>")
            index += 1
            continue

        # 有序列表
        numbered = re.match(r"^\s*\d+[.)]\s+(.*)$", line)
        if numbered:
            flush_paragraph()
            if list_kind != "ol":
                close_list()
                out.append("<ol>")
                list_kind = "ol"
            out.append("<li>" + _inline_markdown(numbered.group(1)) + "</li>")
            index += 1
            continue

        # 分隔线
        if re.match(r"^\s*([-*_])\1{2,}\s*$", line):
            flush_paragraph()
            close_list()
            out.append("<hr>")
            index += 1
            continue

        # 空行 = 段落/列表结束
        if not stripped:
            flush_paragraph()
            close_list()
            index += 1
            continue

        # 普通段落
        close_list()
        paragraph.append(line)
        index += 1

    flush_paragraph()
    close_list()
    return "\n".join(out) if out else '<p class="muted">（暂无详细报告正文）</p>'


# -- 图表（内联 SVG） -------------------------------------------------------
def _bar_chart(title: str, items: list[tuple[str, int]], colors: dict[str, str]) -> str:
    """画一张横向条形图；返回内联 SVG。"""
    row_height = 30
    top = 42
    left = 96
    bar_area = 400
    width = 600
    height = top + row_height * max(1, len(items)) + 8
    max_value = max((value for _label, value in items), default=0) or 1

    parts: list[str] = [
        '<svg class="chart" viewBox="0 0 %d %d" preserveAspectRatio="xMinYMin meet" '
        'role="img" aria-label="%s">' % (width, height, _esc(title)),
        '<text class="svg-title" x="0" y="16">%s</text>' % _esc(title),
    ]
    for position, (label, value) in enumerate(items):
        y = top + position * row_height
        bar_width = int(bar_area * max(0, value) / max_value)
        color = colors.get(label, "#64748b")
        parts.append(
            '<text class="svg-label" x="0" y="%d">%s</text>' % (y + 14, _esc(label))
        )
        parts.append(
            '<rect x="%d" y="%d" width="%d" height="18" rx="4" fill="%s"></rect>'
            % (left, y, max(2, bar_width), color)
        )
        parts.append(
            '<text class="svg-value" x="%d" y="%d">%d</text>'
            % (left + max(2, bar_width) + 7, y + 14, value)
        )
    parts.append("</svg>")
    return "\n".join(parts)


def _severity_items(findings: list[Any]) -> list[tuple[str, int]]:
    counts = {key: 0 for key in SEVERITY_ORDER}
    for finding in findings:
        severity = str(_g(finding, "severity", "") or "").strip().lower()
        if severity not in counts:
            severity = "info"
        counts[severity] += 1
    return [(key, counts[key]) for key in SEVERITY_ORDER]


def _asset_items(assets_by_type: dict[str, Any]) -> list[tuple[str, int]]:
    items = sorted(
        ((str(key), _as_int(value)) for key, value in (assets_by_type or {}).items()),
        key=lambda item: (-item[1], item[0]),
    )
    return items or [("（无）", 0)]


# -- 资产 / 事实 字段 -------------------------------------------------------
def _asset_identifier(asset: Any) -> str:
    for key in ("domain", "url", "app_name", "bundle_id", "ip", "root_domain", "c_segment"):
        value = _g(asset, key, "")
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value if str(item).strip())
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _asset_ip(asset: Any) -> str:
    value = _g(asset, "ip", "")
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value if str(item).strip())
    return str(value or "").strip()


def _asset_ports(asset: Any) -> str:
    parts: list[str] = []
    for item in _g(asset, "open_ports", []) or []:
        if isinstance(item, dict):
            port = item.get("port") or item.get("port_id") or ""
            service = item.get("service") or item.get("service_name") or ""
            piece = str(port)
            if service:
                piece += "/" + str(service)
            if piece.strip("/"):
                parts.append(piece)
        elif str(item).strip():
            parts.append(str(item))
    return ", ".join(parts)


def _asset_technologies(asset: Any) -> str:
    values = _g(asset, "technologies", []) or []
    if isinstance(values, str):
        return values
    return ", ".join(str(item) for item in values if str(item).strip())


def _fact_view(fact: Any) -> tuple[str, str]:
    payload = _g(fact, "payload", {})
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload) if payload.strip() else {}
        except ValueError:
            payload = {}
    if not isinstance(payload, dict):
        payload = {}
    summary = str(payload.get("summary") or payload.get("text") or "").strip()
    confidence = str(payload.get("confidence") or "").strip()
    return summary or "（无摘要）", confidence


# -- 主渲染函数 -------------------------------------------------------------
def render_task_report_html(
    *,
    title: str,
    goal: str,
    task_id: int,
    findings: list[Any],
    assets_by_type: dict[str, Any],
    asset_rows: list[Any],
    facts: list[Any],
    activity_stats: dict[str, Any],
    generated_at: datetime | None = None,
) -> str:
    """渲染单文件、自包含的任务报告 HTML。"""
    stats = activity_stats or {}
    task_status = str(stats.get("task_status") or "")
    finding_count = len(findings or [])
    asset_count = _as_int(
        stats.get("assets"),
        sum(_as_int(v) for v in (assets_by_type or {}).values()),
    )
    activity_count = _as_int(stats.get("activities"), 0)
    intent_count = _as_int(stats.get("intents"), 0)
    binding_count = _as_int(stats.get("bindings"), 0)
    generated = _fmt_time(generated_at)

    ordered_findings = sorted(
        findings or [],
        key=lambda item: (
            SEVERITY_RANK.get(str(_g(item, "severity", "") or ""), 4),
            -getattr(item, "created_at", None).timestamp()
            if isinstance(getattr(item, "created_at", None), datetime)
            else 0.0,
        ),
    )

    asset_items = _asset_items(assets_by_type)
    asset_colors = {
        label: _ASSET_COLORS[index % len(_ASSET_COLORS)]
        for index, (label, _value) in enumerate(asset_items)
    }

    html_parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>渗透测试报告 — %s (#%d)</title>" % (_esc(title), task_id),
        "<style>",
        _CSS.strip(),
        "</style>",
        "</head>",
        "<body>",
        '<div class="page">',
        '<header class="hero">',
        '<div class="hero-main">',
        '<div class="eyebrow">任务报告 · Task #%d</div>' % task_id,
        "<h1>%s</h1>" % _esc(nz(str(title or ""), "未命名任务")),
        '<p class="goal">%s</p>' % _esc(nz(str(goal or ""), "（未指定）")),
        "</div>",
        '<div class="hero-meta">',
        '<span class="pill">状态：%s</span>' % _esc(task_status or "—"),
        '<span class="pill">生成：%s</span>' % _esc(generated or "—"),
        "</div>",
        "</header>",
        '<section class="kpis">',
        _kpi("发现数", finding_count),
        _kpi("资产数", asset_count),
        _kpi("activity 数", activity_count),
        _kpi("意图数", intent_count),
        "</section>",
        '<section class="charts">',
        '<div class="chart-card">%s</div>'
        % _bar_chart("按严重度统计", _severity_items(ordered_findings), SEVERITY_COLORS),
        '<div class="chart-card">%s</div>'
        % _bar_chart("资产类型分布", asset_items, asset_colors),
        "</section>",
        "<main>",
        '<section class="block findings">',
        "<h2>发现（%d）</h2>" % finding_count,
        _render_findings(ordered_findings),
        "</section>",
        '<section class="block assets">',
        "<h2>资产（%d）</h2>" % asset_count,
        _render_assets(assets_by_type, asset_rows),
        "</section>",
    ]
    if facts:
        html_parts.append(_render_facts(facts))
    html_parts.extend(
        [
            "</main>",
            "<footer>",
            "数据口径：activity %d 条 · 资产 %d 条 · 流量证据绑定 %d 条 · 意图 %d 个。"
            % (activity_count, asset_count, binding_count, intent_count),
            "<br>本报告为单文件自包含 HTML（内联样式与内联 SVG，无任何外部资源）。",
            "</footer>",
            "</div>",
            "</body>",
            "</html>",
        ]
    )
    return "\n".join(html_parts) + "\n"


def _kpi(label: str, value: int) -> str:
    return (
        '<div class="kpi"><div class="label">%s</div>'
        '<div class="value">%d</div></div>' % (_esc(label), value)
    )


def _render_findings(findings: list[Any]) -> str:
    if not findings:
        return '<p class="muted">本次任务没有已登记的发现。</p>'
    parts: list[str] = []
    for finding in findings:
        severity = str(_g(finding, "severity", "") or "").strip().lower()
        if severity not in SEVERITY_COLORS:
            severity = "info"
        finding_id = _as_int(_g(finding, "id", 0))
        name = nz(
            str(_g(finding, "name", "") or ""),
            nz(str(_g(finding, "vulnclass", "") or ""), "未分类发现"),
        )
        vulnclass = str(_g(finding, "vulnclass", "") or "")
        status = str(_g(finding, "status", "") or "")
        summary = str(_g(finding, "summary", "") or "")
        evidence = str(_g(finding, "evidence", "") or "")
        report = str(_g(finding, "report", "") or "")
        traffic_count = _as_int(_g(finding, "traffic_count", 0))

        meta_bits = ["#%d" % finding_id]
        if vulnclass:
            meta_bits.append(vulnclass)
        if status:
            meta_bits.append("状态：" + status)
        if traffic_count:
            meta_bits.append("流量证据：%d" % traffic_count)

        parts.append('<article class="finding">')
        parts.append('<div class="finding-head">')
        parts.append(
            '<span class="badge" style="background:%s">%s</span>'
            % (SEVERITY_COLORS[severity], _esc(SEVERITY_LABELS.get(severity, severity)))
        )
        parts.append("<h3>%s</h3>" % _esc(name))
        parts.append("</div>")
        parts.append('<div class="meta">%s</div>' % _esc(" · ".join(meta_bits)))
        if summary:
            parts.append('<p class="summary">%s</p>' % _inline_markdown(summary))
        if evidence:
            parts.append('<div class="subhead">PoC / 证据</div>')
            parts.append("<pre><code>%s</code></pre>" % _esc(evidence))
        parts.append('<div class="subhead">详细报告</div>')
        parts.append('<div class="report">%s</div>' % markdown_to_html(report))
        parts.append("</article>")
    return "\n".join(parts)


def _render_assets(assets_by_type: dict[str, Any], asset_rows: list[Any]) -> str:
    parts: list[str] = []
    if assets_by_type:
        chips = "".join(
            '<span class="chip">%s：<strong>%d</strong></span>' % (_esc(label), value)
            for label, value in _asset_items(assets_by_type)
        )
        parts.append('<div class="chips">%s</div>' % chips)

    rows = list(asset_rows or [])
    if not rows:
        parts.append('<p class="muted">没有可列出的资产明细。</p>')
        return "\n".join(parts)

    shown = rows[:500]
    parts.append("<table>")
    parts.append(
        "<thead><tr><th>id</th><th>type</th><th>标识</th><th>ip</th>"
        "<th>c_segment</th><th>open_ports</th><th>technologies</th></tr></thead>"
    )
    parts.append("<tbody>")
    for asset in shown:
        parts.append(
            "<tr>"
            '<td class="mono">%d</td>'
            "<td>%s</td>"
            "<td>%s</td>"
            '<td class="mono">%s</td>'
            '<td class="mono">%s</td>'
            "<td>%s</td>"
            "<td>%s</td>"
            "</tr>"
            % (
                _as_int(_g(asset, "id", 0)),
                _esc(str(_g(asset, "type", "") or "")),
                _esc(_asset_identifier(asset)),
                _esc(_asset_ip(asset)),
                _esc(str(_g(asset, "c_segment", "") or "")),
                _esc(_asset_ports(asset)),
                _esc(_asset_technologies(asset)),
            )
        )
    parts.append("</tbody>")
    parts.append("</table>")
    if len(rows) > len(shown):
        parts.append(
            '<p class="muted">表格仅展示前 %d 条，共 %d 条资产。</p>'
            % (len(shown), len(rows))
        )
    return "\n".join(parts)


def _render_facts(facts: list[Any]) -> str:
    parts: list[str] = [
        '<section class="block facts">',
        "<h2>事实（最近 %d 条）</h2>" % len(facts),
    ]
    for index, fact in enumerate(facts, start=1):
        summary, confidence = _fact_view(fact)
        conf = '<span class="conf">%s</span>' % _esc(confidence) if confidence else ""
        parts.append(
            '<div class="fact"><span class="num">%d</span>%s%s</div>'
            % (index, _inline_markdown(summary), conf)
        )
    parts.append("</section>")
    return "\n".join(parts)


__all__ = ["render_task_report_html", "markdown_to_html", "SEVERITY_ORDER", "SEVERITY_LABELS"]
