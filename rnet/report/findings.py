"""漏洞导出的渲染:汇总 Markdown / 单条 Markdown / CSV。

JSON 导出不在这里 —— 那是 server 层用 DTO 直接序列化的。"""

from __future__ import annotations

import csv
import io
import os
import re
from datetime import datetime
from typing import Any

from .report import SEVERITY_RANK, TIME_FORMAT, nz

#: 文件名里保留的字符:汉字、字母、数字、点、下划线、短横线。
_UNSAFE_FILENAME = re.compile(r"[^\u4e00-\u9fff\w.-]+", re.UNICODE)


def _fmt_time(value: datetime | None) -> str:
    return value.strftime(TIME_FORMAT) if value is not None else ""


def sort_findings_for_export(findings: list[Any]) -> list[Any]:
    """按严重等级降序、再按时间倒序排。对应 ``sortFindingsForExport``。

    ``SEVERITY_RANK`` 越小越严重,所以按升序排就是"最严重的在前"。
    返回新列表,不改入参。
    """
    def _key(finding: Any) -> tuple[int, float]:
        rank = SEVERITY_RANK.get(str(getattr(finding, "severity", "") or ""), 4)
        created = getattr(finding, "created_at", None)
        # 时间倒序:用负的时间戳做次级键
        ts = -created.timestamp() if isinstance(created, datetime) else 0.0
        return (rank, ts)

    return sorted(findings, key=_key)


def finding_title(finding: Any) -> str:
    """取可读标题:name → vulnclass → 「未分类」。对应 ``findingTitle``。"""
    name = str(getattr(finding, "name", "") or "")
    vulnclass = str(getattr(finding, "vulnclass", "") or "")
    return nz(name, nz(vulnclass, "未分类"))


def finding_traffic_ids(finding: Any) -> str:
    """把绑定的流量证据 id 拼成逗号串。对应 ``findingTrafficIDs``。"""
    bindings = getattr(finding, "traffic_bindings", None) or []
    return ",".join(str(int(getattr(b, "id", 0) or 0)) for b in bindings)


def finding_traffic_source_ids(finding: Any) -> str:
    """把绑定的原始抓包流量 id（snapshot.source_traffic_id）拼成逗号串。"""
    bindings = getattr(finding, "traffic_bindings", None) or []
    out: list[str] = []
    for binding in bindings:
        snapshot = getattr(binding, "snapshot", None)
        source_id = str(getattr(snapshot, "source_traffic_id", "") or "").strip()
        if source_id:
            out.append(source_id)
    return ",".join(out)


def _binding_snapshot(binding: Any) -> Any:
    return getattr(binding, "snapshot", None)


def finding_traffic_markdown(finding: Any, attachments: bool) -> str:
    """渲染关联流量证据段落。对应 ``findingTrafficMarkdown``。"""
    bindings = getattr(finding, "traffic_bindings", None) or []
    report = str(getattr(finding, "report", "") or "")
    evidence_version = int(getattr(finding, "evidence_version", 0) or 0)
    report_version = int(getattr(finding, "report_evidence_version", 0) or 0)
    stale = bool(report) and evidence_version != report_version
    if not bindings and not stale:
        return ""

    finding_id = int(getattr(finding, "id", 0) or 0)
    parts: list[str] = ["\n## 关联流量证据\n\n"]
    parts.append(f"证据版本：{evidence_version}；绑定数量：{len(bindings)}。\n\n")
    if stale:
        parts.append("证据已变更，详细报告待更新。\n\n")
    for index, binding in enumerate(bindings):
        snapshot = _binding_snapshot(binding)
        binding_id = int(getattr(binding, "id", 0) or 0)
        role = str(getattr(binding, "role", "") or "")
        method = str(getattr(snapshot, "method", "") or "")
        url = str(getattr(snapshot, "url", "") or "").replace("`", "%60")
        status = int(getattr(snapshot, "status", 0) or 0)
        source_id = str(getattr(snapshot, "source_traffic_id", "") or "").strip()
        traffic_suffix = f" · traffic {source_id}" if source_id else ""
        parts.append(
            f"{index + 1}. **证据 #{binding_id} · {role}** — `{method} {url}`，状态码 {status}{traffic_suffix}\n"
        )
        note = str(getattr(binding, "note", "") or "")
        if note:
            parts.append("   " + note.replace("\n", "\n   ") + "\n")
        if attachments:
            parts.append(
                f"   [请求报文](evidence/{finding_id}/{binding_id}/request.http) · "
                f"[响应报文](evidence/{finding_id}/{binding_id}/response.http)\n"
            )
    parts.append("\n")
    return "".join(parts)


def findings_markdown(findings: list[Any], generated_at: datetime | None) -> str:
    """把一批漏洞整合成汇总报告。对应 ``FindingsMarkdown``。"""
    items = sort_findings_for_export(findings)
    parts: list[str] = ["# 漏洞发现汇总报告\n\n"]
    parts.append(f"- **生成时间**：{_fmt_time(generated_at)}\n")
    parts.append(f"- **发现总数**：{len(items)} 个\n\n")

    counts: dict[str, int] = {}
    for item in items:
        severity = str(getattr(item, "severity", "") or "")
        counts[severity] = counts.get(severity, 0) + 1

    parts.append("## 摘要\n\n")
    parts.append("| 严重等级 | 数量 |\n| --- | --- |\n")
    for key, label in (
        ("critical", "严重"),
        ("high", "高危"),
        ("medium", "中危"),
        ("low", "低危"),
    ):
        parts.append(f"| {label} | {counts.get(key, 0)} |\n")
    parts.append("\n")

    if not items:
        parts.append("_无匹配的漏洞。_\n")
        return "".join(parts)

    parts.append("## 漏洞明细\n\n")
    for index, item in enumerate(items):
        severity = nz(str(getattr(item, "severity", "") or ""), "info").upper()
        parts.append(f"### {index + 1}. [{severity}] {finding_title(item)}\n\n")
        vulnclass = str(getattr(item, "vulnclass", "") or "")
        if vulnclass:
            parts.append(f"- **类别**：{vulnclass}\n")
        parts.append(f"- **状态**：{nz(str(getattr(item, 'status', '') or ''), 'pending')}\n")
        description = str(getattr(item, "task_description", "") or "").strip()
        if description:
            parts.append(f"- **所属任务**：{description}\n")
        parts.append(f"- **发现时间**：{_fmt_time(getattr(item, 'created_at', None))}\n\n")
        summary = str(getattr(item, "summary", "") or "").strip()
        if summary:
            parts.append(f"{summary}\n\n")
        evidence = str(getattr(item, "evidence", "") or "").strip()
        if evidence:
            parts.append(f"**证据：**\n\n```\n{evidence}\n```\n\n")
        report = str(getattr(item, "report", "") or "").strip()
        if report:
            parts.append("**详细报告：**\n\n")
            parts.append(report)
            parts.append("\n\n")
        parts.append(finding_traffic_markdown(item, False))
        parts.append("---\n\n")
    return "".join(parts)


def single_finding_markdown(finding: Any, generated_at: datetime | None) -> str:
    """渲染单条漏洞为独立 Markdown。对应 ``SingleFindingMarkdown``。"""
    parts: list[str] = []
    severity = nz(str(getattr(finding, "severity", "") or ""), "info").upper()
    parts.append(f"# [{severity}] {finding_title(finding)}\n\n")
    vulnclass = str(getattr(finding, "vulnclass", "") or "")
    if vulnclass:
        parts.append(f"- **类别**：{vulnclass}\n")
    parts.append(f"- **严重等级**：{nz(str(getattr(finding, 'severity', '') or ''), 'info')}\n")
    parts.append(f"- **状态**：{nz(str(getattr(finding, 'status', '') or ''), 'pending')}\n")
    description = str(getattr(finding, "task_description", "") or "").strip()
    if description:
        parts.append(f"- **所属任务**：{description}\n")
    parts.append(f"- **发现时间**：{_fmt_time(getattr(finding, 'created_at', None))}\n")
    parts.append(f"- **生成时间**：{_fmt_time(generated_at)}\n\n")
    summary = str(getattr(finding, "summary", "") or "").strip()
    if summary:
        parts.append(f"## 概述\n\n{summary}\n\n")
    evidence = str(getattr(finding, "evidence", "") or "").strip()
    if evidence:
        parts.append(f"## 证据\n\n```\n{evidence}\n```\n\n")
    report = str(getattr(finding, "report", "") or "").strip()
    if report:
        parts.append(f"## 详细报告\n\n{report}\n")
    parts.append(finding_traffic_markdown(finding, True))
    return "".join(parts)


def finding_filename(finding: Any) -> str:
    """生成安全的 .md 文件名,形如 ``critical_SQL注入_#123.md``。

    对应 ``FindingFilename``。去掉路径分隔符与控制字符,避免 zip 内非法路径。
    """
    finding_id = int(getattr(finding, "id", 0) or 0)
    severity = nz(str(getattr(finding, "severity", "") or ""), "info")
    title = finding_title(finding)
    name = f"{severity}_{title}_#{finding_id}"
    name = _UNSAFE_FILENAME.sub("_", name)
    name = name.strip("._")
    if not name:
        name = f"finding_{finding_id}"
    # 防御性:再剥一层路径,杜绝 zip slip
    name = os.path.basename(name)
    if len(name) > 120:
        name = name[:120]
    return name + ".md"


def findings_csv(findings: list[Any]) -> bytes:
    """把一批漏洞渲染成 CSV(带 UTF-8 BOM,便于 Excel 识别中文)。

    对应 ``FindingsCSV``。不含大段 report/evidence 全文,只放摘要类字段;
    需要全文用 Markdown/JSON 导出。
    """
    items = sort_findings_for_export(findings)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(
        [
            "ID",
            "名称",
            "类别",
            "严重等级",
            "状态",
            "所属任务",
            "发现时间",
            "概述",
            "流量证据数量",
            "流量证据ID",
            "流量证据原始ID",
        ]
    )
    for item in items:
        bindings = getattr(item, "traffic_bindings", None) or []
        writer.writerow(
            [
                str(int(getattr(item, "id", 0) or 0)),
                finding_title(item),
                str(getattr(item, "vulnclass", "") or ""),
                nz(str(getattr(item, "severity", "") or ""), "info"),
                nz(str(getattr(item, "status", "") or ""), "pending"),
                str(getattr(item, "task_description", "") or ""),
                _fmt_time(getattr(item, "created_at", None)),
                str(getattr(item, "summary", "") or "").strip(),
                str(len(bindings)),
                finding_traffic_ids(item),
                finding_traffic_source_ids(item),
            ]
        )
    # UTF-8 BOM
    return b"\xef\xbb\xbf" + buffer.getvalue().encode("utf-8")


__all__ = [
    "finding_filename",
    "finding_title",
    "finding_traffic_ids",
    "finding_traffic_source_ids",
    "finding_traffic_markdown",
    "findings_csv",
    "findings_markdown",
    "single_finding_markdown",
    "sort_findings_for_export",
]