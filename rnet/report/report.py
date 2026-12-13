"""汇总报告渲染(纯函数,无 IO)。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

#: 严重等级序数:**越小越严重**(与导出排序一致)。
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

#: 时间格式(Go 的 "2006-01-02 15:04:05")。
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def nz(value: str, default: str) -> str:
    """空白串回退到默认值。对应 ``nz``。"""
    if not (value or "").strip():
        return default
    return value


def _fmt_time(value: datetime | None) -> str:
    return value.strftime(TIME_FORMAT) if value is not None else ""


@dataclass(slots=True)
class Input:
    """报告需要的一切。"""

    title: str = ""
    goal: str = ""
    generated_at: datetime | None = None
    asset_counts: dict[str, int] = field(default_factory=dict)
    #: 资产统计的口径说明（如 ``任务 #12`` / ``全局``）。空 = 不标注。
    asset_scope: str = ""
    findings: list[Any] = field(default_factory=list)


@dataclass(slots=True)
class FindingView:
    """从节点 payload 里解析出的漏洞视图。"""

    vulnclass: str = ""
    name: str = ""
    severity: str = ""
    summary: str = ""
    poc: str = ""


def parse_finding(node: Any) -> FindingView:
    """从 ``Node.payload`` 解析漏洞字段。对应 ``parseFinding``。

    解析失败时返回全空视图(与 Go 一样吞掉错误)。
    """
    payload = getattr(node, "payload", None)
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload) if payload else {}
        except ValueError:
            payload = {}
    if not isinstance(payload, dict):
        payload = {}

    evidence = payload.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    return FindingView(
        vulnclass=str(payload.get("vulnclass") or ""),
        name=str(payload.get("name") or ""),
        severity=str(payload.get("severity") or ""),
        summary=str(payload.get("summary") or ""),
        poc=str(evidence.get("poc") or ""),
    )


def markdown(data: Input) -> str:
    """渲染汇总报告。对应 ``Markdown``。"""
    parts: list[str] = []
    parts.append(f"# 渗透测试报告 — {nz(data.title, '未命名任务')}\n\n")
    parts.append(f"- **任务目标**：{nz(data.goal, '（未指定）')}\n")
    parts.append(f"- **生成时间**：{_fmt_time(data.generated_at)}\n\n")

    parts.append("## 摘要\n\n")
    parts.append(f"- 确认发现：**{len(data.findings)}** 个\n")
    scope = ("（" + data.asset_scope + "）") if data.asset_scope else ""
    parts.append(f"- 资产{scope}：")
    for index, asset_type in enumerate(sorted(data.asset_counts.keys())):
        if index > 0:
            parts.append("、")
        parts.append(f"{asset_type} {data.asset_counts[asset_type]}")
    if not data.asset_counts:
        parts.append("（无）")
    parts.append("\n\n")

    parts.append("## 发现\n\n")
    if not data.findings:
        parts.append("_本次未确认漏洞。_\n\n")
        return "".join(parts)

    views = [parse_finding(node) for node in data.findings]
    views.sort(key=lambda v: SEVERITY_RANK.get(v.severity, 4))
    for index, view in enumerate(views):
        severity_label = nz(view.severity, "info").upper()
        title = nz(view.name, nz(view.vulnclass, "未分类"))
        parts.append(f"### {index + 1}. [{severity_label}] {title}\n\n")
        parts.append(f"{nz(view.summary, '')}\n\n")
        if view.poc:
            parts.append(f"**PoC / 证据：**\n\n```\n{view.poc}\n```\n\n")
    return "".join(parts)


__all__ = [
    "FindingView",
    "Input",
    "SEVERITY_RANK",
    "TIME_FORMAT",
    "markdown",
    "nz",
    "parse_finding",
]