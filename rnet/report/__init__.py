"""报告渲染:汇总 HTML / Markdown + 漏洞导出(Markdown / CSV)。

纯计算,不碰数据库 —— 调用方把任务/资产/漏洞传进来,本包只负责排版。"""

from .findings import (
    finding_filename,
    finding_title,
    findings_csv,
    findings_markdown,
    single_finding_markdown,
    sort_findings_for_export,
)
from .html import render_task_report_html
from .report import SEVERITY_RANK, Input, markdown, nz

__all__ = [
    "Input",
    "SEVERITY_RANK",
    "finding_filename",
    "finding_title",
    "findings_csv",
    "findings_markdown",
    "markdown",
    "nz",
    "render_task_report_html",
    "single_finding_markdown",
    "sort_findings_for_export",
]