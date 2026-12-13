"""独立报告智能体：一次性把任务图 + 漏洞 + 资产整理成客户级报告。

设计约束（派单要求）：

- **只读任务数据 + 写报告**，不执行任何探测工具、不调用内核、不发 LLM 请求；
- 产出客户级 Markdown：概览 / 资产 / 漏洞（复现、影响、修复）/ 结论；
- 写回 ``findings.report`` **仅当为空或比新内容短**（不覆盖更完整的既有报告）；
- 同时导出 ``<data_dir>/exports/agent-report-<task>.md``。

因此本模块是纯模板渲染，确定性强，可在无 LLM 环境下运行。
"""

from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Any

log = logging.getLogger(__name__)

#: 等级中文名。
SEVERITY_LABEL = {
    "critical": "critical（严重）",
    "high": "high（高危）",
    "medium": "medium（中危）",
    "low": "low（低危）",
    "info": "info（信息）",
    "": "未定级",
}
#: 排序：越严重越靠前。
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}

#: 资产类型中文名。
ASSET_LABEL = {
    "root_domain": "根域名",
    "subdomain": "子域名",
    "ip": "IP",
    "service": "服务",
    "app": "应用",
    "endpoint": "端点",
}

#: 按严重等级的「影响」描述。
_IMPACT_BY_SEVERITY = {
    "critical": "可直接导致核心系统被完全控制（远程代码执行 / 越权管理员），业务与数据面临整体失守风险，且通常无需身份认证。",
    "high": "攻击者可借此获取敏感数据或提升权限，可能进一步横向移动，对核心业务造成直接威胁。",
    "medium": "在特定条件下可被利用，可能造成信息泄露或权限绕过；单独利用价值有限，但与其它问题组合后风险显著上升。",
    "low": "影响范围有限，通常需要额外前置条件或仅泄露低敏感信息；建议按计划修复，避免与其它缺陷叠加放大。",
    "info": "属于信息性发现，不构成直接可利用漏洞，但可作为攻击面梳理的输入。",
}

#: 按关键词给出的修复建议（vulnclass / name 里命中即附在最前）。
_REPAIR_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("traversal", "path traversal", "directory traversal", "穿越", "文件读取"),
        "对用户可控的路径做白名单校验与规范化（先 ``realpath`` 再校验前缀），拒绝 ``..``、绝对路径与 URL 编码绕过；静态服务只暴露白名单目录。",
    ),
    (
        ("sql", "注入"),
        "使用参数化查询，禁止拼接 SQL；对输入做类型与长度校验，最小化数据库账号权限。",
    ),
    (
        ("xss", "跨站"),
        "输出按上下文编码，启用 CSP；服务端对富文本做白名单过滤。",
    ),
    (
        ("ssrf",),
        "对目标地址做协议/域名/IP 白名单，禁止访问内网与元数据地址，DNS 解析后再校验。",
    ),
    (
        ("rce", "命令执行", "command injection"),
        "移除 shell 拼接，改为参数数组调用；对可执行命令做白名单并降低进程权限。",
    ),
    (
        ("auth", "认证", "越权", "未授权"),
        "所有入口统一鉴权，服务端校验对象归属，避免仅靠前端隐藏。",
    ),
)

_GENERAL_HARDENING = (
    "通用加固：最小权限运行、关闭不必要的目录浏览与调试接口、"
    "对敏感路径加访问控制、开启访问日志与告警、上线前做安全回归。"
)


def _fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value or "") or "-"


def _one_line(text: Any, limit: int = 400) -> str:
    raw = " ".join(str(text or "").split())
    return raw[:limit]


def _scope_lines(description: str) -> list[str]:
    """从任务描述里抽范围/约束行。"""
    keep: list[str] = []
    for line in str(description or "").splitlines():
        text = line.strip()
        if not text:
            continue
        if any(key in text for key in ("范围", "目标", "禁止", "仅", "授权")):
            keep.append(text)
    return keep[:8]


def _assets(db: Any, task_id: int) -> tuple[dict[str, int], list[tuple[str, str]]]:
    """返回 (类型→数量, 代表资产列表)。"""
    counts: dict[str, int] = {}
    try:
        rows = db.fetch_all(
            "SELECT type, COUNT(*) FROM assets WHERE %s = ANY(task_ids) "
            "GROUP BY type ORDER BY COUNT(*) DESC",
            (int(task_id),),
        ) or []
    except Exception as exc:  # noqa: BLE001
        log.debug("[report-agent] 资产统计失败: %s", exc)
        rows = []
    for row in rows:
        counts[str(row[0])] = int(row[1] or 0)
    samples: list[tuple[str, str]] = []
    try:
        rows = db.fetch_all(
            "SELECT type, COALESCE(NULLIF(domain,''), NULLIF(ip,''), "
            "NULLIF(app_name,''), NULLIF(service_type,''), '') "
            "FROM assets WHERE %s = ANY(task_ids) ORDER BY id LIMIT 40",
            (int(task_id),),
        ) or []
    except Exception as exc:  # noqa: BLE001
        log.debug("[report-agent] 资产取样失败: %s", exc)
        rows = []
    for row in rows:
        label = ASSET_LABEL.get(str(row[0]), str(row[0]))
        value = _one_line(row[1], 180)
        if value:
            samples.append((label, value))
    return counts, samples


def _findings(db: Any, task_id: int) -> list[dict[str, Any]]:
    try:
        rows = db.fetch_all(
            "SELECT id, name, severity, vulnclass, summary, evidence, report, status "
            "FROM findings WHERE task_id=%s ORDER BY id",
            (int(task_id),),
        ) or []
    except Exception as exc:  # noqa: BLE001
        log.warning("[report-agent] 读取漏洞失败: %s", exc)
        return []
    out = []
    for row in rows:
        out.append(
            {
                "id": int(row[0]),
                "name": str(row[1] or ""),
                "severity": str(row[2] or "").strip().lower(),
                "vulnclass": str(row[3] or ""),
                "summary": str(row[4] or ""),
                "evidence": str(row[5] or ""),
                "report": str(row[6] or ""),
                "status": str(row[7] or ""),
            }
        )
    out.sort(key=lambda item: _SEVERITY_RANK.get(item["severity"], 5))
    return out


def _repair_for(item: dict[str, Any]) -> str:
    haystack = (item["vulnclass"] + " " + item["name"]).lower()
    for keys, hint in _REPAIR_HINTS:
        if any(key in haystack for key in keys):
            return hint
    return "复核受影响代码路径，按最小暴露原则收敛入口，并补充输入校验与访问控制。"


def _finding_section(index: int, item: dict[str, Any]) -> str:
    title = item["name"] or item["vulnclass"] or "未命名漏洞"
    severity = SEVERITY_LABEL.get(item["severity"], item["severity"] or "未定级")
    parts: list[str] = []
    parts.append("### 漏洞 %d — %s（finding #%d）\n\n" % (index, title, item["id"]))
    parts.append("| 项目 | 内容 |\n| --- | --- |\n")
    parts.append("| 严重等级 | %s |\n" % severity)
    parts.append("| 漏洞类型 | %s |\n" % _one_line(item["vulnclass"], 120))
    parts.append("| 处置状态 | %s |\n" % (item["status"] or "-"))
    parts.append("\n")
    parts.append("**摘要**：%s\n\n" % (_one_line(item["summary"]) or "（无）"))

    proof = item["report"].strip() or item["evidence"].strip()
    parts.append("#### 复现\n\n")
    if proof:
        parts.append("```text\n%s\n```\n\n" % proof[:4000])
    else:
        parts.append("_暂无可复核的复现材料。_\n\n")

    parts.append("#### 影响\n\n")
    parts.append(
        _IMPACT_BY_SEVERITY.get(item["severity"], _IMPACT_BY_SEVERITY["low"]) + "\n\n"
    )

    parts.append("#### 修复建议\n\n")
    parts.append("1. " + _repair_for(item) + "\n")
    parts.append("2. 修复后由安全团队按同一 PoC 复测确认收敛。\n\n")
    return "".join(parts)


def build_customer_report(db: Any, task_id: int) -> dict[str, Any]:
    """渲染客户级报告；不做任何写库/探测。返回结构化结果。"""
    task = db.get_task(int(task_id))
    if task is None:
        raise ValueError("任务不存在: #%s" % task_id)

    counts, samples = _assets(db, int(task_id))
    findings = _findings(db, int(task_id))
    sev_counts: dict[str, int] = {}
    for item in findings:
        key = item["severity"] or ""
        sev_counts[key] = sev_counts.get(key, 0) + 1

    generated = datetime.now()
    total_assets = sum(counts.values())
    goal = _one_line(getattr(task, "goal", ""), 300)
    description = str(getattr(task, "description", "") or "")
    scope = _scope_lines(description)

    parts: list[str] = []
    parts.append("# 客户级渗透测试报告\n\n")
    parts.append("| 项目 | 内容 |\n| --- | --- |\n")
    parts.append("| 任务 | #%s |\n" % task_id)
    parts.append("| 测试目标 | %s |\n" % (goal or "-"))
    parts.append("| 执行状态 | %s |\n" % (str(getattr(task, "status", "") or "-")))
    parts.append("| 生成时间 | %s |\n" % _fmt_time(generated))
    parts.append("| 报告来源 | RNET 独立报告 agent（只读汇总，未执行探测） |\n\n")

    parts.append("## 一、概览\n\n")
    parts.append("- 任务目标：%s\n" % (goal or "（未指定）"))
    if scope:
        parts.append("- 授权范围：\n")
        for line in scope:
            parts.append("  - %s\n" % line)
    parts.append("- 资产总数：**%d**\n" % total_assets)
    if counts:
        detail = "、".join(
            "%s %d" % (ASSET_LABEL.get(key, key), counts[key])
            for key in sorted(counts, key=lambda k: -counts[k])
        )
        parts.append("  - 构成：%s\n" % detail)
    parts.append("- 确认漏洞：**%d** 个\n" % len(findings))
    if findings:
        dist = "、".join(
            "%s %d" % (SEVERITY_LABEL.get(key, key), sev_counts[key])
            for key in sorted(sev_counts, key=lambda k: _SEVERITY_RANK.get(k, 5))
        )
        parts.append("  - 等级分布：%s\n" % dist)
    worst = findings[0] if findings else None
    if worst is not None:
        parts.append(
            "- 最高风险：%s（finding #%d）\n"
            % (worst["name"] or worst["vulnclass"], worst["id"])
        )
    parts.append("\n")

    parts.append("## 二、资产清单\n\n")
    parts.append("| 类型 | 数量 |\n| --- | --- |\n")
    if counts:
        for key in sorted(counts, key=lambda k: -counts[k]):
            parts.append("| %s | %d |\n" % (ASSET_LABEL.get(key, key), counts[key]))
    else:
        parts.append("| （无） | 0 |\n")
    parts.append("\n")
    if samples:
        parts.append("代表资产（最多 40 条）：\n\n")
        for label, value in samples:
            parts.append("- %s：`%s`\n" % (label, value))
        parts.append("\n")

    parts.append("## 三、漏洞详情\n\n")
    if not findings:
        parts.append("_本次未确认可报告漏洞。_\n\n")
    else:
        for index, item in enumerate(findings, start=1):
            parts.append(_finding_section(index, item))

    parts.append("## 四、结论与建议\n\n")
    if findings:
        severe = [
            item
            for item in findings
            if item["severity"] in ("critical", "high", "medium")
        ]
        if severe:
            parts.append(
                "本次测试确认 %d 个中危及以上问题，建议在发布前完成修复并复测：\n\n"
                % len(severe)
            )
            for item in severe:
                parts.append(
                    "- [%s] %s（finding #%d）\n"
                    % (
                        (item["severity"] or "?").upper(),
                        item["name"] or item["vulnclass"],
                        item["id"],
                    )
                )
            parts.append("\n")
        else:
            parts.append(
                "本次确认的问题均为低危/信息级，未发现可直接导致核心系统失守的高危缺陷；"
                "建议按计划修复，并在后续版本持续复测。\n\n"
            )
    else:
        parts.append("本次测试未确认可报告漏洞。\n\n")
    parts.append("- " + _GENERAL_HARDENING + "\n")
    parts.append(
        "- 本报告由只读汇总生成，未在生成过程中执行任何探测命令；"
        "所有复现材料来自任务执行期间已记录的证据。\n"
    )

    markdown = "".join(parts)
    return {
        "task_id": int(task_id),
        "markdown": markdown,
        "size": len(markdown.encode("utf-8")),
        "assets": total_assets,
        "asset_counts": counts,
        "findings": findings,
        "severity_counts": sev_counts,
        "generated_at": _fmt_time(generated),
    }


def run_report_agent(db: Any, task_id: int, *, data_dir: str) -> dict[str, Any]:
    """生成报告、写回 ``findings.report``（仅空或更短）、导出 md 文件。"""
    report = build_customer_report(db, task_id)
    markdown = report["markdown"]
    updated: list[int] = []
    kept: list[int] = []

    for index, item in enumerate(report["findings"], start=1):
        section = _finding_section(index, item)
        existing = item["report"]
        if not existing.strip() or len(existing) < len(section):
            try:
                with db.pool.connection() as conn:  # type: ignore[union-attr]
                    conn.execute(
                        "UPDATE findings SET report=%s WHERE id=%s",
                        (section, int(item["id"])),
                    )
                updated.append(int(item["id"]))
            except Exception as exc:  # noqa: BLE001 - 写回失败不影响导出
                log.warning("[report-agent] 写回 finding #%s 失败: %s", item["id"], exc)
        else:
            kept.append(int(item["id"]))

    out_dir = os.path.join(str(data_dir), "exports")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "agent-report-%d.md" % int(task_id))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(markdown)

    report.update({"path": path, "updated_findings": updated, "kept_findings": kept})
    log.info(
        "[report-agent] task %s 生成 %d 字节报告 -> %s（更新 %d 条，保留 %d 条）",
        task_id,
        report["size"],
        path,
        len(updated),
        len(kept),
    )
    return report


__all__ = ["build_customer_report", "run_report_agent", "SEVERITY_LABEL"]