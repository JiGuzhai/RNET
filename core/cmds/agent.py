"""``agent`` 子命令：独立智能体入口（报告 / 单兵 / 停止）。

- ``agent report <task_id>``  —— 只读汇总任务图与漏洞，产出客户级 Markdown；
- ``agent solo "<目标>"``     —— 一次性单兵渗透（独立 task / 预算 / 日志）；
- ``agent stop``              —— 给正在跑的 solo 写停止标志（跨进程，Ctrl-C 亦可）。

走 ``core/cmds`` 的 SUBCOMMANDS 契约，不改 console.py 主流程。
"""

from __future__ import annotations

import os
from typing import Any

HELP: dict[str, str] = {
    "agent": (
        "独立智能体：report <task_id>（客户级报告）"
        ' / solo "<目标>"（单兵渗透，独立任务+预算+日志） / stop（中断正在跑的 solo）'
    ),
}

#: 子命令抢先：只接管 agent 的 report/solo/stop。
SUBCOMMANDS: dict[str, tuple[str, ...]] = {"agent": ("report", "solo", "stop")}


def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _data_dir(session: Any) -> str:
    value = str(getattr(session, "data_dir", "") or "").strip()
    return value or os.path.join(os.getcwd(), "data")


def _cache(session: Any, key: str, payload: dict[str, Any]) -> None:
    try:
        setattr(session, "_agent_result", {"key": key, "payload": payload})
    except Exception:  # noqa: BLE001
        pass


def _render_report(result: dict[str, Any]) -> str:
    findings = result.get("findings") or []
    sev = result.get("severity_counts") or {}
    sev_text = "、".join("%s %d" % (k or "未定级", v) for k, v in sev.items()) or "-"
    lines = [
        "报告 agent：任务 #%s" % result.get("task_id"),
        "  资产 %d 个；确认漏洞 %d 个（%s）"
        % (result.get("assets", 0), len(findings), sev_text),
        "  导出: %s（%d 字节）" % (result.get("path"), result.get("size", 0)),
    ]
    updated = result.get("updated_findings") or []
    kept = result.get("kept_findings") or []
    if updated:
        lines.append("  findings.report 已更新: " + ", ".join("#%d" % i for i in updated))
    if kept:
        lines.append("  findings.report 保留原样（更完整）: " + ", ".join("#%d" % i for i in kept))
    if not updated and not kept:
        lines.append("  findings.report：无需写回（本次无漏洞）")
    return "\n".join(lines)


def _render_solo(result: Any) -> str:
    data = result.as_dict()
    lines = [
        "单兵 agent：task #%s status=%s turns=%s events=%s 用时=%.1fs"
        % (
            data.get("task_id"),
            data.get("status"),
            data.get("turns"),
            data.get("events"),
            float(data.get("elapsed") or 0),
        ),
        "  日志: %s" % data.get("log_path"),
        "  工具: %s" % (", ".join(data.get("tools_used") or []) or "-"),
    ]
    if data.get("error"):
        lines.append("  错误: %s" % str(data["error"])[:300])
    text = str(data.get("text") or "").strip()
    if text:
        lines.append("  总结: " + " ".join(text.split())[:400])
    return "\n".join(lines)


def _cmd_report(session: Any, rest: list[str]) -> str:
    db = _db(session)
    if db is None:
        return "agent report：没有数据库连接"
    raw = str(rest[0]).strip().lstrip("#") if rest else ""
    try:
        task_id = int(raw)
    except (TypeError, ValueError):
        return "用法: agent report <task_id>"
    if task_id <= 0:
        return "用法: agent report <task_id>"
    from rnet.server.report_agent import run_report_agent

    try:
        result = run_report_agent(db, task_id, data_dir=_data_dir(session))
    except Exception as exc:  # noqa: BLE001
        return "agent report 失败: %s: %s" % (type(exc).__name__, str(exc)[:200])
    _cache(session, "report:%s" % raw, result)
    return _render_report(result)


def _cmd_solo(session: Any, rest: list[str]) -> str:
    db = _db(session)
    if db is None:
        return "agent solo：没有数据库连接"
    target = " ".join(rest).strip()
    if not target:
        return '用法: agent solo "<目标>"'
    from rnet.server.solo_agent import run_solo

    try:
        result = run_solo(db, _data_dir(session), target)
    except KeyboardInterrupt:
        return "agent solo：已中断（Ctrl-C）"
    except Exception as exc:  # noqa: BLE001
        return "agent solo 失败: %s: %s" % (type(exc).__name__, str(exc)[:200])
    _cache(session, "solo:%s" % target, result.as_dict())
    return _render_solo(result)


def _cmd_stop(session: Any) -> str:
    flag = os.path.join(_data_dir(session), "solo.stop")
    try:
        os.makedirs(os.path.dirname(flag), exist_ok=True)
        with open(flag, "w", encoding="utf-8") as handle:
            handle.write("stop\n")
    except Exception as exc:  # noqa: BLE001
        return "agent stop 失败: %s" % str(exc)[:200]
    payload = {"stopped": True, "flag": flag}
    _cache(session, "stop", payload)
    return "已写入停止标志: %s（正在跑的 solo 会在下一事件检查到）" % flag


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd).lower() != "agent":
        return None
    if not rest:
        return "用法: agent report <task_id> | agent solo \"<目标>\" | agent stop"
    sub = str(rest[0]).lower()
    if sub == "report":
        return _cmd_report(session, rest[1:])
    if sub == "solo":
        return _cmd_solo(session, rest[1:])
    if sub == "stop":
        return _cmd_stop(session)
    return "未知子命令: agent %s（可选: report / solo / stop）" % rest[0]


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    """json 模式下返回上一次 handle 的结构化结果（不重复执行）。"""
    if str(cmd).lower() != "agent":
        return None
    cached = getattr(session, "_agent_result", None)
    if not isinstance(cached, dict):
        return None
    return cached.get("payload")


__all__ = ["HELP", "SUBCOMMANDS", "handle", "json_payload"]