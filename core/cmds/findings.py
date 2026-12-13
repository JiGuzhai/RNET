"""漏洞编辑 / 删除 / 报告 / 流量命令。

命令名：``finding``（单数；``findings`` 仍是内置漏洞列表视图）。

    finding show <id>                    详情（字段/状态/报告长度/流量绑定数）
    finding edit <id>                    交互式改名称/类别/严重度/概述/证据/报告
    finding status <id> <状态>           状态流转（DB 白名单校验）
    finding rm <id>                      删除（二次确认）
    finding report <id>                  查看报告全文
    finding report <id> set              从 stdin 写报告
    finding report <id> set -f <文件>    从文件写报告
    finding traffic <id>                 关联流量绑定列表
    finding traffic <id> <binding_id>    请求/响应摘要（正文优先读私有副本）

只通过 DB 公开方法写库；不修改 console.py。错误一律一行返回，不向调用方抛栈。
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any


HELP: dict[str, str] = {
    "finding": (
        "漏洞：show <id> | edit <id> | status <id> <状态> | "
        "rm <id> | report <id> [set [-f 文件]] | traffic <id> [binding_id]"
    ),
}

VIEW_NAMES: tuple[str, ...] = ()

_SUBCOMMANDS = ("show", "edit", "status", "rm", "report", "traffic")
_STATUS_HELP = (
    "pending / in_progress / confirmed / resolved / fixed / "
    "false_positive / ignored / duplicate / risk_accepted"
)


class _Cancelled(Exception):
    """交互式输入被 Ctrl-C / EOF 取消。"""


def _one_line(value: Any, limit: int = 300) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _error(message: Any) -> str:
    return "finding: " + (_one_line(message) or "未知错误")


def _db(session: Any) -> Any:
    db = getattr(session, "db", None)
    if db is None:
        raise ValueError("数据库未连接")
    return db


def _id(raw: Any, label: str = "finding id") -> int:
    text = str(raw or "").strip().lstrip("#")
    try:
        value = int(text)
    except (TypeError, ValueError) as exc:
        raise ValueError("%s 必须是数字" % label) from exc
    if value <= 0:
        raise ValueError("%s 必须是正整数" % label)
    return value


def _parse(cmd: Any, rest: list[str]) -> tuple[str, list[str]] | None:
    """兼容 console 的两种调用方式：cmd=finding 或 cmd=子命令。"""
    text = str(cmd or "").strip().lower()
    parts = text.split()
    if text == "finding":
        if not rest:
            return "", []
        return str(rest[0]).lower(), list(rest[1:])
    if text.startswith("finding "):
        if len(parts) < 2:
            return "", []
        return parts[1], list(rest) + parts[2:]
    if text in _SUBCOMMANDS:
        return text, list(rest)
    return None


def _finding(db: Any, raw_id: Any) -> Any:
    fid = _id(raw_id)
    finding = db.get_finding(fid)
    if finding is None:
        raise ValueError("没有 finding #%d" % fid)
    return finding


def _traffic(db: Any, finding_id: int) -> Any:
    fn = getattr(db, "get_finding_traffic", None)
    if not callable(fn):
        return None
    return fn(int(finding_id))


def _snapshot(binding: Any) -> Any:
    return getattr(binding, "snapshot", None)


def _binding_payload(binding: Any) -> dict[str, Any]:
    snapshot = _snapshot(binding)
    return {
        "binding_id": int(getattr(binding, "id", 0) or 0),
        "finding_id": int(getattr(binding, "finding_id", 0) or 0),
        "role": str(getattr(binding, "role", "") or ""),
        "note": str(getattr(binding, "note", "") or ""),
        "position": int(getattr(binding, "position", 0) or 0),
        "snapshot_id": str(getattr(binding, "snapshot_id", "") or ""),
        "source_traffic_id": str(getattr(snapshot, "source_traffic_id", "") or ""),
        "url": str(getattr(snapshot, "url", "") or ""),
        "method": str(getattr(snapshot, "method", "") or ""),
        "status": int(getattr(snapshot, "status", 0) or 0),
        "content_type": str(getattr(snapshot, "content_type", "") or ""),
        "req_len": int(getattr(snapshot, "req_len", 0) or 0),
        "resp_len": int(getattr(snapshot, "resp_len", 0) or 0),
    }


def _report_length(finding: Any) -> int:
    return len(str(getattr(finding, "report", "") or ""))


def _show_payload(finding: Any, traffic: Any = None) -> dict[str, Any]:
    data = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
    data["report_length"] = _report_length(finding)
    bindings = list(getattr(traffic, "bindings", None) or []) if traffic is not None else []
    data["traffic_binding_count"] = len(bindings) or int(
        getattr(finding, "traffic_count", 0) or 0
    )
    if traffic is not None:
        data["traffic_version"] = int(getattr(traffic, "version", 0) or 0)
        data["report_version"] = int(getattr(traffic, "report_version", 0) or 0)
    else:
        data["report_version"] = int(
            getattr(finding, "report_evidence_version", 0) or 0
        )
    return data


def _show_text(finding: Any, traffic: Any = None) -> str:
    name = str(getattr(finding, "name", "") or "").strip()
    vulnclass = str(getattr(finding, "vulnclass", "") or "").strip()
    bindings = list(getattr(traffic, "bindings", None) or []) if traffic is not None else []
    binding_count = len(bindings) or int(getattr(finding, "traffic_count", 0) or 0)
    lines = [
        "finding #%d" % int(getattr(finding, "id", 0) or 0),
        "  名称     : %s" % (name or "-"),
        "  类别     : %s" % (vulnclass or "-"),
        "  严重度   : %s" % (str(getattr(finding, "severity", "") or "-")),
        "  状态     : %s" % (str(getattr(finding, "status", "") or "-")),
        "  任务     : %s" % _task_label(finding),
        "  节点     : %s" % (
            "#%s" % finding.node_id if getattr(finding, "node_id", None) else "-"
        ),
        "  worker   : %s" % (str(getattr(finding, "worker", "") or "-")),
        "  资产     : %s" % (
            ",".join(str(x) for x in (getattr(finding, "asset_ids", None) or [])) or "-"
        ),
        "  报告长度 : %d 字" % _report_length(finding),
        "  证据版本 : %d" % int(getattr(finding, "evidence_version", 0) or 0),
        "  报告版本 : %d" % (
            int(getattr(traffic, "report_version", 0) or 0)
            if traffic is not None
            else int(getattr(finding, "report_evidence_version", 0) or 0)
        ),
        "  流量绑定 : %d" % binding_count,
        "",
        "  概述     : %s" % (str(getattr(finding, "summary", "") or "") or "-"),
        "  证据     : %s" % (str(getattr(finding, "evidence", "") or "") or "-"),
    ]
    return "\n".join(lines)


def _task_label(finding: Any) -> str:
    task_id = getattr(finding, "task_id", None)
    desc = str(getattr(finding, "task_description", "") or "").strip()
    if not task_id:
        return "-"
    return "#%d%s" % (int(task_id), (" " + desc) if desc else "")


def _traffic_payload(finding_id: int, traffic: Any) -> dict[str, Any]:
    bindings = list(getattr(traffic, "bindings", None) or []) if traffic is not None else []
    return {
        "finding_id": int(finding_id),
        "version": int(getattr(traffic, "version", 0) or 0) if traffic is not None else 0,
        "report_version": (
            int(getattr(traffic, "report_version", 0) or 0) if traffic is not None else 0
        ),
        "bindings": [_binding_payload(item) for item in bindings],
    }


def _traffic_lines(finding_id: int, traffic: Any) -> str:
    bindings = list(getattr(traffic, "bindings", None) or []) if traffic is not None else []
    if not bindings:
        return "无关联流量"
    lines = [
        "finding #%d 关联流量 %d 条" % (int(finding_id), len(bindings)),
        "%-10s %-12s %-18s %-8s %-8s %s"
        % ("binding_id", "role", "source_traffic_id", "method", "status", "url"),
    ]
    for binding in bindings:
        row = _binding_payload(binding)
        lines.append(
            "%-10d %-12s %-18s %-8s %-8s %s"
            % (
                row["binding_id"],
                (row["role"] or "-")[:12],
                (row["source_traffic_id"] or "-")[:18],
                (row["method"] or "-")[:8],
                str(row["status"] or "-")[:8],
                _one_line(row["url"] or "-", 120),
            )
        )
    return "\n".join(lines)


def _private_server(session: Any) -> Any:
    """构造读取私有证据副本所需的 server 形态（traffic/work_dir）。"""
    rt = getattr(session, "rt", None)
    return SimpleNamespace(
        manager=getattr(rt, "manager", None),
        traffic=getattr(rt, "traffic", None),
        work_dir=str(getattr(session, "data_dir", "") or ""),
    )


def _read_body(session: Any, snapshot: Any, side: str, limit: int = 4096) -> dict[str, Any]:
    try:
        from rnet.server.reporter_tools import _read_evidence_preview

        return _read_evidence_preview(_private_server(session), snapshot, side, 0, limit)
    except Exception as exc:  # noqa: BLE001 - 正文缺失不能拖垮列表/摘要
        return {"error": _one_line(exc, 240), "content": "", "total": 0}


def _traffic_detail(session: Any, finding_id: int, binding_id: int) -> tuple[str, dict[str, Any]]:
    traffic = _traffic(_db(session), finding_id)
    binding = None
    for item in list(getattr(traffic, "bindings", None) or []) if traffic is not None else []:
        if int(getattr(item, "id", 0) or 0) == int(binding_id):
            binding = item
            break
    if binding is None:
        raise ValueError("绑定 %d 不存在或不属于 finding #%d" % (binding_id, finding_id))
    snapshot = _snapshot(binding)
    if snapshot is None:
        raise ValueError("绑定 %d 缺少流量快照" % binding_id)
    base = _binding_payload(binding)
    request = _read_body(session, snapshot, "request")
    response = _read_body(session, snapshot, "response")
    payload = {
        **base,
        "request": {
            "head": str(getattr(snapshot, "req_head", "") or ""),
            "body": request,
        },
        "response": {
            "head": str(getattr(snapshot, "resp_head", "") or ""),
            "body": response,
        },
    }
    lines = [
        "binding #%d  finding #%d  role=%s"
        % (base["binding_id"], base["finding_id"], base["role"] or "-"),
        "source_traffic_id: %s" % (base["source_traffic_id"] or "-"),
        "请求: %s %s -> %s"
        % (base["method"] or "-", base["url"] or "-", base["status"] or "-"),
        "请求头:",
        str(getattr(snapshot, "req_head", "") or "(空)"),
        "请求正文:",
        _preview_text(request),
        "响应头:",
        str(getattr(snapshot, "resp_head", "") or "(空)"),
        "响应正文:",
        _preview_text(response),
    ]
    return "\n".join(lines), payload


def _preview_text(preview: dict[str, Any]) -> str:
    if preview.get("error"):
        return "正文不可用: " + str(preview.get("error"))
    content = str(preview.get("content", "") or "")
    if not content:
        return "(空)"
    total = int(preview.get("total", 0) or 0)
    if preview.get("binary"):
        return content
    if preview.get("truncated"):
        return content + "\n…（共 %d 字节，仅为前段预览）" % total
    return content


def _write_report(db: Any, finding: Any, report: str) -> tuple[Any, int]:
    """写报告并返回 (更新后的 finding, report_version)。

    使用 DB 的 report+evidence 版本写入路径；有 node_id 时走乐观锁 API，
    避免旧证据覆盖新报告。report_version 即 report_evidence_version。
    """
    fid = int(getattr(finding, "id", 0) or 0)
    node_id = getattr(finding, "node_id", None)
    version = int(getattr(finding, "evidence_version", 0) or 0)
    traffic = None
    try:
        traffic = _traffic(db, fid)
        if traffic is not None:
            version = int(getattr(traffic, "version", version) or version)
    except Exception:  # noqa: BLE001 - 版本读不到仍允许写报告
        traffic = None

    changed = 0
    old_report_version = int(getattr(finding, "report_evidence_version", 0) or 0)
    setter = getattr(db, "set_finding_report_version_by_node_id", None)
    if node_id is not None and callable(setter):
        changed = int(setter(int(node_id), report, version) or 0)
    else:
        col = getattr(db, "set_finding_col", None)
        if not callable(col):
            raise ValueError("当前 DB 不支持写报告")
        changed = int(col(fid, "report", "report", report) or 0)
    if changed <= 0:
        raise ValueError("报告写入失败：未找到 finding 记录")

    updated = db.get_finding(fid)
    report_version = int(getattr(updated, "report_evidence_version", 0) or 0)

    # CLI 侧把 report_evidence_version 当作报告版本。没有流量证据时该值
    # 天然是 0；为了让“写报告后版本 +1”在纯文字漏洞上也成立，同时提升
    # evidence_version 与 report_evidence_version（两者保持相等，不制造 stale）。
    # 有证据时沿用当前 evidence_version，不额外制造版本。
    if (
        int(getattr(updated, "evidence_version", 0) or 0) == 0
        and report_version <= old_report_version
        and node_id is not None
        and callable(setter)
    ):
        bump = getattr(db, "exec", None)
        if callable(bump):
            try:
                bump(
                    "UPDATE findings SET evidence_version=evidence_version+1 WHERE id=%s",
                    (fid,),
                )
                updated = db.get_finding(fid)
                report_version = int(getattr(updated, "evidence_version", 0) or 0)
                setter(int(node_id), report, report_version)
                updated = db.get_finding(fid)
                report_version = int(
                    getattr(updated, "report_evidence_version", 0) or 0
                )
            except Exception:  # noqa: BLE001 - 版本提升失败不吞掉报告本身
                report_version = int(
                    getattr(updated, "report_evidence_version", 0) or 0
                )
    return updated, report_version


def _ask_line(session: Any, index: int, title: str, default: str = "") -> str:
    default = str(default or "")
    ask = getattr(session, "_form_ask", None)
    if callable(ask):
        label = getattr(session, "_form_label", None)
        prompt = None
        if callable(label):
            try:
                prompt = label(index, title, "Enter 保留", default, total=6)
            except TypeError:
                prompt = label(index, title, "Enter 保留", default)
        if prompt is None:
            prompt = "[%d/6] %-6s Enter 保留: " % (index, title)
        try:
            value = str(ask(prompt)).strip()
            return default if not value else value
        except (EOFError, KeyboardInterrupt) as exc:
            raise _Cancelled() from exc
    print("[%d/6] %-6s Enter 保留%s" % (index, title, (": " + default) if default else ""))
    try:
        value = input("      > ").replace("\ufeff", "").rstrip("\r\n").strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise _Cancelled() from exc
    return default if not value else value


def _ask_multiline(session: Any, index: int, title: str, default: str = "") -> str:
    default = str(default or "")
    ask = getattr(session, "_form_multiline", None)
    if callable(ask):
        try:
            value = ask(index, title, "Enter 保留，多行；空行结束", default)
            return default if not str(value or "").strip() else str(value)
        except (EOFError, KeyboardInterrupt) as exc:
            raise _Cancelled() from exc
    print("[%d/6] %s  Enter 保留，多行；空行结束" % (index, title))
    if default:
        print("        当前内容 %d 字；直接空行保留" % len(default))
    lines: list[str] = []
    while True:
        try:
            line = input("      > ").replace("\ufeff", "").rstrip("\r\n")
        except (EOFError, KeyboardInterrupt) as exc:
            raise _Cancelled() from exc
        if not line.strip():
            break
        lines.append(line)
    return default if not lines else "\n".join(lines)


def _cancel_requested(error: BaseException) -> bool:
    return type(error).__name__ in ("_FormCancel", "KeyboardInterrupt", "EOFError")


def _edit(session: Any, finding: Any) -> str:
    from rnet.db.findings import valid_severity, SEVERITIES

    print("编辑 finding #%d；Enter 保留原值（Ctrl-C 取消）" % int(finding.id))
    try:
        name = _ask_line(session, 1, "名称", getattr(finding, "name", ""))
        vulnclass = _ask_line(session, 2, "类别", getattr(finding, "vulnclass", ""))
        severity = _ask_line(session, 3, "严重度", getattr(finding, "severity", ""))
        summary = _ask_multiline(session, 4, "概述", getattr(finding, "summary", ""))
        evidence = _ask_multiline(session, 5, "证据", getattr(finding, "evidence", ""))
        report = _ask_multiline(session, 6, "报告", getattr(finding, "report", ""))
    except _Cancelled:
        return "已取消"

    if severity and not valid_severity(severity.lower()):
        return _error("严重度必须是 %s 之一" % "/".join(sorted(SEVERITIES)))
    severity = severity.lower()

    db = _db(session)
    changed: list[str] = []
    if name != str(getattr(finding, "name", "") or ""):
        if db.set_finding_name(finding.id, name) <= 0:
            raise ValueError("更新名称失败")
        changed.append("name")
    if vulnclass != str(getattr(finding, "vulnclass", "") or ""):
        if db.set_finding_vulnclass(finding.id, vulnclass) <= 0:
            raise ValueError("更新类别失败")
        changed.append("vulnclass")
    if severity != str(getattr(finding, "severity", "") or ""):
        if db.set_finding_severity(finding.id, severity) <= 0:
            raise ValueError("更新严重度失败")
        changed.append("severity")
    if summary != str(getattr(finding, "summary", "") or ""):
        if db.set_finding_col(finding.id, "summary", "summary", summary) <= 0:
            raise ValueError("更新概述失败")
        changed.append("summary")
    if evidence != str(getattr(finding, "evidence", "") or ""):
        if db.set_finding_col(finding.id, "evidence", "evidence", evidence) <= 0:
            raise ValueError("更新证据失败")
        changed.append("evidence")
    report_version = None
    if report != str(getattr(finding, "report", "") or ""):
        _updated, report_version = _write_report(db, finding, report)
        changed.append("report")

    if not changed:
        return "未修改 finding #%d" % int(finding.id)
    version_text = (
        "；report_version=%d" % report_version if report_version is not None else ""
    )
    return "已更新 finding #%d：%s%s" % (
        int(finding.id),
        ", ".join(changed),
        version_text,
    )


def _set_status(db: Any, finding: Any, raw_status: str) -> str:
    from rnet.db.findings import valid_finding_status

    status = str(raw_status or "").strip().lower()
    if not valid_finding_status(status):
        return _error("非法状态 %s（允许: %s）" % (raw_status, _STATUS_HELP))
    changed = int(db.set_finding_status(finding.id, status) or 0)
    if changed <= 0:
        return _error("状态更新失败：finding #%d 不存在" % int(finding.id))
    return "finding #%d status -> %s" % (int(finding.id), status)


def _confirm_delete(session: Any, finding: Any) -> bool:
    question = "删除 finding #%d %s？不可恢复" % (
        int(finding.id),
        _one_line(getattr(finding, "name", "") or getattr(finding, "vulnclass", ""), 80),
    )
    fn = getattr(session, "confirm_fn", None)
    if callable(fn):
        try:
            return bool(fn(question, default=False))
        except Exception:  # noqa: BLE001
            return False
    # 非交互 stdin 默认取消，绝不因为读不到输入而误删。
    try:
        if not sys.stdin.isatty():
            return False
        answer = input(question + " [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes", "是", "1")


def _report_view(finding: Any) -> str:
    report = str(getattr(finding, "report", "") or "")
    if not report:
        return "finding #%d 报告为空" % int(finding.id)
    return report


def _report_command(db: Any, finding: Any, rest: list[str]) -> str:
    if not rest:
        return _report_view(finding)
    if str(rest[0]).lower() != "set":
        return _error("用法: finding report <id> [set [-f 文件]]")
    opts = list(rest[1:])
    text = ""
    if opts:
        if opts[0] not in ("-f", "--file"):
            return _error("用法: finding report <id> set [-f 文件]")
        if len(opts) < 2:
            return _error("缺少文件路径")
        if len(opts) > 2:
            return _error("参数过多")
        path = opts[1]
        if path == "-":
            try:
                text = sys.stdin.read()
            except Exception as exc:  # noqa: BLE001
                return _error("读取 stdin 失败: %s" % exc)
        else:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                return _error("读取报告文件失败: %s" % exc)
    else:
        try:
            text = sys.stdin.read()
        except Exception as exc:  # noqa: BLE001
            return _error("读取 stdin 失败: %s" % exc)

    _updated, report_version = _write_report(db, finding, text)
    return "报告已更新 finding #%d（report_version=%d，%d 字）" % (
        int(finding.id),
        report_version,
        len(text),
    )


def _do(session: Any, sub: str, args: list[str]) -> str:
    db = _db(session)
    if not sub:
        return "用法: " + HELP["finding"]
    if sub not in _SUBCOMMANDS:
        return _error("未知子命令 %s；用法: %s" % (sub, HELP["finding"]))

    if sub == "show":
        if len(args) < 1:
            return "用法: finding show <id>"
        if len(args) > 1:
            return "用法: finding show <id>"
        finding = _finding(db, args[0])
        try:
            traffic = _traffic(db, int(finding.id))
        except Exception:  # noqa: BLE001 - 绑定查询失败不影响详情
            traffic = None
        return _show_text(finding, traffic)

    if sub == "edit":
        if len(args) != 1:
            return "用法: finding edit <id>"
        finding = _finding(db, args[0])
        try:
            return _edit(session, finding)
        except Exception as exc:  # noqa: BLE001
            if _cancel_requested(exc):
                return "已取消"
            raise

    if sub == "status":
        if len(args) != 2:
            return "用法: finding status <id> <%s>" % _STATUS_HELP
        finding = _finding(db, args[0])
        return _set_status(db, finding, args[1])

    if sub == "rm":
        if len(args) != 1:
            return "用法: finding rm <id>"
        finding = _finding(db, args[0])
        if not _confirm_delete(session, finding):
            return "已取消删除 finding #%d" % int(finding.id)
        removed = int(db.delete_finding(finding.id) or 0)
        if removed <= 0:
            return _error("删除失败：finding #%d 不存在" % int(finding.id))
        return "已删除 finding #%d" % int(finding.id)

    if sub == "report":
        if not args:
            return "用法: finding report <id> [set [-f 文件]]"
        finding = _finding(db, args[0])
        return _report_command(db, finding, args[1:])

    if sub == "traffic":
        if not args:
            return "用法: finding traffic <id> [binding_id]"
        finding = _finding(db, args[0])
        if len(args) == 1:
            traffic = _traffic(db, int(finding.id))
            return _traffic_lines(int(finding.id), traffic)
        if len(args) == 2:
            text, _payload = _traffic_detail(session, int(finding.id), _id(args[1], "binding_id"))
            return text
        return "用法: finding traffic <id> [binding_id]"

    return _error("未知子命令 %s" % sub)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    parsed = _parse(cmd, rest)
    if parsed is None:
        return None
    sub, args = parsed
    try:
        text = _do(session, sub, args)
        session.status = "finding " + (sub or "help")
        return text
    except (ValueError, OSError) as exc:
        return _error(exc)
    except Exception as exc:  # noqa: BLE001 - 命令绝不向 console 抛栈
        return _error("%s: %s" % (type(exc).__name__, exc))


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    """只读命令的结构化输出；写命令返回 None，交给 handle 打印结果。"""
    parsed = _parse(cmd, rest)
    if parsed is None:
        return None
    sub, args = parsed
    try:
        db = _db(session)
        if sub == "show" and args:
            finding = _finding(db, args[0])
            try:
                traffic = _traffic(db, int(finding.id))
            except Exception:  # noqa: BLE001
                traffic = None
            return {"view": "finding", "finding": _show_payload(finding, traffic)}
        if sub == "report" and args and len(args) == 1:
            finding = _finding(db, args[0])
            return {
                "view": "finding-report",
                "finding_id": int(finding.id),
                "report": str(getattr(finding, "report", "") or ""),
                "report_length": _report_length(finding),
                "report_version": int(
                    getattr(finding, "report_evidence_version", 0) or 0
                ),
            }
        if sub == "traffic" and args:
            finding = _finding(db, args[0])
            traffic = _traffic(db, int(finding.id))
            if len(args) == 1:
                return {
                    "view": "finding-traffic",
                    **_traffic_payload(int(finding.id), traffic),
                }
            if len(args) == 2:
                _text, payload = _traffic_detail(
                    session, int(finding.id), _id(args[1], "binding_id")
                )
                return {"view": "finding-traffic-detail", **payload}
        return None
    except Exception as exc:  # noqa: BLE001
        return {"view": "finding", "error": _one_line(exc, 240)}