"""恢复被暂停或孤儿化的任务。

命令：
    resume <task_id>    清除 paused 标记并重新启动 engine，从已有探索图继续。

启动对账（open_db）只负责把孤儿任务标成 paused/timeout，绝不自动 resume；
只有用户显式执行本命令才会重新开始扫描。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

HELP: dict[str, str] = {
    "resume": "恢复中断/暂停的任务。resume <task_id>（从已有探索图继续）",
}

VIEW_NAMES: tuple[str, ...] = ()


def _error(text: Any) -> str:
    line = " ".join(str(text or "").split())
    return ("错误: " + line)[:300]


def _id(raw: Any) -> int:
    from core import ids

    kind, value = ids.parse_ref(raw)
    if kind not in ("", "tsk") or value <= 0:
        raise ValueError("task_id 必须是正整数（如 t12 或 12）")
    return int(value)


def _action(session: Any, tid: int) -> str:
    db = getattr(session, "db", None)
    if db is None:
        return _error("数据库未连接")
    task = db.get_task(tid)
    if task is None:
        return _error("任务不存在: #%d" % tid)
    status = str(getattr(task, "status", "") or "")
    if status in ("done", "stopped"):
        return _error("任务 #%d 已是终态 %s，不能 resume" % (tid, status))

    rt = getattr(session, "rt", None)
    manager = getattr(rt, "manager", None)
    engine = getattr(rt, "engine", None)
    if engine is None or not callable(getattr(engine, "run", None)):
        return _error("运行引擎未启动，无法 resume")

    # failed（例如 LLM 不可用）允许修复配置后重跑：先丢掉已停止的 runtime，
    # 否则已经 set 的 stop 事件会让新循环立刻退出。
    if status == "failed":
        try:
            if callable(getattr(engine, "started", None)) and engine.started(str(tid)):
                engine.stop_task(str(tid), drain=0.2)
        except Exception:  # noqa: BLE001 - 丢弃旧 runtime 失败也要继续尝试启动
            pass

    # 孤儿任务可能已经过了 deadline；恢复时给一个完整的新预算窗口。
    deadline = getattr(task, "deadline_at", None)
    expired = status == "timeout"
    if deadline is not None:
        try:
            expired = expired or deadline <= datetime.now(timezone.utc)
        except TypeError:
            expired = True
    if expired and callable(getattr(db, "reset_task_clock", None)):
        db.reset_task_clock(tid)

    try:
        db.set_paused(tid, False)
        if callable(getattr(db, "reopen_running_intents", None)):
            db.reopen_running_intents(int(getattr(task, "exploration_id", 0) or 0))
        db.set_status(tid, "running")
    except Exception as exc:  # noqa: BLE001
        return _error(str(exc))

    # 让 Manager/Engine 读取到刚写回的新状态、deadline 和 store。
    runtime_task = None
    try:
        if manager is not None and callable(getattr(manager, "load_existing", None)):
            manager.load_existing()
            runtime_task, ok = manager.task(str(tid))
            if not ok:
                runtime_task = None
        if runtime_task is None:
            from rnet.server.manager import task_from_pg

            db_task = db.get_task(tid)
            if db_task is not None:
                runtime_task = task_from_pg(
                    db_task, db.exploration(int(db_task.exploration_id))
                )
    except Exception as exc:  # noqa: BLE001
        return _error("加载任务失败: %s" % exc)
    if runtime_task is None:
        return _error("任务 #%d 无法重新加载" % tid)

    # 任务可能仍在内存 runtime 里（例如用户只是 pause）：这时不能重新 run，
    # 应清掉 engine 的暂停/取消标记并唤醒现有循环。
    try:
        already_running = bool(
            callable(getattr(engine, "started", None)) and engine.started(str(tid))
        )
    except Exception:  # noqa: BLE001
        already_running = False
    if already_running:
        resume_fn = getattr(engine, "resume", None)
        if callable(resume_fn):
            try:
                resume_fn(runtime_task)
            except Exception as exc:  # noqa: BLE001
                return _error("唤醒任务失败: %s" % exc)
        return "已恢复任务 #%d，status=running" % tid

    try:
        started = bool(engine.run(runtime_task))
    except Exception as exc:  # noqa: BLE001
        started = False
        message = str(exc)
    else:
        message = ""

    if started:
        return "已恢复任务 #%d，status=running" % tid
    row = db.get_task(tid)
    if row is not None and str(getattr(row, "status", "") or "") == "failed":
        return _error(
            "任务 #%d 启动失败（LLM 不可用，已落 failed）；修复配置后再 resume" % tid
        )
    if callable(getattr(engine, "started", None)) and engine.started(str(tid)):
        resume_fn = getattr(engine, "resume", None)
        if callable(resume_fn):
            try:
                resume_fn(runtime_task)
            except Exception:  # noqa: BLE001
                pass
        return "已恢复任务 #%d，status=running" % tid

    if row is not None and bool(getattr(row, "queued", False)):
        return "任务 #%d 当前已排队，等待并发空位后自动运行" % tid
    # 没启动成功（没有可用 LLM / 被准入拒绝）：退回 paused，避免假 running。
    try:
        db.set_paused(tid, True)
        db.set_status(tid, "paused")
    except Exception:  # noqa: BLE001
        pass
    return _error("任务 #%d 启动失败%s" % (tid, (": " + message) if message else ""))


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd or "").strip().lower() != "resume":
        return None
    try:
        if len(rest) != 1:
            return "用法: resume <task_id>"
        return _action(session, _id(rest[0]))
    except Exception as exc:  # noqa: BLE001 - CLI 不抛栈
        return _error(exc)


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    # resume 有副作用，json on 时也不要被 console 二次执行；
    # 因此不提供结构化 payload，交给 handle 输出一行。
    return None


__all__ = ["HELP", "VIEW_NAMES", "handle", "json_payload"]