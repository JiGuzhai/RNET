"""调度参数与提示词注入（engine / AgentLoop / planner_tools 共用）。

统一并发读取规则：``settings["workers.concurrency"]`` 为主，未设置回落旧的
``settings["workers"]``，都没有时默认 2。队列上限 ``settings["workers.queue_max"]``
默认 8。这里不 import engine / agent_loop，避免循环依赖。
"""

from __future__ import annotations

import time
from typing import Any

DEFAULT_CONCURRENCY = 2
DEFAULT_QUEUE_MAX = 8
DEFAULT_AGENT_TURNS = 200
DEFAULT_WORKER_TURNS = 2000


def _int_setting(db: Any, key: str, default: int) -> int:
    if db is None:
        return default
    try:
        value, ok = db.get_setting(key)
    except Exception:  # noqa: BLE001
        return default
    if not ok or not str(value or "").strip():
        return default
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def worker_concurrency(db: Any) -> int:
    """统一 worker 并发：workers.concurrency > workers > 默认 2。"""
    for key in ("workers.concurrency", "workers"):
        if db is None:
            continue
        try:
            value, ok = db.get_setting(key)
        except Exception:  # noqa: BLE001
            continue
        if ok and str(value or "").strip():
            try:
                parsed = int(str(value).strip())
            except (TypeError, ValueError):
                continue
            return parsed if parsed > 0 else 1
    return DEFAULT_CONCURRENCY


def queue_max(db: Any) -> int:
    """意图队列上限；非正值按默认 8。"""
    return _int_setting(db, "workers.queue_max", DEFAULT_QUEUE_MAX)


def pending_open_intents(db: Any, task_id: Any) -> int:
    """该任务 pending+open 的意图数；查不到返回 0（不误拦）。"""
    if db is None:
        return 0
    try:
        tid = int(task_id or 0)
        if tid <= 0:
            return 0
        return int(
            db.fetch_val(
                "SELECT COUNT(*) FROM exploration_nodes n "
                "JOIN tasks t ON t.exploration_id = n.exploration_id "
                "WHERE t.id=%s AND n.kind='intent' "
                "AND n.state IN ('pending','open')",
                (tid,),
            )
            or 0
        )
    except Exception:  # noqa: BLE001
        return 0


def global_pending_intents(db: Any) -> int:
    try:
        return int(
            db.fetch_val(
                "SELECT COUNT(*) FROM exploration_nodes "
                "WHERE kind='intent' AND state IN ('pending','open')"
            )
            or 0
        )
    except Exception:  # noqa: BLE001
        return 0


def remaining_minutes(db: Any, task_id: Any, budget: Any = None) -> str:
    """剩余时间：优先用 Budget.deadline，其次 tasks.deadline_at；无截止=不限。"""
    deadline = float(getattr(budget, "deadline", 0.0) or 0.0) if budget is not None else 0.0
    if deadline > 0:
        return "%dm" % max(0, int((deadline - time.monotonic()) / 60))
    try:
        row = (
            db.fetch_one("SELECT deadline_at FROM tasks WHERE id=%s", (int(task_id),))
            if db is not None
            else None
        )
        if row is not None and row[0] is not None:
            ts = row[0].timestamp() if hasattr(row[0], "timestamp") else float(row[0])
            return "%dm" % max(0, int((ts - time.time()) / 60))
    except Exception:  # noqa: BLE001
        pass
    return "不限"


def _budget_parts(db: Any, budget: Any) -> tuple[int, int, int, int]:
    if budget is not None:
        return (
            int(getattr(budget, "agent_used", 0) or 0),
            int(getattr(budget, "agent_turns", DEFAULT_AGENT_TURNS) or 0),
            int(getattr(budget, "worker_used", 0) or 0),
            int(getattr(budget, "worker_turns", DEFAULT_WORKER_TURNS) or 0),
        )
    return (
        0,
        _int_setting(db, "budget.agent_turns", DEFAULT_AGENT_TURNS),
        0,
        _int_setting(db, "budget.worker_turns", DEFAULT_WORKER_TURNS),
    )


def scheduling_block(db: Any, task: Any = None, budget: Any = None) -> str:
    """planner 每轮注入的【调度】块；earer 用 ``earer_block``。"""
    concurrency = worker_concurrency(db)
    limit = queue_max(db)
    pending = (
        pending_open_intents(db, getattr(task, "id", 0))
        if task is not None
        else global_pending_intents(db)
    )
    agent_used, agent_limit, worker_used, worker_limit = _budget_parts(db, budget)
    remain = remaining_minutes(db, getattr(task, "id", 0), budget)
    return (
        "【调度】并发 %d · 队列 %d/%d · 预算 agent %d/%d · worker %d/%d · 剩余 %s"
        % (concurrency, pending, limit, agent_used, agent_limit, worker_used, worker_limit, remain)
    )


def earer_block(db: Any) -> str:
    """earer 会话初始化注入的简版调度摘要。"""
    concurrency = worker_concurrency(db)
    limit = queue_max(db)
    pending = global_pending_intents(db)
    return "【调度】并发 %d · 队列 %d/%d · 剩余 不限" % (concurrency, pending, limit)


__all__ = [
    "DEFAULT_AGENT_TURNS",
    "DEFAULT_CONCURRENCY",
    "DEFAULT_QUEUE_MAX",
    "DEFAULT_WORKER_TURNS",
    "earer_block",
    "global_pending_intents",
    "pending_open_intents",
    "queue_max",
    "remaining_minutes",
    "scheduling_block",
    "worker_concurrency",
]