"""RNET 原生内核的外层循环（仅 ``kernel_backend=rnet`` 时由 engine 启动）。

本版补齐：

1. **并发**：``ThreadPoolExecutor``，N 从 ``settings.workers.concurrency`` 读
   （默认 2）；每个 worker 有独立 ``CancelScope``，落库仍走现有 PG 连接池，
   领意图用进程内锁 + DB CAS 双保险。
2. **worker 三分**：planner 通过 ``add_intent.role`` 指定；缺省按意图文本推断
   （exploit 词 → worker-exploit，report 词 → worker-report，否则 recon）。
   每个角色一个独立 ``RoleSession``（session id + history），执行时通过
   engine 的线程局部上下文下发，互不串号。
3. **Budget 可配**：``settings.budget.agent_turns / worker_turns /
   deadline_ratio``；超限停止派发并写 activity。
4. **reminder 完整**：:mod:`rnet.server.reminder`，任务开始 / 每 N 条 activity /
   每次意图结束触发；只读 side 的 digest/flow 也由它维护。

不重写 engine 意图状态机：worker 仍调用 ``Engine._run_intent``。
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any

from ..agent.roles import LAYER_AGENT, LAYER_WORKER, infer_worker_role
from .reminder import ReminderWorker

log = logging.getLogger(__name__)

DEFAULT_AGENT_TURNS = 200
DEFAULT_WORKER_TURNS = 2000
DEFAULT_CONCURRENCY = 2
DEFAULT_DEADLINE_RATIO = 1.0
IDLE_POLL_SECONDS = 0.5
EMPTY_PLAN_BACKOFF_SECONDS = 1.0


def _setting_int(db: Any, key: str, default: int) -> int:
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
    except ValueError:
        return default
    return parsed if parsed > 0 else default


def _setting_float(db: Any, key: str, default: float) -> float:
    if db is None:
        return default
    try:
        value, ok = db.get_setting(key)
    except Exception:  # noqa: BLE001
        return default
    if not ok or not str(value or "").strip():
        return default
    try:
        parsed = float(str(value).strip())
    except ValueError:
        return default
    return parsed if parsed > 0 else default


@dataclass
class Budget:
    """统一预算：agent 轮数 / worker 轮数 / 截止时间（monotonic，0=不限）。"""

    agent_turns: int = DEFAULT_AGENT_TURNS
    worker_turns: int = DEFAULT_WORKER_TURNS
    deadline: float = 0.0
    agent_used: int = 0
    worker_used: int = 0

    @classmethod
    def for_task(cls, engine: Any, task: Any) -> "Budget":
        db = getattr(getattr(engine, "manager", None), "pg", None)
        timeout = int(getattr(task, "timeout_seconds", 0) or 0)
        ratio = _setting_float(db, "budget.deadline_ratio", DEFAULT_DEADLINE_RATIO)
        deadline = (time.monotonic() + timeout * ratio) if timeout > 0 and ratio > 0 else 0.0
        return cls(
            agent_turns=_setting_int(db, "budget.agent_turns", DEFAULT_AGENT_TURNS),
            worker_turns=_setting_int(db, "budget.worker_turns", DEFAULT_WORKER_TURNS),
            deadline=deadline,
        )

    def agent_allowed(self) -> bool:
        return self.agent_turns <= 0 or self.agent_used < self.agent_turns

    def worker_allowed(self) -> bool:
        return self.worker_turns <= 0 or self.worker_used < self.worker_turns

    def expired(self) -> bool:
        return self.deadline > 0 and time.monotonic() >= self.deadline

    def snapshot(self) -> dict[str, Any]:
        return {
            "agent_turns": "%d/%d" % (self.agent_used, self.agent_turns),
            "worker_turns": "%d/%d" % (self.worker_used, self.worker_turns),
            "deadline_set": bool(self.deadline),
        }


class CancelScope:
    """每个 worker 独立的取消域；同时观察任务级 cancel/stop。"""

    def __init__(self, runtime: Any) -> None:
        self.runtime = runtime
        self._local = threading.Event()

    def cancel(self) -> None:
        self._local.set()
        try:
            self.runtime.cancel.set()
        except Exception:  # noqa: BLE001
            pass

    def cancelled(self) -> bool:
        if self._local.is_set():
            return True
        if self.runtime is None:
            return False
        try:
            return bool(self.runtime.cancel.is_set() or self.runtime.stop.is_set())
        except Exception:  # noqa: BLE001
            return False


@dataclass
class RoleSession:
    """一个 worker 角色的独立会话：session id + 历史摘要。"""

    role: str
    session_id: str
    history: list[str] = field(default_factory=list)
    active: int = 0

    def context(self, max_chars: int = 2000) -> str:
        if not self.history:
            return ""
        text = "\n".join(self.history[-10:])
        return text[-max_chars:]

    def record(self, intent_id: int, summary: str) -> None:
        self.history.append("#%s %s" % (intent_id, (summary or "")[:200]))
        if len(self.history) > 20:
            self.history = self.history[-20:]


class AgentLoop:
    """planner 轮 + 并发 worker 派发 + reminder 触发 + 结束判定。"""

    def __init__(self, engine: Any, task: Any, runtime: Any) -> None:
        self.engine = engine
        self.task = task
        self.runtime = runtime
        self.task_id = str(getattr(task, "id", ""))
        self.store = engine._store(task)
        self.budget = Budget.for_task(engine, task)
        self.cancel_scope = CancelScope(runtime)
        self.reminder = ReminderWorker(engine, task, self.store)
        db = getattr(getattr(engine, "manager", None), "pg", None)
        from .scheduling import worker_concurrency

        self.concurrency = worker_concurrency(db)
        self._executor = ThreadPoolExecutor(
            max_workers=self.concurrency,
            thread_name_prefix="rnet-worker-%s" % self.task_id,
        )
        suffix = uuid.uuid4().hex[:8]
        self._sessions: dict[str, RoleSession] = {
            role: RoleSession(role=role, session_id="%s-%s-%s" % (role, self.task_id, suffix))
            for role in ("worker-recon", "worker-exploit", "worker-report")
        }
        self._futures: dict[Future, dict[str, Any]] = {}
        self._claim_lock = threading.RLock()
        self._stop = threading.Event()
        self._emit_lock = threading.RLock()
        self._worker_index = 0
        self.thread = threading.Thread(
            target=self.run, name="agent-loop-%s" % self.task_id, daemon=True
        )

    # -------------------------------------------------------------- 控制
    def run(self, task: Any = None) -> None:
        if task is not None:
            self.task = task
            self.task_id = str(getattr(task, "id", ""))
        self._run()

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.runtime.cancel.set()
            self.runtime.notify.set()
        except Exception:  # noqa: BLE001
            pass
        for scope in [meta.get("scope") for meta in list(self._futures.values())]:
            if scope is not None:
                try:
                    scope.cancel()
                except Exception:  # noqa: BLE001
                    pass

    def join(self, timeout: float | None = None) -> None:
        if self.thread.is_alive():
            self.thread.join(timeout)

    # -------------------------------------------------------------- 主循环
    def _run(self) -> None:
        log.info(
            "[agent_loop] task %s 启动（backend=rnet, concurrency=%d, budget=%s）",
            self.task_id,
            self.concurrency,
            self.budget.snapshot(),
        )
        try:
            self._emit(LAYER_AGENT, "agent loop 启动 concurrency=%d budget=%s" % (self.concurrency, self.budget.snapshot()))
            self.reminder.on_task_start()
            while not self._should_stop():
                if self._is_terminal():
                    break
                if self.budget.expired():
                    self._emit(LAYER_AGENT, "deadline 预算耗尽，进入收尾")
                    self._safe_settle("任务 deadline 预算耗尽，已收尾")
                    break
                # 每 N 条 activity 触发 reminder：主循环顺带 poll 一次（未到阈值不会写 digest）。
                try:
                    self.reminder.tick()
                except Exception as exc:  # noqa: BLE001
                    log.debug("[agent_loop] task %s reminder tick 失败: %s", self.task_id, exc)
                self._collect_futures(block=False)
                submitted = self._submit_available()
                if submitted:
                    continue
                if self._futures:
                    self._collect_futures(block=True, timeout=0.5)
                    continue
                if not self.budget.worker_allowed():
                    self._emit(LAYER_AGENT, "worker 轮数预算耗尽，停止派发")
                    self._safe_settle("worker 轮数预算耗尽，已收尾")
                    break
                if not self.budget.agent_allowed():
                    self._emit(LAYER_AGENT, "agent 轮数预算耗尽，停止规划")
                    self._safe_settle("agent 轮数预算耗尽，已收尾")
                    break
                if self._planner_round():
                    break
                self._idle_wait()
            log.info("[agent_loop] task %s 退出", self.task_id)
        except Exception as exc:  # noqa: BLE001 - 外层循环不能挂死任务
            log.exception("[agent_loop] task %s 异常: %s", self.task_id, exc)
            self._emit(LAYER_AGENT, "agent loop 异常: %s: %s" % (type(exc).__name__, exc))
            self._mark_failed()
        finally:
            self._collect_futures(block=True, timeout=5.0)
            try:
                self._executor.shutdown(wait=False)
            except Exception:  # noqa: BLE001
                pass
            try:
                self.reminder.finish(done=self._status() == "done")
            except Exception:  # noqa: BLE001
                pass

    # -------------------------------------------------------------- 并发 worker
    def _submit_available(self) -> int:
        submitted = 0
        while len(self._futures) < self.concurrency:
            if not self.budget.worker_allowed() or self._should_stop():
                break
            intent = self._claim_next()
            if intent is None:
                break
            self._submit(intent)
            submitted += 1
        return submitted

    def _claim_next(self) -> Any:
        with self._claim_lock:
            return self.engine._claim_next(self.task, "work#1")

    def _submit(self, intent: Any) -> None:
        payload = getattr(intent, "payload", None) or {}
        if isinstance(payload, (str, bytes, bytearray)):
            try:
                import json

                payload = json.loads(payload)
            except Exception:  # noqa: BLE001
                payload = {}
        if not isinstance(payload, dict):
            payload = {}
        title = str(payload.get("title") or payload.get("summary") or "")
        detail = str(payload.get("detail") or payload.get("text") or "")
        role = (
            str(payload.get("agent_role") or "").strip()
            or self.reminder.role_for_stage()
            or infer_worker_role(title, detail)
        )
        if role not in self._sessions:
            role = infer_worker_role(title, detail)
        session = self._sessions[role]
        session.active += 1
        self._worker_index += 1
        worker_name = "work#%d" % self._worker_index
        scope = CancelScope(self.runtime)
        intent_id = int(getattr(intent, "id", 0) or 0)
        self._emit(
            LAYER_WORKER,
            "派发意图 #%s -> %s session=%s (%d 并发)"
            % (intent_id, role, session.session_id, len(self._futures) + 1),
        )
        future = self._executor.submit(
            self._worker_main, intent, worker_name, role, session, scope
        )
        self._futures[future] = {
            "intent_id": intent_id,
            "role": role,
            "session": session,
            "scope": scope,
            "summary": title or detail,
        }
        self.budget.worker_used += 1

    def _worker_main(self, intent: Any, worker_name: str, role: str, session: RoleSession, scope: CancelScope) -> None:
        from .engine import clear_worker_context, set_worker_context

        set_worker_context(role, session.session_id, session.context())
        try:
            self.engine._run_intent(self.task, self.runtime, worker_name, intent)
        finally:
            try:
                clear_worker_context()
            except Exception:  # noqa: BLE001
                pass

    def _collect_futures(self, *, block: bool, timeout: float = 0.0) -> int:
        if not self._futures:
            return 0
        done, _pending = wait(
            list(self._futures),
            timeout=(None if block and not timeout else timeout),
            return_when=FIRST_COMPLETED,
        )
        # wait 的 return_when 不接受 None；上面的三元只会在 block 且无 timeout 时给 None。
        for future in list(done):
            meta = self._futures.pop(future, None)
            if meta is None:
                continue
            error = None
            try:
                error = future.exception()
            except Exception as exc:  # noqa: BLE001
                error = exc
            session = meta["session"]
            session.active = max(0, session.active - 1)
            summary = str(meta.get("summary") or "")
            if error is not None:
                summary = "error: %s" % error
            session.record(int(meta.get("intent_id") or 0), summary)
            try:
                self.reminder.on_intent_end(
                    int(meta.get("intent_id") or 0),
                    role=str(meta.get("role") or ""),
                    summary=summary,
                )
                self.reminder.tick()
            except Exception as exc:  # noqa: BLE001
                log.warning("[agent_loop] task %s reminder 触发失败: %s", self.task_id, exc)
            if error is not None:
                self._emit(
                    LAYER_WORKER,
                    "意图 #%s 执行异常: %s" % (meta.get("intent_id"), error),
                )
        return len(done)

    # -------------------------------------------------------------- planner
    def _planner_round(self) -> bool:
        if not self.budget.agent_allowed():
            return False
        self.budget.agent_used += 1
        self._emit(LAYER_AGENT, "planner 轮 #%d" % self.budget.agent_used)
        try:
            decision = self.engine._call_planner(self.task, self.store, [], final=False)
        except Exception as exc:  # noqa: BLE001 - LLM 失败按不可用处理，不能静默 done
            log.warning("[agent_loop] task %s planner 轮失败: %s", self.task_id, exc)
            finished = self.engine._report_llm_failure(self.task, self.runtime, exc)
            if finished:
                return True
            self._idle_wait()
            return False
        self.runtime.llm_failures = 0
        self.runtime.llm_last_error = ""
        if decision.goal_met:
            self._emit(LAYER_AGENT, "planner 判定目标达成: %s" % (decision.reason or ""))
            self.reminder.finish(done=True)
            self.engine._finish_task(self.task, decision.reason or "目标已达成", done=True)
            return True
        created = 0
        for item in decision.new_intents:
            try:
                payload = {
                    "title": item.title,
                    "detail": item.detail,
                    "summary": item.title,
                }
                role = infer_worker_role(item.title, item.detail)
                if role:
                    payload["agent_role"] = role
                self.store.add_intent(
                    payload,
                    int(getattr(self.task, "priority", 0) or 0) or 50,
                    None,
                    "planner",
                )
                created += 1
            except Exception as exc:  # noqa: BLE001
                log.warning("[agent_loop] task %s 建意图失败: %s", self.task_id, exc)
        if decision.tool_intents:
            self._emit(LAYER_AGENT, "planner 经工具新增 %d 个意图" % decision.tool_intents)
        if created:
            self._emit(LAYER_AGENT, "planner 新增 %d 个意图" % created)
        if not (created or decision.tool_intents):
            self._idle_wait(EMPTY_PLAN_BACKOFF_SECONDS)
        return False

    # -------------------------------------------------------------- 工具
    def _should_stop(self) -> bool:
        if self._stop.is_set() or self.cancel_scope.cancelled():
            return True
        try:
            if self.engine.is_settling(self.task_id) or self.engine.is_deleting(self.task_id):
                return True
        except Exception:  # noqa: BLE001
            pass
        return False

    def _status(self) -> str:
        try:
            return str(self.engine.manager.task_status(self.task_id) or "")
        except Exception:  # noqa: BLE001
            return ""

    def _is_terminal(self) -> bool:
        try:
            from ..db.tasks import is_terminal

            return bool(is_terminal(self._status()))
        except Exception:  # noqa: BLE001
            return False

    def _idle_wait(self, seconds: float = IDLE_POLL_SECONDS) -> None:
        try:
            if self.runtime.notify.wait(seconds):
                self.runtime.notify.clear()
                return
        except Exception:  # noqa: BLE001
            pass
        time.sleep(min(seconds, IDLE_POLL_SECONDS))

    def _emit(self, layer: str, message: str) -> None:
        with self._emit_lock:
            try:
                self.engine._emit_activity(
                    self.task, layer, "text", "[layer=%s] %s" % (layer, message)
                )
            except Exception:  # noqa: BLE001
                pass

    def _safe_settle(self, reason: str) -> None:
        try:
            self.engine.settle_task(self.task, status="timeout", reason=reason)
        except Exception as exc:  # noqa: BLE001
            log.warning("[agent_loop] task %s settle 失败: %s", self.task_id, exc)

    def _mark_failed(self) -> None:
        try:
            self.engine.manager.set_task_status_guarded(self.task_id, "failed")
        except Exception:  # noqa: BLE001
            pass


__all__ = [
    "AgentLoop",
    "Budget",
    "CancelScope",
    "ReminderWorker",
    "RoleSession",
]
