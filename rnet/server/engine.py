"""任务执行引擎:planner 循环 + worker 池。

对应 ARTEX ``server/engine.go``与 ``engine_timeout.go``。

**核心机制(与 Go 一致)**

- ``run()`` 幂等:每个任务只启动一次,重复调用只 ``notify()``
- ``planner_loop``:等不到通知就睡(debounce 把一批通知合并成一轮);另有心跳兜底
- ``worker_loop``:轮询 ``claim_next``(CAS open→running),领到就跑
- ``run_intent``:跑完按**终止原因分流**写回意图状态(见下)

**意图终态分流表**

============================  ==============  ============================
情形                           落库状态         说明
============================  ==============  ============================
用户暂停(work pause)          paused          保持可恢复
用户取消(work cancel)         paused          等 API 清理(不留幽灵 running)
任务暂停                       open            退回前沿,恢复时重领
超时收尾中                     exhausted       已收尾,别标 blocked
任务已终态                     stopped         结果无意义
被 planner 杀死                stopped         不回写结果
执行出错                       blocked         可重跑
撞步数上限 / 超时              exhausted       方向试过但没做完
正常完成                       done            写回结果
============================  ==============  ============================

**与 ARTEX 的差异(重要)**

Go 的 ``planner.Plan`` / ``worker.Execute`` 是 ``agent`` 包的方法。
Python 侧**改用 norma 内核**:

- planner:一次内核运行,要求模型输出**严格 JSON** 表达决策
  (``{"goal_met": bool, "new_intents": [{"title","detail"}]}``),
  Python 解析后建意图节点。**不**给模型"add_intent"这类领域工具 ——
  用 JSON 契约比工具调用更容易验证和调试。
- worker:一次内核运行,带 Read/Write/Bash/Glob/Grep 等真实工具,
  跑完把输出写成 fact 节点。

这样 planner 和 worker 都真的"在思考",而不是假装。
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from ..agent import (
    KernelError,
    KernelRequest,
    KernelResult,
    kernel_available,
    resolve_for,
    run_events,
    run_once,
)
from ..kernel.tools.custom import collect
from ..kernel.tools.shell import cancel_scope
from ..agent.prompt_catalog import GOALS_DEFAULT_TMPL, GOALS_SCOPE_TAIL
from ..db.tasks import is_terminal

log = logging.getLogger(__name__)

# ------------------------------------------------------------------ worker 上下文
# 原生内核并发派发时，role/session/history 是**每个 worker 线程**独立的；用
# thread-local 下发，避免共享 runtime.agent_role 串号。engine 的其它路径不设置
# 它，读取时自动回落到 runtime 字段。
_WORKER_CONTEXT = threading.local()


def set_worker_context(role: str, session_id: str, history: str = "") -> None:
    _WORKER_CONTEXT.role = str(role or "")
    _WORKER_CONTEXT.session_id = str(session_id or "")
    _WORKER_CONTEXT.history = str(history or "")


def clear_worker_context() -> None:
    for name in ("role", "session_id", "history"):
        try:
            delattr(_WORKER_CONTEXT, name)
        except AttributeError:
            pass


def _worker_context_values() -> tuple[str, str, str]:
    return (
        str(getattr(_WORKER_CONTEXT, "role", "") or ""),
        str(getattr(_WORKER_CONTEXT, "session_id", "") or ""),
        str(getattr(_WORKER_CONTEXT, "history", "") or ""),
    )

#: planner 一轮的 debounce 时长(秒)。把一批变更合并成一轮。
DEBOUNCE_SECONDS = 0.8
#: planner 心跳下限(秒)。Go 的 db.MinPlanHeartbeatSeconds = 600。
MIN_PLAN_HEARTBEAT_SECONDS = 600

#: 收尾时等在跑操作排空的上限（秒）。与 Go 的 settleDrainGrace 一致。
#: settle 一开始就置位任务级 cancel：在飞的 LLM 请求会被打断，前台 Bash
#: 工具(轮询 cancel_scope)会杀掉子进程树，所以正常排空远快于此值；这里只是
#: 极端情况(工具卡在内核外、清理失败)下的硬停兜底。
SETTLE_DRAIN_GRACE = 90

#: 超时协调器的轮询间隔（秒）。
DEADLINE_POLL_SECONDS = 2
#: worker 没活干时的轮询间隔(秒)。
WORKER_IDLE_SECONDS = 0.8
#: worker 找不到 worker 实现时的等待(秒)。
WORKER_NOT_READY_SECONDS = 1.5
#: 内存里最多保留多少个已完成任务的状态(防长跑进程泄漏)。
MAX_TRACKED_TASKS = 500

#: 意图状态常量。
STATE_OPEN = "open"
STATE_RUNNING = "running"
STATE_DONE = "done"
STATE_PAUSED = "paused"
STATE_BLOCKED = "blocked"
STATE_EXHAUSTED = "exhausted"
STATE_STOPPED = "stopped"

#: 终止原因(与 norma 的 TerminalReason 对齐)。
REASON_COMPLETED = "completed"
REASON_MAX_TURNS = "max_turns"
REASON_TIMEOUT = "timeout"
#: Python 内核主动取消时返回的内部 reason；不能按正常完成处理。
REASON_CANCELLED = "cancelled"

class EngineError(Exception):
    """引擎不可用。"""

@dataclass(slots=True)
class TaskRuntime:
    """一个任务的全部运行期状态。"""

    task_id: str = ""
    stop: threading.Event = field(default_factory=threading.Event)
    #: planner 的唤醒信号(对应 Go 的 t.notify)。
    notify: threading.Event = field(default_factory=threading.Event)
    #: 任务级取消信号：pause / stop / delete 时置位，恢复时清空。
    #: 会透传给 kernel 的 cancel_event，用来打断阻塞中的 LLM 请求。
    cancel: threading.Event = field(default_factory=threading.Event)
    threads: list[threading.Thread] = field(default_factory=list)
    planner_round: int = 0
    last_activity: float = 0.0
    llm_calls: int = 0
    #: 连续 LLM 调用失败次数（成功一次即清零）；达到阈值任务落 failed。
    llm_failures: int = 0
    llm_last_error: str = ""
    #: planner 已判定 goal_met，但还有活跃意图；等活跃意图全部结算后再收尾。
    pending_goal_met: bool = False
    #: 累积的触发事件(对应 Go 的 pendingTriggers)。
    triggers: list[Any] = field(default_factory=list)
    #: 原生内核（kernel_backend=rnet）的外层循环；其它后端为 None。
    agent_loop: Any = None
    #: 当前 worker 角色（worker-recon/exploit/report），由 AgentLoop 设置。
    agent_role: str = ""
    #: 当前 worker 的独立会话 id（三角色各一份，AgentLoop 维护）。
    agent_session_id: str = ""
    #: 该角色之前意图的摘要历史（注入 worker prompt，形成独立会话）。
    agent_history: str = ""
    lock: threading.RLock = field(default_factory=threading.RLock)

class Engine:
    """任务执行引擎。

    一个 Engine 管所有任务;每个任务有自己的 planner 线程 + N 个 worker 线程,
    共享一个任务级 ``stop`` 事件。
    """

    def __init__(self, manager: Any, data_dir: str = "") -> None:
        self.manager = manager
        self.data_dir = data_dir
        # 让 Manager.delete_task 能拿到本任务的控制面（删除前先停引擎）。
        try:
            manager.engine = self
        except Exception:  # noqa: BLE001 - 测试替身可能禁止设属性
            pass
        self._lock = threading.RLock()
        self._runtimes: dict[str, TaskRuntime] = {}
        self._paused: set[str] = set()
        self._deleting: set[str] = set()
        #: 待处理的转向消息:intent_id → [消息]。
        self._steer: dict[int, list[str]] = {}
        #: 单意图控制:intent_id → 动作(pause/cancel)。
        self._work_actions: dict[int, str] = {}
        #: 在飞任务操作计数(task_id → 次数),删除时要等它归零。
        self._inflight: dict[str, int] = {}
        #: 已进入收尾时序的任务( 的 settling)。
        #: 置位后 worker 停领新意图、planner 丢弃普通唤醒 —— 否则收尾期间
        #: 还会有新意图被领走,导致「已经定终态了但 worker 又写了一条结果」。
        self._settling: set[str] = set()
        #: 任务级超时协调器线程(每个带 timeout 的任务一个)。
        self._coordinators: dict[str, threading.Thread] = {}
        #: 引擎整体关停信号。超时协调器等后台线程靠它醒来退出。
        self._stop_all = threading.Event()
        #: 内核是否可用(启动时探测一次)。
        self._kernel_ok, self._kernel_note = kernel_available()
        #: 每任务的冷节点压缩器(provider/model 绑定当前 LLM 配置)。
        self._compactors: dict[str, Any] = {}
        #: runner 心跳：进程死亡后心跳停止，启动对账据此识别孤儿任务。
        self._heartbeat_thread: threading.Thread | None = None
        self._heartbeat_stop = threading.Event()

    # ------------------------------------------------------------ 状态查询

    def kernel_status(self) -> tuple[bool, str]:
        """报告内核可用性。"""
        return self._kernel_ok, self._kernel_note

    def started(self, task_id: str) -> bool:
        """该任务是否已在跑。对应 。"""
        with self._lock:
            return task_id in self._runtimes

    def is_paused(self, task_id: str) -> bool:
        """任务是否被用户暂停。"""
        with self._lock:
            return task_id in self._paused

    def is_deleting(self, task_id: str) -> bool:
        """任务是否正在删除。"""
        with self._lock:
            return task_id in self._deleting

    def last_activity(self, task_id: str) -> float:
        """最后一次 planner/worker 活动的时间戳。"""
        with self._lock:
            runtime = self._runtimes.get(task_id)
            return runtime.last_activity if runtime is not None else 0.0

    def active_llm_calls(self, task_id: str) -> int:
        """当前在飞的 LLM 调用数。"""
        with self._lock:
            runtime = self._runtimes.get(task_id)
            return runtime.llm_calls if runtime is not None else 0

    # ------------------------------------------------------------ 控制

    #: 暂停时等待在飞 LLM 调用退出的上限（秒）。kernel 取消是协作式的，
    #: 正常会远快于此；这里只防止 pause API 被一个卡死的请求无限阻塞。
    PAUSE_CANCEL_WAIT_SECONDS = 5.0
    #: 删除前等待任务静止的上限（秒）。与 Go 的 taskDeleteDrainTimeout 一致。
    TASK_DELETE_DRAIN_TIMEOUT = 10.0

    def pause(self, task_id: str, cause: str = "paused_by_user") -> None:
        """暂停任务：内存 flag + DB paused + 取消在飞 LLM 调用。"""
        task_id = str(task_id)
        with self._lock:
            self._paused.add(task_id)
            runtime = self._runtimes.get(task_id)
        if runtime is not None:
            # cancel_event 是真正的取消：kernel 会打断阻塞中的 LLM 请求。
            runtime.cancel.set()
            runtime.notify.set()
        self._clear_pending_goal_met(task_id)

        # 先持久化，验收/CLI 立刻查 DB 就能看到 paused=true。
        try:
            self.manager.apply_task_pause(task_id)
        except Exception as exc:  # noqa: BLE001 - 已暂停/终态/任务不存在都按尽力处理
            log.info("[engine] task %s DB pause skipped: %s", task_id, exc)

        # 等 worker/planner 的在飞调用退掉（fake LLM / 真实 client.cancel 都走这条）。
        deadline = time.monotonic() + self.PAUSE_CANCEL_WAIT_SECONDS
        while time.monotonic() < deadline:
            with self._lock:
                current = self._runtimes.get(task_id)
                active = current.llm_calls if current is not None else 0
            if active <= 0:
                break
            time.sleep(0.05)
        log.info("[engine] task %s paused (%s)", task_id, cause)

    def resume(self, task: Any) -> None:
        """恢复任务：清内存暂停 + DB paused，并重新唤醒循环。"""
        task_id = str(task.id)
        with self._lock:
            self._paused.discard(task_id)
            runtime = self._runtimes.get(task_id)
        if runtime is not None:
            # pause 期间被取消的调用已经排空；这里清掉取消标记，允许下一次调用。
            runtime.cancel.clear()
            runtime.notify.set()

        try:
            resume_db = getattr(self.manager, "apply_task_resume", None)
            if callable(resume_db):
                resume_db(task_id)
            else:
                self.manager.pg.set_paused(int(task_id), False)
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] task %s DB resume failed: %s", task_id, exc)
        log.info("[engine] task %s resumed", task_id)

    def begin_delete(self, task_id: str) -> bool:
        """安装删除栅栏。返回 False 表示已经有任务在跑(需要先停)。"""
        task_id = str(task_id)
        with self._lock:
            if task_id in self._deleting:
                return True
            self._deleting.add(task_id)
            self._paused.add(task_id)
            runtime = self._runtimes.get(task_id)
        if runtime is not None:
            runtime.cancel.set()
            runtime.notify.set()
        self._clear_pending_goal_met(task_id)
        return True

    def abort_delete(self, task_id: str, keep_paused: bool = False) -> None:
        """撤销删除栅栏。"""
        task_id = str(task_id)
        with self._lock:
            self._deleting.discard(task_id)
            runtime = self._runtimes.get(task_id)
            if not keep_paused:
                self._paused.discard(task_id)
                if runtime is not None:
                    runtime.cancel.clear()
            if runtime is not None:
                runtime.notify.set()

    def wait_quiescent(self, task_id: str, timeout: float | None = None) -> bool:
        """等待任务在飞操作归零；删除前的 10s 静止检查。"""
        task_id = str(task_id)
        limit = self.TASK_DELETE_DRAIN_TIMEOUT if timeout is None else float(timeout)
        deadline = time.monotonic() + max(0.0, limit)
        while True:
            with self._lock:
                inflight = self._inflight.get(task_id, 0)
            active = self.active_llm_calls(task_id)
            if inflight <= 0 and active <= 0:
                return True
            if time.monotonic() >= deadline:
                log.warning(
                    "[engine] task %s 等待静止超时（inflight=%s active_llm=%s）",
                    task_id,
                    inflight,
                    active,
                )
                return False
            time.sleep(0.05)

    #: 停止任务时给正在跑的 worker 的收尾宽限（秒）。对应 ARTEX 的 drain 宽限。
    STOP_DRAIN_SECONDS = 75

    def stop_task(self, task_id: str, *, drain: float | None = None) -> bool:
        """停止一个任务：取消在飞调用、发停止信号、落 stopped 终态。

        返回 True 表示任务线程已在 drain 窗口内全部退出；返回 False 表示
        仍有线程卡住（删除路径应据此拒绝删库）。
        """
        task_id = str(task_id)
        with self._lock:
            runtime = self._runtimes.pop(task_id, None)
            self._paused.discard(task_id)
        if runtime is not None:
            runtime.stop.set()
            runtime.cancel.set()
            runtime.notify.set()
            with runtime.lock:
                runtime.pending_goal_met = False
            loop = getattr(runtime, "agent_loop", None)
            if loop is not None:
                try:
                    loop.stop()
                except Exception as exc:  # noqa: BLE001 - 停循环失败不能挡住停止
                    log.warning("[engine] task %s agent loop stop 失败: %s", task_id, exc)

        all_stopped = True
        if runtime is not None:
            wait_for = self.STOP_DRAIN_SECONDS if drain is None else float(drain)
            deadline = time.time() + max(0.0, wait_for)
            while time.time() < deadline:
                alive = [th for th in list(runtime.threads) if th.is_alive()]
                if not alive:
                    break
                time.sleep(0.05)
            all_stopped = not any(th.is_alive() for th in list(runtime.threads))

        # 停止后落终态。用 guarded 保住已经写入的 done/failed/timeout，
        # 避免 settle/正常收尾和用户 stop 互相覆盖。
        try:
            self.manager.set_task_status_guarded(task_id, "stopped")
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] task %s 停止后落状态失败: %s", task_id, exc)
        try:
            task_row = self.manager.task(task_id)[0]
        except Exception:  # noqa: BLE001
            task_row = None
        if task_row is not None:
            self._stop_running_intents_for_terminal(task_row, "stopped")

        log.info(
            "[engine] task %s stopped (%d threads signalled, all_stopped=%s)",
            task_id,
            len(runtime.threads) if runtime is not None else 0,
            all_stopped,
        )
        # 空出一个运行位 —— 从队列里放行下一个
        self.promote_next()
        return all_stopped

    def shutdown(self) -> None:
        """停止所有任务(进程退出时用)。"""
        self._heartbeat_stop.set()
        thread = self._heartbeat_thread
        if thread is not None and thread.is_alive():
            try:
                thread.join(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
        self._stop_all.set()
        with self._lock:
            task_ids = list(self._runtimes.keys())
        for task_id in task_ids:
            self.stop_task(task_id)

    # ------------------------------------------------------------ 并发准入

    def _admission_blocks(self, task: Any) -> bool:
        """判断这个任务是否该排队而不是启动。对应 admitTask 的核心判断。

        返回 True 表示已入队、不要启动。判断顺序与 Go 一致：
          1. 已经在跑 → 不拦(唤醒由 run 的幂等分支处理)
          2. 没开上限 → 不拦
          3. 还有更早的排队任务 → 排队(防插队)
          4. 已达上限 → 排队
        """
        try:
            if self.started(task.id):
                return False
            enabled, limit = self.manager.concurrency_limit()
            if not enabled:
                return False

            # 有更早排队的任务时,自己也排到后面 —— 保持 FIFO 公平
            earlier = self.manager.next_queued_task(task.id)
            if earlier is not None:
                self._park(task.id, "bootstrap")
                log.info(
                    "[engine] task %s 排队：前面还有等待中的任务 %s", task.id, earlier.id
                )
                return True

            running = self.manager.running_task_count(task.id)
            if running >= limit:
                self._park(task.id, "bootstrap")
                log.info(
                    "[engine] task %s 排队：已达并发上限 %d（当前 %d）",
                    task.id,
                    limit,
                    running,
                )
                return True
        except Exception as exc:  # noqa: BLE001
            # 准入判断出错时按「不拦」处理 —— 宁可多跑一个任务，
            # 也不要因为一次设置读取失败让所有任务都起不来。
            log.warning("[engine] task %s 准入判断失败，按放行处理: %s", task.id, exc)
        return False

    def _park(self, task_id: str, mode: str = "bootstrap") -> None:
        """把一个任务标记为排队。持久化 + 内存同步都做。"""
        try:
            self.manager.enqueue_task(task_id, mode)
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] task %s 入队失败: %s", task_id, exc)

    def promote_next(self) -> None:
        """从 FIFO 队列放行一个任务。任务结束/停止后调用。

        先确认有空位再出队 —— 否则出队后 run() 又把它排回去，
        会造成队列顺序抖动。
        """
        try:
            enabled, limit = self.manager.concurrency_limit()
            if enabled:
                running = self.manager.running_task_count()
                if running >= limit:
                    return
            task = self.manager.next_queued_task()
            if task is None:
                return
            # DB 的 get_task 返回 DBTask（id 是 int）；引擎的 runtime key 用
            # Task.id（str），必须回注册表取运行时 Task，否则 started()/stop_task()
            # 会按 str 查不到 int 键，任务看似 running 实际已脱离控制面。
            runtime_task = None
            try:
                runtime_task, ok = self.manager.task(str(getattr(task, "id", "")))
                if not ok:
                    runtime_task = None
            except Exception:  # noqa: BLE001
                runtime_task = None
            launch = runtime_task if runtime_task is not None else task
            # 先出队再启动：run() 的准入判断会重新数运行数，
            # 此时队列里已经没有它，不会再次入队。
            self.manager.dequeue_task(task.id, clear_mode=False)
            if self.run(launch):
                log.info("[engine] 队列放行 task %s", task.id)
            else:
                # 启动失败(比如没有 LLM 配置)—— 重新排队，避免任务丢失
                if not self.ready_for(launch):
                    self._park(task.id, task.queue_mode or "resume")
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] 放行队列任务失败: %s", exc)

    # ------------------------------------------------------------ 单意图控制

    def control_work(self, intent_id: int, action: str) -> None:
        """暂停/取消单个意图。"""
        with self._lock:
            self._work_actions[intent_id] = action
            self._steer.setdefault(intent_id, [])

    def steer_work(self, intent_id: int, message: str) -> bool:
        """给正在跑的意图塞一条转向消息。"""
        with self._lock:
            if intent_id not in self._work_actions and intent_id not in self._steer:
                # 没有这个 work 在跑:记录下来,下一次 drain 会拿到
                self._steer.setdefault(intent_id, [])
            self._steer[intent_id].append(message)
            return True

    def _drain_steer(self, intent_id: int) -> str:
        """取出并清空某个意图的转向消息。-…"""
        with self._lock:
            messages = self._steer.pop(intent_id, [])
        return "\n".join(messages) if messages else ""

    def _take_work_action(self, intent_id: int) -> str:
        """取出某个意图的控制动作。"""
        with self._lock:
            return self._work_actions.pop(intent_id, "")

    # ------------------------------------------------------------ 运行

    def run(self, task: Any) -> bool:
        """启动一个任务的 planner + worker 池。幂等。

        返回 True 表示本次真的启动了(首次),False 表示已经在跑(只发了通知)。
        """
        if not self._kernel_ok:
            log.warning("[engine] 内核不可用(%s),任务 %s 无法启动", self._kernel_note, task.id)
            return False
        # 没有可用 LLM 配置时**不要起线程** —— 起了之后 planner 每轮都抛
        # "没有可用的 LLM 配置",那个后台异常会污染测试、也会刷日志。
        # Go 的 admitTask 同样会先看 ReadyFor 再 Run。
        if not self.ready_for(task):
            log.info("[engine] 任务 %s 暂无可用的 LLM 配置,等配置后再启动", task.id)
            return False
        if _task_scope_empty(_db_of(self), getattr(task, "id", 0)):
            log.info("[engine] 任务 %s 未设置范围(scope),拒绝启动", task.id)
            return False

        # 启动触发器调度器(幂等)。任务执行会往 activity 写 tool_result,
        # 调度器轮询这些行来执行 on_tool_call 触发器(如 reporter 写报告)。
        # 失败只记日志,绝不影响任务启动。
        try:
            db = getattr(self.manager, "pg", None)
            if db is not None and hasattr(db, "list_enabled_triggers"):
                from .triggers_tokens import ensure_trigger_scheduler

                ensure_trigger_scheduler(db)
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] trigger scheduler start failed: %s", exc)

        # 并发准入：启用上限时，超过就跑不进来，改为排队。
        # 与 Go 的 admitTask 一致 —— 已经在跑的任务永远不该因为
        # 「上限被调低到当前运行数以下」而突然把自己标成排队。
        if self._admission_blocks(task):
            return False

        with self._lock:
            if task.id in self._deleting:
                return False
            if task.id in self._runtimes:
                runtime = self._runtimes[task.id]
                runtime.notify.set()
                return False
            runtime = TaskRuntime(task_id=task.id)
            self._runtimes[task.id] = runtime
            # 防泄漏:超过上限时清掉最老的已完成任务
            if len(self._runtimes) > MAX_TRACKED_TASKS:
                self._evict_oldest_locked()

        # 准入通过即落 running：running_task_count() 用 DB status 做并发准入，
        # 不写这里的话所有任务都显示 created、上限永远不会生效。
        try:
            self.manager.dequeue_task(task.id, clear_mode=True)
        except Exception as exc:  # noqa: BLE001 - 不是排队任务时无影响
            log.debug("[engine] task %s dequeue skipped: %s", task.id, exc)
        try:
            self.manager.set_task_status(task.id, "running")
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] task %s 落 running 失败: %s", task.id, exc)
        self._ensure_heartbeat()

        # 启动/恢复前必须确保任务有 goal：launch_task 因无 scope 提前返回时
        # 会跳过目标拆解，直接 run 会进 goalless 分支被误判 done。
        if not self._ensure_goal_before_run(task, runtime):
            return False

        # 原生内核：用 AgentLoop 替代「planner 线程 + N 个 worker 线程」的外层
        # 编排；其它后端完全走原路径（行为不变）。
        backend_name = ""
        try:
            db = getattr(self.manager, "pg", None)
            backend_name = resolve_for(db, task) if db is not None else ""
        except Exception as exc:  # noqa: BLE001 - 解析失败按默认后端处理
            log.debug("[engine] task %s kernel_backend 解析失败: %s", task.id, exc)
        if backend_name == "rnet":
            from .agent_loop import AgentLoop

            loop = AgentLoop(self, task, runtime)
            runtime.agent_loop = loop
            runtime.threads.append(loop.thread)
            loop.start()
            store = self._store(task)
            has_active = False
            if store is not None:
                try:
                    has_active = bool(store.has_active_intent())
                except Exception:  # noqa: BLE001
                    has_active = False
            if not has_active:
                runtime.notify.set()
            self.start_timeout_coordinator(task)
            log.info("[engine] task %s started (backend=rnet, AgentLoop)", task.id)
            return True

        workers = self._worker_count()
        planner_thread = threading.Thread(
            target=self._planner_loop,
            args=(task, runtime),
            name=f"planner-{task.id}",
            daemon=True,
        )
        runtime.threads.append(planner_thread)
        planner_thread.start()
        for index in range(workers):
            name = f"work#{index + 1}"
            worker_thread = threading.Thread(
                target=self._worker_loop,
                args=(task, runtime, name),
                name=f"{name}-{task.id}",
                daemon=True,
            )
            runtime.threads.append(worker_thread)
            worker_thread.start()

        # 仅在完全没有活动意图时才 kick 首轮规划(带种子意图的任务直接让 worker 领)
        store = self._store(task)
        has_active = False
        if store is not None:
            try:
                has_active = bool(store.has_active_intent())
            except Exception:  # noqa: BLE001
                has_active = False
        if not has_active:
            runtime.notify.set()
        # 带 timeout 的任务起一个超时协调器（到点驱动收尾时序）
        self.start_timeout_coordinator(task)
        log.info("[engine] task %s started (%d workers)", task.id, workers)
        return True

    def _evict_oldest_locked(self) -> None:
        """清掉最久没活动的已完成任务(调用方需持锁)。"""
        candidates = [
            (runtime.last_activity, task_id)
            for task_id, runtime in self._runtimes.items()
        ]
        candidates.sort()
        for _ts, task_id in candidates[:10]:
            runtime = self._runtimes.pop(task_id, None)
            if runtime is not None:
                runtime.stop.set()
                runtime.notify.set()

    def _worker_count(self) -> int:
        """并发 worker 数：统一走 scheduling.worker_concurrency。"""
        from .scheduling import worker_concurrency

        return worker_concurrency(getattr(self.manager, "pg", None))

    # ------------------------------------------------------------ 内部工具

    @staticmethod
    def _store(task: Any) -> Any:
        return getattr(task, "store", None)

    def _ensure_goal_before_run(self, task: Any, runtime: TaskRuntime) -> bool:
        """任务无 goal 时先做一次目标拆解；LLM 失败则落 failed，绝不进 goalless。"""
        store = self._store(task)
        if store is None:
            return True
        if getattr(task, "direct_first_intent", False):
            # 显式种子意图的任务允许没有 goal（由意图驱动），保留原语义。
            return True
        db = _db_of(self)
        exp_id = int(getattr(store, "exp_id", 0) or 0)
        if exp_id <= 0 or db is None:
            return True
        try:
            goals_total = int(
                db.fetch_val(
                    "SELECT COUNT(*) FROM exploration_nodes "
                    "WHERE exploration_id=%s AND kind='goal'",
                    (exp_id,),
                )
                or 0
            )
        except Exception:  # noqa: BLE001 - 查询失败不拦截
            return True
        if goals_total > 0:
            return True
        description = str(getattr(task, "description", "") or "")
        goal = str(getattr(task, "goal", "") or "")
        try:
            goals, written_by_tool = _split_goals(
                self, task, description, goal, strict=True
            )
        except Exception as exc:  # noqa: BLE001 - LLM 不可用必须落 failed
            message = " ".join(str(exc or "").split())[:200] or "上游调用失败"
            log.warning("[launch] task %s 启动前目标拆解失败: %s", task.id, message)
            runtime.llm_failures = int(getattr(runtime, "llm_failures", 0) or 0) + 1
            runtime.llm_last_error = message
            self._emit_activity(task, "system", "text", "LLM 不可用：" + message)
            self._finish_task(task, "LLM 不可用：" + message, done=False)
            return False
        if not written_by_tool:
            for item in goals:
                payload: dict[str, Any] = {"text": item["text"], "summary": item["text"]}
                if item.get("vuln_class"):
                    payload["vuln_class"] = item["vuln_class"]
                try:
                    store.add_goal(payload, "planner")
                except Exception as exc:  # noqa: BLE001
                    log.warning("[launch] task %s 写目标失败: %s", task.id, exc)
        if goals:
            self._emit_activity(task, "planner", "round", "第 0 轮目标拆解")
        try:
            goals_total = int(
                db.fetch_val(
                    "SELECT COUNT(*) FROM exploration_nodes "
                    "WHERE exploration_id=%s AND kind='goal'",
                    (exp_id,),
                )
                or 0
            )
        except Exception:  # noqa: BLE001
            goals_total = 0
        if goals_total <= 0:
            self._finish_task(task, "任务未初始化：无目标、无已完成意图", done=False)
            return False
        return True

    #: runner 心跳间隔（秒）。对账侧据此判断原 runner 是否还活着。
    HEARTBEAT_INTERVAL_SECONDS = 30

    def _ensure_heartbeat(self) -> None:
        """确保本 Engine 的心跳线程在跑，并立即写一次心跳。"""
        with self._lock:
            thread = self._heartbeat_thread
            if thread is not None and thread.is_alive():
                return
            self._heartbeat_stop.clear()
            thread = threading.Thread(
                target=self._heartbeat_loop,
                name="engine-heartbeat",
                daemon=True,
            )
            self._heartbeat_thread = thread
            thread.start()
        self._heartbeat_once()

    def _heartbeat_loop(self) -> None:
        while not self._heartbeat_stop.wait(self.HEARTBEAT_INTERVAL_SECONDS):
            self._heartbeat_once()

    def _heartbeat_once(self) -> None:
        """给所有当前 runtime 任务写 runner pid 心跳。"""
        with self._lock:
            task_ids = list(self._runtimes.keys())
        db = getattr(self.manager, "pg", None)
        heartbeat = getattr(db, "heartbeat_task", None) if db is not None else None
        if not callable(heartbeat):
            return
        for task_id in task_ids:
            try:
                heartbeat(int(task_id), os.getpid())
            except Exception as exc:  # noqa: BLE001 - 心跳失败不能拖垮任务
                log.debug("[engine] task %s heartbeat failed: %s", task_id, exc)

    @staticmethod
    def _touch(runtime: TaskRuntime) -> None:
        with runtime.lock:
            runtime.last_activity = time.time()

    def _clear_pending_goal_met(self, task_id: str) -> None:
        """控制动作（pause/stop/delete）优先：丢弃挂起的 goal_met。"""
        with self._lock:
            runtime = self._runtimes.get(str(task_id))
        if runtime is None:
            return
        with runtime.lock:
            runtime.pending_goal_met = False

    def _maybe_finish_pending_goal_met(
        self, task: Any, store: Any, runtime: TaskRuntime
    ) -> None:
        """活跃意图全部结束后，兑现 planner 的挂起 goal_met。

        只改内存 runtime；pause/stop/delete/终态优先级高于 pending。
        """
        with runtime.lock:
            pending = bool(runtime.pending_goal_met)
        if not pending:
            return
        if (
            self.is_paused(task.id)
            or self.is_deleting(task.id)
            or runtime.stop.is_set()
            or self.is_settling(task.id)
        ):
            return
        try:
            current = str(self.manager.task_status(task.id) or "")
        except Exception:  # noqa: BLE001
            current = str(getattr(task, "status", "") or "")
        if is_terminal(current):
            return
        try:
            active = bool(store.has_active_intent())
        except Exception:  # noqa: BLE001 - 无法判断时保守等待，别丢 worker
            active = True
        if active:
            return
        # 多个 worker 同时收尾时只让一个兑现；最后再确认一次 active。
        with runtime.lock:
            if not runtime.pending_goal_met:
                return
            runtime.pending_goal_met = False
        try:
            if bool(store.has_active_intent()):
                with runtime.lock:
                    runtime.pending_goal_met = True
                return
        except Exception:  # noqa: BLE001
            with runtime.lock:
                runtime.pending_goal_met = True
            return
        log.info("[planner] task %s 挂起 goal_met 兑现：活跃意图已结束", task.id)
        if int(getattr(runtime, "llm_failures", 0) or 0) > 0:
            self._finish_task(
                task,
                "LLM 不可用：" + (getattr(runtime, "llm_last_error", "") or "上游调用失败"),
                done=False,
            )
            return
        self._finish_task(task, "目标已达成，活跃意图已结束", done=True)

    def _sleep_or_stop(self, runtime: TaskRuntime, seconds: float) -> bool:
        """睡一会儿;被 stop 打断返回 True。对应 ``sleepCtx``。"""
        return runtime.stop.wait(seconds)

    # ------------------------------------------------------------ planner

    def _planner_loop(self, task: Any, runtime: TaskRuntime) -> None:
        """planner 主循环。"""
        interval = self._heartbeat_interval(task)
        deadline = time.monotonic() + interval
        try:
            while not runtime.stop.is_set():
                # 收尾中:不规划新意图。等一小会儿再看,避免忙转。
                if self.is_settling(task.id):
                    if self._sleep_or_stop(runtime, WORKER_IDLE_SECONDS):
                        return
                    continue
                # 等通知(边沿)或心跳(周期)
                woke = runtime.notify.wait(timeout=max(0.0, deadline - time.monotonic()))
                if runtime.stop.is_set():
                    return
                if woke:
                    runtime.notify.clear()
                    self._run_planner_round(task, runtime, "edge")
                else:
                    self._run_planner_round(task, runtime, "heartbeat")
                deadline = time.monotonic() + interval
        except Exception as exc:  # noqa: BLE001
            log.exception("[planner] task %s loop crashed: %s", task.id, exc)

    @staticmethod
    def _heartbeat_interval(task: Any) -> float:
        """planner 心跳间隔(秒)。对应 ``plannerHeartbeatInterval``。"""
        raw = int(getattr(task, "plan_heartbeat_seconds", 0) or 0)
        if raw < MIN_PLAN_HEARTBEAT_SECONDS:
            raw = MIN_PLAN_HEARTBEAT_SECONDS
        return float(raw)

    def _run_planner_round(self, task: Any, runtime: TaskRuntime, src: str) -> None:
        """跑一轮规划。"""
        # debounce:把一批变更合并成一轮
        end = time.monotonic() + DEBOUNCE_SECONDS
        while time.monotonic() < end:
            if runtime.notify.wait(timeout=max(0.0, end - time.monotonic())):
                runtime.notify.clear()

        # ---- 守卫链(顺序与 Go 一致)
        if self.is_paused(task.id):
            return
        if self.is_deleting(task.id):
            return
        if is_terminal(str(getattr(task, "status", "") or "")):
            return
        store = self._store(task)
        if store is None:
            return

        # goalless 分支:没有 open 目标时不跑 planner,纯判断是否收尾
        try:
            has_open_goal = bool(store.has_open_goal())
        except Exception:  # noqa: BLE001
            has_open_goal = True
        if not has_open_goal:
            try:
                has_active = bool(store.has_active_intent())
            except Exception:  # noqa: BLE001
                has_active = False
            if not has_active:
                failures = int(getattr(runtime, "llm_failures", 0) or 0)
                if failures > 0:
                    self._finish_task(
                        task,
                        "LLM 不可用："
                        + (getattr(runtime, "llm_last_error", "") or "上游调用失败"),
                        done=False,
                    )
                    return
                # 证据门槛：没有 goal，或 goal 全未 met 且没有已完成意图时，
                # 不能声称“目标已全部达成”，否则无 goal 的空任务会被误判 done。
                db = _db_of(self)
                exp_id = int(getattr(store, "exp_id", 0) or 0)
                goals_total = 0
                goals_met = 0
                try:
                    goals_total = int(
                        db.fetch_val(
                            "SELECT COUNT(*) FROM exploration_nodes "
                            "WHERE exploration_id=%s AND kind='goal'",
                            (exp_id,),
                        )
                        or 0
                    )
                    goals_met = int(
                        db.fetch_val(
                            "SELECT COUNT(*) FROM exploration_nodes "
                            "WHERE exploration_id=%s AND kind='goal' AND state='met'",
                            (exp_id,),
                        )
                        or 0
                    )
                except Exception:  # noqa: BLE001
                    goals_total = goals_met = 0
                try:
                    finished = int(store.count_finished_intents())
                except Exception:  # noqa: BLE001
                    finished = 0
                if goals_total <= 0:
                    self._finish_task(
                        task, "任务未初始化：无目标、无已完成意图", done=False
                    )
                elif goals_met > 0 or finished > 0:
                    self._finish_task(task, "目标已全部达成，意图已执行完毕", done=True)
                else:
                    self._finish_task(
                        task, "任务未初始化：无目标、无已完成意图", done=False
                    )
            return

        # 每轮 planner 开头 drain Task 累积的触发事件（done/finding/hint/...），
        # 并渲染进本轮 wake-up；drain 后 pending_triggers 归零。
        triggers: list[Any] = []
        try:
            drain = getattr(task, "drain_triggers", None)
            if callable(drain):
                triggers = list(drain() or [])
        except Exception as exc:  # noqa: BLE001 - 触发事件坏掉不能阻断规划
            log.warning("[planner] task %s drain triggers failed: %s", task.id, exc)

        self._touch(runtime)
        with runtime.lock:
            runtime.planner_round += 1
            round_no = runtime.planner_round
            runtime.triggers.clear()
            runtime.triggers.extend(triggers)
        self._emit_activity(task, "planner", "round", f"第 {round_no} 轮规划")
        self._stamp_first_run(task)

        # ---- 调内核做一次规划
        try:
            decision = self._call_planner(task, store, triggers)
        except Exception as exc:  # noqa: BLE001 - LLM 失败按不可用处理，不能静默收尾
            finished = self._report_llm_failure(task, runtime, exc)
            if not finished:
                # 立即重试，直到连续失败的阈值；避免空转到下一次心跳。
                runtime.notify.set()
            return
        # 成功一次即清零连续失败计数
        runtime.llm_failures = 0
        runtime.llm_last_error = ""

        if decision.goal_met:
            log.info("[planner] task %s 判定目标达成: %s", task.id, decision.reason)
            try:
                has_active = bool(store.has_active_intent())
            except Exception:  # noqa: BLE001 - 不确定时保守等待，别丢在跑 worker
                has_active = True
            if has_active:
                # 与 ARTEX goalless 分支一致：等全部活跃意图结束再收尾。
                with runtime.lock:
                    runtime.pending_goal_met = True
                log.info(
                    "[planner] task %s goal_met 挂起：仍有活跃意图，等其结算",
                    task.id,
                )
                # 竞态兜底：判定与 worker 结束可能交错，立刻再检查一次。
                self._maybe_finish_pending_goal_met(task, store, runtime)
                return
            self._finish_task(task, decision.reason or "目标已达成", done=True)
            return

        if decision.tool_intents:
            # 工具式路径:意图已由 add_intent 写进库,直接叫 worker 去领。
            log.info("[planner] task %s 工具新增 %d 个意图", task.id, decision.tool_intents)
            runtime.notify.set()

        created = 0
        for item in decision.new_intents:
            try:
                store.add_intent(
                    {"title": item.title, "detail": item.detail, "summary": item.title},
                    int(getattr(task, "priority", 0) or 0) or 50,
                    None,
                    "planner",
                )
                created += 1
            except Exception as exc:  # noqa: BLE001
                log.warning("[planner] task %s 建意图失败: %s", task.id, exc)
        if created:
            log.info("[planner] task %s 新增 %d 个意图", task.id, created)
            runtime.notify.set()   # 让 worker 立刻去领
        self._touch(runtime)

    # ------------------------------------------------------------ 收尾时序

    def is_settling(self, task_id: str) -> bool:
        """任务是否已进入收尾时序。"""
        with self._lock:
            return task_id in self._settling

    def mark_settling(self, task_id: str) -> bool:
        """置位收尾标记。返回 True 表示本次是第一个调用方。"""
        with self._lock:
            if task_id in self._settling:
                return False
            self._settling.add(task_id)
            return True

    def clear_settling(self, task_id: str) -> None:
        """清除收尾标记（任务被 resume 或重新准入时）。"""
        with self._lock:
            self._settling.discard(task_id)

    def settle_task(self, task: Any, status: str = "timeout", reason: str = "") -> None:
        """有序收尾时序。对应 的六个步骤。

        ① settling 置位（worker/planner 立刻停止领新活）
        ② ③ 由 ① 触发：两个循环每轮都检查 is_settling
        ④ 置位任务级 cancel（打断在飞 LLM、让 Bash 杀掉前台子进程树），
           然后等在跑的操作排空（上限 SETTLE_DRAIN_GRACE 秒，超时才硬取消）
        ⑤ 终局判定：timeout 先跑一次终局 planner（LLM）判定，空返回/异常
           重试一次；仍失败则降级为“已有 goal 是否全 met”的状态推断，并写
           activity 记录降级原因（只有全 met 才改判 done）
        ⑥ 定终态（带守卫，已终态则保留原状态）
        """
        task_id = task.id
        if not self.mark_settling(task_id):
            log.info("[settle] 任务 %s 已在收尾中，忽略重复请求", task_id)
            return
        log.info("[settle] 任务 %s 进入收尾时序（目标终态=%s）", task_id, status)
        self._clear_pending_goal_met(task_id)

        try:
            # ④ 排空在跑的操作：先置取消信号，让在跑的 LLM 请求和前台
            # Bash(轮询 cancel_scope)立刻退出。否则一条 `timeout 280 ...`
            # 会一直跑到前台 300s 上限，远比 90s grace 长，必然硬停。
            runtime = self._runtimes.get(task_id)
            if runtime is not None:
                runtime.cancel.set()
                runtime.notify.set()
                loop = getattr(runtime, "agent_loop", None)
                if loop is not None:
                    try:
                        loop.stop()
                    except Exception as exc:  # noqa: BLE001 - 收尾不能被 stop 失败阻断
                        log.warning(
                            "[settle] 任务 %s agent loop stop 失败: %s", task_id, exc
                        )
                log.info(
                    "[settle] 任务 %s 已置取消信号，等待在跑操作排空（grace=%ss）",
                    task_id,
                    SETTLE_DRAIN_GRACE,
                )
            deadline = time.monotonic() + SETTLE_DRAIN_GRACE
            while self.inflight(task_id) > 0:
                if time.monotonic() > deadline:
                    log.warning(
                        "[settle] 任务 %s 排空超时(%ss)，硬停在跑的操作"
                        "（取消信号已置位但仍有调用未退出）",
                        task_id,
                        SETTLE_DRAIN_GRACE,
                    )
                    self._hard_stop(task_id)
                    break
                time.sleep(0.5)

            # ⑤ 终局判定
            final_status = status
            if status == "timeout":
                try:
                    store = self._store(task)
                    final_call_ok = False
                    if store is not None:
                        met, final_reason, final_call_ok = self._run_final_planner_round(
                            task, store
                        )
                        if final_call_ok and met:
                            final_status = "done"
                            reason = final_reason or reason
                            log.info(
                                "[settle] 任务 %s 终局 planner 判定达成，终态改判 done",
                                task_id,
                            )
                    if not final_call_ok:
                        # 连续两次终局调用都失败（空返回/异常/不可解析）：
                        # 降级为 goal 状态推断。只有全部 goal 都是 met 才 done，
                        # 否则保留 timeout —— 不得把未完成的任务误判为完成。
                        final_status, degrade_detail = (
                            self._infer_final_status_from_goals(store)
                        )
                        if final_status == "done":
                            reason = "目标已全达成（终局判定降级为 goal 状态推断）"
                            log.info(
                                "[settle] 任务 %s 目标已全 met，终态改判 done",
                                task_id,
                            )
                        else:
                            log.info(
                                "[settle] 任务 %s 终局判定降级为 goal 状态推断，"
                                "保留终态 timeout（%s）",
                                task_id,
                                degrade_detail,
                            )
                        self._emit_activity(
                            task,
                            "planner",
                            "text",
                            "warning: 终局判定降级为 goal 状态推断（%s）"
                            % degrade_detail,
                        )
                except Exception as exc:  # noqa: BLE001
                    log.debug("[settle] 任务 %s 终局判定失败: %s", task_id, exc)

            # ⑥ 定终态（带守卫）
            try:
                won = self.manager.set_task_status_guarded(task_id, final_status)
                if won:
                    log.info("[settle] 任务 %s 收尾完成，终态=%s", task_id, final_status)
                else:
                    log.info("[settle] 任务 %s 收尾时已是终态，保留原状态", task_id)
            except Exception as exc:  # noqa: BLE001
                log.warning("[settle] 任务 %s 落终态失败: %s", task_id, exc)

            self._stop_running_intents_for_terminal(task, final_status)

            if reason:
                self._emit_activity(task, "system", "text", reason)
        finally:
            # 停止这个任务的所有线程
            self.stop_task(task_id)
            self.clear_settling(task_id)

    def _hard_stop(self, task_id: str) -> None:
        """硬停：给 runtime 置 stop + notify，让循环尽快退出。"""
        with self._lock:
            runtime = self._runtimes.get(task_id)
        if runtime is None:
            return
        runtime.stop.set()
        runtime.cancel.set()
        runtime.notify.set()

    def _stamp_first_run(self, task: Any) -> None:
        """首次真正进入 planner/worker 时盖 first_run_at/deadline_at。

        对应 ARTEX ``stampFirstRun``。只在带 timeout 的任务上生效；DB 方法本身
        幂等，重复调用不会重置时钟。
        """
        timeout_seconds = int(getattr(task, "timeout_seconds", 0) or 0)
        if timeout_seconds <= 0:
            return
        db = _db_of(self)
        if db is None:
            return
        try:
            db.stamp_first_run(int(task.id), timeout_seconds)
        except Exception as exc:  # noqa: BLE001 - 盖章失败不能阻断执行
            log.warning("[deadline] task %s 首次运行时钟盖章失败: %s", task.id, exc)

    def _run_final_planner_round(self, task: Any, store: Any) -> tuple[bool, str, bool]:
        """任务超时收尾前跑一次终局 LLM planner 判定（空返回/异常重试一次）。

        返回 ``(met, reason, call_ok)``。``call_ok=False`` 表示连续两次都没拿到
        可用结论，调用方可退回 goal-state 推断；调用成功但未 met 时必须落
        timeout。**任何异常都在这里吞掉**，不能打断 settle 时序。
        """
        self._emit_activity(
            task, "planner", "round", "任务超时收尾·终局判定"
        )
        last_reason = ""
        for attempt in (1, 2):
            try:
                decision = self._call_planner(task, store, [], final=True)
                return bool(decision.goal_met), str(decision.reason or ""), True
            except Exception as exc:  # noqa: BLE001 - 终局调用失败不能打断 settle
                last_reason = str(exc) or exc.__class__.__name__
                log.warning(
                    "[settle] 任务 %s 终局 planner 第 %s 次失败: %s",
                    task.id,
                    attempt,
                    last_reason,
                )
                if attempt == 1:
                    # 仅重试一次：收尾阶段不能因为模型抽风无限拖长。
                    self._emit_activity(
                        task,
                        "planner",
                        "text",
                        "warning: 终局判定失败，重试一次（原因: %s）" % last_reason,
                    )
        return False, last_reason, False

    def _infer_final_status_from_goals(self, store: Any) -> tuple[str, str]:
        """终局判定降级：用已有 goal 状态推断终态。

        规则：**全部 goal 都是 ``met``** → ``done``；其余（含 open/abandoned/
        没有 goal/读取失败）一律 ``timeout``。绝不把未完成的任务误判为完成。
        返回 ``(status, 供 activity 记录的原因)``。
        """
        if store is None:
            return "timeout", "store 不可用，无法读取 goal 状态"
        try:
            goals = list(store.list_by_kind("goal", 200))
        except Exception as exc:  # noqa: BLE001 - 读库失败也不能打断 settle
            return "timeout", "读取 goal 失败: %s" % (str(exc) or exc.__class__.__name__)
        states = [str(getattr(g, "state", "") or "") for g in goals]
        met = sum(1 for state in states if state == "met")
        open_count = sum(1 for state in states if state == "open")
        all_met = bool(states) and met == len(states)
        detail = "goals=%d met=%d open=%d -> %s" % (
            len(states),
            met,
            open_count,
            "done" if all_met else "timeout",
        )
        return ("done" if all_met else "timeout"), detail

    def start_timeout_coordinator(self, task: Any) -> None:
        """给带 timeout 的任务起一个超时协调器。对应 。

        到点时驱动 settle_task。没有 timeout 的任务不起线程。
        """
        timeout_seconds = int(getattr(task, "timeout_seconds", 0) or 0)
        if timeout_seconds <= 0:
            return
        task_id = task.id
        with self._lock:
            if task_id in self._coordinators:
                return

        def _coordinate() -> None:
            try:
                # 与 ARTEX 一样，deadline 只在首次真实 planner/worker 运行时
                # 盖章（first_run_at + deadline_at）。在此之前只等，不计时。
                while True:
                    if self._stop_all.is_set():
                        return
                    if self.is_settling(task_id) or self.is_deleting(task_id):
                        return
                    current = ""
                    deadline_at = None
                    try:
                        db = _db_of(self)
                        row = (
                            db.fetch_one(
                                "SELECT status,deadline_at FROM tasks WHERE id=%s",
                                (int(task_id),),
                            )
                            if db is not None
                            else None
                        )
                        if row is not None:
                            current = str(row[0] or "")
                            deadline_at = row[1]
                        else:
                            current = self.manager.task_status(task_id)
                    except Exception:  # noqa: BLE001
                        try:
                            current = self.manager.task_status(task_id)
                        except Exception:  # noqa: BLE001
                            current = ""
                    if is_terminal(current):
                        return
                    if deadline_at is None:
                        # 任务还没真正开始（或重启后尚未盖章）——不消耗预算。
                        if self._stop_all.wait(DEADLINE_POLL_SECONDS):
                            return
                        continue
                    remaining = (
                        deadline_at.timestamp() - time.time()
                        if hasattr(deadline_at, "timestamp")
                        else 0.0
                    )
                    if remaining <= 0:
                        self.settle_task(
                            task,
                            status="timeout",
                            reason=f"任务超过 {timeout_seconds} 秒上限，已收尾",
                        )
                        return
                    if self._stop_all.wait(min(remaining, DEADLINE_POLL_SECONDS)):
                        return
            except Exception as exc:  # noqa: BLE001
                log.warning("[settle] 任务 %s 超时协调器异常: %s", task_id, exc)
            finally:
                with self._lock:
                    self._coordinators.pop(task_id, None)

        thread = threading.Thread(
            target=_coordinate, name=f"deadline-{task_id}", daemon=True
        )
        with self._lock:
            self._coordinators[task_id] = thread
        thread.start()
        log.info("[settle] 任务 %s 超时协调器已启动（%ss）", task_id, timeout_seconds)

    def _report_llm_failure(self, task: Any, runtime: Any, exc: Any) -> bool:
        """记录一次 LLM 调用失败；达到阈值（3 次）后把任务落 failed。

        返回 True 表示任务已被收尾为 failed。
        """
        message = " ".join(str(exc or "").split())[:200] or type(exc).__name__
        if runtime is not None:
            try:
                runtime.llm_failures = int(getattr(runtime, "llm_failures", 0) or 0) + 1
                runtime.llm_last_error = message
            except Exception:  # noqa: BLE001
                pass
        log.warning("[llm] task %s 调用失败: %s", getattr(task, "id", "?"), message)
        self._emit_activity(task, "system", "text", "LLM 不可用：" + message)
        failures = int(getattr(runtime, "llm_failures", 0) or 0) if runtime is not None else 1
        if failures >= 3:
            self._finish_task(task, "LLM 不可用：" + message, done=False)
            return True
        return False

    def _finish_task(self, task: Any, reason: str, done: bool) -> None:
        """把任务收尾为终态。"""
        try:
            # guarded：若用户 stop/删除恰好同时落终态，先写者胜出，别覆盖。
            self.manager.set_task_status_guarded(
                task.id, "done" if done else "failed"
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("[engine] task %s 收尾失败: %s", task.id, exc)
        self._stop_running_intents_for_terminal(
            task, "done" if done else "failed"
        )
        self._emit_activity(task, "system", "text", reason)
        runtime = self._runtimes.get(task.id)
        if runtime is not None:
            runtime.stop.set()
            runtime.cancel.set()
            runtime.notify.set()
        # 任务进终态,空出一个运行位
        self.promote_next()

    def _emit_activity(self, task: Any, worker: str, kind: str, summary: str) -> None:
        """写一条活动(失败只记日志)。对应 ``emitActivity``。"""
        store = self._store(task)
        if store is None:
            return
        try:
            from ..db.exploration import Activity

            store.append_activity(
                Activity(id=0, worker=worker, kind=kind, summary=summary, detail=summary)
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("[engine] task %s append activity failed: %s", task.id, exc)

    def _stop_running_intents_for_terminal(self, task: Any, status: str) -> list[int]:
        """任务已落终态后，收敛所有仍为 running 的意图。

        终态任务的 running 意图不会再被 worker 正常结算；统一改成 stopped、
        清空 owner，并让每个被收敛的意图在 activity 里留下可审计记录。
        """
        store = self._store(task)
        if store is None:
            return []
        try:
            intent_ids = list(store.stop_running_intents())
        except Exception as exc:  # noqa: BLE001 - 收尾清理失败不能拖垮终态
            log.warning(
                "[engine] task %s terminal intent cleanup failed (%s): %s",
                task.id,
                status,
                exc,
            )
            return []
        for intent_id in intent_ids:
            self._emit_activity(
                task,
                "system",
                "text",
                "intent #%s -> stopped (task terminal)" % intent_id,
            )
        return intent_ids

    # ------------------------------------------------------------ worker

    def _worker_loop(self, task: Any, runtime: TaskRuntime, name: str) -> None:
        """worker 主循环。"""
        try:
            while not runtime.stop.is_set():
                # 收尾时序已开始时,worker 不再领新意图 —— 否则收尾落终态之后
                # 还会有新结果写进来。
                if self.is_settling(task.id):
                    if self._sleep_or_stop(runtime, WORKER_IDLE_SECONDS):
                        return
                    continue
                if self.is_paused(task.id):
                    if self._sleep_or_stop(runtime, WORKER_IDLE_SECONDS):
                        return
                    continue
                if self.is_deleting(task.id):
                    return
                if is_terminal(str(getattr(task, "status", "") or "")):
                    if self._sleep_or_stop(runtime, WORKER_IDLE_SECONDS):
                        return
                    continue
                claimed = self._run_worker_step(task, runtime, name)
                if not claimed:
                    store = self._store(task)
                    if store is not None:
                        self._maybe_finish_pending_goal_met(task, store, runtime)
                    if self._sleep_or_stop(runtime, WORKER_IDLE_SECONDS):
                        return
        except Exception as exc:  # noqa: BLE001
            log.exception("[worker %s] task %s loop crashed: %s", name, task.id, exc)

    def _run_worker_step(self, task: Any, runtime: TaskRuntime, name: str) -> bool:
        """领一个意图并跑完。返回 False 表示没领到。"""
        intent = self._claim_next(task, name)
        if intent is None:
            return False
        log.info("[worker %s] task %s 领取意图 #%s", name, task.id, getattr(intent, "id", "?"))
        self._run_intent(task, runtime, name, intent)
        return True

    def _claim_next(self, task: Any, name: str) -> Any:
        """从前沿取一个意图并 CAS 领取。"""
        store = self._store(task)
        if store is None:
            return None
        try:
            candidates = store.frontier(20)
        except Exception as exc:  # noqa: BLE001
            log.warning("[worker %s] task %s frontier 失败: %s", name, task.id, exc)
            return None
        for intent in candidates:
            intent_id = int(getattr(intent, "id", 0) or 0)
            if intent_id <= 0:
                continue
            try:
                if store.claim_intent(intent_id, name):
                    return intent
            except Exception as exc:  # noqa: BLE001
                log.warning("[worker %s] claim #%d 失败: %s", name, intent_id, exc)
        return None

    def _run_intent(self, task: Any, runtime: TaskRuntime, name: str, intent: Any) -> None:
        """执行并结算一个已领取的意图。

        状态分流严格照 Go 的表(见模块头)。
        """
        store = self._store(task)
        if store is None:
            return
        intent_id = int(getattr(intent, "id", 0) or 0)
        # 收尾分支（exhausted / 任务终态）都要用，放在入口算一次，
        # 否则会 UnboundLocalError 把 worker 线程直接崩掉、意图卡在 running。
        workdir = _workdir_for(task, self.data_dir)
        self._touch(runtime)

        # 开启前再检查一次暂停/删除
        if self.is_paused(task.id) or self.is_deleting(task.id):
            self._transition(store, intent_id, STATE_RUNNING, STATE_OPEN, name)
            return

        payload = getattr(intent, "payload", None) or {}
        if isinstance(payload, (str, bytes, bytearray)):
            try:
                payload = json.loads(payload)
            except (ValueError, UnicodeDecodeError):
                payload = {}
        if not isinstance(payload, dict):
            payload = {}

        result: KernelResult | None = None
        self._stamp_first_run(task)
        try:
            result = self._call_worker(task, intent_id, name, payload)
        except KernelError as exc:
            log.warning("[worker %s] task %s 意图 #%d 内核失败: %s", name, task.id, intent_id, exc)
            self._report_llm_failure(task, runtime, exc)
            self._transition(store, intent_id, STATE_RUNNING, STATE_BLOCKED, name)
            runtime.notify.set()
            return
        except Exception as exc:  # noqa: BLE001
            log.exception("[worker %s] task %s 意图 #%d 异常: %s", name, task.id, intent_id, exc)
            self._report_llm_failure(task, runtime, exc)
            self._transition(store, intent_id, STATE_RUNNING, STATE_BLOCKED, name)
            runtime.notify.set()
            return
        # worker 成功一次也清零连续失败计数
        runtime.llm_failures = 0
        runtime.llm_last_error = ""

        # ---- 控制动作优先(暂停/取消)
        action = self._take_work_action(intent_id)
        if action == "pause":
            # pause 可恢复：保持 running 的结果已丢弃，但意图仍可重新领取。
            self._transition(store, intent_id, STATE_RUNNING, STATE_PAUSED, name)
            log.info("[worker %s] task %s 意图 #%d paused", name, task.id, intent_id)
            self._touch(runtime)
            return
        if action == "cancel":
            # cancel / kill_work 是终止：不写回结果，也不可恢复。
            self._transition(store, intent_id, STATE_RUNNING, STATE_STOPPED, name)
            log.info("[worker %s] task %s 意图 #%d cancelled -> stopped", name, task.id, intent_id)
            self._touch(runtime)
            return

        # ---- 任务暂停:退回前沿
        if self.is_paused(task.id):
            self._transition(store, intent_id, STATE_RUNNING, STATE_OPEN, name)
            return

        # ---- 任务已停止/删除:不回写结果，直接落 stopped。
        # stop_task 先置 runtime.stop，再等线程退出；这里必须早于下面的
        # 「任务终态收尾」分支，避免停止时又跑一轮 LLM 收尾。
        if runtime.stop.is_set():
            self._transition(store, intent_id, STATE_RUNNING, STATE_STOPPED, name)
            self._touch(runtime)
            return

        # ---- 任务终态（停止/超时）：不是直接丢弃，先给 worker 一次收尾机会。
        # ARTEX 的行为是「任务到点后等正在跑的 Worker 优雅收尾（drain 宽限）」，
        # 收尾阶段写回的事实和资产会保留。这里用任务级收尾词实现。
        if is_terminal(str(getattr(task, "status", "") or "")):
            try:
                # 任务级收尾也需要系统提示与工具集（以前这里引用未定义变量，
                # 异常被 except 吞掉 → 收尾静默不执行）。
                system_prompt = ""
                try:
                    proxy_addr, ca_cert = _traffic_endpoint(self)
                    from ..agent.worker_render import worker_system

                    system_prompt = worker_system(proxy_addr, ca_cert, self.data_dir, workdir)
                except Exception:  # noqa: BLE001
                    system_prompt = ""
                custom_tools = _worker_custom_tools(self, task, name)
                timeout_prompt, timeout_turns = task_timeout_wrapup_for(
                    _db_of(self),
                    _wrapup_agent_key(name),
                    TASK_TIMEOUT_WRAPUP_FALLBACK,
                )
                tail_text = run_wrapup(
                    self,
                    task,
                    name,
                    payload,
                    result,
                    workdir=workdir,
                    system_prompt=system_prompt,
                    custom_tools=custom_tools,
                    prompt_override=timeout_prompt,
                    max_turns_override=timeout_turns,
                    intent_id=intent_id,
                    # 兼容旧的收尾接线/测试：任务超时文案也通过 extra_prompt 暴露。
                    # run_wrapup 内部与 prompt_override 相同时会去重，不会重复拼。
                    extra_prompt=timeout_prompt,
                )
            except Exception as exc:  # noqa: BLE001
                log.warning("[worker %s] 任务级收尾失败: %s", name, exc)
                tail_text = ""
            combined = (tail_text or result.text or "").strip()
            if combined:
                # 兜底文本默认不进探索图：只有该意图确实 0 次 tool_use 才允许写。
                _write_fallback_fact(store, intent_id, name, combined, stopped=True)
                self._emit_activity(task, name, "result", combined[:200])
            self._transition(store, intent_id, STATE_RUNNING, STATE_STOPPED, name)
            self._touch(runtime)
            return

        # ---- 按终止原因分流
        state = STATE_DONE
        wrapup_text = ""
        if result.error:
            state = STATE_BLOCKED
            # 以前这里只改状态不记原因，排查时完全看不到worker为什么失败。
            log.warning(
                "[worker %s] task %s 意图 #%d 内核错误: %s",
                name, task.id, intent_id, str(result.error)[:400],
            )
        elif result.reason == REASON_MAX_TURNS:
            state = STATE_EXHAUSTED
        elif result.reason == REASON_TIMEOUT:
            state = STATE_EXHAUSTED
        elif result.reason == REASON_CANCELLED:
            # 内核主动取消（例如 cancel_event / 用户中断）：不能按正常完成回写。
            state = STATE_STOPPED

        # ---- 收尾轮（ARTEX settlement）：预算耗尽/超时先让 agent 把结果写回
        if state == STATE_EXHAUSTED:
            # 收尾要用系统提示与工具集（与 _call_worker 同源）
            system_prompt = ""
            try:
                proxy_addr, ca_cert = _traffic_endpoint(self)
                from ..agent.worker_render import worker_system

                system_prompt = worker_system(proxy_addr, ca_cert, self.data_dir, workdir)
            except Exception:  # noqa: BLE001
                system_prompt = ""
            custom_tools = _worker_custom_tools(self, task, name)
            wrapup_text = run_wrapup(
                self,
                task,
                name,
                payload,
                result,
                workdir=workdir,
                system_prompt=system_prompt,
                custom_tools=custom_tools,
                intent_id=intent_id,
            )
            if wrapup_text:
                log.info("[worker %s] 意图 #%d 收尾轮产出 %d 字", name, intent_id, len(wrapup_text))

        # 兜底写回：不再无条件把收尾文本落成 fact。
        # 有 tool_use 的意图只留 result activity（下面统一 emit）；只有确实
        # 一次工具都没跑的意图，才允许把兜底文本标 inferred+truncated 写进图。
        fallback_text = (wrapup_text or result.text).strip()
        if state in (STATE_DONE, STATE_EXHAUSTED) and fallback_text:
            _write_fallback_fact(store, intent_id, name, fallback_text)

        self._transition(store, intent_id, STATE_RUNNING, state, name)
        if result.error:
            summary = f"意图 #{intent_id} {state}: {str(result.error)[:160]}"
        elif wrapup_text:
            summary = wrapup_text[:200]
        elif result.text:
            summary = result.text[:200]
        else:
            summary = f"意图 #{intent_id} {state}"
        self._emit_activity(task, name, "result", summary)
        log.info("[worker %s] task %s 意图 #%d 结束: %s", name, task.id, intent_id, state)
        self._touch(runtime)
        self._maybe_finish_pending_goal_met(task, store, runtime)
        runtime.notify.set()   # 唤醒 planner(结果变了图)

    def _transition(self, store: Any, intent_id: int, expected: str, state: str, name: str) -> None:
        """CAS 改意图状态(失败只记日志)。"""
        try:
            changed = store.compare_and_set_intent_state(intent_id, expected, state)
            if not changed:
                log.warning(
                    "[worker %s] 意图 #%d 状态已变(%s→%s 未生效)", name, intent_id, expected, state
                )
        except Exception as exc:  # noqa: BLE001
            log.warning("[worker %s] 意图 #%d 状态落库失败: %s", name, intent_id, exc)

# ================================================================ 模型调用
# 这两段是 Python 侧**唯一**与 ARTEX 原版行为不同的地方:Go 用 agent.Planner /
# agent.Worker(6920 行),这里改用 norma 内核。接口契约(输入输出)保持一致。

@dataclass(slots=True)
class PlannedIntent:
    """planner 决定新增的一个意图。"""

    title: str = ""
    detail: str = ""

@dataclass(slots=True)
class PlannerDecision:
    """planner 一轮的决策。"""

    goal_met: bool = False
    reason: str = ""
    new_intents: list[PlannedIntent] = field(default_factory=list)
    #: 工具式路径下 ``add_intent`` 已写入的意图数(JSON 兜底路径恒为 0)。
    tool_intents: int = 0
    raw: str = ""
    #: 模型输出里是否解析出了合法 JSON 决策。终局轮用它区分
    #: "模型明确说未达成" 和 "输出不可解析"(后者要重试一次)。
    parsed_json: bool = False

#: planner 的系统提示(**兜底**)。正常路径用 ``worker_render.planner_system``
#: 渲染 ARTEX 原文;只有它不可用时才用这段,此时模型输出 JSON 仍能被兜底解析。
PLANNER_SYSTEM = (
    "你是一个网络安全平台授权渗透测试系统的规划者。你的职责是读态势、判定目标，"
    "只在确有未被覆盖的新方向时补充探索意图；不亲自执行。\n"
    "新增探索方向用 add_intent，判定目标达成用 prove_goal；本轮没有新方向就直接结束本轮。"
)

PLANNER_TEMPLATE = """【任务目标】
{goal}

【图状态】
{overview}

【你的职责】
判断当前进展并决定下一步。输出严格 JSON（不要 ```json 包裹，不要任何额外文字）：

{{
  "goal_met": false,
  "goal_met_reason": "",
  "new_intents": [
    {{"title": "简短标题（20 字内）", "detail": "具体要做什么、怎么做、期望产出什么"}}
  ]
}}

【规则】
- 有 open 或 running 的意图 → new_intents 可以为空数组（等 worker 跑完再说）
- 没有可做的意图 → 生成 1-3 个具体、可执行的新意图
- 所有目标都真正达成（有证据支撑）→ goal_met = true，并在 goal_met_reason 写理由
- 一个意图只做一件事，不要写"继续测试"这种空泛描述
"""

#: worker 的系统提示。它真的有工具。
#: Windows 上 Git Bash 的 curl 走 Schannel，**不认 CURL_CA_BUNDLE**，
#: 于是经过录包代理的 HTTPS 一律报 SEC_E_UNTRUSTED_ROOT。在 worker 系统提示里
#: 明确要求加 -k；代理仍然会录制流量，只是不校验证书链。
WINDOWS_TLS_NOTE = """

【运行环境说明（Windows）】
- 本机 curl 使用 Schannel（Windows 原生 TLS），**不读 CURL_CA_BUNDLE**。
  访问被录包代理拦截的 HTTPS 时，必须加 `-k`，否则会看到
  `curl: (60) schannel: SEC_E_UNTRUSTED_ROOT`。
- 等价做法：`curl -k -sS -D- https://目标`、`curl -k -sS -o /dev/null -w '%{http_code}'`。
- 用 Python 时加 `verify=False`（记得压掉 urllib3 的 InsecureRequestWarning）。
- `-k` 不影响流量录制：请求仍然经过代理被记录。
"""

WORKER_SYSTEM = (
    "你是一个渗透测试执行者。你会拿到一个具体意图,用可用工具把它做完。\n"
    "执行要谨慎:只做意图要求的事,不要越界探测未授权目标。\n"
    "完成后用一段话总结:你做了什么、发现了什么、结论是什么。"
)

WORKER_TEMPLATE = """【任务目标】
{goal}

【当前意图】
标题：{title}
详情：{detail}

【要求】
1. 用你的工具把这个意图做完
2. 不要做意图之外的事
3. 最后输出一段总结：做了什么、发现了什么、结论是什么
"""

def _arm_side_capture(
    manager: Any,
    task: Any,
    profile: Any = None,
    *,
    intent_id: int = 0,
) -> None:
    """给当前线程装一个一次性侧问快照捕获器(等价 ARTEX 的 ``attachSideCapture``)。

    装在这里而不是 kernel 里,是因为只有宿主(engine)同时知道 task、intent 和
    数据库。kernel 在 ``_run_events_python`` 里取走它并包住 ``LLMClient``;
    run 结束(含异常)调用 ``Capture.finish`` → ``db.save_side_snapshot``。
    """
    try:
        from ..sidequestion import capture as side_capture
    except Exception as exc:  # noqa: BLE001
        log.debug("[btw] sidequestion.capture 不可用: %s", exc)
        return
    try:
        db = getattr(manager, "pg", None)
        task_id = int(getattr(task, "id", 0) or 0)
        exploration_id = int(getattr(task, "exploration_id", 0) or 0)
        if db is None or task_id <= 0 or exploration_id <= 0:
            return
        model = side_capture.Model(
            profile_id=int(getattr(profile, "id", 0) or 0),
            name=str(getattr(profile, "name", "") or ""),
            format=str(getattr(profile, "format", "") or ""),
            model=str(getattr(profile, "model", "") or ""),
            identity=str(getattr(profile, "model", "") or ""),
            streaming=bool(getattr(profile, "streaming", False)),
            window_tokens=int(getattr(profile, "context_window_k", 0) or 0) * 1000,
        )
        parent = side_capture.Parent(
            task_id=task_id,
            exploration_id=exploration_id,
            intent_id=int(intent_id or 0),
        )

        def publish(snapshot: Any) -> None:
            try:
                db.save_side_snapshot(side_capture.to_db_snapshot(snapshot))
            except Exception as exc:  # noqa: BLE001 - 观测不能影响主 run
                log.warning("[btw] 保存侧问快照失败: %s", exc)

        side_capture.arm(parent, model, publish)
    except Exception as exc:  # noqa: BLE001 - 捕获安装失败不影响主 run
        log.warning("[btw] 安装侧问快照捕获失败: %s", exc)


def _llm_config(manager: Any, task: Any) -> Any:
    """解析这个任务用哪个 LLM 配置。

    优先级:task.llm_profile_id > agent 绑定 > 全局激活配置。

    顺带给当前线程装侧问快照捕获器 —— 主 Agent/规划者的模型请求会被 kernel
    捕获成 ``side_question_sessions.snapshot``,侧问功能依赖它。
    """
    db = manager.pg
    candidates: list[int] = []
    task_profile = getattr(task, "llm_profile_id", None)
    if task_profile:
        candidates.append(int(task_profile))
    profile = None
    for profile_id in candidates:
        try:
            profile = db.profile_by_id(profile_id)
        except Exception:  # noqa: BLE001
            profile = None
        if profile is not None and profile.api_key:
            break
        profile = None
    if profile is None:
        try:
            profile = db.active_profile()
        except Exception:  # noqa: BLE001
            profile = None
    _arm_side_capture(manager, task, profile)
    return profile


def _graph_overview(store: Any, limit: int = 40) -> str:
    """把图渲染成文字概览给 planner 看。"""
    lines: list[str] = []
    try:
        goals = store.list_by_kind("goal", 50)
    except Exception:  # noqa: BLE001
        goals = []
    if goals:
        lines.append("目标:")
        for goal in goals:
            payload = _payload_of(goal)
            text = str(payload.get("text") or payload.get("summary") or "").strip()
            state = str(getattr(goal, "state", "") or "")
            lines.append(f"  - [{state}] {text[:160]}")
    else:
        lines.append("目标:（未设置）")

    try:
        intents = store.list_by_kind("intent", limit)
    except Exception:  # noqa: BLE001
        intents = []
    if intents:
        lines.append("")
        lines.append("意图:")
        for intent in intents:
            payload = _payload_of(intent)
            title = str(payload.get("title") or payload.get("summary") or "").strip()
            state = str(getattr(intent, "state", "") or "")
            owner = str(getattr(intent, "owner", "") or "")
            suffix = f" ({owner})" if owner else ""
            lines.append(f"  - [{state}] #{getattr(intent, 'id', '?')} {title[:120]}{suffix}")
    else:
        lines.append("")
        lines.append("意图:（还没有，请生成第一批）")

    try:
        facts = store.list_by_kind("fact", 15)
    except Exception:  # noqa: BLE001
        facts = []
    if facts:
        lines.append("")
        lines.append("最近事实:")
        for fact in facts[-10:]:
            payload = _payload_of(fact)
            text = str(payload.get("text") or payload.get("summary") or "").strip()
            lines.append(f"  - {text[:200]}")
    return "\n".join(lines)

def _payload_of(node: Any) -> dict[str, Any]:
    """取节点的 payload(容忍 str/bytes/dict)。"""
    raw = getattr(node, "payload", None)
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (str, bytes, bytearray)) and raw:
        try:
            parsed = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}

def _parse_planner_json(text: str, *, allow_goal_met: bool = False) -> PlannerDecision:
    """从模型输出里抽出 JSON 决策。

    模型可能加 ```json 围栏或解释文字,所以先剥围栏再找第一个平衡的 ``{...}``。
    默认不接受 JSON 里的 ``goal_met``：完成任务只能来自显式工具调用（与 ARTEX
    一致），避免模型随手写 JSON 就提前判完成。
    """
    value = (text or "").strip()
    if value.startswith("```"):
        # 去掉 ```json ... ```
        lines = value.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    start = value.find("{")
    if start < 0:
        return PlannerDecision(raw=text)
    depth = 0
    end = -1
    for index in range(start, len(value)):
        char = value[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    if end < 0:
        return PlannerDecision(raw=text)
    try:
        payload = json.loads(value[start:end])
    except ValueError:
        return PlannerDecision(raw=text)
    if not isinstance(payload, dict):
        return PlannerDecision(raw=text)

    intents: list[PlannedIntent] = []
    raw_intents = payload.get("new_intents")
    if isinstance(raw_intents, list):
        for item in raw_intents:
            if isinstance(item, dict):
                title = str(item.get("title") or "").strip()
                detail = str(item.get("detail") or "").strip()
                if title or detail:
                    intents.append(PlannedIntent(title=title or detail[:30], detail=detail or title))
            elif isinstance(item, str) and item.strip():
                intents.append(PlannedIntent(title=item.strip()[:30], detail=item.strip()))
    goal_met = (
        bool(payload.get("goal_met")) if allow_goal_met else False
    )
    reason = str(payload.get("goal_met_reason") or "") if goal_met else ""
    return PlannerDecision(
        goal_met=goal_met,
        reason=reason,
        new_intents=intents,
        raw=text,
        parsed_json=True,
    )

def _workdir_for(task: Any, data_dir: str) -> str:
    """任务的工作目录。"""
    from pathlib import Path

    base = Path(data_dir) if data_dir else Path.cwd() / "data"
    path = base / "sessions" / f"task-{task.id}"
    path.mkdir(parents=True, exist_ok=True)
    return str(path)

#: planner 一轮最多工具轮次。与 ``planner_tools.PLANNER_MAX_TURNS`` 保持一致,
#: 但这里不硬 import(planner_tools 缺失时要能退回 JSON 模式)。
PLANNER_MAX_TURNS = 8


def _planner_scheduling_block(self: Engine, task: Any) -> str:
    """planner 每轮追加的【调度】块（rnet / norma_python 共用）。"""
    try:
        from .agent_loop import Budget
        from .scheduling import scheduling_block

        budget = None
        runtimes = getattr(self, "_runtimes", None)
        if isinstance(runtimes, dict):
            loop = getattr(runtimes.get(str(getattr(task, "id", ""))), "agent_loop", None)
            budget = getattr(loop, "budget", None)
        if budget is None:
            budget = Budget.for_task(self, task)
        return scheduling_block(_db_of(self), task, budget)
    except Exception as exc:  # noqa: BLE001 - 调度摘要失败不影响规划
        log.debug("[planner] 调度摘要失败: %s", exc)
        return ""


def _planner_system_prompt(self: Engine, task: Any, goal: str, workdir: str) -> str:
    """渲染 planner 的系统提示。

    优先用 ARTEX 原文(``worker_render.planner_system``:段 A + 中间产物规约);
    渲染失败时回落到内置短提示(此时模型输出 JSON 仍能被兜底解析)。
    """
    try:
        from ..agent.worker_render import planner_system

        prompt = planner_system(goal, self.data_dir, workdir)
        # 段 [D]：可用技能清单（与 worker 同一套机制，可见性按 planner）
        try:
            from ..kernel.tools.skill import skills_prompt_block_for_agent

            prompt += skills_prompt_block_for_agent(_db_of(self), "planner")
        except Exception:  # noqa: BLE001
            pass
        # 段 [E]：任务范围纪律（代码注入，固定放系统提示最尾部）
        try:
            from ..agent.worker_render import scope_discipline_block

            prompt += scope_discipline_block(
                *_scope_discipline_targets(_db_of(self), getattr(task, "id", 0))
            )
        except Exception:  # noqa: BLE001
            pass
        # 段 [F]：已安装的武器清单（只列 installed=true，空则不加）
        try:
            from ..agent.worker_render import weapon_block

            block = weapon_block([], db=_db_of(self))
            if block:
                prompt += "\n\n" + block
        except Exception:  # noqa: BLE001
            pass
        # 段 [G]：调度状态（并发/队列/预算/剩余）
        scheduling = _planner_scheduling_block(self, task)
        if scheduling:
            prompt += "\n\n" + scheduling
        return prompt
    except Exception as exc:  # noqa: BLE001 - 模板异常不能阻断规划
        log.warning("[planner] 渲染 ARTEX planner 系统提示失败,回落内置提示: %s", exc)
        try:
            from ..agent.worker_render import weapon_block

            block = weapon_block([], db=_db_of(self))
            prompt = PLANNER_SYSTEM + (("\n\n" + block) if block else "")
        except Exception:  # noqa: BLE001
            prompt = PLANNER_SYSTEM
        scheduling = _planner_scheduling_block(self, task)
        if scheduling:
            prompt += "\n\n" + scheduling
        return prompt


def _planner_toolset(self: Engine, task: Any, store: Any) -> tuple[list[Any], Any]:
    """构造 planner 工具集;模块不可用时返回 ``([], None)``(退回 JSON 模式)。"""
    try:
        from .planner_tools import planner_tools as build_tools
    except Exception as exc:  # noqa: BLE001
        log.warning("[planner] planner_tools 不可用,退回 JSON 模式: %s", exc)
        return [], None
    try:
        return build_tools(self, task, store)
    except Exception as exc:  # noqa: BLE001
        log.warning("[planner] 构造 planner 工具失败,退回 JSON 模式: %s", exc)
        return [], None


def _planner_user_prompt(
    store: Any, task: Any, triggers: list[Any] | None = None
) -> str:
    """本轮 user 输入:开场白 + 态势快照 + 收尾判定(失败回落旧 JSON 模板)。

    末尾**代码注入**事实可信度说明（不改 ARTEX 四段模板）：收尾兜底写的
    ``truncated=true`` 事实没有 activity 核对，planner 必须按存疑处理。
    """
    try:
        from .planner_tools import build_planner_wakeup

        text = build_planner_wakeup(store, task, triggers)
        if text.strip():
            return text.rstrip() + "\n\n" + TRUNCATED_FACT_TRUST_NOTE
    except Exception as exc:  # noqa: BLE001
        log.warning("[planner] 渲染 wake-up 失败,回落 JSON 模板: %s", exc)
    fallback = PLANNER_TEMPLATE.format(
        goal=str(getattr(task, "goal", "") or "(未设置)"),
        overview=_graph_overview(store),
    )
    return fallback + "\n\n" + TRUNCATED_FACT_TRUST_NOTE


def _compactor_for(self: Engine, task: Any, profile: Any) -> Any:
    """取/建该任务的 ``Compactor``(provider 用当前 LLM 配置)。

    对应 Go ``chat.go`` 里把 ``compactionConfig(window)`` 传给 agent；Python
    没有 agent 配置对象，所以按任务缓存一个，避免每轮 planner 都重建客户端。
    """
    from ..agent.compaction import COMPRESSION_MAX_TOKENS, Compactor

    key = "%s:%s" % (getattr(task, "id", ""), getattr(profile, "id", ""))
    with self._lock:
        cached = self._compactors.get(key)
    if cached is not None:
        return cached
    try:
        from ..kernel.llm import LLMClient

        client = LLMClient(
            format=str(getattr(profile, "format", "") or "openai"),
            base_url=str(getattr(profile, "base_url", "") or ""),
            api_key=str(getattr(profile, "api_key", "") or ""),
            model=str(getattr(profile, "model", "") or ""),
            proxy=str(getattr(profile, "proxy", "") or ""),
            max_tokens=COMPRESSION_MAX_TOKENS,
        )
        compactor = Compactor(
            client,
            model=str(getattr(profile, "model", "") or ""),
            background=True,
        )
    except Exception as exc:  # noqa: BLE001 - 压缩不可用不能挡住规划
        log.warning("[planner] 构造 Compactor 失败: %s", exc)
        return None
    with self._lock:
        self._compactors[key] = compactor
    return compactor


def _maybe_compact(self: Engine, task: Any, store: Any, profile: Any) -> None:
    """planner 每轮维护冷戳，达阈值时后台压缩(对应 ARTEX ``OnPlannerRound``)。"""
    compactor = self._compactor_for(task, profile)
    if compactor is None:
        return
    try:
        result = compactor.on_planner_round(store)
        if result.triggered:
            log.info(
                "[compaction] task %s round=%s uncompressed=%d active=%d scheduled=%s",
                getattr(task, "id", "?"),
                result.round_no,
                result.uncompressed,
                result.active_digests,
                result.scheduled,
            )
    except Exception as exc:  # noqa: BLE001 - 压缩失败不能打断规划
        log.warning("[compaction] task %s 触发失败: %s", getattr(task, "id", "?"), exc)


def _call_planner(
    self: Engine,
    task: Any,
    store: Any,
    triggers: list[Any] | None = None,
    *,
    final: bool = False,
) -> PlannerDecision:
    """调内核做一次规划 —— **工具式**(与 ARTEX 一致),JSON 输出仅作兜底。

    ``final=True`` 是任务超时收尾的终局判定轮：只允许读图和证明目标，不允许
    新增意图/提示/纠偏；prompt 会注入 planner 的任务超时收尾词。
    """
    profile = _llm_config(self.manager, task)
    if profile is None or not profile.api_key:
        raise EngineError("没有可用的 LLM 配置")

    # ARTEX planner.go:360:每轮 planner 唤醒都先维护冷戳/轮次，达阈值就后台压缩。
    # 同步部分只有几条查询；LLM 压缩在 Compactor 的后台线程里跑。
    self._maybe_compact(task, store, profile)

    workdir = _workdir_for(task, self.data_dir)
    goal = str(getattr(task, "goal", "") or "(未设置)")
    system = _planner_system_prompt(self, task, goal, workdir)
    tools, state = _planner_toolset(self, task, store)
    if final:
        allowed = {
            "prove_goal",
            "goal_met",
            "list_goals",
            "graph_overview",
            "list_findings",
            "list_facts",
            "node_detail",
            "list_assets",
            "get_worker_output",
        }
        tools = [tool for tool in tools if tool.name in allowed]
    names = [str(getattr(tool, "name", "") or "") for tool in tools]
    prompt = _planner_user_prompt(store, task, triggers)
    if final:
        try:
            final_tail, _final_turns = task_timeout_wrapup_for(
                _db_of(self), "planner", TASK_TIMEOUT_WRAPUP_FALLBACK
            )
        except Exception:  # noqa: BLE001 - 收尾词失败不阻断终局判定
            final_tail = TASK_TIMEOUT_WRAPUP_FALLBACK
        prompt += (
            "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】："
            + str(final_tail or "")
        )
    # 记忆注入（代码注入，不改 ARTEX 模板）：planner 每轮注入 top-k LTM + STM flow，
    # 并写 memory_injections 台账。失败只降级为空块，不影响规划。
    try:
        from ..memory.inject import build_injection

        prompt += "\n\n" + build_injection(
            store, getattr(task, "id", 0), layer="planner", target="planner"
        )
    except Exception as exc:  # noqa: BLE001
        log.debug("[planner] 记忆注入失败: %s", exc)
    request = KernelRequest(
        prompt=prompt,
        system=[system],
        format=str(getattr(profile, "format", "") or "openai"),
        base_url=str(getattr(profile, "base_url", "") or ""),
        api_key=str(getattr(profile, "api_key", "") or ""),
        model=str(getattr(profile, "model", "") or ""),
        proxy=str(getattr(profile, "proxy", "") or ""),
        # 工具式:给模型多轮「调工具 → 看结果 → 再收尾」的机会。
        max_turns=(
            _agent_max_turns(_db_of(self), "planner") if tools else 1
        ),
        workdir=workdir,
        tools=names,
        permission_mode="bypass" if tools else "plan",
        # 内核后端:每次 run 重新解析(任务级 > 全局 setting > 默认),切换不用重启。
        kernel_backend=resolve_for(_db_of(self), task),
        # 原生内核用它选角色与事件 layer；其它后端忽略。
        agent_key="planner",
        layer="agent",
    )
    runtime = self._runtimes.get(str(task.id))
    # settle 一开始就会置位 runtime.cancel 以便打断在跑的 worker/Bash；终局
    # 判定轮必须**不受它影响**，否则收尾时最后一次 LLM 判定会被自己取消。
    effective_cancel = (
        None if final else (runtime.cancel if runtime is not None else None)
    )
    if not self.begin_task_operation(str(task.id)):
        raise EngineError("任务正在删除，无法启动 planner")
    if runtime is not None:
        with runtime.lock:
            runtime.llm_calls += 1
    try:
        from ..kernel.tools.custom import temporary_tools

        with temporary_tools(tools), cancel_scope(effective_cancel):
            result = run_once(
                request,
                cancel_event=effective_cancel,
            )
    finally:
        if runtime is not None:
            with runtime.lock:
                runtime.llm_calls = max(0, runtime.llm_calls - 1)
        self.dec_inflight(str(task.id))

    if result.error:
        raise EngineError(f"planner 内核报错: {result.error}")
    decision = _parse_planner_json(result.text)
    if state is not None:
        if state.goal_met:
            decision.goal_met = True
            decision.reason = state.reason or decision.reason
        if state.created_intents:
            # 工具已把意图写进库:JSON 兜底里的 new_intents 不再重复创建。
            decision.tool_intents = len(state.created_intents)
            decision.new_intents = []
    if final:
        # 终局轮禁止产新意图：即使模型绕过工具输出 JSON，也不落库。
        decision.new_intents = []
        decision.tool_intents = 0
        # 终局轮必须产出可用的结论：要么 goal_met，要么至少调过判定工具，
        # 要么给出可解析的 JSON 决策。三者都没有 → 当作调用失败，让上层
        # 重试一次后走 goal 状态兜底，而不是白跑一轮终局。
        if (
            not decision.goal_met
            and not result.tool_calls
            and not decision.parsed_json
        ):
            raise EngineError("终局 planner 没有返回可解析的结论")
    if not decision.raw.strip() and not (decision.tool_intents or decision.goal_met):
        raise EngineError("planner 没有返回任何文本")
    return decision


def _first_line(text: str, limit: int) -> str:
    """单行预览:去空白、取第一行、按字符截断。对应 Go ``capture.go:firstLine``。"""
    value = str(text or "").strip()
    for sep in ("\r", "\n"):
        index = value.find(sep)
        if index >= 0:
            value = value[:index]
            break
    return value if len(value) <= limit else value[:limit] + "…"


def _record_worker_tool_activity(
    store: Any,
    task: Any,
    worker: str,
    intent_id: int,
    event: Any,
    tool_names: dict[str, str],
) -> None:
    """把内核的 tool_use / tool_result 事件写进探索图 ``activity`` 表。

    字段对应 ARTEX ``agent/capture.go`` 的 capture 逻辑:

    - ``tool_use``:Kind/Tool/ToolUseID,Summary = ``工具名 + firstLine(入参,200)``,
      Detail = 原始入参 JSON;
    - ``tool_result``:Kind/Tool(用 tool_use_id 回查)/ToolUseID/IsError,
      Summary = ``firstLine(输出,200)``,Detail = 完整输出
      (1500 字截断由触发器调度器的 TRIGGER_CONTEXT_LIMIT 在拼消息时做,与 ARTEX 一致)。

    写库失败只记日志 —— 活动审计不能反过来把 worker 弄崩。
    """
    kind = str(getattr(event, "kind", "") or "")
    if kind not in ("tool_use", "tool_result", "usage"):
        return
    try:
        from ..db.exploration import Activity

        node_id = int(intent_id) if int(intent_id) > 0 else None
        if kind == "usage":
            # ARTEX agent/capture.go 会把每轮采样写进 activity(kind="usage")，
            # 用来算单任务/单意图的 token 消耗。以前这里直接 return，台账全空。
            # KernelEvent 把用量放在扁平字段上（input_tokens/output_tokens/...）
            def _num(*keys: str) -> int:
                for key in keys:
                    try:
                        value = getattr(event, key, None)
                    except Exception:  # noqa: BLE001
                        value = None
                    if value not in (None, ""):
                        try:
                            return int(value)
                        except (TypeError, ValueError):
                            continue
                return 0

            input_tokens = _num("input_tokens", "prompt_tokens")
            output_tokens = _num("output_tokens", "completion_tokens")
            cache_read = _num("cache_read_tokens")
            cache_write = _num("cache_write_tokens")
            store.append_activity(
                Activity(
                    id=0,
                    node_id=node_id,
                    worker=str(worker or ""),
                    kind="usage",
                    tool="",
                    summary=(
                        "tokens in=%d out=%d cache_r=%d cache_w=%d"
                        % (input_tokens, output_tokens, cache_read, cache_write)
                    ),
                    detail="",
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_read_tokens=cache_read,
                    cache_write_tokens=cache_write,
                )
            )
            return
        if kind == "tool_use":
            tool = str(getattr(event, "name", "") or "")
            raw_input = getattr(event, "input", None)
            if isinstance(raw_input, str):
                input_text = raw_input
            else:
                try:
                    input_text = json.dumps(raw_input, ensure_ascii=False)
                except (TypeError, ValueError):
                    input_text = str(raw_input or "")
            tool_use_id = str(
                getattr(event, "id", "") or getattr(event, "tool_use_id", "") or ""
            )
            if tool_use_id:
                tool_names[tool_use_id] = tool
            store.append_activity(
                Activity(
                    id=0,
                    node_id=node_id,
                    worker=worker,
                    kind="tool_use",
                    tool=tool,
                    tool_use_id=tool_use_id,
                    summary=f"{tool} {_first_line(input_text, 200)}",
                    detail=input_text,
                )
            )
        else:
            tool_use_id = str(getattr(event, "tool_use_id", "") or "")
            output = str(getattr(event, "text", "") or "")
            store.append_activity(
                Activity(
                    id=0,
                    node_id=node_id,
                    worker=worker,
                    kind="tool_result",
                    tool=tool_names.get(tool_use_id, ""),
                    tool_use_id=tool_use_id,
                    is_error=bool(getattr(event, "is_error", False)),
                    summary=_first_line(output, 200),
                    detail=output,
                )
            )
    except Exception as exc:  # noqa: BLE001 —— 写活动失败不能让 worker 崩
        log.warning(
            "[worker %s] task %s 写工具活动失败: %s",
            worker,
            getattr(task, "id", "?"),
            exc,
        )


def _write_fallback_fact(
    store: Any,
    intent_id: int,
    worker: str,
    text: str,
    *,
    stopped: bool = False,
) -> int:
    """收尾兜底文本写回：**只有该意图 0 次 tool_use 时才允许进探索图**。

    兜底文本是“收尾模型说了什么”，不是“执行观察到的结论”。意图只要执行过
    工具，一律不写 fact（文本只走 ``activity(kind='result')``），避免把
    “本轮没干活”概括成“整个意图没干活”去污染 planner。

    允许写时固定 ``confidence="inferred"`` + ``truncated=true``：这是兜底推断，
    不是直接观察。返回写入的 fact id；未写返回 0。
    """
    if store is None or int(intent_id or 0) <= 0:
        return 0
    text = str(text or "").strip()
    if not text:
        return 0
    try:
        from .fact_tools import intent_tool_use_count

        count = int(intent_tool_use_count(store, int(intent_id)))
    except Exception as exc:  # noqa: BLE001 - 对账失败宁可不写
        log.warning("[worker %s] 意图 #%d 兜底对账失败,不写 fact: %s", worker, intent_id, exc)
        return 0
    if count > 0:
        log.info(
            "[worker %s] 意图 #%d 有 %d 次工具调用，兜底文本不写 fact（仅 result activity）",
            worker,
            intent_id,
            count,
        )
        return 0
    payload: dict[str, Any] = {
        "text": text,
        "summary": text[:200],
        "intent_id": int(intent_id),
        # 兜底写回没有新的观察，只能是推断。
        "confidence": "inferred",
        # 保留标记：planner 注入段据此按存疑处理。
        "truncated": True,
    }
    if stopped:
        payload["stopped"] = True
    try:
        return int(
            store.add_node("fact", payload, 50, "confirmed", str(worker or "worker"), None)
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("[worker %s] 兜底写 fact 失败: %s", worker, exc)
        return 0


#: worker 代理环境变量的进程级引用计数(多个 worker 并发时安全叠加/还原)。
#: Windows 的环境变量是**大小写不敏感**的(``HTTP_PROXY`` 与 ``http_proxy``
#: 是同一个变量),所以引用计数/原始值都按大写归一;实际写入仍保留两种拼写
#: (POSIX 上工具可能只读小写)。
_ENV_LOCK = threading.Lock()
_ENV_COUNTS: dict[str, int] = {}
_ENV_ORIGINAL: dict[str, str | None] = {}
_ENV_KEYS: dict[str, set[str]] = {}


def _traffic_service(engine: Any) -> Any:
    """取本引擎挂的抓包服务(engine.traffic 优先,其次 manager.traffic)。"""
    service = getattr(engine, "traffic", None)
    if service is None:
        service = getattr(getattr(engine, "manager", None), "traffic", None)
    return service


def _traffic_endpoint(engine: Any) -> tuple[str, str]:
    """返回 ``(proxy_addr, ca_cert)``;抓包关/未启动时都是 ``""``。"""
    service = _traffic_service(engine)
    if service is None:
        return "", ""
    try:
        proxy_addr = str(getattr(service, "proxy_addr", "") or "")
    except Exception:  # noqa: BLE001
        proxy_addr = ""
    try:
        ca_cert = str(getattr(service, "ca_cert_path", "") or "")
    except Exception:  # noqa: BLE001
        ca_cert = ""
    return proxy_addr, ca_cert


def _proxy_env_pairs(env: list[str]) -> list[tuple[str, str]]:
    """``"KEY=VALUE"`` 列表 → ``(KEY, VALUE)`` 列表(坏项丢弃)。"""
    pairs: list[tuple[str, str]] = []
    for item in env or []:
        key, sep, value = str(item).partition("=")
        if sep and key:
            pairs.append((key, value))
    return pairs


def _push_env(pairs: list[tuple[str, str]]) -> None:
    """把代理/CA 环境变量叠加到进程环境(引用计数,并发 worker 安全)。"""
    if not pairs:
        return
    with _ENV_LOCK:
        for key, value in pairs:
            norm = key.upper()  # Windows 环境变量大小写不敏感,按大写归一
            keys = _ENV_KEYS.get(norm)
            if keys is None:
                keys = set()
                _ENV_KEYS[norm] = keys
            if norm not in _ENV_COUNTS:
                _ENV_COUNTS[norm] = 0
                _ENV_ORIGINAL[norm] = os.environ.get(key)
            _ENV_COUNTS[norm] += 1
            keys.add(key)
            os.environ[key] = value


def _pop_env(pairs: list[tuple[str, str]]) -> None:
    """撤销 ``_push_env``;最后一个持有者恢复原值。"""
    if not pairs:
        return
    with _ENV_LOCK:
        for key, _value in pairs:
            norm = key.upper()
            count = _ENV_COUNTS.get(norm, 0) - 1
            if count > 0:
                _ENV_COUNTS[norm] = count
                continue
            _ENV_COUNTS.pop(norm, None)
            original = _ENV_ORIGINAL.pop(norm, None)
            exact_keys = _ENV_KEYS.pop(norm, set()) or {key}
            for exact in exact_keys:
                if original is None:
                    os.environ.pop(exact, None)
                else:
                    os.environ[exact] = original


class _ToolServerShim:
    """给 fact/asset 工具用的 server 适配器。

    这两个模块只认 ``server.db`` 或**可调用**的 ``server.pg()``；Engine 本身
    没有 ``db``，Manager.pg 又是属性不是方法，所以不能直接传 engine/manager。
    """

    def __init__(self, db: Any) -> None:
        self._db = db

    def pg(self) -> Any:
        return self._db


def _worker_custom_tools(engine: Engine, task: Any, name: str) -> list[Any]:
    """worker 可用的宿主工具:写回三件套 + traffic_* (+ 交互式 shell)。

    任何一段装配失败只降级对应的那一组,不影响其它工具,也不拖垮 worker。
    """

    tools: list[Any] = []
    tool_db = _db_of(engine)
    tool_server = _ToolServerShim(tool_db) if tool_db is not None else None

    # 1) report_finding(漏洞登记) —— 触发器链路的触发源
    try:
        from .worker_tools import worker_tools

        tools.extend(worker_tools(engine, task.id, worker=name))
    except Exception as exc:  # noqa: BLE001
        log.warning("[worker] report_finding 装配失败: %s", exc)

    # 1b) 写回工具：record_fact / insert_assets。
    # 这两个是 ARTEX worker 的写回主通道；缺了它们，worker 和收尾轮都只能
    # 在文字里说“我没法写回”，事实/资产永远落不了库。
    if tool_server is not None:
        for label, factory in (
            ("record_fact", "record_fact_tool"),
            ("insert_assets", "insert_assets_tool"),
        ):
            try:
                if label == "record_fact":
                    from .fact_tools import record_fact_tool

                    built = record_fact_tool(
                        tool_server, int(task.id), worker=name
                    )
                else:
                    from .asset_tools import insert_assets_tool

                    built = insert_assets_tool(tool_server, int(task.id))
                if built is not None:
                    tools.append(built)
                else:
                    log.warning("[worker] %s 未装配（无 DB/store）", label)
            except Exception as exc:  # noqa: BLE001
                log.warning("[worker] %s 装配失败: %s", label, exc)
    else:
        log.warning("[worker] record_fact/insert_assets 未装配（无 DB）")

    # 2) traffic 只读工具 —— **抓包关闭时不注册**(模型不该看到必然失败的工具)。
    # 注意门槛是"抓包开关",不是 proxy_addr:抓包关但配了 global_proxy 时
    # proxy_addr 非空(worker 仍要出网),但流量不会被记录。
    service = _traffic_service(engine)
    capture_on = False
    if service is not None:
        try:
            capture_on = bool(getattr(service, "capture_enabled", False))
        except Exception:  # noqa: BLE001
            capture_on = False
    if capture_on:
        try:
            from .traffic_tools import traffic_tools

            tools.extend(traffic_tools(engine, task.id))
        except Exception as exc:  # noqa: BLE001
            log.warning("[worker] traffic 工具装配失败: %s", exc)
    else:
        log.debug("[worker] 抓包关闭,不注册 traffic_* 工具")

    # 3) 交互式 shell(仅在 agent 开启 interactive_shell 时)
    try:
        from .assembly import (
            DecorateTool,
            bashInteractiveShellNote,
            decorate_bash_description,
            interactive_shell_enabled,
        )
        from .shell_tools import shell_session_tools

        db = getattr(getattr(engine, "manager", None), "pg", None)
        agent = _agent_row(db, "worker")
        if interactive_shell_enabled(agent):
            shell_tools = shell_session_tools(engine, task.id)
            tools.extend(shell_tools)
            # Bash 的描述要追加交互式 shell 说明(ARTEX 原文),否则模型不知道该用
            # shell_* 而不是普通 Bash。用 DecorateTool 包一层,避免改全局共享实例。
            base_bash = collect(["Bash"]).get("Bash")
            if base_bash is not None and shell_tools:
                decorated = decorate_bash_description(
                    base_bash.description,
                    interactive_shell=True,
                    shell_tools_available=True,
                )
                if decorated.endswith(bashInteractiveShellNote):
                    tools.append(
                        DecorateTool(base_bash, description=decorated)
                    )
    except Exception as exc:  # noqa: BLE001
        log.warning("[worker] shell 工具装配失败: %s", exc)

    return tools


def _agent_row(db: Any, agent_key: str) -> Any:
    """读 agent 行(用于交互式 shell 开关)。查不到返回 None。"""
    if db is None:
        return None
    try:
        getter = getattr(db, "get_agent_by_key", None)
        if callable(getter):
            return getter(agent_key)
    except Exception:  # noqa: BLE001
        return None
    return None


#: 收尾阶段（settlement）的内置默认提示词，按 agent key 索引。
#: 原文来自 ARTEX ``agent/wrapup.go`` / ``agent/worker.go``。
WRAPUP_DEFAULTS: dict[str, str] = {
    "worker": (
        "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次："
        "(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、"
        "探索结论/事实用 record_fact、确认漏洞用 report_finding；"
        "(2) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论"
        "（这句会作为本次运行的结果展示，务必输出）。"
    ),
    "planner": (
        "你本轮规划的步数即将用尽——注意只是【这一轮】结束，系统之后仍会随态势变化"
        "再次唤醒你继续规划，并非任务终止，你无需在此收束整个规划。请把本轮已经想清楚"
        "的结论落地、别让这一轮白跑，但也【不要为了收尾硬凑意图】（本轮 0 个意图仍是"
        "完全正常的结果）：(1) 若已判断出【当前就该派发】的探索方向，用一次 add_intent "
        "批量提交；(2) 对已被某发现/事实证明达成的目标，调 prove_goal 标记 met；"
        "(3) 若识别出需要分步的串行利用链，用 TodoWrite 记下。做完直接结束本轮，无需输出总结文本。"
    ),
    "mainagent": (
        "你的步数即将用尽，本次交互就要结束。不要再发起新的探索/操作。"
        "请**单独用一句话纯文本**向用户总结当前进展、关键结论，以及建议的下一步。"
    ),
}

#: 收尾轮的写回纪律：**代码注入**到收尾 prompt 尾部，不改 ARTEX 四段模板。
#: 收尾轮禁止整意图级否定，且只能写 inferred（本轮没有新的工具输出）。
WRAPUP_WRITEBACK_DISCIPLINE = (
    "【写回纪律】\n"
    "- 只能写你在本意图【实际执行过】的证据支撑的结论；evidence 必须是命令 + 关键输出片段\n"
    "- 不要写\"本意图未执行/尚未采集\"这类整意图级否定；本轮确实没做事就直接结束，不写事实\n"
    "- 收尾轮没有新命令输出，confidence 只能是 inferred"
)

#: 收尾兜底写回的 fact 带 ``truncated=true``；planner 注入段据此降权。
TRUNCATED_FACT_TRUST_NOTE = (
    "【事实可信度】标了 truncated=true 的事实是收尾兜底写的，未经 activity 核对，按存疑处理。"
)

#: 收尾阶段默认轮数预算（ARTEX ``wrapupTurnDefaults`` 均为 10）。
WRAPUP_TURNS_DEFAULT = 10

#: 收尾阶段禁用的工具：只许「写回」，不许继续探测。
WRAPUP_DISABLED_TOOLS: frozenset[str] = frozenset(
    {"Bash", "WebFetch", "traffic_search", "traffic_get", "traffic_blob"}
)

#: agents.task_timeout_wrapup_prompt 未配置时的兜底文案。
TASK_TIMEOUT_WRAPUP_FALLBACK = (
    "整个任务已到点即将结束（不是只这一轮）。不要再发起任何新的探测。"
    "请把已经识别到的资产用 insert_assets 写回、结论用 record_fact 写回、"
    "确认的漏洞用 report_finding 登记，然后用一句话总结。"
)


def _wrapup_agent_key(name: str) -> str:
    """把 work#1 / planner / worker 统一成 agent key。"""
    key = str(name).split("#")[0].strip() or "worker"
    if key in ("work", "planner", ""):
        return "worker" if key == "work" else (key or "worker")
    return key


def task_timeout_wrapup_for(
    db: Any, agent_key: str, fallback: str = TASK_TIMEOUT_WRAPUP_FALLBACK
) -> tuple[str, int]:
    """读取任务超时收尾配置：prompt 非空覆盖，max_turns>0 覆盖。"""
    prompt = str(fallback or "")
    turns = 0
    try:
        getter = getattr(db, "get_agent_by_key", None)
        if callable(getter):
            agent = getter(agent_key)
            if agent is not None:
                text = str(
                    getattr(agent, "task_timeout_wrapup_prompt", "") or ""
                ).strip()
                if text:
                    # 复用 ARTEX 的 resolveTaskTimeoutWrapup 语义（DB 非空优先）；
                    # 空配置仍用本文件的历史硬编码兜底。
                    try:
                        from ..agent.wrapup import resolve_task_timeout_wrapup

                        prompt = resolve_task_timeout_wrapup(
                            agent_key, lambda _key, _text=text: (_text, True)
                        )
                    except Exception:  # noqa: BLE001
                        prompt = text
                value = int(
                    getattr(agent, "task_timeout_wrapup_max_turns", 0) or 0
                )
                if value > 0:
                    turns = value
    except Exception:  # noqa: BLE001 - 配置读不到不能拖垮收尾
        pass
    return prompt, turns



def wrapup_prompt_for(db: Any, agent_key: str) -> str:
    """DB 覆盖优先，否则内置默认；未知 agent 走通用文案。"""
    try:
        getter = getattr(db, "get_agent_by_key", None)
        if callable(getter):
            agent = getter(agent_key)
            text = str(getattr(agent, "wrapup_prompt", "") or "").strip()
            if text:
                return text
    except Exception:  # noqa: BLE001
        pass
    return WRAPUP_DEFAULTS.get(agent_key) or (
        "你即将因预算耗尽被终止。请先把已完成但未落库的结果写回，"
        "再**单独用一句话纯文本**总结你做了什么、得到哪些关键结论。"
    )


def wrapup_turns_for(db: Any, agent_key: str) -> int:
    """DB 覆盖（>0）优先，否则 10 轮。"""
    try:
        getter = getattr(db, "get_agent_by_key", None)
        if callable(getter):
            agent = getter(agent_key)
            value = int(getattr(agent, "wrapup_max_turns", 0) or 0)
            if value > 0:
                return value
    except Exception:  # noqa: BLE001
        pass
    return WRAPUP_TURNS_DEFAULT


#: 未配置时的兜底：0 = 不限（严格对齐 ARTEX ``agents.max_turns``）。
DEFAULT_WORKER_MAX_TURNS = 0


def _db_of(engine: Any) -> Any:
    """取 engine 的 DB 句柄。

    ``Manager`` 上只有 ``pg``（没有 ``db`` 属性），以前这里直接读 ``.db``，
    于是恒返回 None —— 连带 agents.max_turns / wrapup_prompt / wrapup_max_turns /
    技能可见性全被忽略。
    """
    manager = getattr(engine, "manager", None)
    db = getattr(engine, "db", None)
    if db is not None:
        return db
    if manager is not None:
        # Manager.pg 是**属性**（DB 对象），也可能被实现成方法，两种都兼容。
        pg = getattr(manager, "pg", None)
        if callable(pg):
            try:
                pg = pg()
            except Exception:  # noqa: BLE001
                pg = None
        if pg is not None:
            return pg
        db = getattr(manager, "db", None)
    return db


def _task_scope_empty(db: Any, task_id: Any) -> bool:
    """任务是否没有任何 task_scope 行（查不到表/值按「非空」处理，避免误拦）。"""
    if db is None:
        return False
    try:
        tid = int(task_id or 0)
        if tid <= 0:
            return False
        count = db.fetch_val(
            "SELECT COUNT(*) FROM task_scope WHERE task_id=%s", (tid,)
        )
        return int(count or 0) == 0
    except Exception:  # noqa: BLE001 - 旧库缺表时不贸然拦截
        return False


def _scope_discipline_targets(db: Any, task_id: Any) -> tuple[list[str], list[str]]:
    """任务 scope 里的 (域名, 显式 IP/CIDR)；开关关闭/无 scope 返回空。"""
    if db is None:
        return [], []
    try:
        raw, ok = db.get_setting("scope_discipline")
        from ..agent.worker_render import scope_discipline_enabled

        if ok and not scope_discipline_enabled(raw):
            return [], []
    except Exception:  # noqa: BLE001
        pass
    try:
        tid = int(task_id or 0)
        if tid <= 0:
            return [], []
        rows = db.fetch_all(
            "SELECT kind, COALESCE(domain,''), COALESCE(net::text,'') FROM task_scope "
            "WHERE task_id=%s ORDER BY kind, domain, net",
            (tid,),
        )
    except Exception:  # noqa: BLE001
        return [], []
    domains: list[str] = []
    networks: list[str] = []
    for kind, domain, net in rows or []:
        value = str(domain or "").strip()
        if value and value not in domains:
            domains.append(value)
            continue
        net_value = str(net or "").strip()
        if str(kind or "") in ("ip", "cidr") and net_value and net_value not in networks:
            networks.append(net_value)
    return domains, networks


def _scope_discipline_domains(db: Any, task_id: Any) -> list[str]:
    """兼容旧调用：只返回域名。"""
    return _scope_discipline_targets(db, task_id)[0]


def _visible_skills(db: Any, agent_key: str) -> list[str] | None:
    """该 agent 启用的技能名；查不到返回 None（表示不限制）。

    真实 DB 方法是 ``agent_skill_names(agent_id)``（``agent_skill_visibility``
    表按 agent_id 存）。之前这里调的是一个不存在的方法，导致永远返回 None、
    可见性过滤整体失效。
    """
    try:
        agent = db.get_agent_by_key(agent_key) if callable(getattr(db, "get_agent_by_key", None)) else None
        if agent is None:
            return None
        agent_id = int(getattr(agent, "id", 0) or 0)
        if agent_id <= 0:
            return None
        getter = getattr(db, "agent_skill_names", None)
        if callable(getter):
            return [str(n) for n in (getter(agent_id) or [])]
        # 兜底：直接查表
        rows = db.fetch_all(
            "SELECT skill_name FROM agent_skill_visibility WHERE agent_id=%s AND enabled",
            (agent_id,),
        ) or []
        return [str(r[0]) for r in rows]
    except Exception:  # noqa: BLE001
        return None


def _agent_max_turns(db: Any, agent_key: str) -> int:
    """读 ``agents.max_turns``；0 = 不限。读不到返回 0（严格对齐 ARTEX）。"""
    try:
        getter = getattr(db, "get_agent_by_key", None)
        if callable(getter):
            agent = getter(agent_key)
            if agent is not None:
                return int(getattr(agent, "max_turns", 0) or 0)
    except Exception:  # noqa: BLE001
        pass
    return 0


def _ensure_wrapup_writeback_tools(
    engine: Any, task: Any, name: str, custom_tools: list[Any] | None
) -> list[Any]:
    """收尾轮兜底：保证三个写回工具一定在作用域内。

    正常路径 ``_worker_custom_tools`` 已经装配；这里再兜一次，防止调用方
    （历史代码/测试）传了空 custom_tools，模型在收尾时看不见写回工具。
    """
    tools = list(custom_tools or [])
    existing = {str(getattr(tool, "name", "") or "") for tool in tools}
    db = _db_of(engine)
    if db is None:
        return tools
    shim = _ToolServerShim(db)
    task_id = int(getattr(task, "id", 0) or 0)

    if "record_fact" not in existing:
        try:
            from .fact_tools import record_fact_tool

            built = record_fact_tool(shim, task_id, worker=name)
            if built is not None:
                tools.append(built)
                existing.add("record_fact")
        except Exception as exc:  # noqa: BLE001
            log.warning("[wrapup] record_fact 兜底装配失败: %s", exc)

    if "insert_assets" not in existing:
        try:
            from .asset_tools import insert_assets_tool

            built = insert_assets_tool(shim, task_id)
            if built is not None:
                tools.append(built)
                existing.add("insert_assets")
        except Exception as exc:  # noqa: BLE001
            log.warning("[wrapup] insert_assets 兜底装配失败: %s", exc)

    if "report_finding" not in existing:
        try:
            from .worker_tools import report_finding_tool

            built = report_finding_tool(engine, task_id, worker=name)
            if built is not None:
                tools.append(built)
                existing.add("report_finding")
        except Exception as exc:  # noqa: BLE001
            log.warning("[wrapup] report_finding 兜底装配失败: %s", exc)

    return tools


def _wrapup_intent_activity_count(db: Any, task: Any, intent_id: int) -> int:
    """收尾开始时该意图已有的 ``tool_use`` 数（排除 record_fact 自身）。"""
    if db is None or int(intent_id or 0) <= 0:
        return 0
    try:
        exp_id = int(getattr(task, "exploration_id", 0) or 0)
        if exp_id <= 0:
            return 0
        from .fact_tools import intent_tool_use_count

        return int(intent_tool_use_count(db.exploration(exp_id), int(intent_id)))
    except Exception as exc:  # noqa: BLE001 - 统计失败不能挡住收尾
        log.warning("[wrapup] 统计意图 #%s 的 tool_use 失败: %s", intent_id, exc)
        return 0


def _bind_wrapup_fact_tool(
    engine: Any,
    task: Any,
    name: str,
    custom_tools: list[Any] | None,
    intent_id: int,
) -> list[Any]:
    """给收尾轮的 ``record_fact`` 注入收尾上下文。

    正常 worker 路径的 shim 没有 ``_wrapup_intent_id``；这里重建一个带
    ``_wrapup_intent_id`` / ``_wrapup_activity_count`` 的 shim 并替换同名工具，
    让 fact_tools 能识别“这是收尾轮写的”并套用额外规则。
    """
    tools = list(custom_tools or [])
    db = _db_of(engine)
    task_id = int(getattr(task, "id", 0) or 0)
    if db is None or task_id <= 0:
        return tools
    try:
        from .fact_tools import record_fact_tool

        count = _wrapup_intent_activity_count(db, task, int(intent_id or 0))
        shim = _ToolServerShim(db)
        shim._wrapup_intent_id = int(intent_id or 0)  # type: ignore[attr-defined]
        shim._wrapup_activity_count = int(count)  # type: ignore[attr-defined]
        built = record_fact_tool(shim, task_id, worker=name)
    except Exception as exc:  # noqa: BLE001
        log.warning("[wrapup %s] 注入收尾上下文失败: %s", name, exc)
        return tools
    if built is None:
        return tools
    out: list[Any] = []
    replaced = False
    for tool in tools:
        if str(getattr(tool, "name", "") or "") == "record_fact":
            # 同名工具只保留注入后的这一个；重复项直接丢弃。
            if not replaced:
                out.append(built)
                replaced = True
            continue
        out.append(tool)
    if not replaced:
        out.append(built)
    return out


def run_wrapup(
    engine: Any,
    task: Any,
    name: str,
    intent_payload: dict[str, Any],
    result: Any,
    *,
    workdir: str,
    system_prompt: str,
    custom_tools: list[Any],
    prompt_override: str = "",
    max_turns_override: int = 0,
    extra_prompt: str = "",
    intent_id: int = 0,
) -> str:
    """跑一次收尾轮（settlement），返回收尾文本。

    对应 ARTEX 的 harness Settlement：预算耗尽后注入收尾提示词，
    禁用探测类工具，只允许把结果写回，然后输出一句总结。
    """
    db = _db_of(engine)
    # 名字是 "work#1"（worker 线程），agent key 是 "worker"
    agent_key = _wrapup_agent_key(name)
    prompt_text = (
        str(prompt_override or "").strip()
        or wrapup_prompt_for(db, agent_key)
    )
    turns = (
        int(max_turns_override)
        if int(max_turns_override or 0) > 0
        else wrapup_turns_for(db, agent_key)
    )
    profile = _llm_config(getattr(engine, "manager", None), task)
    if profile is None or not getattr(profile, "api_key", ""):
        return ""

    tail = str(getattr(result, "text", "") or "").strip()
    context = []
    summary = str(intent_payload.get("summary") or intent_payload.get("title") or "")
    if summary:
        context.append("本次意图：" + summary[:400])
    if tail:
        context.append("你已经产出的内容（截断到 2000 字）：\n" + tail[-2000:])
    if extra_prompt and extra_prompt.strip() != prompt_text.strip():
        context.append(extra_prompt)
    prompt = prompt_text + ("\n\n" + "\n\n".join(context) if context else "")
    # 收尾纪律：代码注入到 prompt 尾部（ARTEX 四段模板本身一字不改）。
    prompt = prompt.rstrip() + "\n\n" + WRAPUP_WRITEBACK_DISCIPLINE

    custom_tools = _ensure_wrapup_writeback_tools(engine, task, name, custom_tools)
    custom_tools = _bind_wrapup_fact_tool(
        engine, task, name, custom_tools, int(intent_id or 0)
    )
    names = [
        n
        for n in _worker_tool_names(custom_tools)
        if n not in WRAPUP_DISABLED_TOOLS and not n.startswith("shell_")
    ]
    required = ("record_fact", "insert_assets", "report_finding")
    missing = [n for n in required if n not in names]
    if missing:
        log.warning("[wrapup %s] 收尾轮缺少写回工具: %s", name, ", ".join(missing))
    request = KernelRequest(
        prompt=prompt,
        system=[system_prompt],
        format=str(getattr(profile, "format", "") or "openai"),
        base_url=str(getattr(profile, "base_url", "") or ""),
        api_key=str(getattr(profile, "api_key", "") or ""),
        model=str(getattr(profile, "model", "") or ""),
        proxy=str(getattr(profile, "proxy", "") or ""),
        max_turns=max(1, turns),
        workdir=workdir,
        tools=names,
        permission_mode="bypass",
        kernel_backend=resolve_for(_db_of(engine), task),
        agent_key="worker-report",
        layer="worker",
    )
    text = ""
    try:
        for event in _with_custom_tools(custom_tools, request):
            if getattr(event, "kind", "") == "text":
                text += getattr(event, "text", "") or ""
            elif getattr(event, "kind", "") == "result":
                if getattr(event, "text", "") and not text:
                    text = str(event.text)
                if getattr(event, "error", ""):
                    log.warning("[wrapup %s] 收尾轮报错: %s", name, str(event.error)[:200])
    except Exception as exc:  # noqa: BLE001
        log.warning("[wrapup %s] 收尾轮异常: %s", name, exc)
        return ""
    return text.strip()


def _worker_max_turns(db: Any, task: Any, name: str) -> int:
    """取 worker 的步数预算。

    优先级：``agents.max_turns``（按角色 key 查，0=不限）> 角色默认 > 任务级 >
    内置默认。三角色各自独立，不再共用 ``work#1`` 的名字。
    """
    role_key = str(name or "").split("#")[0].strip()
    candidates = ([role_key] if role_key else []) + ["worker"]
    for agent_key in candidates:
        try:
            getter = getattr(db, "get_agent_by_key", None)
            if not callable(getter):
                break
            agent = getter(agent_key)
            if agent is None:
                continue
            value = int(getattr(agent, "max_turns", 0) or 0)
            if value > 0:
                return value
        except Exception:  # noqa: BLE001
            continue
    # 角色默认（三角色独立预算；agents 表没配角色行时用）。
    role_defaults = {
        "worker-recon": 40,
        "worker-exploit": 40,
        "worker-report": 20,
    }
    if role_key in role_defaults:
        return role_defaults[role_key]
    try:
        task_value = int(getattr(task, "max_turns", 0) or 0)
        if task_value != 0:
            return task_value
    except Exception:  # noqa: BLE001
        pass
    return DEFAULT_WORKER_MAX_TURNS


def _worker_tool_names(custom_tools: list[Any]) -> list[str]:
    """worker 下发给模型的工具名:内置文件工具 + 自定义工具(去重)。"""
    names = ["Read", "Write", "LS", "Glob", "Grep", "Bash", "Skill", "report_finding"]
    for tool in custom_tools:
        tool_name = str(getattr(tool, "name", "") or "")
        if tool_name and tool_name not in names:
            names.append(tool_name)
    return names


def _with_custom_tools(
    custom_tools: list[Any], request: Any, *, cancel_event: Any = None
) -> Any:
    """在 temporary_tools 作用域内流式产出内核事件。"""
    if not custom_tools:
        return run_events(request, cancel_event=cancel_event)
    from ..kernel.tools.custom import temporary_tools

    return _stream_in_scope(custom_tools, request, cancel_event=cancel_event)


def _stream_in_scope(
    custom_tools: list[Any], request: Any, *, cancel_event: Any = None
) -> Any:
    """把 temporary_tools 的生命周期包在生成器上(不能在 yield from 外层 with)。"""
    from ..kernel.tools.custom import temporary_tools

    with temporary_tools(custom_tools):
        yield from run_events(request, cancel_event=cancel_event)


def _call_worker(self: Engine, task: Any, intent_id: int, name: str, payload: dict[str, Any]) -> KernelResult:
    """调内核执行一个意图(有完整工具)。"""
    profile = _llm_config(self.manager, task)
    if profile is None or not profile.api_key:
        raise EngineError("没有可用的 LLM 配置")
    # 覆盖 _llm_config 装的 main 捕获器:worker run 的快照挂在意图父级下。
    _arm_side_capture(self.manager, task, profile, intent_id=int(intent_id))

    title = str(payload.get("title") or payload.get("summary") or f"意图 #{intent_id}")
    detail = str(payload.get("detail") or payload.get("text") or title)
    runtime = self._runtimes.get(str(task.id))
    ctx_role, ctx_session, ctx_history = _worker_context_values()
    # ---- worker 三分：线程局部 > AgentLoop 的 runtime 字段 > 意图显式 role > 文本推断。
    try:
        from ..agent.roles import infer_worker_role

        role_key = (
            ctx_role
            or str(getattr(runtime, "agent_role", "") or "")
            or str(payload.get("agent_role") or "")
            or infer_worker_role(title, detail)
        )
    except Exception:  # noqa: BLE001 - 角色推断失败按 recon 处理
        role_key = "worker-recon"
    session_id = (
        ctx_session
        or str(getattr(runtime, "agent_session_id", "") or "")
        or name
    )
    history = ctx_history or str(getattr(runtime, "agent_history", "") or "")
    prompt = WORKER_TEMPLATE.format(
        goal=str(getattr(task, "goal", "") or "(未设置)"),
        title=title[:200],
        detail=detail[:4000],
    )
    # 独立会话上下文：session id 每轮都下发（即使还没有历史），roles 之间互不串号。
    prompt += "\n\n【本角色历史（独立会话 %s）】\n%s" % (
        session_id,
        history[-2000:].strip() or "(新会话，无历史)",
    )
    steer = self._drain_steer(intent_id)
    if steer:
        prompt += f"\n\n【用户的新指示】\n{steer}\n"
    # 记忆注入：worker 每意图开始注入 top-k LTM + STM flow，并写注入台账。
    try:
        from ..memory.inject import build_injection

        prompt += "\n\n" + build_injection(
            self._store(task), getattr(task, "id", 0), layer="worker", target=role_key
        )
    except Exception as exc:  # noqa: BLE001
        log.debug("[worker] 记忆注入失败: %s", exc)

    # 抓包环境:代理地址/CA 来自 TrafficService(抓包关时都是 "")。
    proxy_addr, ca_cert = _traffic_endpoint(self)
    workdir = _workdir_for(task, self.data_dir)
    env_pairs: list[tuple[str, str]] = []
    try:
        from ..agent.worker_render import proxy_env as render_proxy_env
        from ..agent.worker_render import worker_system

        system_prompt = worker_system(proxy_addr, ca_cert, self.data_dir, workdir)
        if sys.platform == "win32" and proxy_addr:
            system_prompt += WINDOWS_TLS_NOTE
        # 段 [D]：可用技能清单（代码注入，不可编辑）
        try:
            from ..kernel.tools.skill import skills_prompt_block_for_agent

            system_prompt += skills_prompt_block_for_agent(_db_of(self), "worker")
        except Exception as exc:  # noqa: BLE001
            log.debug("[worker] 技能段注入失败: %s", exc)
        # 段 [E]：任务范围纪律（代码注入，固定放系统提示最尾部）
        try:
            from ..agent.worker_render import scope_discipline_block

            system_prompt += scope_discipline_block(
                *_scope_discipline_targets(_db_of(self), getattr(task, "id", 0))
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("[worker] 范围纪律段注入失败: %s", exc)
        env_pairs = _proxy_env_pairs(render_proxy_env(proxy_addr, ca_cert))
    except Exception as exc:  # noqa: BLE001 - 提示词/环境渲染失败不能拖垮 worker
        log.warning("[worker] 渲染 ARTEX worker 系统提示失败,回落内置: %s", exc)
        system_prompt = WORKER_SYSTEM

    # 自定义工具通道:宿主工具(report_finding / traffic_* / shell_*)经 temporary_tools
    # 注册进内核。装配失败时自动降级,不影响内置工具。
    custom_tools = _worker_custom_tools(self, task, name)
    # report 角色追加 reporter 工具（update_finding_report 等），让三角色工具集
    # 真正不同；装配失败只降级该组。
    if role_key == "worker-report":
        try:
            from .reporter_tools import reporter_tools

            db = _db_of(self)
            if db is not None:
                existing = {str(getattr(tool, "name", "") or "") for tool in custom_tools}
                for tool in reporter_tools(_ToolServerShim(db), task.id):
                    name_text = str(getattr(tool, "name", "") or "")
                    if name_text and name_text not in existing:
                        custom_tools.append(tool)
                        existing.add(name_text)
        except Exception as exc:  # noqa: BLE001
            log.warning("[worker] report 角色 reporter 工具装配失败: %s", exc)

    # 段 [F]：已安装的武器清单（只列 installed=true，空则不加）
    try:
        from ..agent.worker_render import weapon_block

        block = weapon_block(_worker_tool_names(custom_tools), db=_db_of(self))
        if block:
            system_prompt += "\n\n" + block
    except Exception as exc:  # noqa: BLE001
        log.debug("[worker] 武器段注入失败: %s", exc)

    request = KernelRequest(
        prompt=prompt,
        system=[system_prompt],
        format=str(getattr(profile, "format", "") or "openai"),
        base_url=str(getattr(profile, "base_url", "") or ""),
        api_key=str(getattr(profile, "api_key", "") or ""),
        model=str(getattr(profile, "model", "") or ""),
        proxy=str(getattr(profile, "proxy", "") or ""),
        max_turns=_worker_max_turns(_db_of(self), task, role_key),
        workdir=workdir,
        tools=_worker_tool_names(custom_tools),
        permission_mode="bypass",
        kernel_backend=resolve_for(_db_of(self), task),
        # 原生内核按 AgentLoop 设置的阶段角色选提示词/白名单。
        agent_key=role_key,
        layer="worker",
    )
    # 独立会话审计：三个角色各自一个 session id，验收/排障直接看 activity。
    try:
        self._emit_activity(
            task,
            role_key,
            "text",
            "session=%s role=%s tools=%s"
            % (session_id, role_key, ",".join(sorted(set(_worker_tool_names(custom_tools))))),
        )
    except Exception:  # noqa: BLE001
        pass
    if runtime is not None:
        with runtime.lock:
            runtime.llm_calls += 1
    store = self._store(task)
    tool_names: dict[str, str] = {}
    result = KernelResult()
    _push_env(env_pairs)
    if not self.begin_task_operation(str(task.id)):
        _pop_env(env_pairs)
        raise EngineError("任务正在删除，无法启动 worker")
    try:
        # 流式消费:每个 tool_use/tool_result 立刻写 activity(触发器调度器要读),
        # 同时按 run_once 的同一套规则累加结果,保持 _run_intent 的契约不变。
        # cancel_scope:让 Bash 工具在前台执行期间也能看到任务取消信号
        # (settle/pause 时立刻杀子进程树,而不是等前台 300s 上限)。
        with cancel_scope(runtime.cancel if runtime is not None else None):
            for event in _with_custom_tools(
                custom_tools,
                request,
                cancel_event=runtime.cancel if runtime is not None else None,
            ):
                if store is not None:
                    # usage 事件也要落 activity（token 台账）
                    _record_worker_tool_activity(
                        store, task, name, intent_id, event, tool_names
                    )
                result.events.append(event)
                if event.kind == "text":
                    result.text += event.text
                elif event.kind == "usage":
                    result.usage_events.append(event)
                elif event.kind == "tool_use":
                    result.tool_calls.append(event)
                elif event.kind == "tool_result":
                    result.tool_results.append(event)
                elif event.kind == "result":
                    result.reason = event.reason
                    result.turns = event.turns
                    if event.error:
                        result.error = event.error
                    if event.text and not result.text:
                        result.text = event.text
        return result
    finally:
        _pop_env(env_pairs)
        if runtime is not None:
            with runtime.lock:
                runtime.llm_calls = max(0, runtime.llm_calls - 1)
        self.dec_inflight(str(task.id))

Engine._compactor_for = _compactor_for    # type: ignore[attr-defined]
Engine._maybe_compact = _maybe_compact    # type: ignore[attr-defined]
Engine._call_planner = _call_planner   # type: ignore[attr-defined]
Engine._call_worker = _call_worker     # type: ignore[attr-defined]

__all__ = [
    "DEBOUNCE_SECONDS",
    "Engine",
    "EngineError",
    "MIN_PLAN_HEARTBEAT_SECONDS",
    "MAX_TRACKED_TASKS",
    "PLANNER_MAX_TURNS",
    "PLANNER_SYSTEM",
    "PlannedIntent",
    "PlannerDecision",
    "TaskRuntime",
    "WORKER_SYSTEM",
    "WORKER_IDLE_SECONDS",
    "_ENV_COUNTS",
    "_ENV_KEYS",
    "_ENV_LOCK",
    "_ENV_ORIGINAL",
    "_pop_env",
    "_proxy_env_pairs",
    "_push_env",
    "_traffic_endpoint",
    "_traffic_service",
]

# ================================================================ 就绪判定
# 对应 。前端靠这个显示"LLM 未配置"并禁用启动按钮。

def _engine_ready(self: Engine) -> bool:
    """全局就绪:是否存在可用的 LLM 配置。"""
    if not self._kernel_ok:
        return False
    try:
        profile = self.manager.pg.active_profile()
    except Exception:  # noqa: BLE001
        return False
    return profile is not None and bool(getattr(profile, "api_key", ""))

def _engine_ready_for(self: Engine, task: Any) -> bool:
    """该任务是否就绪。

    Go 按任务绑定的 provider 链判定;Python 侧简化成"任务能解析出配置"。
    """
    if not self._kernel_ok:
        return False
    try:
        return _llm_config(self.manager, task) is not None
    except Exception:  # noqa: BLE001
        return False


def _engine_ready_reason(self: Engine, task: Any) -> str:
    """返回不能启动的原因；空串表示可以启动。

    取值：``kernel_unavailable`` / ``no_llm`` / ``no_scope`` /
    ``store_missing`` / ``admission``。
    """
    if not self._kernel_ok:
        return "kernel_unavailable"
    try:
        if _llm_config(self.manager, task) is None:
            return "no_llm"
    except Exception:  # noqa: BLE001
        return "no_llm"
    if self._store(task) is None:
        return "store_missing"
    if _task_scope_empty(_db_of(self), getattr(task, "id", 0)):
        return "no_scope"
    try:
        if self._admission_blocks(task):
            return "admission"
    except Exception as exc:  # noqa: BLE001
        log.warning("[engine] task %s 准入判断失败，按放行处理: %s", getattr(task, "id", "?"), exc)
    return ""


Engine.ready = _engine_ready          # type: ignore[attr-defined]
Engine.ready_for = _engine_ready_for  # type: ignore[attr-defined]
Engine.ready_reason = _engine_ready_reason  # type: ignore[attr-defined]

__all__ += ["_llm_config"]
# ================================================================ 任务启动序列
# 对应 的 launchTask / startTaskEngine。
# Go 的顺序:seed 根资产 → 可选种子意图 → admitTask → createGoals(LLM 分解目标)
# → engine.Run。**关键是目标节点必须先就绪**,否则 planner 抢在 goal 之前跑,
# 会看到"没有 open 目标"从而走 goalless 分支直接收尾。

#: 目标分解的系统提示词：ARTEX ``goalsDefaultTmpl`` + ``goalsScopeTail`` 逐字拼接。
#:
#: ``goalsScopeTail`` 在 ARTEX 里由代码按 ``add_task_scope`` 工具可用性条件追加；
#: Python 侧 3 个工具常驻（见 ``server/goal_tools.py``），所以这里无条件拼接，行为等价。
#: 工具已接入 ``_split_goals``（``temporary_tools`` 作用域）；弱模型不使用工具时仍
#: 走 ``GOAL_SPLIT_TEMPLATE`` 的 JSON 契约兜底。
GOAL_SPLIT_SYSTEM = GOALS_DEFAULT_TMPL + GOALS_SCOPE_TAIL

GOAL_SPLIT_TEMPLATE = """【任务描述】
{description}

【原始目标】
{goal}

【你的职责】
把上面的内容拆成 1-4 条具体、可验证的测试目标。输出严格 JSON（不要 ``` 围栏）：

{{
  "goals": [
    {{"text": "一句可判定的目标", "vuln_class": "可选的漏洞类别，没有就留空"}}
  ]
}}

【规则】
- 每条目标都要能明确判断达成还是没达成
- 不要写继续测试、深入分析这类无法判定的空话
- 1-4 条,宁少勿滥
"""

def _strip_json_fence(text: str) -> str:
    """剥掉 ``` 围栏。"""
    value = (text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    return value

def _extract_json_object(text: str) -> dict[str, Any] | None:
    """从文本里抽出第一个平衡的 {...} 并解析。"""
    value = _strip_json_fence(text)
    start = value.find("{")
    if start < 0:
        return None
    depth = 0
    end = -1
    for index in range(start, len(value)):
        char = value[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    if end < 0:
        return None
    try:
        payload = json.loads(value[start:end])
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None

def _split_goals(
    engine: Engine, task: Any, description: str, goal: str, *, strict: bool = False
) -> tuple[list[dict[str, Any]], bool]:
    """用内核把任务目标拆成若干条。失败退化为"把目标原文当一条"。

    ``strict=True`` 时不再吞掉 LLM 失败（供启动前补目标使用），
    失败直接抛异常，让调用方落 failed + LLM 不可用。

    对应 Go 的 ``createGoals``。返回 ``(goals, written_by_tool)``:

    - ``written_by_tool=True``:模型走了 ``set_goals`` 工具,目标**已由工具落库**
      (与 ARTEX 一致),``launch_task`` 不要再写一遍;
    - ``False``:模型没用工具/只回了 JSON,``goals`` 由调用方负责落库(JSON 兜底)。
    """
    fallback = [{"text": (goal or description or "完成本任务").strip(), "vuln_class": ""}]
    profile = _llm_config(engine.manager, task)
    if profile is None or not profile.api_key:
        if strict:
            raise RuntimeError("没有可用的 LLM 配置")
        return fallback, False

    tools: Any = None
    try:
        from .goal_tools import goal_split_tools

        tools = goal_split_tools(engine.manager, int(getattr(task, "id", 0) or 0))
    except Exception as exc:  # noqa: BLE001
        log.warning("[launch] task %s 目标工具装配失败: %s", getattr(task, "id", "?"), exc)
        tools = None
    tool_names = [tool.name for tool in tools] if tools else []

    prompt = GOAL_SPLIT_TEMPLATE.format(
        description=(description or "(未提供)").strip(),
        goal=(goal or "(未提供)").strip(),
    )
    request = KernelRequest(
        prompt=prompt,
        system=[GOAL_SPLIT_SYSTEM],
        format=str(getattr(profile, "format", "") or "openai"),
        base_url=str(getattr(profile, "base_url", "") or ""),
        api_key=str(getattr(profile, "api_key", "") or ""),
        model=str(getattr(profile, "model", "") or ""),
        proxy=str(getattr(profile, "proxy", "") or ""),
        # ARTEX 的拆解给足回合(抽约束 → 登记范围 → 拆目标各需一次工具调用)，
        # 避免模型在 set_goals 之前被 max_turns 截断。
        max_turns=8,
        workdir=_workdir_for(task, engine.data_dir),
        tools=tool_names,
        # ARTEX 拆解会话用 ModeBypass；3 个工具是纯写库工具，不做路径检查。
        permission_mode="bypass",
        kernel_backend=resolve_for(_db_of(engine), task),
        agent_key="planner",
        layer="agent",
    )
    try:
        if tools:
            from ..kernel.tools.custom import temporary_tools

            with temporary_tools(list(tools)):
                result = run_once(request)
        else:
            result = run_once(request)
    except Exception as exc:  # noqa: BLE001
        if strict:
            raise
        log.warning("[launch] task %s 目标拆解失败: %s", getattr(task, "id", "?"), exc)
        return fallback, False

    if tools is not None and tools.goals:
        # 工具已经直接落库(ARTEX set_goals 语义)；返回 specs 仅供调用方播报活动。
        return list(tools.goals)[:4], True

    reason = str(getattr(result, "reason", "") or "")
    error = str(getattr(result, "error", "") or "")
    if error or reason in ("error", "cancelled"):
        message = error or ("LLM 调用失败（%s）" % (reason or "unknown"))
        if strict:
            raise RuntimeError(message)
        log.warning("[launch] task %s 目标拆解失败: %s", getattr(task, "id", "?"), message)
        return fallback, False

    payload = _extract_json_object(result.text or "")
    if payload is None:
        if strict:
            raise RuntimeError("LLM 未返回可解析的目标（空响应或非 JSON）")
        return fallback, False
    items = payload.get("goals")
    if not isinstance(items, list):
        return fallback, False
    goals: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            goals.append({"text": item.strip(), "vuln_class": ""})
        elif isinstance(item, dict):
            goal_text = str(item.get("text") or "").strip()
            if goal_text:
                goals.append(
                    {"text": goal_text, "vuln_class": str(item.get("vuln_class") or "").strip()}
                )
    return goals[:4] or fallback, False

def launch_task(engine: Engine, task: Any) -> tuple[bool, str]:
    """建任务后的启动序列:写目标节点 → 启动引擎。对应 ``launchTask``。

    返回 ``(ok, reason)``；``reason`` 为空表示已启动，否则取值为
    ``store_missing`` / ``kernel_unavailable`` / ``no_llm`` / ``no_scope`` /
    ``admission``。未就绪时**不做目标拆解**，任务保留在库里。
    """
    reason = engine.ready_reason(task)
    if reason:
        log.info("[launch] task %s 未启动: %s", getattr(task, "id", "?"), reason)
        return False, reason
    store = engine._store(task)
    if store is None:
        return False, "store_missing"
    description = str(getattr(task, "description", "") or "")
    goal = str(getattr(task, "goal", "") or "")

    if getattr(task, "direct_first_intent", False):
        # 首轮直派：创建时已经写好 open intent。这里跳过目标拆解（那也是一次
        # planner 调用），直接启动引擎让 worker 认领；planner 之后照常接管。
        log.info("[launch] task %s 首轮直派：跳过目标拆解，直接交给 worker", task.id)
        if engine.run(task):
            return True, ""
        return False, engine.ready_reason(task) or "admission"

    goals, written_by_tool = _split_goals(engine, task, description, goal)
    if not written_by_tool:
        # 模型没用工具 → 由这里落库(JSON 兜底)。工具路径已由 set_goals 直接写库，
        # 不能再写一遍，否则目标会翻倍。
        for item in goals:
            payload: dict[str, Any] = {"text": item["text"], "summary": item["text"]}
            if item.get("vuln_class"):
                payload["vuln_class"] = item["vuln_class"]
            try:
                store.add_goal(payload, "planner")
            except Exception as exc:  # noqa: BLE001
                log.warning("[launch] task %s 写目标失败: %s", task.id, exc)
    if goals:
        engine._emit_activity(task, "planner", "round", "第 0 轮目标拆解")
        for item in goals:
            engine._emit_activity(task, "planner", "text", item["text"])

    if engine.run(task):
        return True, ""
    return False, engine.ready_reason(task) or "admission"

__all__ += [
    "GOAL_SPLIT_SYSTEM",
    "GOAL_SPLIT_TEMPLATE",
    "_extract_json_object",
    "_split_goals",
    "_strip_json_fence",
    "launch_task",
]

# ================================================================ 任务操作准入
# 对应 的 registerTaskRoutines / StopTask 与 beginTaskOperation /
# decInflight。Go 用 sync.Map 里的 *int64 做在飞计数;这里用一把锁 + dict。

def _bump_inflight_locked(engine: Engine, task_id: str, delta: int) -> int:
    """调整在飞计数(调用方需持锁)。"""
    current = engine._inflight.get(task_id, 0) + delta
    if current <= 0:
        engine._inflight.pop(task_id, None)
        return 0
    engine._inflight[task_id] = current
    return current

def _engine_begin_task_operation(self: Engine, task_id: str) -> bool:
    """准入一次任务写操作。删除中则拒绝。对应 ``beginTaskOperation``。

    调用方必须在结束时调 ``dec_inflight``(或 ``begin/dec`` 成对),否则删除
    会一直等不到静默。
    """
    with self._lock:
        if task_id in self._deleting:
            return False
        _bump_inflight_locked(self, task_id, 1)
        return True

def _engine_dec_inflight(self: Engine, task_id: str) -> None:
    """释放一次准入。对应 ``decInflight``。"""
    with self._lock:
        _bump_inflight_locked(self, task_id, -1)

def _engine_inflight(self: Engine, task_id: str) -> int:
    """读在飞计数。"""
    with self._lock:
        return self._inflight.get(task_id, 0)

# ---------------------------------------------------------------- Go 命名别名
# 有些 handler 是按 Go 的驼峰名写的,这里统一提供,避免调用点各写一套。

Engine.beginTaskOperation = _engine_begin_task_operation  # type: ignore[attr-defined]
Engine.decInflight = _engine_dec_inflight                # type: ignore[attr-defined]
Engine.dec_inflight = _engine_dec_inflight               # type: ignore[attr-defined]
Engine.begin_task_operation = _engine_begin_task_operation  # type: ignore[attr-defined]
Engine.inflight = _engine_inflight                       # type: ignore[attr-defined]

Engine.IsDeleting = Engine.is_deleting                   # type: ignore[attr-defined]
Engine.IsPaused = Engine.is_paused                       # type: ignore[attr-defined]
Engine.Started = Engine.started                          # type: ignore[attr-defined]
Engine.LastActivity = Engine.last_activity               # type: ignore[attr-defined]
Engine.ActiveLLMCalls = Engine.active_llm_calls          # type: ignore[attr-defined]
Engine.Pause = Engine.pause                              # type: ignore[attr-defined]
Engine.Resume = Engine.resume                            # type: ignore[attr-defined]
Engine.Run = Engine.run                                  # type: ignore[attr-defined]
Engine.StopTask = Engine.stop_task                       # type: ignore[attr-defined]
Engine.WaitTaskQuiescent = Engine.wait_quiescent          # type: ignore[attr-defined]
Engine.wait_task_quiescent = Engine.wait_quiescent        # type: ignore[attr-defined]
Engine.ControlWork = lambda self, intent_id, action: self.control_work(intent_id, action)  # type: ignore[attr-defined]
Engine.SteerWork = lambda self, intent_id, msg: self.steer_work(intent_id, msg)  # type: ignore[attr-defined]
Engine.Ready = Engine.ready                              # type: ignore[attr-defined]
Engine.ReadyFor = Engine.ready_for                       # type: ignore[attr-defined]

__all__ += [
    "_engine_begin_task_operation",
    "_engine_dec_inflight",
    "_engine_inflight",
]