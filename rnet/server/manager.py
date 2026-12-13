"""任务注册表:内存里的 Task 与 Manager。

对应 ARTEX ``server/manager.go``的**注册表部分**——任务加载、快照、
查找、活跃任务、分类变更、通知事件队列。

**PARTIAL**:本文件只做**注册表**。以下依赖 engine / traffic / guard / intercept
的部分未翻译,调用处保持"不影响 API 契约"的退化:

- ``ReplaceTaskLLMProfiles``(链修订号推进)
- ``ApplyTaskAdmission`` / ``EnqueueTask`` / ``DequeueTask``(调度)
- ``DeleteTask``(分级删除 + 文件暂存)
- ``SetWebSearch`` / ``SetGlobalProxy``(出站配置)
- ``Notify*`` 只累积事件,不唤醒 planner(没有 debounce 循环)
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from ..db.db import DB
from ..db.tasks import Task as DBTask

def _clone_optional(value: int | None) -> int | None:
    return None if value is None else int(value)

def _unix_or_zero(value: datetime | None) -> int:
    return int(value.timestamp()) if value is not None else 0

def _unix_nano_or_zero(value: datetime | None) -> int:
    """微秒精度的时间戳 → 纳秒(Go 的 QueuedAt 用纳秒保证 FIFO 顺序)。"""
    return int(value.timestamp() * 1_000_000_000) if value is not None else 0

@dataclass(slots=True)
class TaskLifecycleState:
    """任务生命周期状态的一致快照。

    调用方必须用 ``lifecycle_snapshot()`` / ``update_lifecycle()``,任务发布之后
    **不要**直接读写 Task 上的对应字段。
    """

    name: str = ""
    pinned_at: int = 0
    status: str = ""
    paused: bool = False
    queued: bool = False
    queued_at: int = 0
    queue_mode: str = ""
    completed_at: int = 0
    first_run_at: int = 0
    deadline_at: int = 0
    source_task_ids: list[int] = field(default_factory=list)
    company_ids: list[int] = field(default_factory=list)
    category_id: int | None = None
    category_name: str = ""

@dataclass(slots=True)
class TaskLLMState:
    """任务的 LLM 链快照。"""

    profile_id: int | None = None
    profile_ids: list[int] = field(default_factory=list)
    active_id: int | None = None
    chain_revision: int = 0
    failover_state: str = ""
    failover_reason: str = ""

class Task:
    """一个运行时任务。

    ``lifecycle`` 与 ``llm`` 两组可变字段各自有锁;快照读、条件写,避免读到
    "状态改了一半"的中间值。
    """

    def __init__(self, **fields: Any) -> None:
        # 不可变/创建后只读的字段
        self.id: str = str(fields.get("id", ""))
        self.exp_id: int = int(fields.get("exp_id", 0) or 0)
        self.description: str = str(fields.get("description", "") or "")
        self.goal: str = str(fields.get("goal", "") or "")
        self.created_at: int = int(fields.get("created_at", 0) or 0)
        self.parent_ref: str = str(fields.get("parent_ref", "") or "")
        self.timeout_seconds: int = int(fields.get("timeout_seconds", 0) or 0)
        self.plan_heartbeat_seconds: int = int(fields.get("plan_heartbeat_seconds", 0) or 0)
        self.coverage_enabled: bool = bool(fields.get("coverage_enabled", False))
        #: 首轮直派：创建时已经写好 open intent，启动时跳过目标拆解。
        self.direct_first_intent: bool = bool(fields.get("direct_first_intent", False))

        # lifecycle 组(由 lifecycle_lock 保护)
        self._lifecycle = TaskLifecycleState(
            name=str(fields.get("name", "") or ""),
            pinned_at=int(fields.get("pinned_at", 0) or 0),
            status=str(fields.get("status", "") or ""),
            paused=bool(fields.get("paused", False)),
            queued=bool(fields.get("queued", False)),
            queued_at=int(fields.get("queued_at", 0) or 0),
            queue_mode=str(fields.get("queue_mode", "") or ""),
            completed_at=int(fields.get("completed_at", 0) or 0),
            first_run_at=int(fields.get("first_run_at", 0) or 0),
            deadline_at=int(fields.get("deadline_at", 0) or 0),
            source_task_ids=list(fields.get("source_task_ids") or []),
            company_ids=list(fields.get("company_ids") or []),
            category_id=fields.get("category_id"),
            category_name=str(fields.get("category_name", "") or ""),
        )

        # llm 组(由 llm_lock 保护)
        self._llm = TaskLLMState(
            profile_id=fields.get("llm_profile_id"),
            profile_ids=list(fields.get("llm_profile_ids") or []),
            active_id=fields.get("active_llm_profile_id"),
            chain_revision=int(fields.get("llm_chain_revision", 0) or 0),
            failover_state=str(fields.get("llm_failover_state", "") or ""),
            failover_reason=str(fields.get("llm_failover_reason", "") or ""),
        )

        self.lifecycle_lock = threading.RLock()
        self.llm_lock = threading.RLock()
        self.trigger_lock = threading.Lock()
        self.pending_triggers: list[Any] = []
        #: 唤醒信号。Go 用 ``chan struct{}``;Python 用事件。
        self.notify_event = threading.Event()
        self.store: Any = fields.get("store")
        self.guard: Any = fields.get("guard")

    # ------------------------------------------------------------ lifecycle
    def lifecycle_snapshot(self) -> TaskLifecycleState:
        """读一份生命周期快照。"""
        with self.lifecycle_lock:
            state = self._lifecycle
            return TaskLifecycleState(
                name=state.name,
                pinned_at=state.pinned_at,
                status=state.status,
                paused=state.paused,
                queued=state.queued,
                queued_at=state.queued_at,
                queue_mode=state.queue_mode,
                completed_at=state.completed_at,
                first_run_at=state.first_run_at,
                deadline_at=state.deadline_at,
                source_task_ids=list(state.source_task_ids),
                company_ids=list(state.company_ids),
                category_id=state.category_id,
                category_name=state.category_name,
            )

    def update_lifecycle(self, update: Callable[[TaskLifecycleState], None]) -> None:
        """条件更新:拷贝 → 改 → 整体写回。"""
        if update is None:
            return
        with self.lifecycle_lock:
            state = self.lifecycle_snapshot()
            update(state)
            self._lifecycle = state

    # ------------------------------------------------------------ llm
    def llm_state_snapshot(self) -> TaskLLMState:
        """读一份 LLM 链快照。"""
        with self.llm_lock:
            state = self._llm
            return TaskLLMState(
                profile_id=state.profile_id,
                profile_ids=list(state.profile_ids),
                active_id=state.active_id,
                chain_revision=state.chain_revision,
                failover_state=state.failover_state,
                failover_reason=state.failover_reason,
            )

    def set_llm_state(
        self,
        profile_id: int | None,
        active_id: int | None,
        profile_ids: list[int],
        revision: int,
        state: str,
        reason: str,
    ) -> bool:
        """写 LLM 链;revision 比当前旧则拒绝。"""
        with self.llm_lock:
            if revision < self._llm.chain_revision:
                return False
            self._llm = TaskLLMState(
                profile_id=_clone_optional(profile_id),
                profile_ids=list(profile_ids or []),
                active_id=_clone_optional(active_id),
                chain_revision=int(revision),
                failover_state=str(state or ""),
                failover_reason=str(reason or ""),
            )
            return True

    # ------------------------------------------------------------ 通知
    def notify(self) -> None:
        """唤醒等待者。对应 。"""
        self.notify_event.set()

    def _append_trigger(self, event: Any) -> None:
        with self.trigger_lock:
            self.pending_triggers.append(event)
        self.notify_event.set()

    def notify_done(self, intent_id: int) -> None:
        self._append_trigger(("done", intent_id))

    def notify_finding(self, intent_id: int, summary: str) -> None:
        self._append_trigger(("finding", intent_id, summary))

    def notify_goal(self, texts: list[str]) -> None:
        self._append_trigger(("goal", list(texts)))

    def notify_hint(self, texts: list[str]) -> None:
        self._append_trigger(("hint", list(texts)))

    def notify_goal_deleted(self, text: str) -> None:
        self._append_trigger(("goal_deleted", text))

    def notify_goal_edited(self, old_text: str, new_text: str) -> None:
        self._append_trigger(("goal_edited", old_text, new_text))

    def notify_cancelled(self, intent_id: int, summary: str, reason: str) -> None:
        self._append_trigger(("cancelled", intent_id, summary, reason))

    def drain_triggers(self) -> list[Any]:
        """取出并清空累积的事件。对应 。"""
        with self.trigger_lock:
            events = list(self.pending_triggers)
            self.pending_triggers.clear()
        return events

def task_from_pg(db_task: DBTask, store: Any, interceptor: Any = None) -> Task:
    """db.Task → 运行时 Task。对应 。"""
    return Task(
        id=str(db_task.id),
        exp_id=db_task.exploration_id,
        name=db_task.name,
        category_id=db_task.category_id,
        category_name=db_task.category_name,
        pinned_at=_unix_or_zero(db_task.pinned_at),
        description=db_task.description,
        goal=db_task.goal,
        created_at=_unix_or_zero(db_task.created_at),
        paused=db_task.paused,
        queued=db_task.queued,
        queued_at=_unix_nano_or_zero(db_task.queued_at),
        queue_mode=db_task.queue_mode,
        completed_at=_unix_or_zero(db_task.completed_at),
        status=db_task.status,
        parent_ref=db_task.parent_ref,
        llm_profile_id=db_task.llm_profile_id,
        llm_profile_ids=list(db_task.llm_profile_ids),
        active_llm_profile_id=db_task.active_llm_profile_id,
        llm_chain_revision=db_task.llm_chain_revision,
        llm_failover_state=db_task.llm_failover_state,
        llm_failover_reason=db_task.llm_failover_reason,
        source_task_ids=list(db_task.source_task_ids),
        company_ids=list(db_task.company_ids),
        timeout_seconds=db_task.timeout_seconds,
        plan_heartbeat_seconds=db_task.plan_heartbeat_seconds,
        coverage_enabled=db_task.coverage_enabled,
        direct_first_intent=db_task.direct_first_intent,
        first_run_at=_unix_or_zero(db_task.first_run_at),
        deadline_at=_unix_or_zero(db_task.deadline_at),
        store=store,
    )

class Manager:
    """任务注册表( 的**注册表子集**)。

    刻意不含 traffic / enrich / interceptor / guard:那些依赖未翻译的包。
    ``pg`` 与 ``assets`` 是唯一的外部依赖。
    """

    def __init__(self, db: DB) -> None:
        self.pg = db
        self.assets = db.assets()
        self._mu = threading.RLock()
        self._task_state_mu = threading.RLock()
        #: 任务文件根目录(对应 Go 的 m.dir)。删除时用来定位 tasks/ 与 transcripts/。
        self.dir: str = str(__import__("os").path.join(__import__("os").getcwd(), "data"))
        self._tasks: dict[str, Task] = {}
        self._active: str = ""

    # ------------------------------------------------------------ 查询
    def task(self, task_id: str) -> tuple[Task | None, bool]:
        """按 id 取任务。对应 。"""
        with self._mu:
            task = self._tasks.get(str(task_id))
            return (task, True) if task is not None else (None, False)

    def active_task(self) -> Task | None:
        """当前活跃任务。"""
        with self._mu:
            if not self._active:
                return None
            return self._tasks.get(self._active)

    def set_active(self, task_id: str) -> bool:
        """设置活跃任务;不存在返回 False。"""
        with self._mu:
            if str(task_id) not in self._tasks:
                return False
            self._active = str(task_id)
            return True

    def resolve_task(self, raw: str) -> Task | None:
        """解析 ``?task=``:空或 ``active`` → 活跃任务;否则按 id 查。"""
        value = (raw or "").strip()
        if not value or value == "active":
            return self.active_task()
        task, _ok = self.task(value)
        return task

    def list(self) -> list[Task]:
        """全部任务(置顶在前,其余按 id 倒序)。"""
        with self._mu:
            tasks = list(self._tasks.values())
        tasks.sort(key=lambda t: (t.lifecycle_snapshot().pinned_at, int(t.id)), reverse=True)
        return tasks

    def load_existing(self) -> list[Task]:
        """从库加载全部存活任务到注册表。

        顺带做一次 finding_retests 的恢复（Go 在 ```` 调
        ``recoverFindingRetests``）：进程重启后，残留的 ``pending`` / ``running``
        复测行会撞上「每个 finding 只能有一条活动复测」的唯一索引，让那个
        finding **永远发起不了新复测**。恢复动作把它们标成 failed。
        """
        loaded: list[Task] = []
        for db_task in self.pg.list_tasks():
            store = self.pg.exploration(db_task.exploration_id)
            task = task_from_pg(db_task, store)
            with self._mu:
                self._tasks[task.id] = task
            loaded.append(task)

        recover = getattr(self.pg, "recover_finding_retests", None)
        if callable(recover):
            try:
                recover()
            except Exception as exc:  # noqa: BLE001
                # 恢复失败不该让整个加载过程失败 —— 任务注册表比复测恢复重要
                log.warning("[manager] recover_finding_retests 失败: %s", exc)

        return loaded

    # ------------------------------------------------------------ 创建
    def create_task_with_options(
        self, description: str, goal: str, opts: Any
    ) -> Task:
        """建任务并注册。"""
        db_task = self.pg.create_task_with_options(description, goal, opts)
        store = self.pg.exploration(db_task.exploration_id)
        task = task_from_pg(db_task, store)
        with self._mu:
            self._tasks[task.id] = task
        return task

    def create_task(
        self,
        description: str,
        goal: str,
        llm_profile_id: int | None = None,
        timeout_seconds: int = 0,
        plan_heartbeat_seconds: int = 0,
    ) -> Task:
        """便捷入口:单个 LLM 配置。"""
        from ..db.tasks import TaskCreateOptions

        return self.create_task_with_options(
            description,
            goal,
            TaskCreateOptions(
                llm_profile_ids=[llm_profile_id] if llm_profile_id is not None else [],
                timeout_seconds=timeout_seconds,
                plan_heartbeat_seconds=plan_heartbeat_seconds,
            ),
        )

    # ------------------------------------------------------------ 元数据
    def update_task_metadata(self, task_id: str, patch: Any) -> Task | None:
        """改列表元数据(不打断任何运行)。"""
        with self._task_state_mu:
            try:
                numeric_id = int(task_id)
            except (TypeError, ValueError):
                return None
            if numeric_id <= 0:
                return None
            try:
                self.pg.update_task(numeric_id, patch)
                db_task = self.pg.get_task(numeric_id)
            except Exception:  # noqa: BLE001
                return None
            if db_task is None:
                return None
            store = self.pg.exploration(db_task.exploration_id)
            task = task_from_pg(db_task, store)
            with self._mu:
                if task.id in self._tasks:
                    self._tasks[task.id] = task
            return task

    # ------------------------------------------------------------ 分类
    def rename_task_category(self, category_id: int, name: str) -> Any:
        """改名并刷新受影响任务的 category_name。"""
        category = self.pg.rename_task_category(category_id, name)
        with self._mu:
            tasks = list(self._tasks.values())
        for task in tasks:
            def _apply(state: TaskLifecycleState, cid: int = category_id, nm: str = name) -> None:
                if state.category_id == cid:
                    state.category_name = nm

            task.update_lifecycle(_apply)
        return category

    def delete_task_category(self, category_id: int) -> bool:
        """删分类并清掉受影响任务上的分类引用。"""
        deleted = self.pg.delete_task_category(category_id)
        if not deleted:
            return False
        with self._mu:
            tasks = list(self._tasks.values())
        for task in tasks:
            def _apply(state: TaskLifecycleState, cid: int = category_id) -> None:
                if state.category_id == cid:
                    state.category_id = None
                    state.category_name = ""

            task.update_lifecycle(_apply)
        return True

    def set_task_category(self, task_id: str, category_id: int | None) -> Any:
        """把任务移到某分类(或清空)。"""
        task, ok = self.task(task_id)
        if not ok or task is None:
            return None
        category = self.pg.set_task_category(int(task_id), category_id)
        name = getattr(category, "name", "") if category is not None else ""

        def _apply(state: TaskLifecycleState) -> None:
            state.category_id = category_id
            state.category_name = name if category_id is not None else ""

        task.update_lifecycle(_apply)
        return category

__all__ = [
    "Manager",
    "PauseUnavailable",
    "Task",
    "TaskLifecycleState",
    "TaskLLMState",
    "task_from_pg",
]
# ================================================================
# 本段:暂停/入队的持久化 + 内存镜像同步。

def _apply_task_pause(self: "Manager", task_id: str) -> None:
    """持久化"暂停"并同步内存句柄。对应 。

    条件更新:只有**未暂停且非终态**的任务会被改。改不动说明状态已经变了,
    回 ``PauseUnavailable`` 由调用方翻译成 409。
    """
    with self._task_state_mu:
        try:
            numeric_id = int(task_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid task id {task_id!r}") from exc
        row = self.pg.fetch_one(
            """UPDATE tasks
SET paused=true, queued=false, queued_at=NULL
WHERE id=%s AND deleted_at IS NULL AND paused=false
  AND status NOT IN ('done','failed','timeout','stopped')
RETURNING COALESCE(queue_mode,'')""",
            (numeric_id,),
        )
        if row is None:
            raise PauseUnavailable(f"task {task_id} is unavailable for pause")
        mode = str(row[0] or "")
        with self._mu:
            task = self._tasks.get(str(task_id))
            if task is not None:
                def _apply(state: TaskLifecycleState) -> None:
                    state.paused = True
                    state.queued = False
                    state.queued_at = 0
                    state.queue_mode = mode

                task.update_lifecycle(_apply)

def _apply_task_resume(self: "Manager", task_id: str) -> bool:
    """持久化"恢复"并同步内存句柄；任务不存在/已不是暂停态返回 False。"""
    with self._task_state_mu:
        try:
            numeric_id = int(task_id)
        except (TypeError, ValueError):
            return False
        row = self.pg.fetch_one(
            """UPDATE tasks
SET paused=false
WHERE id=%s AND deleted_at IS NULL AND paused=true
RETURNING id""",
            (numeric_id,),
        )
        if row is None:
            return False
        with self._mu:
            task = self._tasks.get(str(task_id))
            if task is not None:
                def _apply(state: TaskLifecycleState) -> None:
                    state.paused = False

                task.update_lifecycle(_apply)
                task.notify()
        return True

def _enqueue_task(self: "Manager", task_id: str, mode: str) -> None:
    """持久化"排队"并同步内存句柄。对应 。

    ``queued_at`` 的 CASE 保证:已在排队的任务保留原始入队时间(FIFO 不被
    重复入队打乱),否则取 now()。
    """
    if mode not in ("bootstrap", "resume"):
        raise ValueError(f'invalid queue mode "{mode}"')
    with self._task_state_mu:
        try:
            numeric_id = int(task_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid task id {task_id!r}") from exc
        row = self.pg.fetch_one(
            """UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR %s='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=%s AND deleted_at IS NULL
RETURNING queued_at, queue_mode""",
            (mode, numeric_id),
        )
        if row is None:
            raise PauseUnavailable(f"task {task_id} is unavailable for enqueue")
        queued_at, committed_mode = row[0], str(row[1] or "")
        with self._mu:
            task = self._tasks.get(str(task_id))
            if task is not None:
                def _apply(state: TaskLifecycleState) -> None:
                    state.queued_at = _unix_nano_or_zero(queued_at)
                    state.queued = True
                    state.queue_mode = committed_mode

                task.update_lifecycle(_apply)

class PauseUnavailable(Exception):
    """任务当前状态不允许暂停/入队(对应 Go 的 ``sql.ErrNoRows`` 分支)。"""

Manager.apply_task_pause = _apply_task_pause  # type: ignore[attr-defined]
Manager.apply_task_resume = _apply_task_resume  # type: ignore[attr-defined]
Manager.enqueue_task = _enqueue_task  # type: ignore[attr-defined]
# ================================================================
# 批量改分类。

def _set_tasks_category(
    self: "Manager", task_ids: list[str], category_id: int | None
) -> tuple[dict[str, bool], Any]:
    """把一批任务移入某分类(或清空)。对应 。

    返回 ``(updated, category)``:``updated`` 是每个 id 是否真的被改了。
    数据库写入是**一次事务**(``db.set_tasks_category``),所以"部分成功"只意味着
    那些 id 从来没解析成活任务(任务已被删),不是移动只生效了一半。
    """
    numeric_ids: list[int] = []
    for raw in task_ids:
        try:
            numeric = int(raw)
        except (TypeError, ValueError):
            continue
        if numeric > 0:
            numeric_ids.append(numeric)

    with self._task_state_mu:
        # db 层返回 (真正被更新的 id 列表, 刷新后的分类行)
        updated_ids, category = self.pg.set_tasks_category(numeric_ids, category_id)
        updated_set = set(int(x) for x in updated_ids)
        name = getattr(category, "name", "") if category is not None else ""
        updated: dict[str, bool] = {}
        with self._mu:
            for raw in task_ids:
                try:
                    moved = int(raw) in updated_set
                except (TypeError, ValueError):
                    moved = False
                updated[str(raw)] = moved
                if not moved:
                    continue
                task = self._tasks.get(str(raw))
                if task is None:
                    continue

                def _apply(state: TaskLifecycleState, cid: int | None = category_id, nm: str = name) -> None:
                    state.category_id = cid
                    state.category_name = nm if cid is not None else ""

                task.update_lifecycle(_apply)
    return updated, category

Manager.set_tasks_category = _set_tasks_category  # type: ignore[attr-defined]

# ================================================================
# 替换任务的 LLM 配置链。

def _replace_task_llm_profiles(
    self: "Manager", task_id: str, profile_ids: list[int], active_profile_id: int
) -> int:
    """替换任务 LLM 链,返回被重开的配额阻塞意图数。对应 。

    终态任务**不重开**阻塞意图:任务已经没有 worker 在跑,把 blocked 挪到 open
    既没人执行、也不再满足"可重跑意图"的条件,反而变成死状态。终态任务想接着跑,
    应该走重跑意图/新增目标 —— 那条路会把任务重新 admit 回运行态。
    """
    try:
        numeric = int(task_id)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid task id {task_id!r}") from exc

    with self._task_state_mu:
        self.pg.replace_task_llm_profiles(numeric, profile_ids, active_profile_id)
        db_task = self.pg.get_task(numeric)
        if db_task is None:
            return 0
        with self._mu:
            task = self._tasks.get(str(task_id))
            if task is not None:
                task.set_llm_state(
                    db_task.llm_profile_id,
                    db_task.active_llm_profile_id,
                    list(db_task.llm_profile_ids),
                    db_task.llm_chain_revision,
                    db_task.llm_failover_state,
                    db_task.llm_failover_reason,
                )

    from ..db.tasks import is_terminal

    if is_terminal(db_task.status):
        return 0

    task, ok = self.task(str(task_id))
    if not ok or task is None or task.store is None:
        return 0
    from ..db.task_context import INTENT_BLOCKED_LLM_QUOTA

    return int(task.store.reopen_intents_by_blocked_reason(INTENT_BLOCKED_LLM_QUOTA) or 0)

Manager.replace_task_llm_profiles = _replace_task_llm_profiles  # type: ignore[attr-defined]

Manager.delete_task = __import__("rnet.server.task_delete", fromlist=["_manager_delete_task"])._manager_delete_task  # type: ignore[attr-defined]

# 删除前先停引擎：begin_delete -> wait_quiescent(10s) -> stop_task -> cascade。
# 原实现只删 DB，运行中的 planner/worker 线程会继续写旧任务。
_manager_delete_task_without_engine = Manager.delete_task


def _manager_delete_task_with_engine(self: "Manager", task_id: str, options: Any) -> Any:
    engine = getattr(self, "engine", None)
    if engine is None:
        return _manager_delete_task_without_engine(self, task_id, options)
    tid = str(task_id)
    was_paused = bool(engine.is_paused(tid))
    if not engine.begin_delete(tid):
        raise RuntimeError(f"task {task_id} is unavailable for delete")
    try:
        if not engine.wait_quiescent(tid, timeout=engine.TASK_DELETE_DRAIN_TIMEOUT):
            raise TimeoutError(f"删除任务 {task_id} 失败：等待任务静止超时（10s）")
        if not engine.stop_task(tid, drain=engine.TASK_DELETE_DRAIN_TIMEOUT):
            raise TimeoutError(f"删除任务 {task_id} 失败：任务线程未在 10s 内退出")
        return _manager_delete_task_without_engine(self, task_id, options)
    except Exception:
        # 删除未提交：撤掉栅栏，任务保留；用户可重试或继续处理。
        engine.abort_delete(tid, keep_paused=was_paused)
        raise
    else:
        # PG 行已删；清掉引擎的删除栅栏与暂停标记。
        engine.abort_delete(tid, keep_paused=was_paused)


Manager.delete_task = _manager_delete_task_with_engine  # type: ignore[attr-defined]

# ================================================================ 便捷属性与状态写入
# Task 的 status/llm_profile_id 实际躺在 _lifecycle/_llm 里(有锁保护)。给引擎和
# handler 提供只读便捷属性,避免它们直接摸内部字段。

def _task_status(self: "Task") -> str:
    """当前持久化状态(只读快照)。"""
    return self.lifecycle_snapshot().status

def _task_priority(self: "Task") -> int:
    """优先级。DTO 里没有独立列,统一给中性值。"""
    return 50

def _task_max_turns(self: "Task") -> int:
    """单意图最大回合数。没有独立列,用 0 表示"用默认"。"""
    return 0

def _task_llm_profile_id(self: "Task") -> int | None:
    """本任务绑定的 LLM 配置(只读快照)。"""
    return self.llm_state_snapshot().profile_id

def _task_notify_done(self: "Task", intent_id: int) -> None:
    """意图完成 → 累积事件并唤醒 planner。对应 。"""
    self._append_trigger(("done", int(intent_id)))

Task.status = property(_task_status)          # type: ignore[attr-defined]
Task.priority = property(_task_priority)      # type: ignore[attr-defined]
Task.max_turns = property(_task_max_turns)    # type: ignore[attr-defined]
Task.llm_profile_id = property(_task_llm_profile_id)  # type: ignore[attr-defined]
Task.notify_done = _task_notify_done          # type: ignore[attr-defined]

def _manager_set_task_status(self: "Manager", task_id: str, status: str) -> None:
    """写任务生命周期状态并同步内存。对应 。"""
    with self._task_state_mu:
        try:
            numeric_id = int(task_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid task id {task_id!r}") from exc
        self.pg.set_status(numeric_id, status)
        with self._mu:
            task = self._tasks.get(str(task_id))
        if task is not None:
            def _apply(state: TaskLifecycleState) -> None:
                state.status = status

            task.update_lifecycle(_apply)
            task.notify()

def _manager_set_task_status_guarded(self: "Manager", task_id: str, status: str) -> bool:
    """只在任务尚未终态时写终态。返回是否写成功。对应 。"""
    with self._task_state_mu:
        try:
            numeric_id = int(task_id)
        except (TypeError, ValueError):
            return False
        won = bool(self.pg.set_terminal_status_guarded(numeric_id, status))
        if won:
            with self._mu:
                task = self._tasks.get(str(task_id))
            if task is not None:
                def _apply(state: TaskLifecycleState) -> None:
                    state.status = status

                task.update_lifecycle(_apply)
                task.notify()
        return won

def _manager_task_status(self: "Manager", task_id: str) -> str:
    """读任务状态(优先内存,回落到库)。对应 。"""
    task, ok = self.task(task_id)
    if ok and task is not None:
        return task.lifecycle_snapshot().status
    try:
        numeric_id = int(task_id)
    except (TypeError, ValueError):
        return ""
    try:
        db_task = self.pg.get_task(numeric_id)
    except Exception:  # noqa: BLE001
        return ""
    return str(getattr(db_task, "status", "") or "") if db_task is not None else ""

Manager.set_task_status = _manager_set_task_status            # type: ignore[attr-defined]
Manager.set_task_status_guarded = _manager_set_task_status_guarded  # type: ignore[attr-defined]
Manager.task_status = _manager_task_status                    # type: ignore[attr-defined]

__all__ += [
    "set_task_status_helpers",
]

# ---------------------------------------------------------------- 并发准入

#: 开启并发上限但没显式设数值时的默认值。与 Go 的 defaultConcurrencyLimit 一致。
DEFAULT_CONCURRENCY_LIMIT = 5

def _concurrency_limit(self: "Manager") -> tuple[bool, int]:
    """返回(是否启用并发上限, 上限值)。对应 。

    未启用时返回 (False, 0)。启用但没设数值 → 默认 5。
    """
    # 注意:get_setting 返回的是**2 元组** (value, ok)。之前按 3 元组解包,
    # 异常被 except 吞掉,导致这个函数恒返回 (False, 0) —— 并发上限永远不生效。
    try:
        on, ok = self.pg.get_setting("task_concurrency_enabled")
    except Exception:  # noqa: BLE001
        on, ok = "", False
    if not ok or str(on).strip().lower() != "true":
        return False, 0

    limit = DEFAULT_CONCURRENCY_LIMIT
    try:
        raw, raw_ok = self.pg.get_setting("task_concurrency_limit")
        if raw_ok and str(raw).strip():
            value = int(str(raw).strip())
            if value >= 1:
                limit = value
    except Exception:  # noqa: BLE001
        pass
    return True, limit

def _running_task_count(self: "Manager", exclude_id: str = "") -> int:
    """数当前在跑的任务。exclude_id 非空时排除它自己。"""
    try:
        numeric = int(exclude_id) if exclude_id else 0
    except (TypeError, ValueError):
        numeric = 0
    return self.pg.running_task_count(numeric)

def _next_queued_task(self: "Manager", exclude_id: str = "") -> Any:
    """取排队最久的任务(FIFO)。"""
    try:
        numeric = int(exclude_id) if exclude_id else 0
    except (TypeError, ValueError):
        numeric = 0
    return self.pg.next_queued_task(numeric)

def _dequeue_task(self: "Manager", task_id: str, clear_mode: bool = True) -> None:
    """取消排队标记并同步内存。对应 。"""
    try:
        numeric = int(task_id)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid task id {task_id!r}") from exc
    with self._task_state_mu:
        self.pg.dequeue(numeric, clear_mode)
        with self._mu:
            task = self._tasks.get(str(task_id))
            if task is not None:
                def _apply(state: TaskLifecycleState) -> None:
                    state.queued = False
                    state.queued_at = 0
                    if clear_mode:
                        state.queue_mode = ""

                task.update_lifecycle(_apply)

Manager.concurrency_limit = _concurrency_limit  # type: ignore[attr-defined]
Manager.running_task_count = _running_task_count  # type: ignore[attr-defined]
Manager.next_queued_task = _next_queued_task  # type: ignore[attr-defined]
Manager.dequeue_task = _dequeue_task  # type: ignore[attr-defined]
