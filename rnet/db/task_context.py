"""任务上下文:LLM 链、来源任务、企业范围的水合,以及 LLM 配额耗尽的游标推进。

``hydrate_tasks_context`` 用三条批量查询代替"每任务三次"——注释记录了历史:
ListTasks 曾是 3N+1 次往返,启动与任务列表随任务数线性变慢。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .db import DB, DbError
from .exploration import ExplorationStore
from .tasks import Task, _insert_task_llm_profiles

#: 意图因 LLM 配额耗尽而 blocked 的 reason 常量。
INTENT_BLOCKED_LLM_QUOTA = "llm_quota_exhausted"


@dataclass(slots=True)
class TaskLLMProfile:
    """任务显式故障转移链上的一项。"""

    profile_id: int = 0
    position: int = 0
    status: str = ""
    last_error: str = ""
    exhausted_at: datetime | None = None


@dataclass(slots=True)
class TaskSource:
    """一个直接关联的来源任务及其探索。"""

    task_id: int = 0
    exploration_id: int = 0
    description: str = ""
    goal: str = ""
    status: str = ""


@dataclass(slots=True)
class TaskLLMTransition:
    """把一个 profile 标记为配额耗尽后的任务级结果。

    ``next_profile_id is None`` 表示显式链已耗尽。``stale=True`` 表示链在失败调用
    选完 provider 之后被替换过:调用方可以重试,但不应为此结果落任何迁移。
    """

    previous_profile_id: int = 0
    next_profile_id: int | None = None
    chain_exhausted: bool = False
    advanced: bool = False
    stale: bool = False


def _hydrate_task_context(self: DB, task: Task | None) -> None:
    """补齐单个任务的 LLM 链 / 来源 / 企业。"""
    if task is None:
        return
    legacy, active, revision, chain = _task_llm_context(self, task.id)
    task.source_task_ids = _task_source_ids(self, task.id)
    task.company_ids = _task_company_ids(self, task.id)
    apply_task_llm_context(task, legacy, active, revision, chain)


def apply_task_llm_context(
    task: Task,
    legacy_profile_id: int | None,
    active_profile_id: int | None,
    revision: int,
    chain: list[TaskLLMProfile],
) -> None:
    """把链上下文写回 Task。

    状态判定:
      - 有链且当前游标所在项是 ready → ``ready``
      - 有链但游标项不可用 → ``chain_exhausted``
      - 无链 → 保持 ``default``
    失败原因取**最近一次**耗尽的错误文本。
    """
    task.llm_profile_id = legacy_profile_id
    task.active_llm_profile_id = active_profile_id
    task.llm_chain_revision = revision
    task.llm_profile_ids = []
    task.llm_failover_state = "default"
    task.llm_failover_reason = ""
    latest: TaskLLMProfile | None = None
    active_ready = False
    for entry in chain:
        task.llm_profile_ids.append(entry.profile_id)
        if (
            task.active_llm_profile_id is not None
            and entry.profile_id == task.active_llm_profile_id
            and entry.status == "ready"
        ):
            active_ready = True
        if entry.exhausted_at is not None and (
            latest is None or entry.exhausted_at > (latest.exhausted_at or datetime.min)
        ):
            latest = entry
    if chain:
        task.llm_failover_state = "ready" if active_ready else "chain_exhausted"
    if latest is not None:
        task.llm_failover_reason = latest.last_error


@dataclass(slots=True)
class _TaskBatchContext:
    legacy_profile_id: int | None = None
    active_profile_id: int | None = None
    revision: int = 0
    chain: list[TaskLLMProfile] = field(default_factory=list)
    source_ids: list[int] = field(default_factory=list)
    company_ids: list[int] = field(default_factory=list)


def _hydrate_tasks_context(self: DB, tasks: list[Task]) -> None:
    """用三条批量查询补齐所有任务的关联字段。"""
    if not tasks:
        return
    ids = [t.id for t in tasks if t is not None]
    if not ids:
        return
    contexts: dict[int, _TaskBatchContext] = {i: _TaskBatchContext() for i in ids}
    by_id = {t.id: t for t in tasks if t is not None}

    rows = self.fetch_all(
        """
SELECT t.id, t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=ANY(%s::bigint[])
ORDER BY t.id, p.position NULLS LAST""",
        (ids,),
    )
    for row in rows:
        task_id = int(row[0])
        ctx = contexts.get(task_id)
        if ctx is None:
            continue
        ctx.revision = int(row[3] or 0)
        ctx.legacy_profile_id = None if row[1] is None else int(row[1])
        ctx.active_profile_id = None if row[2] is None else int(row[2])
        if row[4] is not None:
            ctx.chain.append(
                TaskLLMProfile(
                    profile_id=int(row[4]),
                    position=int(row[5] or 0),
                    status=str(row[6] or ""),
                    last_error=str(row[7] or ""),
                    exhausted_at=row[8],
                )
            )

    for row in self.fetch_all(
        """SELECT task_id, source_task_id
FROM task_relations
WHERE task_id=ANY(%s::bigint[])
ORDER BY task_id, created_at, source_task_id""",
        (ids,),
    ):
        ctx = contexts.get(int(row[0]))
        if ctx is not None:
            ctx.source_ids.append(int(row[1]))

    for row in self.fetch_all(
        """SELECT task_id, company_id
FROM task_scope
WHERE task_id=ANY(%s::bigint[]) AND kind='company' AND company_id IS NOT NULL
ORDER BY task_id, id""",
        (ids,),
    ):
        ctx = contexts.get(int(row[0]))
        if ctx is not None:
            ctx.company_ids.append(int(row[1]))

    for task_id, ctx in contexts.items():
        task = by_id[task_id]
        task.source_task_ids = ctx.source_ids
        task.company_ids = ctx.company_ids
        apply_task_llm_context(task, ctx.legacy_profile_id, ctx.active_profile_id, ctx.revision, ctx.chain)


def _task_llm_context(
    self: DB, task_id: int
) -> tuple[int | None, int | None, int, list[TaskLLMProfile]]:
    """一条语句读兼容 profile、当前游标与有序链。

    一条语句 = 一个一致快照,不会拿到"旧游标 + 新链"的混合态。
    """
    rows = self.fetch_all(
        """
SELECT t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=%s
ORDER BY p.position NULLS LAST""",
        (task_id,),
    )
    if not rows:
        raise DbError("task not found")
    first = rows[0]
    legacy = None if first[0] is None else int(first[0])
    active = None if first[1] is None else int(first[1])
    revision = int(first[2] or 0)
    chain: list[TaskLLMProfile] = []
    for row in rows:
        if row[3] is None:
            continue
        chain.append(
            TaskLLMProfile(
                profile_id=int(row[3]),
                position=int(row[4] or 0),
                status=str(row[5] or ""),
                last_error=str(row[6] or ""),
                exhausted_at=row[7],
            )
        )
    return legacy, active, revision, chain


def _task_source_ids(self: DB, task_id: int) -> list[int]:
    """直接来源任务 id(按创建序)。"""
    rows = self.fetch_all(
        "SELECT source_task_id FROM task_relations WHERE task_id=%s "
        "ORDER BY created_at, source_task_id",
        (task_id,),
    )
    return [int(r[0]) for r in rows]


def _task_company_ids(self: DB, task_id: int) -> list[int]:
    """任务可用的企业(来自 task_scope)。"""
    rows = self.fetch_all(
        """
SELECT company_id FROM task_scope
WHERE task_id=%s AND kind='company' AND company_id IS NOT NULL
ORDER BY id""",
        (task_id,),
    )
    return [int(r[0]) for r in rows]


def _task_sources(self: DB, task_id: int) -> list[TaskSource]:
    """来源任务详情(已删的来源不出现)。"""
    rows = self.fetch_all(
        """
SELECT t.id, t.exploration_id, t.description, t.goal, t.status
FROM task_relations r
JOIN tasks t ON t.id=r.source_task_id AND t.deleted_at IS NULL
WHERE r.task_id=%s
ORDER BY r.created_at, r.source_task_id""",
        (task_id,),
    )
    return [
        TaskSource(
            task_id=int(r[0]),
            exploration_id=int(r[1]),
            description=str(r[2] or ""),
            goal=str(r[3] or ""),
            status=str(r[4] or ""),
        )
        for r in rows
    ]


def _task_llm_profiles(self: DB, task_id: int) -> list[TaskLLMProfile]:
    """按 position 列出任务的 LLM 链。"""
    rows = self.fetch_all(
        "SELECT profile_id, position, status, COALESCE(last_error,''), exhausted_at\n"
        "FROM task_llm_profiles WHERE task_id=%s ORDER BY position",
        (task_id,),
    )
    return [
        TaskLLMProfile(
            profile_id=int(r[0]),
            position=int(r[1] or 0),
            status=str(r[2] or ""),
            last_error=str(r[3] or ""),
            exhausted_at=r[4],
        )
        for r in rows
    ]


def _replace_task_llm_profiles(
    self: DB, task_id: int, profile_ids: list[int], active_profile_id: int = 0
) -> None:
    """原子替换并重置任务的显式链。

    ``active_profile_id=0`` 选第一项;空列表恢复"agent 绑定/全局回退"行为。
    **终态任务也允许改链** —— 任务结束后主 Agent 对话仍走这条链,模型不可用时
    必须能换,否则已完成任务就再也没法交互。
    """
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT id FROM tasks WHERE id=%s AND deleted_at IS NULL FOR UPDATE", (task_id,)
        ).fetchone()
        if row is None:
            raise DbError(f"task {task_id} not found")
        conn.execute("DELETE FROM task_llm_profiles WHERE task_id=%s", (task_id,))
        _insert_task_llm_profiles(conn, task_id, profile_ids)

        active = active_profile_id
        if not profile_ids:
            active = 0
        elif active == 0:
            active = profile_ids[0]
        if active > 0 and active not in profile_ids:
            raise DbError(f"active LLM profile {active} is not in the task chain")
        conn.execute(
            """UPDATE tasks
SET active_llm_profile_id=%s, llm_profile_id=%s, llm_chain_revision=llm_chain_revision+1
WHERE id=%s""",
            (active if active > 0 else None, active if active > 0 else None, task_id),
        )


def _mark_task_llm_profile_quota_exhausted(
    self: DB, task_id: int, profile_id: int, reason: str, revision: int = 0, check_revision: bool = False
) -> TaskLLMTransition:
    """把一个 profile 标记配额耗尽,并按需推进共享游标。

    关键规则:
      - 旧 profile 的迟到错误只把它自己标耗尽,**不越过**别的调用已选中的 profile;
      - 游标已到链尾时,迟到失败必须幂等(直接返回 chain_exhausted);
      - 链在本请求飞行期间被改过时,不修改新链。
    """
    out = TaskLLMTransition(previous_profile_id=profile_id)
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT active_llm_profile_id, llm_chain_revision FROM tasks WHERE id=%s FOR UPDATE",
            (task_id,),
        ).fetchone()
        if row is None:
            raise DbError(f"task {task_id} not found")
        active = None if row[0] is None else int(row[0])
        current_revision = int(row[1] or 0)

        if check_revision and revision != current_revision:
            out.stale = True
            return out

        row = conn.execute(
            "SELECT position, status FROM task_llm_profiles WHERE task_id=%s AND profile_id=%s",
            (task_id, profile_id),
        ).fetchone()
        if row is None:
            # 链在本请求飞行期间被编辑;provider 错误对调用方仍有效,但不得改新链
            return out
        position = int(row[0] or 0)
        entry_status = str(row[1] or "")

        # 游标已到链尾:迟到失败必须幂等
        if active is None:
            out.chain_exhausted = True
            return out

        reason = truncate_utf8(reason.strip(), 1000)
        if entry_status != "quota_exhausted":
            conn.execute(
                """UPDATE task_llm_profiles
SET status='quota_exhausted', last_error=%s, exhausted_at=now()
WHERE task_id=%s AND profile_id=%s""",
                (reason, task_id, profile_id),
            )

        if active != profile_id:
            out.next_profile_id = active
            return out

        row = conn.execute(
            """SELECT profile_id FROM task_llm_profiles
WHERE task_id=%s AND position>%s AND status='ready'
ORDER BY position LIMIT 1""",
            (task_id, position),
        ).fetchone()
        if row is not None:
            nxt = int(row[0])
            out.advanced = True
            out.next_profile_id = nxt
            conn.execute(
                """UPDATE tasks
				SET active_llm_profile_id=%s, llm_profile_id=%s, llm_chain_revision=llm_chain_revision+1
				WHERE id=%s""",
                (nxt, nxt, task_id),
            )
        else:
            out.advanced = True
            out.chain_exhausted = True
            conn.execute(
                """UPDATE tasks
				SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
				WHERE id=%s""",
                (task_id,),
            )
    return out


def truncate_utf8(value: str, max_bytes: int) -> str:
    """按字节截断且保证结果是合法 UTF-8。"""
    value = value.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    if max_bytes <= 0:
        return ""
    raw = value.encode("utf-8")
    if len(raw) <= max_bytes:
        return value
    end = max_bytes
    while end > 0:
        try:
            return raw[:end].decode("utf-8")
        except UnicodeDecodeError:
            end -= 1
    return ""


def _set_intent_blocked_reason(self: ExplorationStore, node_id: int, reason: str) -> None:
    """把意图置为 blocked 并记录原因。"""
    self.db.exec(
        """UPDATE exploration_nodes
SET state='blocked', blocked_reason=NULLIF(%s,''), completed_at=now()
WHERE id=%s AND exploration_id=%s AND kind='intent'""",
        (reason, node_id, self.exp_id),
    )


def _reopen_intents_by_blocked_reason(self: ExplorationStore, reason: str) -> int:
    """按 blocked_reason 批量重开意图,返回条数。"""
    return self.db.exec(
        """UPDATE exploration_nodes
SET state='open', blocked_reason=NULL, completed_at=NULL
WHERE exploration_id=%s AND kind='intent' AND state='blocked' AND blocked_reason=%s""",
        (self.exp_id, reason),
    )


DB.hydrate_task_context = _hydrate_task_context  # type: ignore[attr-defined]
DB.hydrate_tasks_context = _hydrate_tasks_context  # type: ignore[attr-defined]
DB.task_source_ids = _task_source_ids  # type: ignore[attr-defined]
DB.task_company_ids = _task_company_ids  # type: ignore[attr-defined]
DB.task_sources = _task_sources  # type: ignore[attr-defined]
DB.task_llm_profiles = _task_llm_profiles  # type: ignore[attr-defined]
DB.replace_task_llm_profiles = _replace_task_llm_profiles  # type: ignore[attr-defined]
DB.mark_task_llm_profile_quota_exhausted = _mark_task_llm_profile_quota_exhausted  # type: ignore[attr-defined]
ExplorationStore.set_intent_blocked_reason = _set_intent_blocked_reason  # type: ignore[attr-defined]
ExplorationStore.reopen_intents_by_blocked_reason = _reopen_intents_by_blocked_reason  # type: ignore[attr-defined]