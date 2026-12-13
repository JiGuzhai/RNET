"""任务注册表(与 exploration 1:1)。

``TaskCategoryInvalid`` / ``TaskCategoryNotFound`` 定义在 ````,这里直接导入。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .db import DB, DbError
from .task_categories import TaskCategoryInvalid, TaskCategoryNotFound



class TaskCompanyIDsInvalid(DbError):
    """任务企业 id 非法。"""


class TaskCompanyNotFound(DbError):
    """任务企业不存在。"""


@dataclass(slots=True)
class Task:
    """tasks 表的一行。"""

    id: int = 0
    name: str = ""
    category_id: int | None = None
    category_name: str = ""
    pinned: bool = False
    pinned_at: datetime | None = None
    description: str = ""
    goal: str = ""
    exploration_id: int = 0
    status: str = ""
    paused: bool = False
    queued: bool = False
    queued_at: datetime | None = None
    queue_mode: str = ""
    llm_profile_id: int | None = None
    llm_profile_ids: list[int] = field(default_factory=list)
    active_llm_profile_id: int | None = None
    llm_chain_revision: int = 0
    llm_failover_state: str = ""
    llm_failover_reason: str = ""
    source_task_ids: list[int] = field(default_factory=list)
    company_ids: list[int] = field(default_factory=list)
    parent_ref: str = ""      # 父任务 id(编排 spawn 记录;空=顶层)
    created_at: datetime | None = None
    completed_at: datetime | None = None
    timeout_seconds: int = 0          # 0=不限时
    first_run_at: datetime | None = None
    deadline_at: datetime | None = None
    plan_heartbeat_seconds: int = 0
    coverage_enabled: bool = True
    direct_first_intent: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "pinned": self.pinned,
            "description": self.description,
            "goal": self.goal,
            "exploration_id": self.exploration_id,
            "status": self.status,
            "paused": self.paused,
            "queued": self.queued,
            "timeout_seconds": self.timeout_seconds,
            "plan_heartbeat_seconds": self.plan_heartbeat_seconds,
            "coverage_enabled": self.coverage_enabled,
            "direct_first_intent": self.direct_first_intent,
        }
        optional = (
            ("category_id", self.category_id),
            ("category_name", self.category_name),
            ("pinned_at", self.pinned_at),
            ("queued_at", self.queued_at),
            ("queue_mode", self.queue_mode),
            ("llm_profile_id", self.llm_profile_id),
            ("llm_profile_ids", self.llm_profile_ids),
            ("active_llm_profile_id", self.active_llm_profile_id),
            ("llm_failover_state", self.llm_failover_state),
            ("llm_failover_reason", self.llm_failover_reason),
            ("source_task_ids", self.source_task_ids),
            ("company_ids", self.company_ids),
            ("parent_ref", self.parent_ref),
            ("created_at", self.created_at),
            ("completed_at", self.completed_at),
            ("first_run_at", self.first_run_at),
            ("deadline_at", self.deadline_at),
        )
        for key, value in optional:
            if value in (None, "", []) :
                continue
            out[key] = value.isoformat() if isinstance(value, datetime) else value
        return out


@dataclass(slots=True)
class TaskDeleteResult:
    """任务/探索删除时同事务完成的关联清理。"""

    assets_deleted: int = 0
    assets_detached: int = 0
    findings_deleted: int = 0
    llm_records_deleted: int = 0


@dataclass(slots=True)
class TaskDeletePreparation:
    """在 PG 删除事务内产出,供外部流量删除提前准备。"""

    exploration_id: int = 0
    traffic_hosts: list[str] = field(default_factory=list)


def is_terminal(status: str) -> bool:
    """终态判定。

    这是**唯一真源**,替代散落各处的 done/failed 硬编码。
    """
    return status in ("done", "failed", "timeout", "stopped")


#: planner 心跳间隔下限 = 默认 = 10 分钟。
MIN_PLAN_HEARTBEAT_SECONDS = 600

#: 一个任务最多直接继承多少个来源任务。
MAX_TASK_SOURCE_COUNT = 8

#: 一个任务最多关联多少个企业范围。
MAX_TASK_COMPANY_COUNT = 32

#: 企业关联产生的资产链接来源标记。
TASK_COMPANY_ASSET_SOURCE = "company"


def normalize_task_company_ids(ids: list[int]) -> list[int]:
    """校验并去重企业 id,保留用户首次出现的顺序。"""
    if not ids:
        return []
    seen: set[int] = set()
    normalized: list[int] = []
    for company_id in ids:
        if company_id <= 0:
            raise TaskCompanyIDsInvalid("invalid task company ids: company id must be positive")
        if company_id in seen:
            continue
        seen.add(company_id)
        normalized.append(company_id)
        if len(normalized) > MAX_TASK_COMPANY_COUNT:
            raise TaskCompanyIDsInvalid(
                f"invalid task company ids: got more than {MAX_TASK_COMPANY_COUNT} unique companies"
            )
    return normalized


def normalize_heartbeat(seconds: int) -> int:
    """心跳间隔低于下限一律抬到下限。"""
    return MIN_PLAN_HEARTBEAT_SECONDS if seconds < MIN_PLAN_HEARTBEAT_SECONDS else seconds


@dataclass(slots=True)
class TaskCreateOptions:
    """必须与 task/exploration 同行原子提交的创建参数。"""

    name: str = ""
    category_id: int | None = None
    source_task_ids: list[int] = field(default_factory=list)
    company_ids: list[int] = field(default_factory=list)
    llm_profile_ids: list[int] = field(default_factory=list)
    timeout_seconds: int = 0
    plan_heartbeat_seconds: int = 0
    #: None = 默认开启,让不关心该开关的创建路径沿用原行为
    coverage_enabled: bool | None = None
    intercept_rules: list[Any] = field(default_factory=list)
    #: 首轮直派：创建时就写一条 open intent，跳过首轮 planner（worker 直接领）
    direct_first_intent: bool = False


def _create_task(
    self: DB,
    description: str,
    goal: str,
    llm_profile_id: int | None = None,
    timeout_seconds: int = 0,
    plan_heartbeat_seconds: int = 0,
) -> Task:
    """便捷入口:单个 LLM profile。"""
    ids = [llm_profile_id] if llm_profile_id is not None else []
    return _create_task_with_options(
        self,
        description,
        goal,
        TaskCreateOptions(
            llm_profile_ids=ids,
            timeout_seconds=timeout_seconds,
            plan_heartbeat_seconds=plan_heartbeat_seconds,
        ),
    )


def _create_task_with_options(
    self: DB, description: str, goal: str, opts: TaskCreateOptions
) -> Task:
    """一个事务里创建 exploration、task、直接来源关系与有序 LLM 链。

    创建时还会种下 origin fact(探索图根节点)并快照企业范围的当前归属资产。
    """
    if len(opts.source_task_ids) > MAX_TASK_SOURCE_COUNT:
        raise DbError(
            f"too many source tasks: got {len(opts.source_task_ids)}, "
            f"maximum is {MAX_TASK_SOURCE_COUNT}"
        )
    company_ids = normalize_task_company_ids(opts.company_ids)
    opts.company_ids = company_ids

    with self.transaction() as conn:
        row = conn.execute(
            "INSERT INTO explorations(description, goal) VALUES (%s,%s) RETURNING id",
            (description, goal),
        ).fetchone()
        if row is None:
            raise DbError("create task: explorations RETURNING 没有返回 id")
        exp_id = int(row[0])

        # origin fact:探索图根,一条 fact(state='origin'),持有原始任务描述。
        # 用 fact 而不是特殊的 begin 类型,才能让每条 intent 都统一连到 fact 节点。
        origin_payload = json.dumps(
            {
                "summary": f"任务起点：{description}；目标：{goal}",
                "description": description,
                "goal": goal,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        conn.execute(
            """
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES (%s, 'fact', %s::jsonb, 0, 'origin', 'system')""",
            (exp_id, origin_payload),
        )

        timeout_seconds = max(0, opts.timeout_seconds)
        heartbeat = normalize_heartbeat(opts.plan_heartbeat_seconds)
        coverage_enabled = True if opts.coverage_enabled is None else bool(opts.coverage_enabled)

        category_name = ""
        if opts.category_id is not None:
            if opts.category_id <= 0:
                raise TaskCategoryInvalid("invalid task category: category id must be positive")
            row = conn.execute(
                "SELECT name FROM task_categories WHERE id=%s", (opts.category_id,)
            ).fetchone()
            if row is None:
                raise TaskCategoryNotFound("task category not found")
            category_name = str(row[0])

        active = opts.llm_profile_ids[0] if opts.llm_profile_ids else None

        task = Task(
            name=opts.name,
            category_id=opts.category_id,
            category_name=category_name,
            description=description,
            goal=goal,
            exploration_id=exp_id,
            llm_profile_id=active,
            active_llm_profile_id=active,
            llm_profile_ids=list(opts.llm_profile_ids),
            source_task_ids=list(opts.source_task_ids),
            company_ids=list(opts.company_ids),
            timeout_seconds=timeout_seconds,
            plan_heartbeat_seconds=heartbeat,
            coverage_enabled=coverage_enabled,
        )
        row = conn.execute(
            """
INSERT INTO tasks(name, category_id, description, goal, exploration_id,
                  llm_profile_id, active_llm_profile_id, timeout_seconds,
                  plan_heartbeat_seconds, coverage_enabled, direct_first_intent)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
RETURNING id, status, paused, created_at""",
            (
                opts.name,
                opts.category_id,
                description,
                goal,
                exp_id,
                active,
                active,
                timeout_seconds,
                heartbeat,
                coverage_enabled,
                bool(opts.direct_first_intent),
            ),
        ).fetchone()
        if row is None:
            raise DbError("create task: tasks RETURNING 没有返回行")
        task.id = int(row[0])
        task.status = str(row[1] or "")
        task.paused = bool(row[2])
        task.created_at = row[3]
        task.direct_first_intent = bool(opts.direct_first_intent)
        if opts.direct_first_intent:
            # 首轮直派：在**同一事务**里写 open intent。引擎只在没有
            # open/running intent 时才 kick 首轮 planner，所以这条意图存在
            # 即等价于「跳过首轮 planner」，worker 启动后直接认领它。
            _insert_direct_intent(conn, exp_id, description, goal)

        _insert_task_relations(conn, task.id, opts.source_task_ids)
        _insert_task_companies(conn, task.id, opts.company_ids)
        _insert_task_llm_profiles(conn, task.id, opts.llm_profile_ids)
        if opts.intercept_rules:
            from .task_intercept import insert_task_intercept_rules

            insert_task_intercept_rules(conn, task.id, opts.intercept_rules)

        task.llm_failover_state = "default" if not opts.llm_profile_ids else "ready"
        return task


def _insert_direct_intent(conn: Any, exp_id: int, description: str, goal: str) -> int:
    """写一条 open 的 intent（首轮直派用）。返回节点 id。

    内容就是「描述 + 目标」；payload 形状与 planner 写的意图一致
    （title/summary/detail），worker 读得懂。
    """
    summary = (goal or description).strip()
    detail = "描述：%s\n目标：%s" % (description.strip(), goal.strip())
    payload = json.dumps(
        {
            "title": summary[:80],
            "summary": summary,
            "detail": detail,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    row = conn.execute(
        "INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) "
        "VALUES (%s,'intent',%s::jsonb,50,'open','direct') RETURNING id",
        (exp_id, payload),
    ).fetchone()
    return 0 if row is None else int(row[0])


def _insert_task_companies(conn: Any, task_id: int, company_ids: list[int]) -> None:
    """写入任务的企业范围并在创建时快照归属资产。

    企业范围编辑会重建 assets.company_id,所以这里先取公司范围写锁,
    让任务看到同一个已提交的归属状态。
    """
    from .companies import lock_company_scope_mutation

    if not company_ids:
        return
    lock_company_scope_mutation(conn)

    row = conn.execute(
        """
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest(%s::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT %s, 'company', companies.id, 'manual', '任务创建时关联企业'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted""",
        (company_ids, task_id),
    ).fetchone()
    inserted = int(row[0] or 0) if row else 0
    if inserted != len(company_ids):
        raise TaskCompanyNotFound("task company not found: one or more companies do not exist")

    # 更新 task_ids 会触发 sync_task_asset_links,先建通用 source 行;
    # 因此来源 upsert 必须在其后,企业名与创建原因才对运营可见。
    conn.execute(
        """
UPDATE assets
SET task_ids=CASE
    WHEN %s=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, %s)
END
WHERE company_id=ANY(%s::bigint[])""",
        (task_id, task_id, company_ids),
    )
    conn.execute(
        """
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT %s, asset.id, %s, '任务创建时关联企业：' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY(%s::bigint[])
  AND %s=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL""",
        (task_id, TASK_COMPANY_ASSET_SOURCE, company_ids, task_id),
    )


def _insert_task_relations(conn: Any, task_id: int, source_ids: list[int]) -> None:
    """写入直接来源任务关系。"""
    seen: set[int] = set()
    for source_id in source_ids:
        if source_id <= 0 or source_id == task_id or source_id in seen:
            raise DbError(f"invalid or duplicate source task id {source_id}")
        seen.add(source_id)
        cursor = conn.execute(
            """INSERT INTO task_relations(task_id, source_task_id)
SELECT %s, id FROM tasks WHERE id=%s AND deleted_at IS NULL""",
            (task_id, source_id),
        )
        if cursor.rowcount != 1:
            raise DbError(f"source task {source_id} not found")


def _insert_task_llm_profiles(conn: Any, task_id: int, profile_ids: list[int]) -> None:
    """写入有序 LLM 链。"""
    seen: set[int] = set()
    for position, profile_id in enumerate(profile_ids):
        if profile_id <= 0 or profile_id in seen:
            raise DbError(f"invalid or duplicate LLM profile id {profile_id}")
        seen.add(profile_id)
        conn.execute(
            "INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES (%s,%s,%s)",
            (task_id, profile_id, position),
        )


#: 全部任务列(24 列)。
TASK_COLS = """id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(coverage_enabled,true), first_run_at, deadline_at, COALESCE(direct_first_intent,false)"""


def scan_task(row: tuple[Any, ...]) -> Task:
    """扫描 TASK_COLS 的 24 列。"""
    task = Task(
        id=int(row[0]),
        name=str(row[1] or ""),
        category_id=None if row[2] is None else int(row[2]),
        category_name=str(row[3] or ""),
        description=str(row[4] or ""),
        goal=str(row[5] or ""),
        exploration_id=int(row[6] or 0),
        status=str(row[7] or ""),
        paused=bool(row[8]),
        queued=bool(row[9]),
        queued_at=row[10],
        queue_mode=str(row[11] or ""),
        llm_profile_id=None if row[12] is None else int(row[12]),
        active_llm_profile_id=None if row[13] is None else int(row[13]),
        parent_ref=str(row[14] or ""),
        pinned_at=row[15],
        created_at=row[16],
        completed_at=row[17],
        timeout_seconds=int(row[18] or 0),
        plan_heartbeat_seconds=int(row[19] or 0),
        coverage_enabled=bool(row[20]),
        first_run_at=row[21],
        deadline_at=row[22],
        direct_first_intent=bool(row[23]),
    )
    task.pinned = task.pinned_at is not None
    return task


DB.create_task = _create_task  # type: ignore[attr-defined]
DB.create_task_with_options = _create_task_with_options  # type: ignore[attr-defined]
# ================================================================
# 本段:查询、元数据更新、并发队列、生命周期状态、级联删除。


def _set_parent_ref(self: DB, task_id: int, parent_ref: str) -> None:
    """记录任务的父任务 id(编排 spawn_task 关联)。"""
    self.exec("UPDATE tasks SET parent_ref=NULLIF(%s,'') WHERE id=%s", (parent_ref, task_id))


def _hydrate_tasks(self: DB, tasks: list[Task]) -> None:
    """补齐任务的 LLM 链 / 来源 / 企业 id。``hydrateTasksContext``。

    这些字段存在关联表里,列表查询需要额外一次批量读取。``task_context.go`` 尚未
    翻译时不做静默伪造 —— 直接返回,调用方会看到这些数组为空(已在 STATUS 注明)。
    """
    hydrate = getattr(self, "hydrate_tasks_context", None)
    if callable(hydrate):
        hydrate(tasks)


def _list_tasks(self: DB) -> list[Task]:
    """列出存活任务:置顶在前,其余按 id 倒序。"""
    rows = self.fetch_all(
        "SELECT " + TASK_COLS
        + """ FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC"""
    )
    tasks = [scan_task(row) for row in rows]
    _hydrate_tasks(self, tasks)
    return tasks


@dataclass(slots=True)
class TaskPatch:
    """只改列表元数据、不动执行状态。"""

    name: str | None = None
    pinned: bool | None = None


def _update_task(self: DB, task_id: int, patch: TaskPatch) -> Task | None:
    """部分更新任务名/置顶,返回更新后的行。

    重复置顶已置顶的任务会保留原始位置(``COALESCE(pinned_at, now())``)。
    """
    row = self.fetch_one(
        "UPDATE tasks SET\n"
        "\tname = CASE WHEN %s::boolean THEN %s ELSE name END,\n"
        "\tpinned_at = CASE\n"
        "\t\tWHEN %s::boolean IS NULL THEN pinned_at\n"
        "\t\tWHEN %s::boolean THEN COALESCE(pinned_at, now())\n"
        "\t\tELSE NULL\n"
        "\tEND\n"
        "WHERE id=%s AND deleted_at IS NULL\n"
        "RETURNING " + TASK_COLS,
        (
            patch.name is not None,
            patch.name,
            None if patch.pinned is None else patch.pinned,
            None if patch.pinned is None else patch.pinned,
            task_id,
        ),
    )
    return None if row is None else scan_task(row)


def _get_task(self: DB, task_id: int) -> Task | None:
    """取一个存活任务;不存在或已删返回 None。"""
    row = self.fetch_one(
        "SELECT " + TASK_COLS + " FROM tasks WHERE id=%s AND deleted_at IS NULL", (task_id,)
    )
    if row is None:
        return None
    task = scan_task(row)
    hydrate = getattr(self, "hydrate_task_context", None)
    if callable(hydrate):
        hydrate(task)
    return task


def _set_paused(self: DB, task_id: int, paused: bool) -> None:
    """持久化 paused 标志。"""
    self.exec("UPDATE tasks SET paused=%s WHERE id=%s", (paused, task_id))


def _enqueue(self: DB, task_id: int, mode: str) -> None:
    """把任务放到持久准入队列尾部。

    已在队列里时保持原 FIFO 位置;bootstrap 一旦出现就粘住(不会被 resume 覆盖)。
    """
    if mode not in ("bootstrap", "resume"):
        raise DbError(f'invalid queue mode "{mode}"')
    self.exec(
        """UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR %s='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=%s""",
        (mode, task_id),
    )


def _dequeue(self: DB, task_id: int, clear_mode: bool) -> None:
    """解除并发挂起。

    ``clear_mode=False``(用户暂停排队中的任务)会保留下次准入是 bootstrap 还是 resume。
    """
    self.exec(
        """UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN %s THEN '' ELSE queue_mode END
WHERE id=%s""",
        (clear_mode, task_id),
    )


def _set_queued(self: DB, task_id: int, queued: bool) -> None:
    """兼容入口(老调用方与测试用)。

    新调度代码应直接用 enqueue/dequeue,让 FIFO 元数据显式化。
    """
    if queued:
        return _enqueue(self, task_id, "bootstrap")
    return _dequeue(self, task_id, True)


def _set_status(self: DB, task_id: int, status: str) -> None:
    """更新生命周期状态。

    进入终态时 completed_at **只盖一次**(COALESCE 保住首次值);回到非终态则清空,
    重跑不会带着上次的完成时间。
    """
    self.exec(
        """
UPDATE tasks
   SET status = %s,
       completed_at = CASE WHEN %s IN ('done','failed','timeout','stopped') THEN COALESCE(completed_at, now()) ELSE NULL END
 WHERE id = %s""",
        (status, status, task_id),
    )


def _set_terminal_status_guarded(self: DB, task_id: int, status: str) -> bool:
    """只在任务**尚未**处于终态时写入终态。

    并发收尾(done↔timeout)由先写者胜出;返回 False 表示别人已经定稿,调用方不要再改。
    """
    affected = self.exec(
        """
UPDATE tasks
   SET status = %s,
       completed_at = COALESCE(completed_at, now())
 WHERE id = %s AND status NOT IN ('done','failed','timeout','stopped')""",
        (status, task_id),
    )
    return affected > 0


def _stamp_first_run(self: DB, task_id: int, timeout_seconds: int) -> datetime | None:
    """记录首次真正运行的时刻并算出绝对截止时间。

    幂等:``first_run_at`` 已有值时不再盖章,重启/重入都保持原始时钟。
    ``timeout_seconds <= 0`` 时 deadline 为 NULL(不限时)。
    """
    row = self.fetch_one(
        """
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at
           WHEN %s > 0 THEN now() + make_interval(secs => %s)
           ELSE NULL END
 WHERE id = %s
 RETURNING deadline_at""",
        (timeout_seconds, timeout_seconds, task_id),
    )
    return None if row is None else row[0]


def _delete_task(self: DB, task_id: int) -> None:
    """保留历史行为:删任务及其探索子图,但保留全局资产。"""
    _delete_task_cascade(self, task_id, False, False)


def _delete_task_cascade(
    self: DB,
    task_id: int,
    delete_assets: bool,
    delete_findings: bool,
    delete_llm_records: bool = False,
) -> TaskDeleteResult:
    """兼容入口(两/三选项)。"""
    return _delete_task_cascade_prepared(
        self, task_id, delete_assets, delete_findings, delete_llm_records, None
    )


def _delete_task_cascade_prepared(
    self: DB,
    task_id: int,
    delete_assets: bool,
    delete_findings: bool,
    delete_llm_records: bool,
    prepare: Any = None,
) -> TaskDeleteResult:
    """把可逆的外部删除与 PG 级联放进同一事务协调。

    ``prepare`` 非空时:先解析主机归属,再由它在事务内暂存外部删除。表锁保持到
    提交,封住"主机在流量暂存后又被别的任务共享"的窗口。

    ``prepare`` 只应做**可逆**动作;它抛异常或后续 DB 失败都会回滚 PG,但外部工作
    的回滚由调用方负责。
    """
    from .assets import hosts_for_task_deletion

    result = TaskDeleteResult()
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT exploration_id FROM tasks WHERE id=%s FOR UPDATE", (task_id,)
        ).fetchone()
        if row is None:
            return result   # 已经没了
        exp_id = int(row[0])

        # SHARE ROW EXCLUSIVE 与这些表上的所有 INSERT/UPDATE/DELETE 冲突,
        # 也与另一个协调删除冲突。固定顺序同时取两把锁,防幻影与新的归属/锚点引用。
        if delete_assets or prepare is not None:
            conn.execute("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE")
        if prepare is not None:
            hosts = hosts_for_task_deletion(conn, task_id, exp_id)
            prepare(TaskDeletePreparation(exploration_id=exp_id, traffic_hosts=hosts))

        if delete_assets:
            # 归属 = 显式 task_ids ∪ 本探索锚点;只有没有任何其它活任务通过任一机制
            # 引用它时才可删。这样既覆盖旧式 anchor-only 种子,也不毁掉别人锚定的证据。
            cursor = conn.execute(
                """
WITH candidate_assets AS (
  SELECT id FROM assets WHERE %s = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=%s
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>%s AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>%s AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id""",
                (task_id, exp_id, task_id, task_id),
            )
            result.assets_deleted = cursor.rowcount

            cursor = conn.execute(
                "UPDATE assets SET task_ids = array_remove(task_ids, %s) WHERE %s = ANY(task_ids)",
                (task_id, task_id),
            )
            result.assets_detached = cursor.rowcount

        if delete_findings:
            cursor = conn.execute("DELETE FROM findings WHERE task_id = %s", (task_id,))
            result.findings_deleted = cursor.rowcount

        if delete_llm_records:
            cursor = conn.execute(
                "DELETE FROM llm_records WHERE COALESCE(task_id,'')=%s", (str(task_id),)
            )
            result.llm_records_deleted = cursor.rowcount

        # llm_usage(token 计量台账)刻意不随任务删除 —— 它是历史账。
        conn.execute("DELETE FROM tasks WHERE id=%s", (task_id,))
        conn.execute("DELETE FROM explorations WHERE id=%s", (exp_id,))
    return result


DB.set_parent_ref = _set_parent_ref  # type: ignore[attr-defined]
DB.list_tasks = _list_tasks  # type: ignore[attr-defined]
DB.update_task = _update_task  # type: ignore[attr-defined]
DB.get_task = _get_task  # type: ignore[attr-defined]
DB.set_paused = _set_paused  # type: ignore[attr-defined]
DB.enqueue = _enqueue  # type: ignore[attr-defined]
DB.dequeue = _dequeue  # type: ignore[attr-defined]
DB.set_queued = _set_queued  # type: ignore[attr-defined]
DB.set_status = _set_status  # type: ignore[attr-defined]
DB.set_terminal_status_guarded = _set_terminal_status_guarded  # type: ignore[attr-defined]
DB.stamp_first_run = _stamp_first_run  # type: ignore[attr-defined]
DB.delete_task = _delete_task  # type: ignore[attr-defined]
DB.delete_task_cascade = _delete_task_cascade  # type: ignore[attr-defined]
DB.delete_task_cascade_prepared = _delete_task_cascade_prepared  # type: ignore[attr-defined]

def _running_task_count(self: DB, exclude_id: int = 0) -> int:
    """数当前真正在跑的任务数(FIFO 准入用)。

    "在跑"的判据与 Go 的 runningTaskCount 一致:status=running 且未 paused
    且未 queued。exclude_id 用来把自己排除掉(判断"我加上去会不会超")。
    """
    row = self.fetch_one(
        """SELECT count(*) FROM tasks
WHERE deleted_at IS NULL
  AND status = 'running'
  AND paused = false
  AND COALESCE(queued, false) = false
  AND (%s = 0 OR id <> %s)""",
        (exclude_id, exclude_id),
    )
    return int(row[0] or 0) if row else 0


def _next_queued_task(self: DB, exclude_id: int = 0) -> Task | None:
    """取排队最久的任务(FIFO)。exclude_id 排除自己。"""
    row = self.fetch_one(
        """SELECT id FROM tasks
WHERE deleted_at IS NULL
  AND COALESCE(queued, false) = true
  AND (%s = 0 OR id <> %s)
ORDER BY COALESCE(queued_at, created_at) ASC, id ASC
LIMIT 1""",
        (exclude_id, exclude_id),
    )
    if row is None:
        return None
    return self.get_task(int(row[0]))


DB.running_task_count = _running_task_count  # type: ignore[attr-defined]
DB.next_queued_task = _next_queued_task  # type: ignore[attr-defined]

# ================================================================ 孤儿任务对账 / 心跳
#: 运行中进程每 30s 写一行 activity；kind 固定为 heartbeat。
HEARTBEAT_KIND = "heartbeat"
HEARTBEAT_PID_PREFIX = "runner pid="


def _pid_alive(pid: int) -> bool:
    """判断进程号是否还活着（Windows 用 OpenProcess，POSIX 用 kill(0)）。

    Windows 上 ``os.kill(pid, 0)`` 并不保证可用：对存活的非本进程它可能抛
    ``WinError 87``，把活进程误判成死亡（曾导致真实任务被启动对账误暂停）。
    """
    if int(pid or 0) <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.c_uint32,
            ]
            kernel32.GetExitCodeProcess.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_ulong),
            ]
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
            )
            if not handle:
                # ERROR_ACCESS_DENIED 说明进程存在但当前权限查不了。
                return ctypes.get_last_error() == 5
            try:
                code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return int(code.value) == 259  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - 判断不了按死亡处理，宁可保守暂停
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False
    except Exception:  # noqa: BLE001
        return False


def _heartbeat_pid(self: DB, exploration_id: int) -> int:
    """取该探索最近一条 heartbeat 的 runner pid；没有返回 0。"""
    row = self.fetch_one(
        "SELECT COALESCE(summary,'') FROM activity\n"
        "WHERE exploration_id=%s AND kind=%s ORDER BY id DESC LIMIT 1",
        (int(exploration_id), HEARTBEAT_KIND),
    )
    if row is None:
        return 0
    text = str(row[0] or "")
    marker = text.find(HEARTBEAT_PID_PREFIX)
    if marker < 0:
        return 0
    raw = text[marker + len(HEARTBEAT_PID_PREFIX):].split()[0]
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def _heartbeat_task(self: DB, task_id: int, pid: int) -> bool:
    """更新 tasks.updated_at 并写一行 activity 心跳；任务不在跑就跳过。"""
    try:
        row = self.fetch_one(
            "SELECT exploration_id FROM tasks\n"
            "WHERE id=%s AND deleted_at IS NULL AND status='running' AND paused=false",
            (int(task_id),),
        )
        if row is None:
            return False
        exp_id = int(row[0])
        summary = "%s%d" % (HEARTBEAT_PID_PREFIX, int(pid))
        with self.transaction() as conn:
            conn.execute("UPDATE tasks SET updated_at=now() WHERE id=%s", (int(task_id),))
            conn.execute(
                "INSERT INTO activity(exploration_id,worker,kind,summary,detail,metadata)\n"
                "VALUES(%s,%s,%s,%s,%s,%s::jsonb)",
                (exp_id, "system", HEARTBEAT_KIND, summary, summary, '{"heartbeat":true}'),
            )
        return True
    except Exception:  # noqa: BLE001 - 心跳失败不能拖垮任务
        return False


def _reset_task_clock(self: DB, task_id: int) -> None:
    """resume 时若原 deadline 已过，给它一个新的完整预算窗口。"""
    self.exec(
        """UPDATE tasks
SET first_run_at=now(),
    deadline_at=CASE WHEN COALESCE(timeout_seconds,0)>0
                     THEN now()+make_interval(secs => timeout_seconds)
                     ELSE NULL END,
    completed_at=NULL,
    updated_at=now()
WHERE id=%s AND deleted_at IS NULL""",
        (int(task_id),),
    )


def _reopen_running_intents(self: DB, exploration_id: int) -> int:
    """把孤儿 worker 留下的 running 意图退回 open。"""
    return int(
        self.exec(
            """UPDATE exploration_nodes
SET state='open', owner=NULL, updated_at=now()
WHERE exploration_id=%s AND kind='intent' AND state='running'""",
            (int(exploration_id),),
        )
        or 0
    )


def _reconcile_orphaned_tasks(self: DB) -> dict[str, Any]:
    """启动时对账：running 且本进程无 runtime 的孤儿任务。

    用 runner heartbeat 判断原进程是否还活着；活着的进程（PID 存在）不碰。
    未过 deadline → paused=true + status=paused，等待人工 resume；
    已过 deadline → timeout + completed_at。
    两种都把 running intent 退回 open，并写一条 orphaned activity。
    """
    report: dict[str, Any] = {
        "paused": [],
        "timeout": [],
        "intents_reopened": 0,
        "orphaned": [],
    }
    rows = self.fetch_all(
        "SELECT id, exploration_id, deadline_at FROM tasks\n"
        "WHERE deleted_at IS NULL AND status='running' ORDER BY id"
    )
    now = datetime.now(timezone.utc)
    for row in rows:
        task_id = int(row[0])
        exp_id = int(row[1])
        deadline = row[2]
        pid = _heartbeat_pid(self, exp_id)
        if pid and _pid_alive(pid):
            # 原 runner 还活着：不要抢它的任务。
            continue
        expired = deadline is not None and deadline <= now
        status = "timeout" if expired else "paused"
        reason = (
            ("orphaned: runner pid=%s 已退出，且已过 deadline，任务置为 timeout" % (pid or 0))
            if expired
            else ("orphaned: runner pid=%s 已退出，任务置为 paused；用 resume 继续" % (pid or 0))
        )
        try:
            with self.transaction() as conn:
                cursor = conn.execute(
                    """UPDATE tasks
SET status=%s,
    paused=%s,
    queued=false,
    queued_at=NULL,
    completed_at=CASE WHEN %s THEN COALESCE(completed_at, now()) ELSE NULL END,
    updated_at=now()
WHERE id=%s AND deleted_at IS NULL AND status='running'""",
                    (status, status == "paused", status == "timeout", task_id),
                )
                if int(cursor.rowcount or 0) <= 0:
                    continue
                reopened = conn.execute(
                    """UPDATE exploration_nodes
SET state='open', owner=NULL, updated_at=now()
WHERE exploration_id=%s AND kind='intent' AND state='running'""",
                    (exp_id,),
                ).rowcount
                conn.execute(
                    """INSERT INTO activity(exploration_id,worker,kind,summary,detail,metadata)
VALUES(%s,%s,%s,%s,%s,%s::jsonb)""",
                    (
                        exp_id,
                        "system",
                        "text",
                        reason,
                        reason,
                        json.dumps(
                            {"orphaned": True, "status": status, "pid": pid or 0},
                            ensure_ascii=False,
                        ),
                    ),
                )
            if status == "timeout":
                report["timeout"].append(task_id)
            else:
                report["paused"].append(task_id)
            report["orphaned"].append(task_id)
            report["intents_reopened"] = int(report["intents_reopened"]) + int(
                reopened or 0
            )
        except Exception:  # noqa: BLE001 - 单个任务对账失败不影响其它任务
            continue
    return report


DB.reconcile_orphaned_tasks = _reconcile_orphaned_tasks  # type: ignore[attr-defined]
DB.heartbeat_task = _heartbeat_task  # type: ignore[attr-defined]
DB.reset_task_clock = _reset_task_clock  # type: ignore[attr-defined]
DB.reopen_running_intents = _reopen_running_intents  # type: ignore[attr-defined]

