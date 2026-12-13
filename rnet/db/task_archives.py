"""任务冷归档:归档记录、快照结构、阻塞判定。

TaskArchiveBlockers / 快照结构 / 扫描 / 两个单条查询);ListTaskArchives 之后
(分页、入队、状态机、打包)待后续批次。

``TaskArchive`` 是任务变冷期间保留的**紧凑** PG 记录:敏感的 profile 配置与
API key 刻意不存进来(见结构体注释)。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .db import DB, DbError

#: 当前归档包格式版本。
TASK_ARCHIVE_FORMAT_VERSION = 3
TASK_ARCHIVE_LEGACY_FORMAT_VERSION = 1
TASK_ARCHIVE_LLM_RECORDS_PATH = "database/llm_records.ndjson"


def is_task_archive_format_supported(version: int) -> bool:
    """格式版本是否可读。"""
    return TASK_ARCHIVE_LEGACY_FORMAT_VERSION <= version <= TASK_ARCHIVE_FORMAT_VERSION


#: 归档状态机。
ARCHIVE_QUEUED = "archive_queued"
ARCHIVING = "archiving"
ARCHIVE_FAILED = "archive_failed"
ARCHIVE_READY = "ready"
RESTORE_QUEUED = "restore_queued"
RESTORING = "restoring"
RESTORE_FAILED = "restore_failed"
DELETE_QUEUED = "delete_queued"
DELETING = "deleting"
DELETE_FAILED = "delete_failed"


def _json_value(raw: Any, fallback: Any) -> Any:
    """把 jsonb 列转成 Python 值。

    psycopg 3 会把 jsonb 自动解析成 dict/list —— 这时再 ``json.loads``
    会抛 ``TypeError: the JSON object must be str, bytes or bytearray``。
    字符串形态（旧数据 / 手工写入）才需要解析。
    """
    if raw is None or raw == "":
        return fallback
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return fallback


def _clear_task_archive_markers(self: DB, archive_id: int) -> None:
    """清掉任务的归档/删除标记，让 complete_task_archive_restore 能匹配。

    归档时 ``complete_task_archive`` 设了 ``archived_at=now(), deleted_at=now()``。
    恢复把完整行插回来时这两个字段理论上来自冷包（归档前为 NULL），但旧格式包
    或人工修复过的包可能带非 NULL 值 —— 显式清一次，代价只有一条 UPDATE。
    """
    with self.transaction() as conn:
        conn.execute(
            """UPDATE tasks SET archived_at=NULL, deleted_at=NULL
WHERE id=(SELECT task_id FROM task_archives WHERE id=%s)""",
            (archive_id,),
        )


def _restore_task_archive_table(self: DB, table: str, raw_json: str) -> int:
    """把冷包里的 JSON 行插回热库表。返回实际写入行数。

    用 ``json_populate_recordset`` 按**列名**映射，所以不需要为 22 张表各写
    一份 INSERT 列清单；归档后新增的列走默认值，包里多出来的键被忽略。

    ``ON CONFLICT DO NOTHING`` 保证幂等：归档时 tasks / explorations / assets
    只留了 stub（行还在），重复恢复、并发恢复都不会报主键冲突。
    """
    allowed = {name for name, _sql, _kind in _ARCHIVE_TABLE_QUERIES}
    if table not in allowed:
        raise ValueError(f"未知的归档表: {table}")

    # 空数组直接返回，省一次往返
    stripped = raw_json.strip()
    if stripped in ("", "[]"):
        return 0

    rows = json.loads(stripped)
    if not isinstance(rows, list) or not rows:
        return 0

    # 主键列：绝大多数表是 id，少数用别的列名
    id_key = "id" if all("id" in row for row in rows if isinstance(row, dict)) else None
    ids = [row[id_key] for row in rows if isinstance(row, dict)] if id_key else []

    with self.transaction() as conn:
        # 归档时 tasks/explorations 是"缩成 stub"（行还在但字段被清空 + 软删除），
        # assets 只摘掉了 task_ids 引用。所以不能 DO NOTHING —— 那样 stub 原样
        # 留着，任务永远回不来。正确做法是删掉同名行再插完整行。
        # 在同一个事务里做：删完插失败会整体回滚，不会出现"删了 stub 却插不回"。
        if ids:
            conn.execute(
                f"DELETE FROM {table} WHERE {id_key} = ANY(%s)",
                (ids,),
            )
        result = conn.execute(
            f"INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table}, %s::json)",
            (stripped,),
        )
        return max(0, int(result.rowcount or 0))




class TaskArchiveNotFound(DbError):
    """归档不存在。"""


class TaskArchiveIneligible(DbError):
    """任务必须暂停或处于终态才能归档。"""


class TaskArchiveQueuedError(DbError):
    """排队中的任务必须先暂停才能归档。"""


class TaskArchiveDependent(DbError):
    """任务仍被存活任务继承。"""


class TaskArchiveState(DbError):
    """当前归档状态不允许该操作。"""


class TaskArchiveDeleteBlocked(DbError):
    """该归档被另一个归档依赖。"""


class TaskArchiveFormatMismatch(DbError):
    """归档格式不支持。"""


@dataclass(slots=True)
class TaskArchive:
    """任务变冷期间保留的紧凑 PG 记录。"""

    id: int = 0
    task_id: int = 0
    state: str = ""
    phase: str = ""
    progress: int = 0
    error: str = ""
    warnings: str = "[]"        # JSON 文本
    format_version: int = 0
    archive_path: str = ""      # 不序列化到 JSON
    sha256: str = ""
    original_size: int = 0
    compressed_size: int = 0
    task_name: str = ""
    task_description: str = ""
    task_goal: str = ""
    original_status: str = ""
    category_id_snapshot: int | None = None
    category_name_snapshot: str = ""
    source_task_ids: list[int] = field(default_factory=list)
    remaining_timeout_seconds: int = 0
    data_counts: str = "{}"         # JSON 文本
    aggregate_stats: str = "{}"     # JSON 文本
    archived_at: datetime | None = None
    requested_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "task_id": self.task_id,
            "state": self.state,
            "phase": self.phase,
            "progress": self.progress,
            "warnings": _json_value(self.warnings, []),
            "format_version": self.format_version,
            "original_size": self.original_size,
            "compressed_size": self.compressed_size,
            "task_name": self.task_name,
            "task_description": self.task_description,
            "task_goal": self.task_goal,
            "original_status": self.original_status,
            "source_task_ids": self.source_task_ids,
            "remaining_timeout_seconds": self.remaining_timeout_seconds,
            "data_counts": _json_value(self.data_counts, {}),
            "aggregate_stats": _json_value(self.aggregate_stats, {}),
        }
        if self.error:
            out["error"] = self.error
        if self.sha256:
            out["sha256"] = self.sha256
        if self.category_id_snapshot is not None:
            out["category_id_snapshot"] = self.category_id_snapshot
        if self.category_name_snapshot:
            out["category_name_snapshot"] = self.category_name_snapshot
        for key, value in (
            ("archived_at", self.archived_at),
            ("requested_at", self.requested_at),
            ("created_at", self.created_at),
            ("updated_at", self.updated_at),
        ):
            if value is not None:
                out[key] = value.isoformat()
        return out


def _task_archive_blockers(self: DB) -> dict[int, int]:
    """每个不可归档的来源任务 → 一个存活的直接依赖。

    已经排队归档的依赖不阻塞来源 —— FIFO worker 会先压缩它们。
    """
    rows = self.fetch_all(
        """SELECT relation.source_task_id, MIN(child.id)
FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving')
GROUP BY relation.source_task_id"""
    )
    return {int(row[0]): int(row[1]) for row in rows}


@dataclass(slots=True)
class TaskArchivePage:
    """归档列表的一页。"""

    items: list[TaskArchive] = field(default_factory=list)
    total: int = 0
    page: int = 0
    size: int = 0


@dataclass(slots=True)
class TaskArchiveSnapshot:
    """冷包里的 manifest.json。

    小表以 JSON 数组存在 ``tables``;v2 起的大表流式写进 ``streamed_tables``
    列出的包内文件,避免内存随数据量增长。
    """

    format_version: int = 0
    created_at: datetime | None = None
    task_id: int = 0
    exploration_id: int = 0
    source_task_ids: list[int] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    exclusive_hosts: list[str] = field(default_factory=list)
    exclusive_asset_ids: list[int] = field(default_factory=list)
    tables: dict[str, Any] = field(default_factory=dict)
    streamed_tables: dict[str, str] = field(default_factory=dict)
    data_counts: dict[str, int] = field(default_factory=dict)
    aggregate_stats: dict[str, Any] = field(default_factory=dict)


def scan_task_archive(row: tuple[Any, ...]) -> TaskArchive:
    """扫描 TASK_ARCHIVE_COLS 的 26 列。"""
    raw_sources = row[18]
    if isinstance(raw_sources, (bytes, bytearray)):
        raw_sources = raw_sources.decode("utf-8", "replace")
    try:
        sources = json.loads(raw_sources) if raw_sources else []
    except (ValueError, TypeError):
        raise DbError(f"invalid source_task_ids json: {raw_sources!r}")
    warnings = row[6] if row[6] is not None else "[]"
    data_counts = row[20] if row[20] is not None else "{}"
    aggregate_stats = row[21] if row[21] is not None else "{}"
    if isinstance(warnings, (bytes, bytearray)):
        warnings = warnings.decode("utf-8", "replace")
    if isinstance(data_counts, (bytes, bytearray)):
        data_counts = data_counts.decode("utf-8", "replace")
    if isinstance(aggregate_stats, (bytes, bytearray)):
        aggregate_stats = aggregate_stats.decode("utf-8", "replace")
    if isinstance(sources, list):
        pass
    return TaskArchive(
        id=int(row[0]),
        task_id=int(row[1]),
        state=str(row[2] or ""),
        phase=str(row[3] or ""),
        progress=int(row[4] or 0),
        error=str(row[5] or ""),
        warnings=warnings if warnings else "[]",
        format_version=int(row[7] or 0),
        archive_path=str(row[8] or ""),
        sha256=str(row[9] or ""),
        original_size=int(row[10] or 0),
        compressed_size=int(row[11] or 0),
        task_name=str(row[12] or ""),
        task_description=str(row[13] or ""),
        task_goal=str(row[14] or ""),
        original_status=str(row[15] or ""),
        category_id_snapshot=None if row[16] is None else int(row[16]),
        category_name_snapshot=str(row[17] or ""),
        source_task_ids=[int(i) for i in sources],
        remaining_timeout_seconds=int(row[19] or 0),
        data_counts=data_counts if data_counts else "{}",
        aggregate_stats=aggregate_stats if aggregate_stats else "{}",
        archived_at=row[22],
        requested_at=row[23],
        created_at=row[24],
        updated_at=row[25],
    )


#: 归档记录的全部列(26 列)。
TASK_ARCHIVE_COLS = """id, task_id, state, phase, progress, COALESCE(error,''), warnings,
format_version, COALESCE(archive_path,''), COALESCE(sha256,''), original_size,
compressed_size, COALESCE(task_name,''), COALESCE(task_description,''),
COALESCE(task_goal,''), COALESCE(original_status,''), category_id_snapshot,
COALESCE(category_name_snapshot,''), array_to_json(source_task_ids)::text,
remaining_timeout_seconds, data_counts, aggregate_stats, archived_at,
requested_at, created_at, updated_at"""


def _get_task_archive(self: DB, archive_id: int) -> TaskArchive | None:
    """按归档 id 取一条;不存在返回 None。"""
    row = self.fetch_one(
        "SELECT " + TASK_ARCHIVE_COLS + " FROM task_archives WHERE id=%s", (archive_id,)
    )
    return None if row is None else scan_task_archive(row)


def _get_task_archive_by_task(self: DB, task_id: int) -> TaskArchive | None:
    """按任务 id 取归档;不存在返回 None。"""
    row = self.fetch_one(
        "SELECT " + TASK_ARCHIVE_COLS + " FROM task_archives WHERE task_id=%s", (task_id,)
    )
    return None if row is None else scan_task_archive(row)


DB.task_archive_blockers = _task_archive_blockers  # type: ignore[attr-defined]
DB.get_task_archive = _get_task_archive  # type: ignore[attr-defined]
DB.get_task_archive_by_task = _get_task_archive_by_task  # type: ignore[attr-defined]
# ================================================================
# 本段:分页查询、三个入队入口、异常退出恢复。

from datetime import datetime, timezone


def _list_task_archives(
    self: DB, search: str = "", state: str = "", page: int = 0, size: int = 0
) -> TaskArchivePage:
    """分页列出归档(按归档时间/请求时间倒序)。"""
    current = page if page >= 1 else 1
    page_size = size if 0 < size <= 100 else 20
    keyword = (search or "").strip()
    state_filter = (state or "").strip()
    where = """WHERE (%s='' OR task_id::text ILIKE '%%'||%s||'%%' OR task_name ILIKE '%%'||%s||'%%' OR task_description ILIKE '%%'||%s||'%%')
AND (%s='' OR state=%s)"""
    out = TaskArchivePage(page=current, size=page_size)

    row = self.fetch_one("SELECT count(*) FROM task_archives " + where, (keyword, keyword, keyword, keyword, state_filter, state_filter))
    out.total = int(row[0] or 0) if row else 0

    rows = self.fetch_all(
        "SELECT " + TASK_ARCHIVE_COLS + " FROM task_archives " + where
        + """
ORDER BY COALESCE(archived_at, requested_at) DESC, id DESC LIMIT %s OFFSET %s""",
        (keyword, keyword, keyword, keyword, state_filter, state_filter, page_size, (current - 1) * page_size),
    )
    out.items = [scan_task_archive(row) for row in rows]
    return out


def _queue_task_archive(self: DB, task_id: int) -> TaskArchive:
    """校验生命周期与直接继承后入队归档。

    失败的归档可以通过同一个 API 显式重试。
    """
    with self.transaction() as conn:
        row = conn.execute(
            """SELECT COALESCE(t.name,''), t.description, t.goal, t.status,
 t.category_id, COALESCE(c.name,''), t.paused, t.queued, t.deadline_at
FROM tasks t LEFT JOIN task_categories c ON c.id=t.category_id
WHERE t.id=%s AND t.deleted_at IS NULL FOR UPDATE OF t""",
            (task_id,),
        ).fetchone()
        if row is None:
            raise TaskArchiveNotFound("task archive not found")
        name = str(row[0] or "")
        description = str(row[1] or "")
        goal = str(row[2] or "")
        status = str(row[3] or "")
        category_id = None if row[4] is None else int(row[4])
        category_name = str(row[5] or "")
        paused = bool(row[6])
        queued = bool(row[7])
        deadline = row[8]

        if queued:
            raise TaskArchiveQueuedError("queued task must be paused before archiving")
        from .tasks import is_terminal

        if not paused and not is_terminal(status):
            raise TaskArchiveIneligible("task must be paused or terminal before archiving")

        dependent = conn.execute(
            """SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE relation.source_task_id=%s
  AND (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))
LIMIT 1""",
            (task_id,),
        ).fetchone()
        if dependent is not None:
            raise TaskArchiveDependent(f"task is inherited by a live task: task {int(dependent[0])}")

        sources = [
            int(r[0])
            for r in conn.execute(
                "SELECT source_task_id FROM task_relations WHERE task_id=%s "
                "ORDER BY created_at, source_task_id",
                (task_id,),
            ).fetchall()
        ]

        remaining = 0
        if paused and deadline is not None:
            remaining = int((deadline - datetime.now(timezone.utc)).total_seconds())
            if remaining < 0:
                remaining = 0

        conn.execute(
            """INSERT INTO task_archives(
 task_id,state,phase,progress,error,warnings,format_version,task_name,
 task_description,task_goal,original_status,category_id_snapshot,
 category_name_snapshot,source_task_ids,remaining_timeout_seconds,requested_at)
VALUES (%s,%s,'queued',0,'','[]',%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
	ON CONFLICT (task_id) DO UPDATE SET
	 state=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.state ELSE task_archives.state END,
	 phase=CASE WHEN task_archives.state IN ('archive_failed') THEN 'queued' ELSE task_archives.phase END,
	 progress=CASE WHEN task_archives.state IN ('archive_failed') THEN 0 ELSE task_archives.progress END,
	 error=CASE WHEN task_archives.state IN ('archive_failed') THEN '' ELSE task_archives.error END,
	 format_version=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.format_version ELSE task_archives.format_version END,
	 requested_at=CASE WHEN task_archives.state IN ('archive_failed') THEN now() ELSE task_archives.requested_at END""",
            (
                task_id,
                ARCHIVE_QUEUED,
                TASK_ARCHIVE_FORMAT_VERSION,
                name,
                description,
                goal,
                status,
                category_id,
                category_name,
                sources,
                remaining,
            ),
        )
        row = conn.execute(
            "SELECT " + TASK_ARCHIVE_COLS + " FROM task_archives WHERE task_id=%s", (task_id,)
        ).fetchone()
        if row is None:
            raise DbError("queue archive: RETURNING 没有返回行")
        item = scan_task_archive(row)
        if item.state not in (ARCHIVE_QUEUED, ARCHIVE_FAILED):
            raise TaskArchiveState(
                f"task archive state does not allow this operation: current state {item.state}"
            )
        return item


def _queue_task_archive_restore(self: DB, archive_id: int) -> TaskArchive:
    """把 ready/restore_failed 的归档排入恢复队列。"""
    row = self.fetch_one(
        "UPDATE task_archives\n"
        "SET state=%s, phase='queued', progress=0, error='', requested_at=now()\n"
        "WHERE id=%s AND state IN ('ready','restore_failed') RETURNING " + TASK_ARCHIVE_COLS,
        (RESTORE_QUEUED, archive_id),
    )
    if row is None:
        raise TaskArchiveState("task archive state does not allow this operation")
    return scan_task_archive(row)


def _queue_task_archive_delete(self: DB, archive_id: int) -> TaskArchive:
    """把 ready/delete_failed 的归档排入删除队列。

    仍被另一个未删除归档依赖时拒绝。
    """
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT task_id FROM task_archives WHERE id=%s AND state IN ('ready','delete_failed') FOR UPDATE",
            (archive_id,),
        ).fetchone()
        if row is None:
            raise TaskArchiveState("task archive state does not allow this operation")
        task_id = int(row[0])

        dependent = conn.execute(
            """SELECT task_id FROM task_archives
WHERE id<>%s AND %s=ANY(source_task_ids) AND state NOT IN ('delete_queued','deleting') LIMIT 1""",
            (archive_id, task_id),
        ).fetchone()
        if dependent is not None:
            raise TaskArchiveDeleteBlocked(
                f"task archive is required by another archive: task {int(dependent[0])}"
            )

        row = conn.execute(
            "UPDATE task_archives\n"
            "SET state=%s, phase='queued', progress=0, error='', requested_at=now()\n"
            "WHERE id=%s RETURNING " + TASK_ARCHIVE_COLS,
            (DELETE_QUEUED, archive_id),
        ).fetchone()
        if row is None:
            raise DbError("queue delete: RETURNING 没有返回行")
        return scan_task_archive(row)


def _recover_task_archive_jobs(self: DB) -> None:
    """非正常退出后让恢复/删除可续跑。

    被中断的**归档**需要显式重试 —— 自动重试会形成崩溃循环(上次进程可能是被
    资源限制杀掉的)。
    """
    self.exec(
        """UPDATE task_archives SET
	 state=CASE state WHEN 'archiving' THEN 'archive_failed'
	                  WHEN 'restoring' THEN 'restore_queued'
	                  WHEN 'deleting' THEN 'delete_queued' ELSE state END,
	 phase='interrupted',
	 error=CASE WHEN state='archiving' THEN '上次归档进程异常退出，请手动重试' ELSE '' END
	WHERE state IN ('archiving','restoring','deleting')"""
    )


DB.list_task_archives = _list_task_archives  # type: ignore[attr-defined]
DB.queue_task_archive = _queue_task_archive  # type: ignore[attr-defined]
DB.queue_task_archive_restore = _queue_task_archive_restore  # type: ignore[attr-defined]
DB.queue_task_archive_delete = _queue_task_archive_delete  # type: ignore[attr-defined]
DB.recover_task_archive_jobs = _recover_task_archive_jobs  # type: ignore[attr-defined]
# ================================================================
# 本段:单 worker 抢占、进度/警告/失败、行编码与流式写出、资产 id 查询。

from typing import Iterable, TextIO


def _claim_task_archive_job(self: DB) -> TaskArchive | None:
    """抢占一个 FIFO 队列项给唯一的归档 worker;队列空返回 None。

    ``FOR UPDATE SKIP LOCKED`` 让多个进程可以共存而互不阻塞:被别的 worker 锁住的
    行会被跳过,而不是排队等。
    """
    with self.transaction() as conn:
        row = conn.execute(
            """SELECT id,state FROM task_archives
WHERE state IN ('archive_queued','restore_queued','delete_queued')
ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1"""
        ).fetchone()
        if row is None:
            return None
        archive_id = int(row[0])
        queued_state = str(row[1] or "")
        active = {
            ARCHIVE_QUEUED: ARCHIVING,
            RESTORE_QUEUED: RESTORING,
            DELETE_QUEUED: DELETING,
        }.get(queued_state)
        if active is None:
            raise DbError(f"unknown queued archive state {queued_state!r}")
        row = conn.execute(
            "UPDATE task_archives\n"
            "SET state=%s,phase='starting',progress=1,error='' WHERE id=%s RETURNING "
            + TASK_ARCHIVE_COLS,
            (active, archive_id),
        ).fetchone()
        if row is None:
            raise DbError("claim archive: RETURNING 没有返回行")
        return scan_task_archive(row)


def _update_task_archive_progress(self: DB, archive_id: int, phase: str, progress: int) -> None:
    """更新阶段与进度(夹在 0..100)。"""
    clamped = 0 if progress < 0 else (100 if progress > 100 else progress)
    self.exec(
        "UPDATE task_archives SET phase=%s,progress=%s WHERE id=%s",
        (phase, clamped, archive_id),
    )


def _append_task_archive_warning(self: DB, archive_id: int, warning: str) -> None:
    """追加一条警告(空串忽略)。"""
    if not (warning or "").strip():
        return
    self.exec(
        "UPDATE task_archives SET warnings=warnings || jsonb_build_array(%s::text) WHERE id=%s",
        (warning, archive_id),
    )


def _is_task_archive_restored(self: DB, archive_id: int) -> bool:
    """任务是否已被恢复(未软删且未标记归档)。"""
    row = self.fetch_one(
        """SELECT task.deleted_at IS NULL AND task.archived_at IS NULL
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=%s""",
        (archive_id,),
    )
    if row is None:
        raise TaskArchiveNotFound("task archive not found")
    return bool(row[0])


def _fail_task_archive_job(self: DB, archive_id: int, active_state: str, cause: Any) -> None:
    """把一个执行中的作业标记为失败。"""
    failed = {
        ARCHIVING: ARCHIVE_FAILED,
        RESTORING: RESTORE_FAILED,
        DELETING: DELETE_FAILED,
    }.get(active_state)
    if failed is None:
        raise DbError(f'unknown active archive state "{active_state}"')
    message = "unknown archive failure"
    if cause is not None:
        message = str(cause)
    self.exec(
        "UPDATE task_archives SET state=%s,phase='failed',error=%s WHERE id=%s",
        (failed, message, archive_id),
    )


def _rows_payload(row: Any) -> str:
    """把驱动返回的一行(单列 text)统一成 str。"""
    if isinstance(row, (bytes, bytearray)):
        return row.decode("utf-8", "replace")
    if isinstance(row, (tuple, list)):
        return _rows_payload(row[0])
    return str(row)


def encode_archive_rows(rows: Iterable[Any]) -> tuple[str, int]:
    """把逐行的 JSON 文本拼成一个 JSON 数组。

    **刻意不在 PostgreSQL 里聚合**:jsonb 数组元素上限 256 MiB,超大的 LLM
    请求/响应历史会撑爆;逐行读也避免在库里再复制一份整表。
    """
    parts: list[str] = ["["]
    count = 0
    for row in rows:
        if count > 0:
            parts.append(",")
        parts.append(_rows_payload(row))
        count += 1
    parts.append("]")
    return "".join(parts), count


def write_archive_rows(rows: Iterable[Any], writer: TextIO) -> int:
    """把逐行 JSON 写成 NDJSON(每行一个对象 + 换行)。"""
    count = 0
    for row in rows:
        payload = _rows_payload(row)
        written = writer.write(payload)
        if written is not None and written != len(payload):
            raise DbError("short write")
        newline = writer.write("\n")
        if newline is not None and newline != 1:
            raise DbError("short write")
        count += 1
    return count


def raw_row_count(raw: Any) -> int:
    """数一个 JSON 数组里有多少行(非法 → 0)。"""
    if raw is None:
        return 0
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError):
        return 0
    return len(parsed) if isinstance(parsed, list) else 0


def archive_asset_ids_query() -> str:
    """归档要打包的资产 id 集合。

    四路并集:显式归属 ∪ 资产链接 ∪ 探索锚点 ∪ findings.asset_ids(后者是 jsonb,
    用正则挡掉非数字元素,避免 cast 失败)。
    """
    return """SELECT id FROM assets WHERE %s=ANY(task_ids)
UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id=%s
UNION SELECT anchor.asset_id FROM exploration_anchors anchor
      JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=%s
UNION SELECT value::bigint FROM findings finding
      CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]'::jsonb END
      ) value WHERE finding.task_id=%s AND value ~ '^[0-9]+$'"""


DB.claim_task_archive_job = _claim_task_archive_job  # type: ignore[attr-defined]
DB.update_task_archive_progress = _update_task_archive_progress  # type: ignore[attr-defined]
DB.append_task_archive_warning = _append_task_archive_warning  # type: ignore[attr-defined]
DB.is_task_archive_restored = _is_task_archive_restored  # type: ignore[attr-defined]
DB.fail_task_archive_job = _fail_task_archive_job  # type: ignore[attr-defined]
# ================================================================
# 本段:可重复读快照(22 张表 + 流式大表)、资产元数据、聚合统计。

#: 快照要读的表清单。顺序即落盘顺序;``llm_records`` 可流式写(不占内存)。
_ARCHIVE_TABLE_QUERIES: list[tuple[str, str, str]] = [
    ("tasks", "SELECT * FROM tasks WHERE id=%s", "task"),
    ("explorations", "SELECT * FROM explorations WHERE id=%s", "exp"),
    ("exploration_nodes", "SELECT * FROM exploration_nodes WHERE exploration_id=%s ORDER BY id", "exp"),
    ("exploration_edges", "SELECT * FROM exploration_edges WHERE exploration_id=%s ORDER BY src_id,dst_id", "exp"),
    (
        "exploration_anchors",
        "SELECT anchor.* FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id "
        "WHERE node.exploration_id=%s ORDER BY node_id,asset_id",
        "exp",
    ),
    ("task_constraints", "SELECT * FROM task_constraints WHERE exploration_id=%s ORDER BY id", "exp"),
    ("activity", "SELECT * FROM activity WHERE exploration_id=%s ORDER BY id", "exp"),
    ("task_relations", "SELECT * FROM task_relations WHERE task_id=%s ORDER BY created_at,source_task_id", "task"),
    ("task_asset_links", "SELECT * FROM task_asset_links WHERE task_id=%s ORDER BY asset_id", "task"),
    ("task_llm_profiles", "SELECT * FROM task_llm_profiles WHERE task_id=%s ORDER BY position", "task"),
    ("task_scope", "SELECT * FROM task_scope WHERE task_id=%s ORDER BY id", "task"),
    ("findings", "SELECT * FROM findings WHERE task_id=%s ORDER BY id", "task"),
    (
        "finding_traffic_bindings",
        "SELECT b.* FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id "
        "WHERE f.task_id=%s ORDER BY b.finding_id,b.position,b.id",
        "task",
    ),
    (
        "traffic_evidence_snapshots",
        "SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS("
        "SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id "
        "WHERE b.snapshot_id=s.id AND f.task_id=%s) ORDER BY s.id",
        "task",
    ),
    ("llm_records", "SELECT * FROM llm_records WHERE COALESCE(task_id,'')=%s ORDER BY id", "task_text"),
    (
        "llm_usage",
        "SELECT * FROM llm_usage WHERE COALESCE(task_id,'')=%s OR exploration_id=%s ORDER BY id",
        "task_text_exp",
    ),
    ("skill_usage", "SELECT * FROM skill_usage WHERE task_id=%s OR exploration_id=%s ORDER BY id", "task_exp"),
    ("tool_usage", "SELECT * FROM tool_usage WHERE task_id=%s OR exploration_id=%s ORDER BY id", "task_exp"),
    ("intercept_pending", "SELECT * FROM intercept_pending WHERE COALESCE(task_id,'')=%s ORDER BY id", "task_text"),
    ("side_question_sessions", "SELECT * FROM side_question_sessions WHERE task_id=%s ORDER BY session_key", "task"),
    (
        "side_question_requests",
        "SELECT r.* FROM side_question_requests r JOIN side_question_sessions s ON s.session_key=r.session_key "
        "WHERE s.task_id=%s ORDER BY r.ordinal",
        "task",
    ),
    ("assets", "SELECT asset.* FROM assets asset WHERE asset.id IN (" + archive_asset_ids_query() + ") ORDER BY asset.id", "asset"),
]


def _archive_query_args(kind: str, task_id: int, exp_id: int) -> tuple[Any, ...]:
    if kind == "task":
        return (task_id,)
    if kind == "exp":
        return (exp_id,)
    if kind == "task_text":
        return (str(task_id),)
    if kind == "task_text_exp":
        return (str(task_id), exp_id)
    if kind == "task_exp":
        return (task_id, exp_id)
    if kind == "asset":
        return (task_id, task_id, exp_id, task_id)
    raise DbError(f"unknown archive query kind {kind!r}")


def _snapshot_task_archive(
    self: DB, task_id: int, llm_records: TextIO | None = None
) -> TaskArchiveSnapshot:
    """在一个可重复读只读事务里快照整个任务。

    任务侧 Agent 写入在 server barrier 处已经静止;可重复读还保证资产视图与
    计量视图在序列化期间互相一致。
    """
    from .db import coordinate_with_schema_migration

    with self.transaction() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        coordinate_with_schema_migration(conn)
        row = conn.execute(
            "SELECT exploration_id FROM tasks WHERE id=%s AND deleted_at IS NULL", (task_id,)
        ).fetchone()
        if row is None:
            raise TaskArchiveNotFound("task archive not found")
        exp_id = int(row[0])

        tables: dict[str, str] = {}
        counts: dict[str, int] = {}
        streamed_tables: dict[str, str] = {}

        for name, sql, kind in _ARCHIVE_TABLE_QUERIES:
            args = _archive_query_args(kind, task_id, exp_id)
            if name == "llm_records" and llm_records is not None:
                rows = conn.execute(
                    "SELECT row_to_json(row_data)::text FROM (" + sql + ") row_data", args
                ).fetchall()
                counts[name] = write_archive_rows(rows, llm_records)
                tables[name] = "[]"
                streamed_tables[name] = TASK_ARCHIVE_LLM_RECORDS_PATH
                continue
            rows = conn.execute(
                "SELECT row_to_json(row_data)::text FROM (" + sql + ") row_data", args
            ).fetchall()
            raw, count = encode_archive_rows(rows)
            tables[name] = raw
            counts[name] = count

        _asset_ids, exclusive_ids, hosts, exclusive_hosts = _archive_asset_metadata(
            conn, task_id, exp_id, tables["assets"]
        )

        sources = [
            int(r[0])
            for r in conn.execute(
                "SELECT source_task_id FROM task_relations WHERE task_id=%s "
                "ORDER BY created_at,source_task_id",
                (task_id,),
            ).fetchall()
        ]
        stats = _task_archive_aggregates(conn, task_id, exp_id)
        return TaskArchiveSnapshot(
            format_version=TASK_ARCHIVE_FORMAT_VERSION,
            created_at=datetime.now(timezone.utc),
            task_id=task_id,
            exploration_id=exp_id,
            source_task_ids=sources,
            hosts=hosts,
            exclusive_hosts=exclusive_hosts,
            exclusive_asset_ids=exclusive_ids,
            tables=tables,
            streamed_tables=streamed_tables,
            data_counts=counts,
            aggregate_stats=stats,
        )


def _archive_asset_metadata(
    conn: Any, task_id: int, exp_id: int, asset_rows_json: str
) -> tuple[list[int], list[int], list[str], list[str]]:
    """从资产行提取主机、并算出"独占"资产/主机。"""
    from urllib.parse import urlsplit

    from .assets import hosts_for_task_deletion

    try:
        rows = json.loads(asset_rows_json) if asset_rows_json else []
    except (ValueError, TypeError) as exc:
        raise DbError("invalid archived asset rows") from exc
    all_hosts: set[str] = set()
    asset_ids: list[int] = []
    for row in rows:
        asset_id, ok = json_int64(row.get("id"))
        if ok:
            asset_ids.append(asset_id)
        for key in ("domain", "ip"):
            value = row.get(key)
            if isinstance(value, str) and value.strip():
                all_hosts.add(value.strip().lower())
        raw_url = row.get("url")
        if isinstance(raw_url, str) and raw_url:
            try:
                parsed = urlsplit(raw_url)
            except ValueError:
                continue
            if parsed.hostname:
                all_hosts.add(parsed.hostname.lower())

    exclusive_hosts = hosts_for_task_deletion(conn, task_id, exp_id)

    rows_id = conn.execute(
        "WITH candidate AS (" + archive_asset_ids_query() + """)
SELECT asset.id FROM assets asset JOIN candidate ON candidate.id=asset.id
WHERE asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>%s AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
  SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
  JOIN tasks task ON task.exploration_id=node.exploration_id
  WHERE anchor.asset_id=asset.id AND task.id<>%s AND task.deleted_at IS NULL
) ORDER BY asset.id""",
        (task_id, task_id, exp_id, task_id, task_id, task_id),
    ).fetchall()
    exclusive_ids = [int(r[0]) for r in rows_id]
    return asset_ids, exclusive_ids, sorted(all_hosts), exclusive_hosts


def _task_archive_aggregates(conn: Any, task_id: int, exp_id: int) -> dict[str, Any]:
    """冷归档的聚合统计段。"""
    stats: dict[str, Any] = {}
    row = conn.execute(
        """SELECT count(*),COALESCE(sum(input_tokens),0),COALESCE(sum(output_tokens),0),
COALESCE(sum(cache_read),0),COALESCE(sum(cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'')=%s OR exploration_id=%s""",
        (str(task_id), exp_id),
    ).fetchone()
    if row is None:
        raise DbError("archive aggregates: llm_usage 查询没有返回行")
    stats["tokens"] = {
        "calls": int(row[0] or 0),
        "input_tokens": int(row[1] or 0),
        "output_tokens": int(row[2] or 0),
        "cache_read_tokens": int(row[3] or 0),
        "cache_write_tokens": int(row[4] or 0),
    }

    items: list[tuple[str, str, tuple[Any, ...]]] = [
        (
            "token_profiles",
            """SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,count(*) calls,1 tasks,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens,COALESCE(sum(cache_write),0) cache_write_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=%s OR exploration_id=%s
GROUP BY profile_name ORDER BY sum(input_tokens)+sum(output_tokens) DESC) x""",
            (str(task_id), exp_id),
        ),
        (
            "token_daily",
            """SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD') date,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=%s OR exploration_id=%s
GROUP BY profile_name,date ORDER BY date) x""",
            (str(task_id), exp_id),
        ),
        (
            "skills",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM "
            "(SELECT skill name,count(*) n FROM skill_usage WHERE (task_id=%s OR exploration_id=%s) "
            "AND found GROUP BY skill) x",
            (task_id, exp_id),
        ),
        (
            "skill_stats",
            """SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,1 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=%s OR exploration_id=%s) AND found GROUP BY skill) x""",
            (task_id, exp_id),
        ),
        (
            "missing_skill_stats",
            """SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,0 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=%s OR exploration_id=%s) AND NOT found GROUP BY skill) x""",
            (task_id, exp_id),
        ),
        (
            "tools",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM "
            "(SELECT tool_key name,count(*) n FROM tool_usage WHERE task_id=%s OR exploration_id=%s "
            "GROUP BY tool_key) x",
            (task_id, exp_id),
        ),
        (
            "findings",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM "
            "(SELECT COALESCE(NULLIF(severity,''),'unknown') name,count(*) n FROM findings "
            "WHERE task_id=%s GROUP BY severity) x",
            (task_id,),
        ),
        (
            "finding_stats",
            """SELECT jsonb_build_object(
 'total',count(*),'pending',count(*) FILTER (WHERE status='pending'),
 'critical',count(*) FILTER (WHERE severity='critical'),'high',count(*) FILTER (WHERE severity='high'),
 'medium',count(*) FILTER (WHERE severity='medium'),'low',count(*) FILTER (WHERE severity='low'),
 'vulnclasses',COALESCE(jsonb_agg(DISTINCT vulnclass) FILTER (WHERE vulnclass<>''),'[]'::jsonb))
FROM findings WHERE task_id=%s""",
            (task_id,),
        ),
    ]
    for name, sql, args in items:
        row = conn.execute(sql, args).fetchone()
        raw = row[0] if row is not None else None
        # 注意：psycopg 对 jsonb 列**自动 parse 成 dict/list**（Go 那边拿到的是
        # json.RawMessage 字节）。所以这里不能再无条件 json.loads ——
        # 对 dict 调 loads 会抛 "the JSON object must be str, bytes or bytearray"。
        if raw is None:
            stats[name] = None
        elif isinstance(raw, (dict, list)):
            stats[name] = raw
        else:
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8", "replace")
            stats[name] = json.loads(raw) if raw else None
    return stats


def json_int64(value: Any) -> tuple[int, bool]:
    """宽松取 int64(JSON 数字可能是 float/字符串)。"""
    if isinstance(value, bool):
        return 0, False
    if isinstance(value, int):
        return value, True
    if isinstance(value, float):
        truncated = int(value)
        return truncated, value == float(truncated)
    if isinstance(value, str):
        try:
            return int(value), True
        except ValueError:
            return 0, False
    return 0, False


DB.snapshot_task_archive = _snapshot_task_archive  # type: ignore[attr-defined]
DB.restore_task_archive_table = _restore_task_archive_table  # type: ignore[attr-defined]
DB.clear_task_archive_markers = _clear_task_archive_markers  # type: ignore[attr-defined]