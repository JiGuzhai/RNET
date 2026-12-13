"""任务冷归档的完成(热库压缩)与恢复。

> 早期分批翻译时这里写的是 "PARTIAL — 当前覆盖 15-138 行(CompleteTaskArchive);
> 恢复主流程待后续批次"。**那段注释已过期** —— 后续批次已经补完,
> 文件现在 847 行、覆盖归档与恢复全部流程。

归档完成(``complete_task_archive``)在**冷包已写完并校验过**之后才执行:
所有重量级任务数据从热库删掉,任务/探索只留最小 id stub。
"""

from __future__ import annotations

import json
from typing import Any

from .db import DB, DbError, coordinate_with_schema_migration
from .task_archives import (
    ARCHIVE_READY,
    ARCHIVING,
    TASK_ARCHIVE_FORMAT_VERSION,
    TaskArchiveDependent,
    TaskArchiveFormatMismatch,
    TaskArchiveSnapshot,
    TaskArchiveState,
)


def _complete_task_archive(
    self: DB,
    archive_id: int,
    snapshot: TaskArchiveSnapshot | None,
    archive_path: str,
    sha256: str,
    original_size: int,
    compressed_size: int,
) -> None:
    """冷包落盘成功后压缩热库。

    本操作只在包已完整写入并校验后调用:任务/探索行保留为最小 id stub,
    其余重量级行搬进冷包。``snapshot`` 的身份与当前状态必须匹配,否则拒绝
    (防止把 A 任务的快照套到 B 任务的归档记录上)。
    """
    if snapshot is None or snapshot.format_version != TASK_ARCHIVE_FORMAT_VERSION:
        raise TaskArchiveFormatMismatch("task archive format is not supported")
    counts_raw = json.dumps(snapshot.data_counts, ensure_ascii=False, separators=(",", ":"))
    stats_raw = json.dumps(snapshot.aggregate_stats, ensure_ascii=False, separators=(",", ":"))

    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        row = conn.execute(
            """SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=%s FOR UPDATE OF archive,task""",
            (archive_id,),
        ).fetchone()
        if row is None:
            raise TaskArchiveState("task archive state does not allow this operation")
        task_id = int(row[0])
        exp_id = int(row[1])
        state = str(row[2] or "")
        if state != ARCHIVING or task_id != snapshot.task_id or exp_id != snapshot.exploration_id:
            raise TaskArchiveState(
                "task archive state does not allow this operation: "
                "archive snapshot identity/state mismatch"
            )

        dependent = conn.execute(
            """SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=%s LIMIT 1""",
            (task_id,),
        ).fetchone()
        if dependent is not None:
            raise TaskArchiveDependent(
                f"task is inherited by a live task: task {int(dependent[0])}"
            )

        # 防止在重查独占性期间任务/资产归属发生变化
        conn.execute("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE")

        task_id_text = str(task_id)
        conn.execute(
            "DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=%s", (task_id_text,)
        )
        conn.execute("DELETE FROM llm_records WHERE COALESCE(task_id,'')=%s", (task_id_text,))
        conn.execute(
            "DELETE FROM llm_usage WHERE COALESCE(task_id,'')=%s OR exploration_id=%s",
            (task_id_text, exp_id),
        )
        for table in ("skill_usage", "tool_usage"):
            conn.execute(
                f"DELETE FROM {table} WHERE task_id=%s OR exploration_id=%s", (task_id, exp_id)
            )
        conn.execute("DELETE FROM side_question_sessions WHERE task_id=%s", (task_id,))
        conn.execute("DELETE FROM findings WHERE task_id=%s", (task_id,))
        for query in (
            "DELETE FROM task_relations WHERE task_id=%s OR source_task_id=%s",
            "DELETE FROM task_asset_links WHERE task_id=%s",
            "DELETE FROM task_llm_profiles WHERE task_id=%s",
            "DELETE FROM task_scope WHERE task_id=%s",
            "DELETE FROM task_constraints WHERE exploration_id=%s",
            "DELETE FROM activity WHERE exploration_id=%s",
            "DELETE FROM exploration_nodes WHERE exploration_id=%s",
        ):
            if "exploration_id" in query:
                conn.execute(query, (exp_id,))
            elif "source_task_id" in query:
                conn.execute(query, (task_id, task_id))
            else:
                conn.execute(query, (task_id,))
        conn.execute(
            "UPDATE assets SET task_ids=array_remove(task_ids,%s) WHERE %s=ANY(task_ids)",
            (task_id, task_id),
        )
        if snapshot.exclusive_asset_ids:
            conn.execute(
                """DELETE FROM assets asset
WHERE asset.id=ANY(%s::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>%s AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
  SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
  JOIN tasks task ON task.exploration_id=node.exploration_id
  WHERE anchor.asset_id=asset.id AND task.id<>%s AND task.deleted_at IS NULL
)""",
                (snapshot.exclusive_asset_ids, task_id, task_id),
            )
        conn.execute(
            "UPDATE explorations SET description='',goal='',status='open' WHERE id=%s", (exp_id,)
        )
        conn.execute(
            """UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=%s""",
            (task_id,),
        )
        conn.execute(
            """UPDATE task_archives SET
	 state=%s,phase='ready',progress=100,error='',archive_path=%s,sha256=%s,
	 original_size=%s,compressed_size=%s,data_counts=%s,aggregate_stats=%s,
	 format_version=%s,archived_at=now(),warnings='[]'
WHERE id=%s""",
            (
                ARCHIVE_READY,
                archive_path,
                sha256,
                original_size,
                compressed_size,
                counts_raw,
                stats_raw,
                snapshot.format_version,
                archive_id,
            ),
        )


DB.complete_task_archive = _complete_task_archive  # type: ignore[attr-defined]
# ================================================================ 707-718
# 本段:stub 还原、归档行解码/插入、流式 JSON 序列插入。

from typing import Any, TextIO


def restore_exploration_stub(conn: Any, raw: Any, exp_id: int) -> None:
    """用归档里的探索行还原 stub。"""
    row = first_archive_row(raw)
    conn.execute(
        """UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,%s::json) archived
WHERE current.id=%s AND archived.id=%s""",
        (row, exp_id, exp_id),
    )


def restore_task_stub(conn: Any, row: dict[str, Any], task_id: int, remaining: int) -> None:
    """用归档里的任务行还原 stub。

    注意 deadline 的特殊分支:归档时任务若是暂停且有剩余预算,恢复时按
    ``now() + remaining`` 重新计算,而不是沿用它原来的绝对时间(那可能已过期)。
    """
    raw = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        """UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 deadline_at=CASE WHEN archived.paused AND %s>0 THEN now()+make_interval(secs=>%s::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,%s::json) archived
WHERE current.id=%s AND archived.id=%s""",
        (remaining, remaining, raw, task_id, task_id),
    )


def first_archive_row(raw: Any) -> str:
    """取 JSON 数组的第一行;空/非法 → "{}"。"""
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if not raw:
        return "{}"
    try:
        rows = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError):
        return "{}"
    if not isinstance(rows, list) or not rows:
        return "{}"
    return json.dumps(rows[0], ensure_ascii=False, separators=(",", ":"))


def decode_archive_rows(raw: Any) -> list[dict[str, Any]]:
    """把归档里的 JSON 数组解成行字典。

    Go 用 ``UseNumber`` 避免把大整数变成 float;这里用 ``parse_int=int`` 等价。
    """
    if raw is None or raw == "" or raw == []:
        return []
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        try:
            rows = json.loads(raw)
        except ValueError as exc:
            raise DbError("invalid archived rows json") from exc
    else:
        rows = raw
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise DbError("archived rows must be a JSON array")
    return [dict(row) for row in rows]


_ALLOWED_INSERT_TABLES = frozenset(
    {
        "exploration_nodes",
        "exploration_edges",
        "exploration_anchors",
        "task_constraints",
        "activity",
        "task_asset_links",
        "findings",
        "llm_records",
        "llm_usage",
        "skill_usage",
        "tool_usage",
        "side_question_sessions",
        "side_question_requests",
    }
)

_ALLOWED_EXISTS_TABLES = frozenset({"task_categories", "llm_profiles", "companies", "tasks", "assets"})


def row_exists(conn: Any, table: str, row_id: int) -> bool:
    """行是否存在(表名白名单,防注入)。"""
    if table not in _ALLOWED_EXISTS_TABLES:
        return False
    row = conn.execute(f"SELECT EXISTS(SELECT 1 FROM {table} WHERE id=%s)", (row_id,)).fetchone()
    return bool(row[0]) if row else False


def insert_archive_rows(conn: Any, table: str, raw: Any) -> None:
    """用 json_populate_recordset 批量插入归档行。

    ``json_populate_recordset`` 对缺失列插 NULL、**绕过 SQL 默认值**,所以要
    为 v3 早期包(没有侧记忆字段)补 ``{}``。
    """
    if table not in _ALLOWED_INSERT_TABLES:
        raise DbError(f'archive restore table "{table}" is not allowed')
    rows = decode_archive_rows(raw)
    if not rows:
        return
    if table in ("side_question_sessions", "side_question_requests"):
        field = "memory" if table == "side_question_sessions" else "context_info"
        for row in rows:
            if row.get(field) in (None, {}, ""):
                row[field] = {}
    payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        f"INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table},%s::json)",
        (payload,),
    )


def insert_archive_json_sequence_rows(conn: Any, table: str, reader: TextIO) -> int:
    """把外部 JSON 对象序列逐条插入。

    只允许 ``llm_records``;每个对象必须是 JSON 对象(不是数组/标量)。
    """
    if table != "llm_records":
        raise DbError(f'archive streamed restore table "{table}" is not allowed')

    content = reader.read()
    decoder = json.JSONDecoder()
    index = 0
    count = 0
    length = len(content)
    while True:
        while index < length and content[index] in " \t\r\n":
            index += 1
        if index >= length:
            break
        try:
            obj, end = decoder.raw_decode(content, index)
        except ValueError as exc:
            raise DbError("invalid streamed archive row") from exc
        index = end
        if not isinstance(obj, dict):
            raise DbError("streamed archive row must be a JSON object")
        conn.execute(
            "INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,%s::json)",
            (json.dumps(obj, ensure_ascii=False, separators=(",", ":")),),
        )
        count += 1
    return count


def live_task_exists(conn: Any, task_id: int) -> bool:
    """任务是否存活。"""
    row = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=%s AND deleted_at IS NULL)", (task_id,)
    ).fetchone()
    return bool(row[0]) if row else False


def nil_if_empty_string(value: str | None) -> str | None:
    """空串转 NULL(给 timestamptz cast 用)。"""
    if value is None:
        return None
    return None if not value.strip() else value
# ================================================================
# 本段:资产还原与 id 重映射、来源关系、范围、LLM 链、拦截行。

from .task_archives import json_int64


def restore_archive_assets(
    conn: Any, task_id: int, raw: Any
) -> tuple[dict[int, int], list[str]]:
    """还原归档资产,返回 (旧 id → 新 id, 警告)。

    冷包里的资产 id 与恢复时的库不一定一致:
      1. 先按自然键找已存在的资产 → 直接复用并把本任务挂上去;
      2. 找不到才插入;插入时若旧 id 被占用,分配新 serial;
      3. ``ON CONFLICT DO NOTHING`` 命中后再次按自然键回查。
    """
    rows = decode_archive_rows(raw)
    mapping: dict[int, int] = {}
    warnings: list[str] = []
    for row in rows:
        old_id, ok = json_int64(row.get("id"))
        if not ok or old_id <= 0:
            raise DbError("archived asset has invalid id")
        company_id, company_ok = json_int64(row.get("company_id"))
        if company_ok and company_id > 0 and not row_exists(conn, "companies", company_id):
            row["company_id"] = None
            row["company_source"] = "explicit"
            warnings.append(f"资产 {old_id} 的企业 {company_id} 已删除，已恢复为未归属")

        existing, found = find_archive_asset_natural_id(conn, row)
        if found:
            mapping[old_id] = existing
            conn.execute(
                "UPDATE assets SET task_ids=CASE WHEN %s=ANY(task_ids) THEN task_ids "
                "ELSE array_append(task_ids,%s) END WHERE id=%s",
                (task_id, task_id, existing),
            )
            continue

        candidate = old_id
        if row_exists(conn, "assets", old_id):
            seq = conn.execute("SELECT nextval(pg_get_serial_sequence('assets','id'))").fetchone()
            if seq is None:
                raise DbError("could not allocate asset id")
            candidate = int(seq[0])
            row["id"] = candidate
            warnings.append(f"资产 ID {old_id} 已被占用，恢复为 {candidate}")

        row["task_ids"] = merge_json_task_id(row.get("task_ids"), task_id)
        asset_raw = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        cursor = conn.execute(
            "INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,%s::json) "
            "ON CONFLICT DO NOTHING",
            (asset_raw,),
        )
        if cursor.rowcount == 0:
            existing, found = find_archive_asset_natural_id(conn, row)
            if not found:
                raise DbError(f"could not restore asset {old_id}")
            candidate = existing
            conn.execute(
                "UPDATE assets SET task_ids=CASE WHEN %s=ANY(task_ids) THEN task_ids "
                "ELSE array_append(task_ids,%s) END WHERE id=%s",
                (task_id, task_id, existing),
            )
        mapping[old_id] = candidate
    return mapping, warnings


def merge_json_task_id(value: Any, task_id: int) -> list[int]:
    """把 task_id 并进资产行的 task_ids(去重保序)。"""
    out: list[int] = []
    seen: set[int] = set()
    if isinstance(value, list):
        for item in value:
            parsed, ok = json_int64(item)
            if ok and parsed > 0 and parsed not in seen:
                seen.add(parsed)
                out.append(parsed)
    if task_id not in seen:
        out.append(task_id)
    return out


def _row_str(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    return value if isinstance(value, str) else ""


def find_archive_asset_natural_id(conn: Any, row: dict[str, Any]) -> tuple[int, bool]:
    """按资产类型找自然键对应的现有 id。"""
    type_name = _row_str(row, "type")
    if type_name == "root_domain":
        sql, args = "SELECT id FROM assets WHERE type='root_domain' AND domain=%s", (_row_str(row, "domain"),)
    elif type_name == "ip":
        sql, args = "SELECT id FROM assets WHERE type='ip' AND ip=%s", (_row_str(row, "ip"),)
    elif type_name == "subdomain":
        sql, args = (
            "SELECT id FROM assets WHERE type='subdomain' AND domain=%s "
            "AND COALESCE(record_type,'')=%s",
            (_row_str(row, "domain"), _row_str(row, "record_type")),
        )
    elif type_name == "app":
        bundle = _row_str(row, "bundle_id")
        if bundle:
            sql, args = "SELECT id FROM assets WHERE type='app' AND bundle_id=%s", (bundle,)
        else:
            sql, args = (
                "SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=%s",
                (_row_str(row, "app_name"),),
            )
    elif type_name == "service":
        if _row_str(row, "service_type") == "http":
            sql, args = (
                "SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=%s",
                (_row_str(row, "url"),),
            )
        else:
            port, _ = json_int64(row.get("port"))
            sql, args = (
                "SELECT id FROM assets WHERE type='service' AND service_type='other' "
                "AND COALESCE(domain,'')=%s AND COALESCE(ip,'')=%s AND port=%s AND service_name=%s",
                (_row_str(row, "domain"), _row_str(row, "ip"), port, _row_str(row, "service_name")),
            )
    elif type_name == "endpoint":
        sql, args = (
            "SELECT id FROM assets WHERE type='endpoint' AND url=%s AND method=%s",
            (_row_str(row, "url"), _row_str(row, "method")),
        )
    else:
        raise DbError(f'unsupported archived asset type "{type_name}"')

    result = conn.execute(sql, args).fetchone()
    if result is None:
        return 0, False
    return int(result[0]), True


def remap_archive_asset_references(
    tables: dict[str, Any], mapping: dict[int, int]
) -> dict[str, Any]:
    """把各表里的旧资产 id 换成映射后的新 id。

    两类表:
      - ``exploration_anchors`` / ``task_asset_links``:直接改 ``asset_id`` 列
      - ``exploration_nodes`` / ``findings``:改数组;后者的路径在 ``payload.asset_ids``
    """
    out = dict(tables)
    for table in ("exploration_anchors", "task_asset_links"):
        rows = decode_archive_rows(tables.get(table))
        for row in rows:
            old, ok = json_int64(row.get("asset_id"))
            if ok and old in mapping:
                row["asset_id"] = mapping[old]
        out[table] = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    for table in ("exploration_nodes", "findings"):
        rows = decode_archive_rows(tables.get(table))
        for row in rows:
            container = row
            if table == "exploration_nodes":
                payload = row.get("payload")
                if not isinstance(payload, dict):
                    continue
                container = payload
            values = container.get("asset_ids")
            if isinstance(values, list):
                for index, value in enumerate(values):
                    old, ok = json_int64(value)
                    if ok and old in mapping:
                        values[index] = mapping[old]
                container["asset_ids"] = values
        out[table] = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    return out


def restore_task_relations(conn: Any, task_id: int, raw: Any) -> list[str]:
    """还原来来源任务关系;来源已删则跳过并记警告。"""
    rows = decode_archive_rows(raw)
    warnings: list[str] = []
    for row in rows:
        source_id, ok = json_int64(row.get("source_task_id"))
        if not ok or not live_task_exists(conn, source_id):
            warnings.append(f"来源任务 {source_id} 不可用，继承关系已跳过")
            continue
        created = row.get("created_at")
        conn.execute(
            "INSERT INTO task_relations(task_id,source_task_id,created_at) "
            "VALUES(%s,%s,COALESCE(%s::timestamptz,now())) ON CONFLICT DO NOTHING",
            (task_id, source_id, nil_if_empty_string(created) if isinstance(created, str) else None),
        )
    return warnings


def restore_task_scopes(conn: Any, raw: Any) -> list[str]:
    """还原任务范围;企业已删的范围行跳过。"""
    rows = decode_archive_rows(raw)
    warnings: list[str] = []
    kept: list[dict[str, Any]] = []
    for row in rows:
        company_id, ok = json_int64(row.get("company_id"))
        if ok and company_id > 0 and not row_exists(conn, "companies", company_id):
            warnings.append(f"企业 {company_id} 已删除，关联范围已跳过")
            continue
        kept.append(row)
    if not kept:
        return warnings
    payload = json.dumps(kept, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        "INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,%s::json) "
        "ON CONFLICT DO NOTHING",
        (payload,),
    )
    return warnings


def restore_task_llm_profiles(conn: Any, raw: Any) -> list[str]:
    """还原 LLM 链;配置已删的项跳过并重排 position。"""
    rows = decode_archive_rows(raw)
    warnings: list[str] = []
    position = 0
    for row in rows:
        profile_id, ok = json_int64(row.get("profile_id"))
        if not ok or not row_exists(conn, "llm_profiles", profile_id):
            warnings.append(f"LLM 配置 {profile_id} 已删除，配置链项已跳过")
            continue
        task_id, _ = json_int64(row.get("task_id"))
        status = _row_str(row, "status")
        last_error = _row_str(row, "last_error")
        exhausted_at = _row_str(row, "exhausted_at")
        created_at = _row_str(row, "created_at")
        updated_at = _row_str(row, "updated_at")
        conn.execute(
            """INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES(%s,%s,%s,%s,NULLIF(%s,''),%s::timestamptz,COALESCE(%s::timestamptz,now()),COALESCE(%s::timestamptz,now()))
	ON CONFLICT DO NOTHING""",
            (
                task_id,
                profile_id,
                position,
                status,
                last_error,
                nil_if_empty_string(exhausted_at),
                nil_if_empty_string(created_at),
                nil_if_empty_string(updated_at),
            ),
        )
        position += 1
    return warnings


def restore_intercept_rows(conn: Any, raw: Any) -> None:
    """还原拦截行,并修补旧包缺失的决策来源/状态。

    归档时仍 pending 的审批一律判为 timeout —— 归档期间没人会回来点它。
    """
    from datetime import datetime, timezone

    rows = decode_archive_rows(raw)
    for row in rows:
        # v1 包没有 decision_source 这个 NOT NULL 列
        if not _row_str(row, "decision_source"):
            source = "unknown"
            if row.get("rule_id") is not None:
                source = "rule"
            elif _row_str(row, "reason").startswith("[模型]"):
                source = "model"
            row["decision_source"] = source
        audit = row.get("audit")
        if _row_str(row, "status") == "pending":
            row["status"] = "timeout"
            row["reason"] = "任务归档期间审批已超时"
            row["decided_at"] = datetime.now(timezone.utc).isoformat()
            if isinstance(audit, dict):
                audit["effective_action"] = "deny"
                audit["decision_reason"] = "任务归档期间审批已超时"
                audit["execution_status"] = "not_executed"
        elif isinstance(audit, dict) and audit.get("execution_status") == "awaiting_result":
            # 归档的运行无法恢复原来的结果回调
            audit["execution_status"] = "unknown"
    if not rows:
        return
    payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        "INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,%s::json)",
        (payload,),
    )
# ================================================================ 720-793
# 本段:恢复主流程、完成恢复、删除 stub、冷聚合读取。

from .task_archives import (
    DELETING,
    RESTORING,
    TASK_ARCHIVE_LLM_RECORDS_PATH,
    TaskArchiveDeleteBlocked,
    is_task_archive_format_supported,
)


def _restore_task_archive(
    self: DB,
    archive_id: int,
    snapshot: TaskArchiveSnapshot | None,
    remaining_timeout_seconds: int,
    llm_records: TextIO | None = None,
) -> list[str]:
    """从校验过的 manifest 恢复 PG 行。

    对记账/流量重试场景幂等;对"刻意不重建的全局对象"返回非致命警告。

    插入顺序严格按**外键依赖**:图行 → 关系 → 侧问答 → 范围 → LLM 链 →
    资产链接/发现 → 证据 → 大表记录 → 计量。顺序错了会撞外键。
    """
    from .finding_traffic_archive import (
        normalize_archived_finding_versions,
        restore_finding_traffic_tx,
    )

    if snapshot is None or not is_task_archive_format_supported(snapshot.format_version):
        raise TaskArchiveFormatMismatch("task archive format is not supported")

    streamed_llm = snapshot.streamed_tables.get("llm_records", "")
    if (
        (snapshot.streamed_tables and snapshot.format_version < 2)
        or len(snapshot.streamed_tables) > 1
        or (len(snapshot.streamed_tables) == 1 and streamed_llm != TASK_ARCHIVE_LLM_RECORDS_PATH)
    ):
        raise TaskArchiveFormatMismatch(
            "task archive format is not supported: unsupported streamed table metadata"
        )
    if streamed_llm and llm_records is None:
        raise TaskArchiveFormatMismatch(
            "task archive format is not supported: streamed LLM records are missing"
        )

    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        row = conn.execute(
            """SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=%s FOR UPDATE OF archive,task""",
            (archive_id,),
        ).fetchone()
        if row is None:
            raise TaskArchiveState("task archive state does not allow this operation")
        task_id = int(row[0])
        exp_id = int(row[1])
        state = str(row[2] or "")
        if state != RESTORING or task_id != snapshot.task_id or exp_id != snapshot.exploration_id:
            raise TaskArchiveState(
                "task archive state does not allow this operation: "
                "restore snapshot identity/state mismatch"
            )

        warnings: list[str] = []
        asset_map, asset_warnings = restore_archive_assets(conn, task_id, snapshot.tables.get("assets"))
        warnings.extend(asset_warnings)

        # 任务行是归档 stub。只在当前实例仍拥有全局引用时恢复它们;
        # 绝不重建分类/配置。
        task_rows = decode_archive_rows(snapshot.tables.get("tasks"))
        if len(task_rows) != 1:
            raise DbError(f"restore task row: expected one row, got {len(task_rows)}")
        task_row = task_rows[0]
        category_id, _ = json_int64(task_row.get("category_id"))
        if category_id > 0 and not row_exists(conn, "task_categories", category_id):
            task_row["category_id"] = None
            warnings.append(f"任务分类 {category_id} 已删除，已恢复为未分类")
        company_id, _ = json_int64(task_row.get("company_id"))
        if company_id > 0 and not row_exists(conn, "companies", company_id):
            task_row["company_id"] = None
            warnings.append(f"任务企业 {company_id} 已删除，企业关联已跳过")
        for key in ("llm_profile_id", "active_llm_profile_id"):
            profile_id, _ = json_int64(task_row.get(key))
            if profile_id > 0 and not row_exists(conn, "llm_profiles", profile_id):
                task_row[key] = None
                warnings.append(f"LLM 配置 {profile_id} 已删除，已从任务配置中移除")

        restore_exploration_stub(conn, snapshot.tables.get("explorations"), exp_id)
        restore_task_stub(conn, task_row, task_id, remaining_timeout_seconds)

        remapped = remap_archive_asset_references(snapshot.tables, asset_map)
        remapped["findings"] = normalize_archived_finding_versions(remapped.get("findings"))

        # 归档 stub 没有任何图行,所以这里出现 id 冲突就是外部损坏,必须中止恢复。
        for table in ("exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"):
            insert_archive_rows(conn, table, remapped.get(table))
        warnings.extend(restore_task_relations(conn, task_id, remapped.get("task_relations")))
        for table in ("side_question_sessions", "side_question_requests"):
            insert_archive_rows(conn, table, remapped.get(table))
        warnings.extend(restore_task_scopes(conn, remapped.get("task_scope")))
        warnings.extend(restore_task_llm_profiles(conn, remapped.get("task_llm_profiles")))
        for table in ("task_asset_links", "findings"):
            insert_archive_rows(conn, table, remapped.get(table))

        restore_finding_traffic_tx(conn, snapshot)

        if streamed_llm:
            count = insert_archive_json_sequence_rows(conn, "llm_records", llm_records)
            expected = int(snapshot.data_counts.get("llm_records", 0) or 0)
            if count != expected:
                raise DbError(
                    f"restore llm_records: row count {count} does not match manifest {expected}"
                )
        else:
            insert_archive_rows(conn, "llm_records", remapped.get("llm_records"))

        for table in ("llm_usage", "skill_usage", "tool_usage"):
            insert_archive_rows(conn, table, remapped.get(table))

        restore_intercept_rows(conn, remapped.get("intercept_pending"))

        warnings_raw = json.dumps(warnings, ensure_ascii=False, separators=(",", ":"))
        conn.execute(
            "UPDATE task_archives SET warnings=%s,phase='database_restored',progress=85,error='' WHERE id=%s",
            (warnings_raw, archive_id),
        )
        return warnings


def _restore_task_archive_with_llm_records(
    self: DB,
    archive_id: int,
    snapshot: TaskArchiveSnapshot,
    remaining_timeout_seconds: int,
    llm_records: TextIO,
) -> list[str]:
    """恢复 v2 包(大表在 manifest 之外的 JSON 对象序列里)。"""
    if llm_records is None:
        raise DbError("nil streamed LLM record reader")
    return _restore_task_archive(self, archive_id, snapshot, remaining_timeout_seconds, llm_records)


def _complete_task_archive_restore(self: DB, archive_id: int) -> None:
    """外部组件全部校验且包已消费后,删掉紧凑元数据。"""
    affected = self.exec(
        "DELETE FROM task_archives archive USING tasks task\n"
        "WHERE archive.id=%s AND archive.task_id=task.id "
        "AND task.deleted_at IS NULL AND task.archived_at IS NULL",
        (archive_id,),
    )
    if affected != 1:
        raise TaskArchiveState("task archive state does not allow this operation")


def _delete_task_archive_stub(self: DB, archive_id: int) -> None:
    """冷包已进入删除后,永久移除冷任务 stub。

    依赖保护在事务内**重查**一次 —— 排队到执行之间可能多了新的继承者。
    """
    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        row = conn.execute(
            """SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=%s FOR UPDATE OF archive,task""",
            (archive_id,),
        ).fetchone()
        if row is None:
            raise TaskArchiveState("task archive state does not allow this operation")
        task_id = int(row[0])
        exp_id = int(row[1])
        state = str(row[2] or "")
        if state != DELETING:
            raise TaskArchiveState("task archive state does not allow this operation")

        dependent = conn.execute(
            "SELECT task_id FROM task_archives WHERE id<>%s AND %s=ANY(source_task_ids) LIMIT 1",
            (archive_id, task_id),
        ).fetchone()
        if dependent is not None:
            raise TaskArchiveDeleteBlocked(
                f"task archive is required by another archive: task {int(dependent[0])}"
            )

        conn.execute("DELETE FROM tasks WHERE id=%s AND archived_at IS NOT NULL", (task_id,))
        conn.execute("DELETE FROM explorations WHERE id=%s", (exp_id,))


def _archived_aggregate_stats(self: DB) -> list[str]:
    """返回冷归档的紧凑聚合(供全局看板,避免历史总量消失)。"""
    rows = self.fetch_all(
        """SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL"""
    )
    out: list[str] = []
    for row in rows:
        raw = row[0]
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        out.append(raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, separators=(",", ":")))
    return out


# ================================================================
# 本段:冷包逐表恢复(单事务 + 外键拓扑序)。
# 裸 worker 之前按 _ARCHIVE_TABLE_QUERIES 正序逐表调用、每表一个事务,
# 既会 tasks 先于 explorations 插(外键炸),失败也会留下半成品。
# ================================================================


def _archive_insert_allowed() -> set[str]:
    from .task_archives import _ARCHIVE_TABLE_QUERIES

    return {name for name, _sql, _kind in _ARCHIVE_TABLE_QUERIES}


def _topological_archive_tables(conn: Any, names: list[str]) -> list[str]:
    """按外键 ``confrelid`` 把表排成"父表在前"的顺序。

    只考虑本次要恢复的表；稳定的原顺序作为同层 tie-break。遇到环时按原顺序
    追加剩余表，保证不会死循环。
    """
    selected = [name for name in names if name]
    if not selected:
        return []
    selected_set = set(selected)
    try:
        rows = conn.execute(
            """
SELECT child.relname, parent.relname
FROM pg_constraint c
JOIN pg_class child  ON child.oid=c.conrelid
JOIN pg_class parent ON parent.oid=c.confrelid
WHERE c.contype='f'
  AND child.relname = ANY(%s)
  AND parent.relname = ANY(%s)
  AND child.relname <> parent.relname
""",
            (selected, selected),
        ).fetchall()
    except Exception:  # noqa: BLE001 - 读不到约束时退回原顺序,不阻断恢复
        return selected
    parents: dict[str, set[str]] = {name: set() for name in selected}
    for row in rows or []:
        child, parent = str(row[0]), str(row[1])
        if child in selected_set and parent in selected_set:
            parents[child].add(parent)
    ordered: list[str] = []
    remaining = set(selected)
    while remaining:
        ready = [name for name in selected if name in remaining and not (parents[name] & remaining)]
        if not ready:
            # 外键成环(自引用已排除):按原顺序追加,避免无限循环。
            ready = [name for name in selected if name in remaining][:1]
        for name in ready:
            ordered.append(name)
            remaining.discard(name)
    return ordered


def _archive_row_ids(raw: Any) -> list[Any]:
    rows = decode_archive_rows(raw)
    if not rows:
        return []
    if all(isinstance(row, dict) and "id" in row for row in rows):
        return [row.get("id") for row in rows]
    return []


def _restore_one_archive_table(conn: Any, table: str, raw: Any) -> int:
    """单表删除 stub + 插入归档行；由外层事务保证失败整体回滚。"""
    allowed = _archive_insert_allowed()
    if table not in allowed:
        raise DbError(f"未知的归档表: {table}")
    rows = decode_archive_rows(raw)
    if not rows:
        return 0
    ids = _archive_row_ids(raw)
    if ids:
        conn.execute(f"DELETE FROM {table} WHERE id = ANY(%s)", (ids,))
    payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    result = conn.execute(
        f"INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table}, %s::json)",
        (payload,),
    )
    return max(0, int(result.rowcount or 0))


def _restore_task_archive_tables(self: DB, tables: dict[str, Any]) -> dict[str, int]:
    """在一个事务里按外键拓扑序恢复冷包的全部表。

    先按逆拓扑序删掉各表同名行(tasks 先于 explorations)，再按正拓扑序插入
    (explorations 先于 tasks)。任何一张表失败都由事务整体回滚，archive 行保留。
    """
    raw_tables = {
        str(name): raw
        for name, raw in (tables or {}).items()
        if isinstance(raw, str) and raw.strip() not in ("", "[]")
    }
    if not raw_tables:
        return {}
    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        order = _topological_archive_tables(conn, list(raw_tables.keys()))
        # ---- 删除阶段：逆拓扑(子表先删)，避免删父表时被任务 stub 拦住 ----
        for name in reversed(order):
            ids = _archive_row_ids(raw_tables[name])
            if ids:
                conn.execute(f"DELETE FROM {name} WHERE id = ANY(%s)", (ids,))
        # ---- 插入阶段：正拓扑(父表先插) ----
        restored: dict[str, int] = {}
        for name in order:
            restored[name] = _restore_one_archive_table(conn, name, raw_tables[name])
        return restored


DB.restore_task_archive_tables = _restore_task_archive_tables  # type: ignore[attr-defined]
DB.restore_task_archive = _restore_task_archive  # type: ignore[attr-defined]
DB.restore_task_archive_with_llm_records = _restore_task_archive_with_llm_records  # type: ignore[attr-defined]
DB.complete_task_archive_restore = _complete_task_archive_restore  # type: ignore[attr-defined]
DB.delete_task_archive_stub = _delete_task_archive_stub  # type: ignore[attr-defined]
DB.archived_aggregate_stats = _archived_aggregate_stats  # type: ignore[attr-defined]