"""流量证据快照的归档与恢复。

v3 才带证据快照。旧包没有这些表,恢复时要能识别并拒绝/降级,不能静默丢证据。
"""

from __future__ import annotations

import json
from typing import Any

from .db import DbError
from .finding_traffic import (
    TrafficEvidenceSnapshot,
    insert_evidence_snapshot_tx,
    valid_traffic_role,
)
from .task_archives import (
    TASK_ARCHIVE_FORMAT_VERSION,
    TaskArchiveFormatMismatch,
    TaskArchiveSnapshot,
    raw_row_count,
)


def archive_evidence_snapshots(snapshot: TaskArchiveSnapshot) -> list[TrafficEvidenceSnapshot]:
    """从快照里取证据快照列表。

    没有该表 → 空;包版本 < 3 却有数据 → 格式不支持(不能猜)。
    """
    raw = snapshot.tables.get("traffic_evidence_snapshots")
    if raw_row_count(raw) == 0:
        return []
    if snapshot.format_version < TASK_ARCHIVE_FORMAT_VERSION:
        raise TaskArchiveFormatMismatch("task archive format is not supported")
    data = json.loads(raw) if isinstance(raw, str) else raw
    return [
        TrafficEvidenceSnapshot(
            id=str(item.get("id") or ""),
            source_traffic_id=str(item.get("source_traffic_id") or ""),
            captured_at=int(item.get("captured_at") or 0),
            url=str(item.get("url") or ""),
            method=str(item.get("method") or ""),
            status=int(item.get("status") or 0),
            content_type=str(item.get("content_type") or ""),
            req_head=str(item.get("req_head") or ""),
            resp_head=str(item.get("resp_head") or ""),
            req_hash=str(item.get("req_hash") or ""),
            resp_hash=str(item.get("resp_hash") or ""),
            req_len=int(item.get("req_len") or 0),
            resp_len=int(item.get("resp_len") or 0),
            created_at=item.get("created_at"),
        )
        for item in (data or [])
    ]


def restore_finding_traffic_tx(conn: Any, snapshot: TaskArchiveSnapshot) -> None:
    """恢复证据快照与绑定。

    校验很严:快照 id 必须唯一、绑定必须引用本包内的快照、finding 必须属于
    被归档的任务。任何一条不满足都整体失败 —— 证据不能"尽力恢复"。
    """
    from .task_archives_restore import decode_archive_rows

    snapshots = archive_evidence_snapshots(snapshot)
    allowed: dict[str, bool] = {}
    for evidence in snapshots:
        if allowed.get(evidence.id):
            raise DbError("duplicate archived evidence snapshot")
        allowed[evidence.id] = True
        insert_evidence_snapshot_tx(conn, evidence)

    rows = decode_archive_rows(snapshot.tables.get("finding_traffic_bindings"))
    if rows and snapshot.format_version < TASK_ARCHIVE_FORMAT_VERSION:
        raise TaskArchiveFormatMismatch("task archive format is not supported")

    for row in rows:
        finding_id, ok = _json_int64(row.get("finding_id"))
        if not ok:
            raise DbError("invalid archived evidence finding id")
        snapshot_id = row.get("snapshot_id") or ""
        role = row.get("role") or ""
        if not allowed.get(snapshot_id) or not valid_traffic_role(role):
            raise DbError("invalid archived evidence binding")
        owned = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM findings WHERE id=%s AND task_id=%s)",
            (finding_id, snapshot.task_id),
        ).fetchone()
        if owned is None or not owned[0]:
            raise DbError(
                f"evidence references finding outside archived task: {finding_id}"
            )

    if rows:
        raw = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
        conn.execute(
            "INSERT INTO finding_traffic_bindings SELECT * FROM "
            "json_populate_recordset(NULL::finding_traffic_bindings,%s::json)",
            (raw,),
        )
        conn.execute(
            "UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS("
            "SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)"
        )


def normalize_archived_finding_versions(raw: Any) -> Any:
    """给旧包的 findings 行补默认版本号。

    v1/v2 包没有 evidence_version 列,直接灌进去会写 NULL,而该列 NOT NULL。
    """
    from .task_archives_restore import decode_archive_rows

    rows = decode_archive_rows(raw)
    for row in rows:
        for key in ("evidence_version", "report_evidence_version"):
            if row.get(key) is None:
                row[key] = 0
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))


def _json_int64(value: Any) -> tuple[int, bool]:
    from .task_archives import json_int64

    return json_int64(value)