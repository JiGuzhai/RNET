"""漏洞 × 流量证据:快照、绑定、版本乐观锁、审计锁。

**证据是全库共享的**,所以写路径全部串行在一把 advisory 事务锁上
(``FINDING_EVIDENCE_LOCK_KEY``)—— 它同时保护证据文件系统与其 SQL 引用,
读、导出、GC 也用它。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .db import DB, DbError
from .exploration import Node, utf8_clean
from .task_archives import ARCHIVE_FAILED

#: 证据写入的全库串行锁。
FINDING_EVIDENCE_LOCK_KEY = 7337741004

#: 归档状态相关的错误码。对应 task_archives.go;先在此定义避免循环导入。
ERR_TASK_ARCHIVE_STATE = "任务正在归档或已归档，禁止修改证据"

#: 归档失败状态(与 ``task_archives.ARCHIVE_FAILED`` 保持一致)。
#: **不能写成 ``"failed"``** —— 那是意图/任务失败的状态;写成 "failed" 会让
#: ``state != ARCHIVE_FAILED`` 永远成立,归档失败的任务被误判成"正在归档",
#: 从而抛 DbError 拒绝修改证据。


class EvidenceConflict(DbError):
    """乐观锁失败:证据已被别人改过。"""


class FindingNotFound(DbError):
    """漏洞不存在。"""


class EvidenceNotFound(DbError):
    """流量证据不存在。"""


def _with_evidence_tx(self: DB, fn: Callable[[Any], None]) -> None:
    """在一个持有证据 advisory 锁的事务里执行 ``fn(conn)``。

    ``fn`` 抛异常则整体回滚。
    """
    with self.transaction() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FINDING_EVIDENCE_LOCK_KEY,))
        fn(conn)


@dataclass(slots=True)
class TrafficRef:
    """一条流量引用。"""

    traffic_id: str = ""
    role: str = ""
    note: str = ""


def normalize_traffic_refs(refs: list[TrafficRef]) -> list[TrafficRef]:
    """校验并去重流量引用(按 traffic_id 保留首次出现)。"""
    out: list[TrafficRef] = []
    seen: set[str] = set()
    for ref in refs:
        traffic_id = (ref.traffic_id or "").strip()
        if not traffic_id:
            raise DbError("traffic_id 不能为空")
        role = ref.role or "supporting"
        if not valid_traffic_role(role):
            raise DbError(f'无效的流量用途 "{role}"')
        if traffic_id not in seen:
            out.append(TrafficRef(traffic_id=traffic_id, role=role, note=ref.note))
            seen.add(traffic_id)
    return out


def valid_traffic_role(role: str) -> bool:
    """流量用途白名单。"""
    return role in ("baseline", "proof", "verification", "supporting")


@dataclass(slots=True)
class TrafficEvidenceSnapshot:
    """流量证据快照。

    ID 是内容哈希;``source_traffic_id`` 指向原始流量(流量本身可能被 GC)。
    """

    id: str = ""
    source_traffic_id: str = ""
    captured_at: int = 0
    url: str = ""
    method: str = ""
    status: int = 0
    content_type: str = ""
    req_head: str = ""
    resp_head: str = ""
    req_hash: str = ""
    resp_hash: str = ""
    req_len: int = 0
    resp_len: int = 0
    created_at: datetime | None = None


def normalize_snapshot(snapshot: TrafficEvidenceSnapshot) -> TrafficEvidenceSnapshot:
    """把快照的文本列洗成 PG 安全的形式。

    这些字段直接来自线上:目标回一个非 UTF-8 头(GBK 的 Content-Disposition、
    一个 NUL 字节)就会让 INSERT 失败、整个漏洞回滚 —— 为一个畸形响应头丢掉
    已确认的漏洞。**归一化发生在算哈希之前**,所以 ID 永远对应真正落库的字节。
    """
    snapshot.source_traffic_id = utf8_clean(snapshot.source_traffic_id or "")
    snapshot.url = utf8_clean(snapshot.url or "")
    snapshot.method = utf8_clean(snapshot.method or "")
    snapshot.content_type = utf8_clean(snapshot.content_type or "")
    snapshot.req_head = utf8_clean(snapshot.req_head or "")
    snapshot.resp_head = utf8_clean(snapshot.resp_head or "")
    return snapshot


def _go_json_marshal(value: Any) -> str:
    """模拟 Go ``json.Marshal`` 的紧凑输出(含 HTML 转义)。"""
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    # Go 默认转义这四个字符(字符串内),必须一致才能得到相同的哈希
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def traffic_snapshot_id(snapshot: TrafficEvidenceSnapshot) -> str:
    """快照内容哈希(ID 字段与 created_at 不参与)。"""
    normalized = normalize_snapshot(
        TrafficEvidenceSnapshot(
            id="",
            source_traffic_id=snapshot.source_traffic_id,
            captured_at=snapshot.captured_at,
            url=snapshot.url,
            method=snapshot.method,
            status=snapshot.status,
            content_type=snapshot.content_type,
            req_head=snapshot.req_head,
            resp_head=snapshot.resp_head,
            req_hash=snapshot.req_hash,
            resp_hash=snapshot.resp_hash,
            req_len=snapshot.req_len,
            resp_len=snapshot.resp_len,
            created_at=None,
        )
    )
    payload: dict[str, Any] = {
        "id": "",
        "source_traffic_id": normalized.source_traffic_id,
        "captured_at": normalized.captured_at,
        "url": normalized.url,
        "method": normalized.method,
        "status": normalized.status,
        "content_type": normalized.content_type,
    }
    if normalized.req_head:
        payload["req_head"] = normalized.req_head
    if normalized.resp_head:
        payload["resp_head"] = normalized.resp_head
    payload.update(
        {
            "req_hash": normalized.req_hash,
            "resp_hash": normalized.resp_hash,
            "req_len": normalized.req_len,
            "resp_len": normalized.resp_len,
            # Go 的 time.Time 零值
            "created_at": "0001-01-01T00:00:00Z",
        }
    )
    return hashlib.sha256(_go_json_marshal(payload).encode("utf-8")).hexdigest()


@dataclass(slots=True)
class FindingTrafficBinding:
    """一条漏洞—快照绑定。"""

    id: int = 0
    finding_id: int = 0
    snapshot_id: str = ""
    role: str = ""
    note: str = ""
    position: int = 0
    created_at: datetime | None = None
    snapshot: TrafficEvidenceSnapshot | None = None


@dataclass(slots=True)
class FindingTraffic:
    """一条漏洞的全部流量证据 + 版本号。"""

    finding_id: int = 0
    version: int = 0
    report_version: int = 0
    bindings: list[FindingTrafficBinding] = field(default_factory=list)


@dataclass(slots=True)
class PreparedTrafficEvidence:
    """已准备好的(引用, 快照)对。"""

    ref: TrafficRef
    snapshot: TrafficEvidenceSnapshot


def lock_task_evidence_tx(conn: Any, task_id: int) -> None:
    """与归档排队串行(它锁同一行任务)。

    任务一旦入队归档,它的快照就不能再获得新证据。
    """
    if not task_id:
        return
    row = conn.execute("SELECT deleted_at FROM tasks WHERE id=%s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise DbError("任务不存在")
    if row[0] is not None:
        raise DbError(ERR_TASK_ARCHIVE_STATE)
    state_row = conn.execute(
        "SELECT state FROM task_archives WHERE task_id=%s", (task_id,)
    ).fetchone()
    if state_row is not None and str(state_row[0]) != ARCHIVE_FAILED:
        raise DbError(ERR_TASK_ARCHIVE_STATE)


def lock_finding_evidence_tx(conn: Any, finding_id: int, version: int | None = None) -> None:
    """锁住漏洞行并校验期望版本。"""
    row = conn.execute("SELECT task_id FROM findings WHERE id=%s", (finding_id,)).fetchone()
    if row is None:
        raise FindingNotFound("漏洞不存在")
    lock_task_evidence_tx(conn, 0 if row[0] is None else int(row[0]))
    row = conn.execute(
        "SELECT evidence_version FROM findings WHERE id=%s FOR UPDATE", (finding_id,)
    ).fetchone()
    if row is None:
        raise FindingNotFound("漏洞不存在")
    current = int(row[0] or 0)
    if version is not None and version != current:
        raise EvidenceConflict("流量证据已变更，请刷新后重试")


def insert_evidence_snapshot_tx(conn: Any, snapshot: TrafficEvidenceSnapshot) -> None:
    """插入证据快照(幂等)。"""
    if snapshot.id != traffic_snapshot_id(snapshot):
        raise DbError("证据快照元数据哈希不匹配")
    snapshot_id = snapshot.id
    normalized = normalize_snapshot(snapshot)
    normalized.id = snapshot_id
    created_at = normalized.created_at or datetime.now(timezone.utc)
    conn.execute(
        """INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(id) DO NOTHING""",
        (
            normalized.id,
            normalized.source_traffic_id,
            normalized.captured_at,
            normalized.url,
            normalized.method,
            normalized.status,
            normalized.content_type,
            normalized.req_head,
            normalized.resp_head,
            normalized.req_hash,
            normalized.resp_hash,
            normalized.req_len,
            normalized.resp_len,
            created_at,
        ),
    )


def add_finding_traffic_tx(
    conn: Any, finding_id: int, prepared: list[PreparedTrafficEvidence]
) -> None:
    """批量追加证据绑定,position 续在末尾。"""
    row = conn.execute(
        "SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=%s",
        (finding_id,),
    ).fetchone()
    position = int(row[0] or 0) if row else 0
    changed = False
    for item in prepared:
        insert_evidence_snapshot_tx(conn, item.snapshot)
        conn.execute(
            "UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=%s",
            (item.snapshot.id,),
        )
        cursor = conn.execute(
            """INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES(%s,%s,%s,%s,%s) ON CONFLICT(finding_id,snapshot_id) DO NOTHING""",
            (finding_id, item.snapshot.id, item.ref.role, item.ref.note, position),
        )
        if cursor.rowcount > 0:
            changed = True
            position += 1
    if changed:
        bump_evidence_version_tx(conn, finding_id)


def bump_evidence_version_tx(conn: Any, finding_id: int) -> None:
    """证据版本 +1(乐观锁)。"""
    conn.execute(
        "UPDATE findings SET evidence_version=evidence_version+1 WHERE id=%s", (finding_id,)
    )


def finding_traffic_tx(conn: Any, finding_id: int) -> FindingTraffic:
    """读取一条漏洞的全部绑定(按 position)。"""
    out = FindingTraffic(finding_id=finding_id, bindings=[])
    row = conn.execute(
        "SELECT evidence_version,report_evidence_version FROM findings WHERE id=%s",
        (finding_id,),
    ).fetchone()
    if row is None:
        raise FindingNotFound("漏洞不存在")
    out.version = int(row[0] or 0)
    out.report_version = int(row[1] or 0)

    rows = conn.execute(
        """SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=%s ORDER BY b.position,b.id""",
        (finding_id,),
    ).fetchall()
    for row in rows:
        raw = row[7]
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        data = json.loads(raw) if isinstance(raw, str) else (raw or {})
        out.bindings.append(
            FindingTrafficBinding(
                id=int(row[0]),
                finding_id=int(row[1]),
                snapshot_id=str(row[2] or ""),
                role=str(row[3] or ""),
                note=str(row[4] or ""),
                position=int(row[5] or 0),
                created_at=row[6],
                snapshot=_snapshot_from_jsonb(data),
            )
        )
    return out


def _snapshot_from_jsonb(data: dict[str, Any]) -> TrafficEvidenceSnapshot:
    return TrafficEvidenceSnapshot(
        id=str(data.get("id") or ""),
        source_traffic_id=str(data.get("source_traffic_id") or ""),
        captured_at=int(data.get("captured_at") or 0),
        url=str(data.get("url") or ""),
        method=str(data.get("method") or ""),
        status=int(data.get("status") or 0),
        content_type=str(data.get("content_type") or ""),
        req_head=str(data.get("req_head") or ""),
        resp_head=str(data.get("resp_head") or ""),
        req_hash=str(data.get("req_hash") or ""),
        resp_hash=str(data.get("resp_hash") or ""),
        req_len=int(data.get("req_len") or 0),
        resp_len=int(data.get("resp_len") or 0),
        created_at=data.get("created_at"),
    )


def _get_finding_traffic(self: DB, finding_id: int) -> FindingTraffic:
    """读一条漏洞的流量证据。"""
    state: dict[str, Any] = {}

    def run(conn: Any) -> None:
        state["out"] = finding_traffic_tx(conn, finding_id)

    _with_evidence_tx(self, run)
    return state["out"]


def _edit_finding_traffic(
    self: DB,
    finding_id: int,
    binding_id: int,
    version: int,
    role: str | None = None,
    note: str | None = None,
    remove: bool = False,
    order: list[int] | None = None,
) -> None:
    """改绑定(用途/备注/删除/重排),乐观锁校验后版本 +1。"""
    if role is not None and not valid_traffic_role(role):
        raise DbError("无效的流量用途")

    def run(conn: Any) -> None:
        lock_finding_evidence_tx(conn, finding_id, version)
        if order is not None:
            current = finding_traffic_tx(conn, finding_id)
            if len(order) != len(current.bindings):
                raise EvidenceConflict("流量证据已变更，请刷新后重试")
            ids = {b.id for b in current.bindings}
            for position, binding_id_in_order in enumerate(order):
                if binding_id_in_order not in ids:
                    raise EvidenceConflict("流量证据已变更，请刷新后重试")
                ids.discard(binding_id_in_order)
                conn.execute(
                    "UPDATE finding_traffic_bindings SET position=%s WHERE finding_id=%s AND id=%s",
                    (position, finding_id, binding_id_in_order),
                )
        else:
            if remove:
                cursor = conn.execute(
                    "DELETE FROM finding_traffic_bindings WHERE finding_id=%s AND id=%s",
                    (finding_id, binding_id),
                )
            else:
                cursor = conn.execute(
                    """UPDATE finding_traffic_bindings
SET role=COALESCE(%s,role),note=COALESCE(%s,note) WHERE finding_id=%s AND id=%s""",
                    (role, note, finding_id, binding_id),
                )
            if cursor.rowcount == 0:
                raise EvidenceNotFound("流量证据不存在")
        bump_evidence_version_tx(conn, finding_id)

    _with_evidence_tx(self, run)


@dataclass(slots=True)
class RecordFindingInput:
    """记录一条漏洞所需的数据。"""

    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0
    vulnclass: str = ""
    name: str = ""
    severity: str = ""
    summary: str = ""
    evidence: str = ""
    worker: str = ""
    asset_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class RecordedFinding:
    """记录结果。"""

    finding_id: int = 0
    node_id: int = 0
    traffic: FindingTraffic | None = None


def record_finding_tx(
    conn: Any, in_: RecordFindingInput, prepared: list[PreparedTrafficEvidence] | None = None
) -> RecordedFinding:
    """在同一事务里记录漏洞节点 + findings 行 + 证据绑定。

    校验:任务与探索必须匹配;intent_id 必须是**本任务**的意图(关联任务意图只读)。
    """
    lock_task_evidence_tx(conn, in_.task_id)
    if in_.task_id > 0:
        row = conn.execute(
            "SELECT exploration_id FROM tasks WHERE id=%s", (in_.task_id,)
        ).fetchone()
        if row is None:
            raise DbError("任务不存在")
        if int(row[0]) != in_.exploration_id:
            raise DbError("漏洞所属任务与探索记录不匹配")
    if in_.intent_id > 0:
        row = conn.execute(
            """SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE id=%s AND exploration_id=%s AND kind='intent')""",
            (in_.intent_id, in_.exploration_id),
        ).fetchone()
        if row is None or not row[0]:
            raise DbError("intent_id 必须是本任务的意图(关联任务意图只读)")

    payload = _go_json_marshal(
        {
            "vulnclass": in_.vulnclass,
            "name": in_.name,
            "severity": in_.severity,
            "summary": in_.summary,
            "evidence": {"by": in_.worker, "poc": in_.evidence},
        }
    )
    out = RecordedFinding()
    row = conn.execute(
        """INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES(%s,'finding',%s::jsonb,9,'confirmed',%s) RETURNING id""",
        (in_.exploration_id, payload, in_.worker),
    ).fetchone()
    if row is None:
        raise DbError("record finding: RETURNING 没有返回 id")
    out.node_id = int(row[0])

    for asset_id in in_.asset_ids:
        conn.execute(
            "INSERT INTO exploration_anchors(node_id,asset_id) VALUES(%s,%s) ON CONFLICT DO NOTHING",
            (out.node_id, asset_id),
        )
    if in_.intent_id > 0:
        conn.execute(
            "INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES(%s,%s,%s,%s)",
            (in_.exploration_id, in_.intent_id, "yields", out.node_id),
        )

    assets = list(in_.asset_ids or [])
    row = conn.execute(
        """INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids)
VALUES(NULLIF(%s,0),%s,%s,%s,%s,%s,%s,%s,%s::jsonb) RETURNING id""",
        (
            in_.task_id,
            out.node_id,
            in_.vulnclass,
            in_.name,
            in_.severity,
            in_.summary,
            in_.evidence,
            in_.worker,
            _go_json_marshal(assets),
        ),
    ).fetchone()
    if row is None:
        raise DbError("record finding: findings RETURNING 没有返回 id")
    out.finding_id = int(row[0])

    # 在同一事务里登记推送事件:提交即保证「漏洞落库」与「推送任务存在」原子一致。
    # 通知失败被隔离在保存点上、不影响漏洞写入,所以忽略返回值(bool,不是 error)。
    from .notification import record_notification_event_tx

    record_notification_event_tx(
        conn,
        "finding_created",
        out.finding_id,
        {
            "kind": "finding_created",
            "finding_id": out.finding_id,
            "task_id": in_.task_id,
            "vulnclass": in_.vulnclass,
            "name": in_.name,
            "severity": in_.severity,
            "summary": in_.summary,
            "asset_ids": assets,
        },
    )

    add_finding_traffic_tx(conn, out.finding_id, prepared or [])
    out.traffic = finding_traffic_tx(conn, out.finding_id)
    return out


def _finding_id_by_node_id(self: DB, node_id: int) -> int:
    """按探索节点 id 找独立 findings 行。"""
    row = self.fetch_one("SELECT id FROM findings WHERE node_id=%s", (node_id,))
    if row is None:
        raise DbError("漏洞不存在")
    return int(row[0])


def _populate_finding_traffic_ids(self: Any, nodes: list[Node]) -> None:
    """给已可见的 finding 节点补 finding_id / traffic_count。

    只丰富已可见节点,不做发现或 id 猜测,``node.id`` 保持不变。
    """
    by_id: dict[int, Node] = {}
    args: list[int] = []
    for node in nodes:
        if node is None or node.kind != "finding" or node.id in by_id:
            continue
        by_id[node.id] = node
        args.append(node.id)
    if not args:
        return
    marks = ",".join(["%s"] * len(args))
    rows = self.fetch_all(
        """SELECT f.id,f.node_id,
       (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id)
FROM findings f WHERE f.node_id IN ("""
        + marks
        + ")",
        tuple(args),
    )
    for row in rows:
        node = by_id.get(int(row[1]))
        if node is None:
            continue
        node.finding_id = int(row[0])
        node.finding_node_id = int(row[1])
        node.traffic_count = int(row[2] or 0)


def _set_finding_report_version_by_node_id(
    self: DB, node_id: int, report: str, version: int | None = None
) -> int:
    """按 node_id 写报告并记录报告对应的证据版本。

    ``version=None`` 时:证据版本为 0 记 0,否则记 -1(表示"报告未声明基于哪个版本")。
    """
    state: dict[str, Any] = {"n": 0}

    def run(conn: Any) -> None:
        row = conn.execute("SELECT id FROM findings WHERE node_id=%s", (node_id,)).fetchone()
        if row is None:
            return
        finding_id = int(row[0])
        lock_finding_evidence_tx(conn, finding_id, version)
        cursor = conn.execute(
            """UPDATE findings
SET report=%s, report_evidence_version=COALESCE(%s::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END)
WHERE id=%s""",
            (report, version, finding_id),
        )
        state["n"] = cursor.rowcount

    _with_evidence_tx(self, run)
    return state["n"]


DB.with_evidence_tx = _with_evidence_tx  # type: ignore[attr-defined]
DB.get_finding_traffic = _get_finding_traffic  # type: ignore[attr-defined]
DB.edit_finding_traffic = _edit_finding_traffic  # type: ignore[attr-defined]
DB.finding_id_by_node_id = _finding_id_by_node_id  # type: ignore[attr-defined]
DB.populate_finding_traffic_ids = _populate_finding_traffic_ids  # type: ignore[attr-defined]
DB.set_finding_report_version_by_node_id = _set_finding_report_version_by_node_id  # type: ignore[attr-defined]