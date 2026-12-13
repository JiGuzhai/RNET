"""探索图:类型、清洗函数、以及 ExplorationStore 的基础方法。

``utf8_clean`` / ``jsonb_clean`` 是 PG 写入前的两道清洗:工具输出可能带
无效 UTF-8 字节或 NUL,PG 会直接拒收(SQLSTATE 22021 / 22P05),不洗就会
静默丢记录。这两个函数的完整说明见 Go 注释,逻辑逐行照搬。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .constraints import ConstraintsMixin
from .constants import STATE_ORIGIN
from .db import DB, DbError
from ..server.event_bus import publish_activity_safe


class IntentStateConflict(Exception):
    """CAS 迁移失败。``ErrIntentStateConflict``。

    调用方用它区分"预期内的控制竞态(HTTP 409)"与"存储故障"。
    """


# ---------------------------------------------------------------- 清洗
def _decode_one(raw: bytes, i: int) -> tuple[str | None, int]:
    """从 raw[i] 起解一个字符;无效时返回 (None, 1)。"""
    for size in (1, 2, 3, 4):
        chunk = raw[i : i + size]
        if len(chunk) < size:
            continue
        try:
            return chunk.decode("utf-8"), size
        except UnicodeDecodeError:
            continue
    return None, 1


def utf8_clean(s: str) -> str:
    """让字符串可安全写入 PG text 列。

    (1) 去掉 NUL(0x00)—— 它是合法 UTF-8,但 PG text 仍拒收(SQLSTATE 22021);
    (2) 把无效 UTF-8 序列替换成 U+FFFD。

    Python 的 str 本身不存"无效字节",但可能含孤 surrogate(来自按字节解码
    的损坏数据)。Go 的 ``strings.ToValidUTF8`` 会把**连续的无效字节合并成
    一个** replacement,所以这里不能直接用 ``errors="replace"``(那会按字节
    产出多个 U+FFFD),必须显式合并。
    """
    if "\x00" in s:
        s = s.replace("\x00", "")
    raw = s.encode("utf-8", "surrogatepass")
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch, size = _decode_one(raw, i)
        if ch is not None:
            out.append(ch)
            i += size
            continue
        # 无效段:合并其后连续无效的字节,整体替换成一个 U+FFFD
        out.append("\ufffd")
        i += 1
        while i < n:
            ch2, _size2 = _decode_one(raw, i)
            if ch2 is not None:
                break
            i += 1
    return "".join(out)


def jsonb_clean(b: bytes) -> bytes:
    """让序列化后的 JSON 可安全写入 PG jsonb 列。

    ``json.dumps`` 会把 NUL 编码成 ``\\u0000`` 转义;JSON 类型接受,jsonb 拒绝
    (SQLSTATE 22P05)。所以剥掉这个转义。注意只剥**真正的**转义:前面有偶数个
    反斜杠时才是真转义,``\\\\u0000``(字面量 u0000)必须保留 —— 与 Go 实现逐行对齐。
    """
    if b"\\u0000" not in b:
        return b
    out = bytearray()
    bs = 0  # 已经输出的连续反斜杠数
    i = 0
    n = len(b)
    while i < n:
        if b[i] == 0x5C and bs % 2 == 0 and i + 5 < n and b[i + 1 : i + 6] == b"u0000":
            i += 6
            bs = 0
            continue
        if b[i] == 0x5C:
            bs += 1
        else:
            bs = 0
        out.append(b[i])
        i += 1
    return bytes(out)


def dump_jsonb(value: Any) -> str:
    """把 Python 值编码成可写入 jsonb 列的文本(先序列化再清洗)。"""
    raw = json.dumps(value, ensure_ascii=False)
    return jsonb_clean(raw.encode("utf-8")).decode("utf-8")


# ---------------------------------------------------------------- 类型
@dataclass(slots=True)
class Node:
    """一个带类型的推理节点。"""

    id: int
    kind: str
    payload: Any
    priority: int
    state: str
    created_at: datetime | None = None
    finding_id: int = 0
    finding_node_id: int = 0
    traffic_count: int = 0
    origin: str = ""
    owner: str = ""
    blocked_reason: str = ""
    delete_reason: str = ""
    anchors: list[int] = field(default_factory=list)
    source_task_id: int = 0
    inherited: bool = False

    def to_dict(self) -> dict[str, Any]:
        """按 Go json tag + omitempty 序列化(API 契约)。"""
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "payload": self.payload,
            "priority": self.priority,
            "state": self.state,
        }
        if self.finding_id:
            out["finding_id"] = self.finding_id
        if self.finding_node_id:
            out["finding_node_id"] = self.finding_node_id
        if self.traffic_count:
            out["traffic_count"] = self.traffic_count
        if self.origin:
            out["origin"] = self.origin
        if self.owner:
            out["owner"] = self.owner
        if self.blocked_reason:
            out["blocked_reason"] = self.blocked_reason
        if self.delete_reason:
            out["delete_reason"] = self.delete_reason
        if self.anchors:
            out["anchors"] = self.anchors
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.source_task_id:
            out["source_task_id"] = self.source_task_id
        if self.inherited:
            out["inherited"] = True
        return out


@dataclass(slots=True)
class Activity:
    """一步 worker 执行流水。detail 不进列表 payload。"""

    id: int
    node_id: int | None = None
    worker: str = ""
    kind: str = ""
    tool: str = ""
    tool_use_id: str = ""
    is_error: bool = False
    summary: str = ""
    detail: str = ""
    metadata: Any = None
    created_at: datetime | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    source_task_id: int = 0
    inherited: bool = False
    main_seg: int | None = None

    def to_dict(self, *, include_detail: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "is_error": self.is_error}
        if self.node_id is not None:
            out["node_id"] = self.node_id
        if self.worker:
            out["worker"] = self.worker
        if self.kind:
            out["kind"] = self.kind
        if self.tool:
            out["tool"] = self.tool
        if self.tool_use_id:
            out["tool_use_id"] = self.tool_use_id
        if self.summary:
            out["summary"] = self.summary
        if include_detail and self.detail:
            out["detail"] = self.detail
        if self.metadata is not None:
            out["metadata"] = self.metadata
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.input_tokens is not None:
            out["input_tokens"] = self.input_tokens
        if self.output_tokens is not None:
            out["output_tokens"] = self.output_tokens
        if self.cache_read_tokens is not None:
            out["cache_read_tokens"] = self.cache_read_tokens
        if self.cache_write_tokens is not None:
            out["cache_write_tokens"] = self.cache_write_tokens
        if self.source_task_id:
            out["source_task_id"] = self.source_task_id
        if self.inherited:
            out["inherited"] = True
        if self.main_seg is not None:
            out["main_seg"] = self.main_seg
        return out


@dataclass(slots=True)
class TokenUsage:
    """按 worker 聚合的 token 用量。"""

    worker: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker": self.worker,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
        }


@dataclass(slots=True)
class SessionTokenUsage:
    """单个 UI 会话的完成态 token 总量。"""

    session: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "session": self.session,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
        }


@dataclass(slots=True)
class DailyTokenBucket:
    """某一天跨全部任务的 token 聚合。"""

    day: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "day": self.day,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
        }


# ---------------------------------------------------------------- DB 方法
def _token_daily_all(self: DB, days: int = 30) -> list[DailyTokenBucket]:
    """按 UTC 日聚合最近 days 天的 token。

    只有 ``kind='result'`` 行带 token 计数(每次 run 的终态汇总),所以不会重复计。
    """
    span = days if days > 0 else 30
    rows = self.fetch_all(
        """
		SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
		       COALESCE(SUM(input_tokens), 0),
		       COALESCE(SUM(output_tokens), 0),
		       COALESCE(SUM(cache_read_tokens), 0)
		FROM activity
		WHERE kind = 'result'
		  AND created_at >= NOW() - (%s * INTERVAL '1 day')
		GROUP BY day
		ORDER BY day""",
        (span,),
    )
    return [
        DailyTokenBucket(
            day=str(r[0]), input_tokens=int(r[1]), output_tokens=int(r[2]), cache_read_tokens=int(r[3])
        )
        for r in rows
    ]


def _create_exploration(self: DB, description: str, goal: str) -> int:
    """新建探索根,返回 id。"""
    row = self.fetch_one(
        "INSERT INTO explorations(description, goal) VALUES (%s, %s) RETURNING id",
        (description, goal),
    )
    if row is None:
        raise DbError("create exploration: RETURNING 没有返回 id")
    return int(row[0])


def _exploration(self: DB, exploration_id: int) -> "ExplorationStore":
    """返回绑定到某个探索 id 的句柄。"""
    return ExplorationStore(self, exploration_id)


class ExplorationStore(ConstraintsMixin):
    """一个探索的推理图 + activity 句柄。"""

    def __init__(self, db: DB, exp_id: int) -> None:
        self.db = db
        self.exp_id = exp_id

    def id(self) -> int:
        return self.exp_id

    def root(self) -> tuple[str, str]:
        """探索的 description 与 goal。"""
        row = self.db.fetch_one(
            "SELECT description, goal FROM explorations WHERE id=%s", (self.exp_id,)
        )
        if row is None:
            return "", ""
        return ("" if row[0] is None else str(row[0])), str(row[1])

    def add_node(
        self,
        kind: str,
        payload: dict[str, Any],
        priority: int,
        state: str,
        origin: str,
        anchors: list[int] | None = None,
    ) -> int:
        """写一个带可选锚点的推理节点(单事务)。"""
        raw = dump_jsonb(payload)
        with self.db.transaction() as conn:
            row = conn.execute(
                """
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES (%s, %s, %s::jsonb, %s, %s, %s) RETURNING id""",
                (self.exp_id, kind, raw, priority, state, origin),
            ).fetchone()
            if row is None:
                raise DbError("add node: RETURNING 没有返回 id")
            node_id = int(row[0])
            for anchor in anchors or ():
                conn.execute(
                    "INSERT INTO exploration_anchors(node_id, asset_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                    (node_id, anchor),
                )
        return node_id

    def add_intent(
        self,
        payload: dict[str, Any],
        priority: int,
        anchors: list[int] | None = None,
        origin: str = "",
    ) -> int:
        """便捷方法:一条 open 的意图。"""
        return self.add_node("intent", payload, priority, "open", origin or "planner", anchors)

    def add_goal(self, payload: dict[str, Any], origin: str) -> int:
        """写一个 goal 节点(state=open)。"""
        return self.add_node("goal", payload, 0, "open", origin, None)

    def origin_fact_id(self) -> int:
        """任务根 fact id。

        没有时返回 0(旧版 begin 根,或尚未创建),不抛异常。
        """
        row = self.db.fetch_one(
            "SELECT id FROM exploration_nodes WHERE exploration_id=%s "
            "AND kind='fact' AND state='origin' ORDER BY id LIMIT 1",
            (self.exp_id,),
        )
        return 0 if row is None else int(row[0])

    def anchor(self, node_id: int, asset_id: int) -> None:
        """记录 node→asset 锚点(幂等)。"""
        if node_id <= 0 or asset_id <= 0:
            return
        self.db.exec(
            "INSERT INTO exploration_anchors(node_id, asset_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
            (node_id, asset_id),
        )

    def link(self, from_id: int, rel: str, to_id: int) -> None:
        """加一条带类型的探索边(幂等)。"""
        self.db.exec(
            """
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES (%s,%s,%s,%s)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
            (self.exp_id, from_id, rel, to_id),
        )

    def set_node_state(self, node_id: int, state: str) -> None:
        """更新任意节点状态(从不删除)。

        content_version 自增,让被折叠成员的 digest 缓存失效。
        """
        self.db.exec(
            "UPDATE exploration_nodes SET state=%s, blocked_reason=NULL, "
            "content_version=content_version+1 WHERE id=%s AND exploration_id=%s",
            (state, node_id, self.exp_id),
        )


DB.token_daily_all = _token_daily_all  # type: ignore[attr-defined]
DB.create_exploration = _create_exploration  # type: ignore[attr-defined]
DB.exploration = _exploration  # type: ignore[attr-defined]
# ================================================================
# 本段：意图状态管理 + 扫描/列表。全部挂在 ExplorationStore 上(与 Go 的方法一致)。


def _update_goal_payload(self: ExplorationStore, node_id: int, text: str, vulnclass: str) -> None:
    """改写 goal 节点的 payload。

    限定 ``kind='goal'``,所以永远不可能按 id 误改 intent/fact。
    """
    payload: dict[str, Any] = {"text": text}
    if vulnclass:
        payload["vulnclass"] = vulnclass
    affected = self.db.exec(
        "UPDATE exploration_nodes SET payload=%s::jsonb "
        "WHERE id=%s AND exploration_id=%s AND kind='goal'",
        (dump_jsonb(payload), node_id, self.exp_id),
    )
    if affected == 0:
        raise DbError("目标不存在")


def _delete_goal(self: ExplorationStore, node_id: int) -> None:
    """硬删一个 goal 节点。

    边(spawns)与锚点靠 ON DELETE CASCADE 一起走,activity.node_id 置 NULL。
    """
    affected = self.db.exec(
        "DELETE FROM exploration_nodes WHERE id=%s AND exploration_id=%s AND kind='goal'",
        (node_id, self.exp_id),
    )
    if affected == 0:
        raise DbError("目标不存在")


def _reset_running_intents(self: ExplorationStore) -> int:
    """把所有仍停在 running 的意图退回 open,返回条数。

    启动时调用:重启/worker 崩溃会留下没有活执行者的 running 意图,不重置
    就会在 UI 上永远转圈。worker 从 transcript 续跑,所以重开是安全的。
    """
    return self.db.exec(
        "UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL\n"
        "WHERE exploration_id=%s AND kind='intent' AND state='running'",
        (self.exp_id,),
    )


def _reopen_intent(self: ExplorationStore, node_id: int) -> bool:
    """把**一条**未成功结束的意图(blocked/exhausted/stopped)退回 open。

    done/open/running 不受影响。用于"重跑"。
    """
    affected = self.db.exec(
        "UPDATE exploration_nodes\n"
        "SET state='open', completed_at=NULL, blocked_reason=NULL\n"
        "WHERE id=%s AND exploration_id=%s AND kind='intent'\n"
        "  AND state IN ('blocked','exhausted','stopped')",
        (node_id, self.exp_id),
    )
    return affected > 0


def _reopen_blocked_intents(self: ExplorationStore) -> int:
    """把**全部** blocked 意图退回 open,返回条数。"""
    return self.db.exec(
        "UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL\n"
        "WHERE exploration_id=%s AND kind='intent' AND state='blocked'",
        (self.exp_id,),
    )


def _set_intent_state(self: ExplorationStore, node_id: int, state: str) -> None:
    """更新意图状态。

    终态(done/blocked/exhausted/stopped)会盖 completed_at;重开(open/running)清掉它。
    """
    terminal = state in ("done", "blocked", "exhausted", "stopped")
    self.db.exec(
        "UPDATE exploration_nodes\n"
        "SET state=%s, blocked_reason=NULL, content_version=content_version+1, "
        "completed_at = CASE WHEN %s THEN now() ELSE NULL END\n"
        "WHERE id=%s AND exploration_id=%s AND kind='intent'",
        (state, terminal, node_id, self.exp_id),
    )


def _compare_and_set_intent_state(
    self: ExplorationStore, node_id: int, expected: str, state: str
) -> bool:
    """CAS 迁移:仅当当前状态仍等于 expected 时才改。

    暂停/恢复与 worker 结算都走这里,所以过期的 API 读不会覆盖并发的完成。
    返回是否命中一行(False 表示状态已被别人改掉)。
    """
    terminal = state in ("done", "blocked", "exhausted", "stopped")
    affected = self.db.exec(
        "UPDATE exploration_nodes\n"
        "SET state=%s, blocked_reason=NULL, content_version=content_version+1, "
        "completed_at = CASE WHEN %s THEN now() ELSE NULL END\n"
        "WHERE id=%s AND exploration_id=%s AND kind='intent' AND state=%s",
        (state, terminal, node_id, self.exp_id, expected),
    )
    return affected == 1


@dataclass(slots=True)
class IntentCleanup:
    """取消一条 worker 意图时被清掉的图记录统计。

    全局资产与流量**不**在此列;锚点消失只是因为其所属节点没了。
    """

    intents: int = 0
    facts: int = 0
    findings: int = 0
    activities: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "intents": self.intents,
            "facts": self.facts,
            "findings": self.findings,
            "activities": self.activities,
        }


def _token_usage_add(self: TokenUsage, other: TokenUsage) -> None:
    """累加另一份用量。"""
    self.input_tokens += other.input_tokens
    self.output_tokens += other.output_tokens
    self.cache_read_tokens += other.cache_read_tokens
    self.cache_write_tokens += other.cache_write_tokens


#: scanNode / scanNodes 依赖的列顺序。SQL 里拼接这段常量。
NODE_COLS = (
    "id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), "
    "COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at"
)


def scan_node(row: tuple[Any, ...]) -> Node:
    """把一行扫描成 Node(列顺序见 NODE_COLS)。"""
    return Node(
        id=int(row[0]),
        kind=str(row[1]),
        payload=row[2],
        priority=int(row[3]),
        state=str(row[4]),
        origin=str(row[5]),
        owner=str(row[6]),
        blocked_reason=str(row[7]),
        delete_reason=str(row[8]),
        created_at=row[9],
    )


def scan_nodes(rows: list[tuple[Any, ...]]) -> list[Node]:
    """批量扫描。"""
    return [scan_node(row) for row in rows]


def _list_by_kind(self: ExplorationStore, kind: str, limit: int = 0) -> list[Node]:
    """按 kind 列出节点(最新在前)。"""
    size = limit if limit > 0 else 500
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\n"
        "WHERE exploration_id=%s AND kind=%s ORDER BY id DESC LIMIT %s",
        (self.exp_id, kind, size),
    )
    return scan_nodes(rows)


def _list_by_kind_page(
    self: ExplorationStore, kind: str, before: int, limit: int = 0
) -> tuple[list[Node], bool]:
    """倒序分页:取 id < before 的最近 limit 个(``before<=0`` 表示最新一页)。

    ``has_more`` 表示是否还有更老的节点。
    """
    size = limit if limit > 0 else 300
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\n"
        "WHERE exploration_id=%s AND kind=%s AND (%s <= 0 OR id < %s)\n"
        "ORDER BY id DESC LIMIT %s",
        (self.exp_id, kind, before, before, size + 1),
    )
    nodes = scan_nodes(rows)
    has_more = len(nodes) > size
    return (nodes[:size] if has_more else nodes), has_more


def _list_by_kind_page_filtered(
    self: ExplorationStore, kind: str, before: int, limit: int, q: str
) -> list[Node]:
    """带 summary 关键字过滤的倒序分页。

    ``payload->>'summary' ILIKE %q%``;空 q 表示不过滤。多取一行供调用方判断 hasMore。
    """
    where = "exploration_id=%s AND kind=%s AND (%s <= 0 OR id < %s)"
    args: list[Any] = [self.exp_id, kind, before, before]
    if q:
        args.append(f"%{q}%")
        where += " AND payload->>'summary' ILIKE %s"
    args.append(limit + 1)
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\nWHERE " + where + " ORDER BY id DESC LIMIT %s",
        tuple(args),
    )
    return scan_nodes(rows)


def _count_by_kind_filtered(self: ExplorationStore, kind: str, q: str) -> int:
    """同过滤条件下的节点总数(分页总数)。"""
    where = "exploration_id=%s AND kind=%s"
    args: list[Any] = [self.exp_id, kind]
    if q:
        args.append(f"%{q}%")
        where += " AND payload->>'summary' ILIKE %s"
    value = self.db.fetch_val("SELECT COUNT(*) FROM exploration_nodes WHERE " + where, tuple(args))
    return int(value or 0)


def _count_finished_intents(self: ExplorationStore) -> int:
    """已了结的意图数(done/blocked/exhausted,不含 stopped)。"""
    value = self.db.fetch_val(
        "SELECT COUNT(*) FROM exploration_nodes "
        "WHERE exploration_id=%s AND kind='intent' AND state IN ('done','blocked','exhausted')",
        (self.exp_id,),
    )
    return int(value or 0)


def _count_open_intents(self: ExplorationStore) -> int:
    """open 意图数。"""
    value = self.db.fetch_val(
        "SELECT COUNT(*) FROM exploration_nodes "
        "WHERE exploration_id=%s AND kind='intent' AND state='open'",
        (self.exp_id,),
    )
    return int(value or 0)


def _get_node(self: ExplorationStore, node_id: int) -> Node | None:
    """按 id 取本探索的一个节点;不存在返回 None。"""
    row = self.db.fetch_one(
        "SELECT " + NODE_COLS + " FROM exploration_nodes WHERE id=%s AND exploration_id=%s",
        (node_id, self.exp_id),
    )
    return None if row is None else scan_node(row)


ExplorationStore.update_goal_payload = _update_goal_payload  # type: ignore[attr-defined]
ExplorationStore.delete_goal = _delete_goal  # type: ignore[attr-defined]
ExplorationStore.reset_running_intents = _reset_running_intents  # type: ignore[attr-defined]
ExplorationStore.reopen_intent = _reopen_intent  # type: ignore[attr-defined]
ExplorationStore.reopen_blocked_intents = _reopen_blocked_intents  # type: ignore[attr-defined]
ExplorationStore.set_intent_state = _set_intent_state  # type: ignore[attr-defined]
ExplorationStore.compare_and_set_intent_state = _compare_and_set_intent_state  # type: ignore[attr-defined]
ExplorationStore.list_by_kind = _list_by_kind  # type: ignore[attr-defined]
ExplorationStore.list_by_kind_page = _list_by_kind_page  # type: ignore[attr-defined]
ExplorationStore._list_by_kind_page_filtered = _list_by_kind_page_filtered  # type: ignore[attr-defined]
ExplorationStore.count_by_kind_filtered = _count_by_kind_filtered  # type: ignore[attr-defined]
ExplorationStore.count_finished_intents = _count_finished_intents  # type: ignore[attr-defined]
ExplorationStore.count_open_intents = _count_open_intents  # type: ignore[attr-defined]
ExplorationStore.get_node = _get_node  # type: ignore[attr-defined]
TokenUsage.add = _token_usage_add  # type: ignore[attr-defined]
# ================================================================
# 本段：意图软删 / 物理删除(独占级联) / token rollup。

#: Go ``ErrIntentStateConflict`` 的文本。用于对齐错误消息。
ERR_INTENT_STATE_CONFLICT = "intent state changed concurrently"


def soft_delete_intent(self: ExplorationStore, intent_id: int, reason: str) -> str:
    """假删除一个意图:置 state='deleted' 并记录删除原因,返回删除前的 summary。

    保留意图节点及其全部产出/血缘,不另挂 fact。
    副问答会话随删除态一并清理。调用方须先停掉运行中的 worker。
    """
    with self.db.transaction() as conn:
        row = conn.execute(
            "SELECT state, payload FROM exploration_nodes\n"
            "\t\tWHERE id=%s AND exploration_id=%s AND kind='intent' FOR UPDATE",
            (intent_id, self.exp_id),
        ).fetchone()
        if row is None:
            raise DbError("intent not found")
        state = str(row[0])
        if state not in ("running", "paused", "open"):
            raise IntentStateConflict(
                f"{ERR_INTENT_STATE_CONFLICT}: intent state {state} cannot be deleted"
            )
        conn.execute(
            "UPDATE exploration_nodes\n"
            "\t\tSET state='deleted', delete_reason=%s, blocked_reason=NULL,\n"
            "\t\t    content_version=content_version+1, completed_at=now()\n"
            "\t\tWHERE id=%s AND exploration_id=%s",
            (reason, intent_id, self.exp_id),
        )
        # 主意图审计轨迹保留,但副问答会话随删除态原子清理。
        conn.execute("DELETE FROM side_question_sessions WHERE intent_id=%s", (intent_id,))

        payload = row[1]
        if isinstance(payload, (bytes, bytearray, str)):
            try:
                payload = json.loads(payload)
            except (ValueError, TypeError):
                payload = {}
        summary = ""
        if isinstance(payload, dict):
            value = payload.get("summary")
            if isinstance(value, str):
                summary = value
        return summary


def exclusive_closure(
    start_id: int,
    protected: dict[int, bool],
    parents_of: dict[int, list[int]],
    down_of: dict[int, list[int]],
) -> set[int]:
    """计算"仅由 start 支撑"的删除集。纯逻辑。

    一个节点入集,当且仅当它未被保护、且**所有**父节点都已在集内
    (即除经过被删节点外再无来路)。迭代到不动点。

    抽成独立函数只为可测 —— 语义与 Go 内联循环逐行一致。``parents_of``
    必须包含**任意 rel**(含 covers),否则被 digest 覆盖的成员会被误删。
    """
    deleted: set[int] = {start_id}
    changed = True
    while changed:
        changed = False
        for src in list(deleted):
            for dst in down_of.get(src, ()):
                if dst in deleted or protected.get(dst):
                    continue
                if all(p in deleted for p in parents_of.get(dst, ())):
                    deleted.add(dst)
                    changed = True
    return deleted


def cancel_intent(self: ExplorationStore, intent_id: int) -> IntentCleanup:
    """物理删除一个意图及"仅由它支撑"的全部子孙。

    goal 与 origin fact 永不删;仍被删除集之外的节点引用的共享节点也保留。
    被删 intent 先做 token rollup(保留不可逆计量)再清 activity 与副会话;
    被删 finding 先删 findings 表行。整段在一个事务内,删完核对行数。
    """
    # 本次事务里新写的 token-ledger 行:提交后才广播(见函数末尾),
    # 事务回滚时就不能产生"库里有事件、实际没这行"的幽灵推送。
    pending_events: list[dict[str, Any]] = []
    out = IntentCleanup()
    with self.db.transaction() as conn:
        # 锁定意图行确认存在(幂等:已删则 not found)。状态不校验。
        row = conn.execute(
            "SELECT 1 FROM exploration_nodes\n"
            "\t\tWHERE id=%s AND exploration_id=%s AND kind='intent' FOR UPDATE",
            (intent_id, self.exp_id),
        ).fetchone()
        if row is None:
            raise DbError("intent not found")

        # 载入全图节点(判 protected)与边(算向下可达 + 父集)
        kind: dict[int, str] = {}
        protected: dict[int, bool] = {}
        for nid, node_kind, node_state in conn.execute(
            "SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=%s",
            (self.exp_id,),
        ).fetchall():
            kind[int(nid)] = str(node_kind)
            if node_kind == "goal" or (node_kind == "fact" and node_state == STATE_ORIGIN):
                protected[int(nid)] = True

        parents_of: dict[int, list[int]] = {}
        down_of: dict[int, list[int]] = {}
        for src, rel, dst in conn.execute(
            "SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=%s",
            (self.exp_id,),
        ).fetchall():
            src, dst = int(src), int(dst)
            parents_of.setdefault(dst, []).append(src)
            if rel in ("yields", "derived_from"):
                down_of.setdefault(src, []).append(dst)

        deleted = exclusive_closure(intent_id, protected, parents_of, down_of)

        ids = sorted(deleted)
        intent_ids = [n for n in ids if kind.get(n) == "intent"]
        finding_ids = [n for n in ids if kind.get(n) == "finding"]
        out.intents = len(intent_ids)
        out.facts = len([n for n in ids if kind.get(n) == "fact"])
        out.findings = len(finding_ids)

        # 每个被删意图:先 rollup token 再清 activity
        for iid in intent_ids:
            buckets = _intent_token_rollup(conn, self.exp_id, iid)
            affected = conn.execute(
                "DELETE FROM activity WHERE exploration_id=%s AND node_id=%s",
                (self.exp_id, iid),
            ).rowcount
            if affected > 0:
                out.activities += affected
            for bucket in buckets:
                meta_obj = {
                    "cancelled_intent_id": iid,
                    "token_day": bucket.day.date().isoformat(),
                    "token_rollup": True,
                }
                metadata = dump_jsonb(meta_obj)
                ledger_row = conn.execute(
                    """INSERT INTO activity(
				exploration_id, worker, kind, summary, metadata,
				input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
				VALUES (%s,'token-ledger','result',%s,%s::jsonb,%s,%s,%s,%s,%s)
				RETURNING id""",
                    (
                        self.exp_id,
                        f"已取消意图 #{iid} 的 Token 计量",
                        metadata,
                        bucket.usage.input_tokens,
                        bucket.usage.output_tokens,
                        bucket.usage.cache_read_tokens,
                        bucket.usage.cache_write_tokens,
                        bucket.day,
                    ),
                ).fetchone()
                if ledger_row is not None:
                    pending_events.append(
                        {
                            "id": int(ledger_row[0]),
                            "worker": "token-ledger",
                            "kind": "result",
                            "is_error": False,
                            "summary": f"已取消意图 #{iid} 的 Token 计量",
                            "metadata": meta_obj,
                            "created_at": bucket.day.isoformat(),
                            "input_tokens": int(bucket.usage.input_tokens or 0),
                            "output_tokens": int(bucket.usage.output_tokens or 0),
                            "cache_read_tokens": int(bucket.usage.cache_read_tokens or 0),
                            "cache_write_tokens": int(bucket.usage.cache_write_tokens or 0),
                        }
                    )
            conn.execute("DELETE FROM side_question_sessions WHERE intent_id=%s", (iid,))

        # finding 节点删除前先删 findings 表行(否则留 node_id=NULL 的孤儿)
        for fid in finding_ids:
            conn.execute("DELETE FROM findings WHERE node_id=%s", (fid,))

        # 删节点(边随 CASCADE),逐个核对行数防并发改动
        removed = 0
        for nid in ids:
            removed += conn.execute(
                "DELETE FROM exploration_nodes WHERE id=%s AND exploration_id=%s",
                (nid, self.exp_id),
            ).rowcount
        if removed != len(ids):
            raise DbError("intent cleanup changed concurrently")
    # 事务已提交 —— 现在才广播,回滚不会产生幽灵事件。
    for event in pending_events:
        publish_activity_safe(event)
    return out


@dataclass(slots=True)
class TokenUsageBucket:
    """某一天的 token 用量。``tokenUsageBucket``。"""

    day: datetime
    usage: TokenUsage


def _intent_token_rollup(
    conn: Any, exploration_id: int, intent_id: int
) -> list[TokenUsageBucket]:
    """把一个意图的 token 用量整理成"按原始 UTC 日、恰好一次"的桶。

    规则:
      - ``kind='result'`` 带用量的行是权威值;
      - 没有用量的旧 result(错误/取消)回退到它之前最近的 ``usage`` 累积帧;
      - 结尾仍挂着的 usage 帧表示"run 在写终态前被打断"。
    """
    rows = conn.execute(
        "SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at\n"
        "\t\tFROM activity\n"
        "\t\tWHERE exploration_id=%s AND node_id=%s AND kind IN ('usage','result')\n"
        "\t\tORDER BY id",
        (exploration_id, intent_id),
    ).fetchall()

    by_day: dict[datetime, TokenUsage] = {}

    def add(at: datetime, usage: TokenUsage) -> None:
        if (
            usage.input_tokens == 0
            and usage.output_tokens == 0
            and usage.cache_read_tokens == 0
            and usage.cache_write_tokens == 0
        ):
            return
        utc = at.astimezone(timezone.utc)
        day = datetime(utc.year, utc.month, utc.day, tzinfo=timezone.utc)
        total = by_day.get(day, TokenUsage(worker=""))
        total.add(usage)
        by_day[day] = total

    pending = TokenUsage(worker="")
    pending_at: datetime | None = None
    has_pending = False

    for row in rows:
        row_kind = str(row[0])
        raw = row[1:5]
        created_at = row[5]
        has_current = any(v is not None for v in raw)
        current = TokenUsage(
            worker="",
            input_tokens=int(raw[0] or 0),
            output_tokens=int(raw[1] or 0),
            cache_read_tokens=int(raw[2] or 0),
            cache_write_tokens=int(raw[3] or 0),
        )
        if row_kind == "usage":
            if has_current:
                pending, pending_at, has_pending = current, created_at, True
            continue

        if has_current:
            # 兼容历史上只有部分维度非空的终态行:缺失维度用最近的累积帧补
            if has_pending:
                if raw[0] is None:
                    current.input_tokens = pending.input_tokens
                if raw[1] is None:
                    current.output_tokens = pending.output_tokens
                if raw[2] is None:
                    current.cache_read_tokens = pending.cache_read_tokens
                if raw[3] is None:
                    current.cache_write_tokens = pending.cache_write_tokens
            add(created_at, current)
        elif has_pending and pending_at is not None:
            add(created_at, pending)
        pending, pending_at, has_pending = TokenUsage(worker=""), None, False

    if has_pending and pending_at is not None:
        add(pending_at, pending)

    return [TokenUsageBucket(day=day, usage=usage) for day, usage in sorted(by_day.items())]


ExplorationStore.soft_delete_intent = soft_delete_intent  # type: ignore[attr-defined]
ExplorationStore.cancel_intent = cancel_intent  # type: ignore[attr-defined]
# ================================================================
# 本段：节点分页(含过滤)、边、事实/漏洞血缘。


@dataclass(frozen=True, slots=True)
class Edge:
    """exploration_edges 的一行。"""

    from_id: int
    rel: str
    to_id: int


@dataclass(slots=True)
class NodeFilter:
    """NodesPage 的过滤条件。空字段表示不过滤。"""

    kinds: list[str] = field(default_factory=list)
    states: list[str] = field(default_factory=list)
    query: str = ""
    asc: bool = False   # True = 最旧优先(回放);默认最新优先(播报)


def _nodes(self: ExplorationStore, limit: int = 0) -> list[Node]:
    """列出全部节点(图形渲染用)。"""
    size = limit if limit > 0 else 2000
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes "
        "WHERE exploration_id=%s ORDER BY id LIMIT %s",
        (self.exp_id, size),
    )
    return scan_nodes(rows)


def _nodes_page(
    self: ExplorationStore, f: NodeFilter, page: int = 1, size: int = 0
) -> tuple[list[Node], int]:
    """返回第 page 页(1 基)与该条件下的总数。

    按 id 排序 —— BIGSERIAL 即创建顺序,同一秒创建的多个节点也有稳定次序。
    """
    current_page = max(1, page)
    page_size = 20 if size <= 0 else min(size, 200)
    offset = (current_page - 1) * page_size

    conds: list[str] = ["exploration_id=%s"]
    args: list[Any] = [self.exp_id]

    if f.kinds:
        conds.append("kind IN (" + ",".join(["%s"] * len(f.kinds)) + ")")
        args.extend(f.kinds)
    if f.states:
        conds.append("state IN (" + ",".join(["%s"] * len(f.states)) + ")")
        args.extend(f.states)

    q = f.query.strip()
    if q:
        pattern = f"%{q}%"
        # Go 让两个 OR 分支共用同一个 $N;psycopg 按位置占位,所以传两次同值
        ors = ["payload::text ILIKE %s", "COALESCE(origin,'') ILIKE %s"]
        args.extend([pattern, pattern])
        # 纯数字(含 UI 的 "#41" 形式)当作节点 id 精确匹配
        id_str = q[1:] if q.startswith("#") else q
        if _INT_RE.match(id_str):
            args.append(int(id_str))
            ors.append("id = %s")
        conds.append("(" + " OR ".join(ors) + ")")

    where = " WHERE " + " AND ".join(conds)
    total_raw = self.db.fetch_val("SELECT COUNT(*) FROM exploration_nodes" + where, tuple(args))
    total = int(total_raw or 0)

    order = "ASC" if f.asc else "DESC"
    args.extend([page_size, offset])
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes" + where
        + f" ORDER BY id {order} LIMIT %s OFFSET %s",
        tuple(args),
    )
    return scan_nodes(rows), total


#: 对应 Go ``strconv.ParseInt(s, 10, 64)`` 能接受的形式(不接受 Python 的 "1_000")
_INT_RE = re.compile(r"^[+-]?\d+$")


def _nodes_by_ids(self: ExplorationStore, ids: list[int]) -> list[Node]:
    """按 id 批量取本探索的节点,按 id 升序。"""
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\n"
        f"WHERE exploration_id=%s AND id IN ({marks}) ORDER BY id",
        tuple([self.exp_id, *ids]),
    )
    return scan_nodes(rows)


def _edges_touching(self: ExplorationStore, ids: list[int]) -> list[Edge]:
    """返回任一端口落在 ids 里的所有边。"""
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    # Go 让两个 IN 共用同一组 $N;psycopg 按位置占位,所以 id 要传两遍
    rows = self.db.fetch_all(
        "SELECT src_id, rel, dst_id FROM exploration_edges\n"
        f"WHERE exploration_id=%s AND (src_id IN ({marks}) OR dst_id IN ({marks}))",
        tuple([self.exp_id, *ids, *ids]),
    )
    return [Edge(from_id=int(r[0]), rel=str(r[1]), to_id=int(r[2])) for r in rows]


def _edges(self: ExplorationStore, limit: int = 0) -> list[Edge]:
    """列出探索边(图形渲染用)。"""
    size = limit if limit > 0 else 5000
    rows = self.db.fetch_all(
        "SELECT src_id, rel, dst_id FROM exploration_edges "
        "WHERE exploration_id=%s LIMIT %s",
        (self.exp_id, size),
    )
    return [Edge(from_id=int(r[0]), rel=str(r[1]), to_id=int(r[2])) for r in rows]


def _facts_yielded(self: ExplorationStore, intent_id: int) -> list[int]:
    """某意图产出的 fact id 列表(最旧在前)。

    尽力而为:没有产出时返回空列表。
    """
    rows = self.db.fetch_all(
        "SELECT n.id\n"
        "\t\tFROM exploration_edges e\n"
        "\t\tJOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id\n"
        "\t\tWHERE e.exploration_id=%s AND e.src_id=%s AND e.rel=%s AND n.kind=%s\n"
        "\t\tORDER BY n.id",
        (self.exp_id, intent_id, "yields", "fact"),
    )
    return [int(r[0]) for r in rows]


def _finding_lineage(
    self: ExplorationStore, node_id: int
) -> tuple[list[Node], list[Edge]]:
    """返回"从探索根到达该节点"的子 DAG:节点自身 + 所有祖先 + 它们之间的边。

    节点不存在时返回空(不报错)。
    """
    # psycopg 按位置占位;Go 用 $N 编号,所以这里的参数顺序是 (node, exp, exp)
    node_rows = self.db.fetch_all(
        """
WITH RECURSIVE anc(id) AS (
    SELECT %s::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = %s
)
SELECT """
        + NODE_COLS
        + """
FROM exploration_nodes
WHERE exploration_id = %s AND id IN (SELECT id FROM anc)
ORDER BY id""",
        (node_id, self.exp_id, self.exp_id),
    )
    nodes = scan_nodes(node_rows)
    if not nodes:
        return [], []

    edge_rows = self.db.fetch_all(
        """
WITH RECURSIVE anc(id) AS (
    SELECT %s::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = %s
)
SELECT src_id, rel, dst_id
FROM exploration_edges
WHERE exploration_id = %s
  AND src_id IN (SELECT id FROM anc)
  AND dst_id IN (SELECT id FROM anc)""",
        (node_id, self.exp_id, self.exp_id),
    )
    edges = [Edge(from_id=int(r[0]), rel=str(r[1]), to_id=int(r[2])) for r in edge_rows]
    return nodes, edges


def _finding_intents(self: ExplorationStore) -> dict[int, int]:
    """finding id → 产出它的 intent id(精确 JOIN,不做边扫描上限)。"""
    rows = self.db.fetch_all(
        """SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id=%s AND e.rel=%s AND n.kind='finding'""",
        (self.exp_id, "yields"),
    )
    return {int(r[0]): int(r[1]) for r in rows}


def _finding_intents_terminal(self: ExplorationStore) -> dict[int, int]:
    """继承视图用:只返回产出意图已到终态的 finding。

    这样源任务里仍在跑的 worker 拓扑不会泄漏给继承方。
    """
    rows = self.db.fetch_all(
        """SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
WHERE e.exploration_id=%s AND e.rel=%s AND finding.kind='finding'
  AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')""",
        (self.exp_id, "yields"),
    )
    return {int(r[0]): int(r[1]) for r in rows}


ExplorationStore.nodes = _nodes  # type: ignore[attr-defined]
ExplorationStore.nodes_page = _nodes_page  # type: ignore[attr-defined]
ExplorationStore.nodes_by_ids = _nodes_by_ids  # type: ignore[attr-defined]
ExplorationStore.edges_touching = _edges_touching  # type: ignore[attr-defined]
ExplorationStore.edges = _edges  # type: ignore[attr-defined]
ExplorationStore.facts_yielded = _facts_yielded  # type: ignore[attr-defined]
ExplorationStore.finding_lineage = _finding_lineage  # type: ignore[attr-defined]
ExplorationStore.finding_intents = _finding_intents  # type: ignore[attr-defined]
ExplorationStore.finding_intents_terminal = _finding_intents_terminal  # type: ignore[attr-defined]
# ================================================================
# 本段：意图队列入口、activity 写入、token 聚合、任务列表指标。


def _frontier(self: ExplorationStore, limit: int = 0) -> list[Node]:
    """可领取的 open 意图,priority 降序、id 升序(FIFO 兜底)。"""
    size = limit if limit > 0 else 50
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\n"
        "WHERE exploration_id=%s AND kind='intent' AND state='open'\n"
        "ORDER BY priority DESC, id ASC LIMIT %s",
        (self.exp_id, size),
    )
    return scan_nodes(rows)


def _has_active_intent(self: ExplorationStore) -> bool:
    """是否还有 open 或 running 的意图。

    判断"要不要 kick 首轮"必须用这个:只看 open 会与 worker 的 claim 竞争,
    导致多派一轮(注释里明确写了这个 race)。
    """
    value = self.db.fetch_val(
        "SELECT EXISTS(SELECT 1 FROM exploration_nodes\n"
        "WHERE exploration_id=%s AND kind='intent' AND state IN ('open','running'))",
        (self.exp_id,),
    )
    return bool(value)


def _has_open_goal(self: ExplorationStore) -> bool:
    """是否还有 state='open' 的 goal。

    False 表示目标全部 met/abandoned(或本任务无目标)→ 进入 goalless 分支:
    planner 停跑,任务是否结束改由 frontier 是否抽干决定。
    """
    value = self.db.fetch_val(
        "SELECT EXISTS(SELECT 1 FROM exploration_nodes\n"
        "WHERE exploration_id=%s AND kind='goal' AND state='open')",
        (self.exp_id,),
    )
    return bool(value)


def _claim_intent(self: ExplorationStore, node_id: int, owner: str) -> bool:
    """CAS 领取:open → running。"""
    affected = self.db.exec(
        "UPDATE exploration_nodes SET state='running', owner=%s\n"
        "WHERE id=%s AND exploration_id=%s AND kind='intent' AND state='open'",
        (owner, node_id, self.exp_id),
    )
    return affected == 1


def _stop_running_intents(self: ExplorationStore) -> list[int]:
    """任务落终态时，把仍为 running 的意图统一收敛为 stopped。

    返回被收敛的意图 id，供 engine 写 activity。用 UPDATE ... RETURNING 一次完成，
    避免"先查 running 再更新"的竞态。
    """
    rows = self.db.fetch_all(
        """UPDATE exploration_nodes
SET state='stopped', owner=NULL, blocked_reason=NULL,
    content_version=content_version+1, completed_at=now(), updated_at=now()
WHERE exploration_id=%s AND kind='intent' AND state='running'
RETURNING id""",
        (self.exp_id,),
    )
    return [int(row[0]) for row in rows]


def _stats(self: ExplorationStore) -> dict[str, int]:
    """按 kind 分组计数(仪表盘用)。"""
    rows = self.db.fetch_all(
        "SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=%s GROUP BY kind",
        (self.exp_id,),
    )
    return {str(r[0]): int(r[1]) for r in rows}


def _append_activity(self: ExplorationStore, a: Activity) -> int:
    """记录一步 worker 执行,返回 activity id。

    所有文本字段先过 ``utf8_clean``(工具输出可能带 PG 拒收的字节);
    空串经 NULLIF 变 NULL;metadata 为空时写 ``{}``。
    """
    metadata = dump_jsonb(a.metadata) if a.metadata else "{}"
    row = self.db.fetch_one(
        """
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES (%s,%s,NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),%s,NULLIF(%s,''),NULLIF(%s,''),%s::jsonb,%s,%s,%s,%s,%s)
RETURNING id, created_at""",
        (
            self.exp_id,
            a.node_id,
            utf8_clean(a.worker),
            utf8_clean(a.kind),
            utf8_clean(a.tool),
            utf8_clean(a.tool_use_id),
            a.is_error,
            utf8_clean(a.summary),
            utf8_clean(a.detail),
            metadata,
            a.input_tokens,
            a.output_tokens,
            a.cache_read_tokens,
            a.cache_write_tokens,
            a.main_seg,
        ),
    )
    if row is None:
        raise DbError("append activity: RETURNING 没有返回 id")
    activity_id = int(row[0])
    # created_at 由数据库生成,只有 RETURNING 拿得到。实时帧必须带上它 ——
    # 否则前端渲染活动流时这一条没有时间戳(回放帧有,两边不一致)。
    created_at = row[1] if len(row) > 1 else None
    # 提交后广播(对应 Go 的 broadcaster.publish)。safe 版本永不抛异常,
    # 推事件失败不能让刚写进库的行报错。
    publish_activity_safe(a, activity_id=activity_id, created_at=created_at)
    return activity_id


def _exploration_diag(self: DB, exp_id: int) -> tuple[bool, int, int]:
    """activity 外键失败(23503)时探测父行为何不可达。

    返回 (探索行是否存在, 引用它的 task 行数, 当前 MAX(explorations.id)):
      - (False, 0) → 整套行都没了(DB 重置 / 连错库)
      - (False, 1) → RESTRICT 下不可能出现,说明外键坏了
      - (True, ...) → 写入用的 expID 不是这个探索(内存里的陈旧 id)
    """
    row = self.fetch_one(
        "SELECT\n"
        "\t\tEXISTS(SELECT 1 FROM explorations WHERE id=%s),\n"
        "\t\t(SELECT COUNT(*) FROM tasks WHERE exploration_id=%s),\n"
        "\t\tCOALESCE((SELECT MAX(id) FROM explorations),0)",
        (exp_id, exp_id),
    )
    if row is None:
        return False, 0, 0
    return bool(row[0]), int(row[1]), int(row[2])


def _token_total(self: ExplorationStore) -> TokenUsage:
    """本探索所有 worker 的 token 总和。

    来源与 TokenStatsByWorker 相同(``kind='result'`` 行),只是不分组。
    """
    row = self.db.fetch_one(
        "SELECT\n"
        "\t\tCOALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),\n"
        "\t\tCOALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)\n"
        "\tFROM activity WHERE exploration_id=%s AND kind='result'",
        (self.exp_id,),
    )
    if row is None:
        return TokenUsage(worker="")
    return TokenUsage(
        worker="",
        input_tokens=int(row[0] or 0),
        output_tokens=int(row[1] or 0),
        cache_read_tokens=int(row[2] or 0),
        cache_write_tokens=int(row[3] or 0),
    )


def _token_totals_all(self: DB) -> dict[int, TokenUsage]:
    """一次查询拿到每个探索的整任务 token 总量。"""
    rows = self.fetch_all(
        "SELECT exploration_id,\n"
        "\t\tCOALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),\n"
        "\t\tCOALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)\n"
        "\tFROM activity WHERE kind='result' GROUP BY exploration_id"
    )
    return {
        int(r[0]): TokenUsage(
            worker="",
            input_tokens=int(r[1] or 0),
            output_tokens=int(r[2] or 0),
            cache_read_tokens=int(r[3] or 0),
            cache_write_tokens=int(r[4] or 0),
        )
        for r in rows
    }


def _last_activity_all(self: DB) -> dict[int, int]:
    """每个探索最近一次 activity 的 unix 时间。

    落库值(不是 Engine 的内存 map),所以重启后仍在,能给终态任务一个稳定的
    "跑到什么时候"。
    """
    rows = self.fetch_all(
        "SELECT exploration_id, EXTRACT(EPOCH FROM MAX(created_at))::bigint "
        "FROM activity GROUP BY exploration_id"
    )
    return {int(r[0]): int(r[1]) for r in rows}


@dataclass(slots=True)
class GoalCounts:
    """一个探索的目标汇总。"""

    total: int = 0
    met: int = 0


@dataclass(slots=True)
class FindingSeverityCounts:
    """按严重度分档的漏洞数。

    严重度白名单外或为空的记录不计入任何一档。
    """

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


@dataclass(slots=True)
class TaskListMetrics:
    """任务列表要展示的聚合。"""

    tokens: TokenUsage = field(default_factory=lambda: TokenUsage(worker=""))
    last_activity: int = 0
    goals: GoalCounts = field(default_factory=GoalCounts)
    running_intents: int = 0
    findings: FindingSeverityCounts = field(default_factory=FindingSeverityCounts)


def _task_list_metrics_all(self: DB) -> dict[int, TaskListMetrics]:
    """一次查询拿到所有活跃任务的列表聚合。

    用 per-exploration 索引做 LATERAL 查找,而不是每轮把完整 activity 历史分组。
    """
    rows = self.fetch_all(
        """
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0),
		       COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0),
		       COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       COALESCE(goal_metrics.total,0),
		       COALESCE(goal_metrics.met,0),
		       COALESCE(intent_metrics.running,0),
		       COALESCE(finding_metrics.critical,0),
		       COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0),
		       COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at
			FROM activity
			WHERE exploration_id=task.exploration_id
			ORDER BY created_at DESC
			LIMIT 1
		) latest_activity ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE state='met') AS met
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='goal'
		) goal_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS running
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
		) intent_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE severity='high')     AS high,
			       COUNT(*) FILTER (WHERE severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE severity='low')      AS low
			FROM findings
			WHERE task_id=task.id
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL"""
    )
    out: dict[int, TaskListMetrics] = {}
    for row in rows:
        out[int(row[0])] = TaskListMetrics(
            tokens=TokenUsage(
                worker="",
                input_tokens=int(row[1] or 0),
                output_tokens=int(row[2] or 0),
                cache_read_tokens=int(row[3] or 0),
                cache_write_tokens=int(row[4] or 0),
            ),
            last_activity=int(row[5] or 0),
            goals=GoalCounts(total=int(row[6] or 0), met=int(row[7] or 0)),
            running_intents=int(row[8] or 0),
            findings=FindingSeverityCounts(
                critical=int(row[9] or 0),
                high=int(row[10] or 0),
                medium=int(row[11] or 0),
                low=int(row[12] or 0),
            ),
        )
    return out


def _goal_counts_all(self: DB) -> dict[int, GoalCounts]:
    """一次查询拿到每个探索的目标总数/达成数。"""
    rows = self.fetch_all(
        """
		SELECT exploration_id,
		       COUNT(*) AS total,
		       COUNT(*) FILTER (WHERE state = 'met') AS met
		FROM exploration_nodes
		WHERE kind = 'goal'
		GROUP BY exploration_id"""
    )
    return {int(r[0]): GoalCounts(total=int(r[1] or 0), met=int(r[2] or 0)) for r in rows}


def _token_stats_by_worker(self: ExplorationStore) -> list[TokenUsage]:
    """按 worker 汇总 token。"""
    rows = self.db.fetch_all(
        "SELECT COALESCE(worker,''),\n"
        "\t\tCOALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),\n"
        "\t\tCOALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)\n"
        "\tFROM activity WHERE exploration_id=%s AND kind='result'\n"
        "\tGROUP BY worker ORDER BY worker",
        (self.exp_id,),
    )
    return [
        TokenUsage(
            worker=str(r[0] or ""),
            input_tokens=int(r[1] or 0),
            output_tokens=int(r[2] or 0),
            cache_read_tokens=int(r[3] or 0),
            cache_write_tokens=int(r[4] or 0),
        )
        for r in rows
    ]


ExplorationStore.frontier = _frontier  # type: ignore[attr-defined]
ExplorationStore.has_active_intent = _has_active_intent  # type: ignore[attr-defined]
ExplorationStore.has_open_goal = _has_open_goal  # type: ignore[attr-defined]
ExplorationStore.claim_intent = _claim_intent  # type: ignore[attr-defined]
ExplorationStore.stop_running_intents = _stop_running_intents  # type: ignore[attr-defined]
ExplorationStore.stats = _stats  # type: ignore[attr-defined]
ExplorationStore.append_activity = _append_activity  # type: ignore[attr-defined]
ExplorationStore.token_total = _token_total  # type: ignore[attr-defined]
ExplorationStore.token_stats_by_worker = _token_stats_by_worker  # type: ignore[attr-defined]
DB.exploration_diag = _exploration_diag  # type: ignore[attr-defined]
DB.token_totals_all = _token_totals_all  # type: ignore[attr-defined]
DB.last_activity_all = _last_activity_all  # type: ignore[attr-defined]
DB.task_list_metrics_all = _task_list_metrics_all  # type: ignore[attr-defined]
DB.goal_counts_all = _goal_counts_all  # type: ignore[attr-defined]
# ================================================================
# 本段：activity 分页/追踪/搜索、主会话段、资产引用、独立 finding。

#: ActivityList / ActivityPage 共用的列集(1595)。
ACTIVITY_COLS = (
    "id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), "
    "COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, "
    "input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg"
)

#: trace 系列只取摘要列;detail 按需另拉。
TRACE_COLS = (
    "id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), "
    "is_error, COALESCE(summary,'')"
)


def _token_stats_by_session(self: ExplorationStore) -> list[SessionTokenUsage]:
    """按 UI 会话聚合已完成 run 的 token。

    main/planner 用固定键;worker 用 intent 节点 id(重试换了 work#N 进程也归同一行)。
    """
    rows = self.db.fetch_all(
        """SELECT
		CASE
			WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
			WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
			WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
			ELSE ''
		END AS session_key,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0),
		COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
	FROM activity a
	LEFT JOIN exploration_nodes n
	  ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
	WHERE a.exploration_id=%s AND a.kind='result'
	  AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
	GROUP BY session_key
	ORDER BY session_key""",
        (self.exp_id,),
    )
    return [
        SessionTokenUsage(
            session=str(r[0] or ""),
            input_tokens=int(r[1] or 0),
            output_tokens=int(r[2] or 0),
            cache_read_tokens=int(r[3] or 0),
            cache_write_tokens=int(r[4] or 0),
        )
        for r in rows
    ]


def _scan_activity_row(row: tuple[Any, ...], *, with_metadata: bool = True) -> Activity:
    """把一行 activity 映射成 Activity。

    ``with_metadata=True`` 对应 ACTIVITY_COLS(15 列);
    False 对应 for-terminal 变体(13 列,无 metadata/main_seg)。
    """
    if with_metadata:
        return Activity(
            id=int(row[0]),
            node_id=row[1],
            worker=str(row[2] or ""),
            kind=str(row[3] or ""),
            tool=str(row[4] or ""),
            tool_use_id=str(row[5] or ""),
            is_error=bool(row[6]),
            summary=str(row[7] or ""),
            metadata=row[8],
            created_at=row[9],
            input_tokens=row[10],
            output_tokens=row[11],
            cache_read_tokens=row[12],
            cache_write_tokens=row[13],
            main_seg=row[14],
        )
    return Activity(
        id=int(row[0]),
        node_id=row[1],
        worker=str(row[2] or ""),
        kind=str(row[3] or ""),
        tool=str(row[4] or ""),
        tool_use_id=str(row[5] or ""),
        is_error=bool(row[6]),
        summary=str(row[7] or ""),
        created_at=row[8],
        input_tokens=row[9],
        output_tokens=row[10],
        cache_read_tokens=row[11],
        cache_write_tokens=row[12],
    )


def _activity_list(
    self: ExplorationStore, node_id: int | None, since_id: int, limit: int = 0
) -> tuple[list[Activity], int]:
    """返回 sinceID 之后的步骤(不含),以及新的游标(见过的最大 id)。"""
    size = limit if limit > 0 else 300
    if node_id is not None:
        rows = self.db.fetch_all(
            "SELECT " + ACTIVITY_COLS
            + "\nFROM activity WHERE exploration_id=%s AND node_id=%s AND id>%s ORDER BY id LIMIT %s",
            (self.exp_id, node_id, since_id, size),
        )
    else:
        rows = self.db.fetch_all(
            "SELECT " + ACTIVITY_COLS
            + "\nFROM activity WHERE exploration_id=%s AND id>%s ORDER BY id LIMIT %s",
            (self.exp_id, since_id, size),
        )
    out = [_scan_activity_row(r) for r in rows]
    cursor = max([since_id, *(a.id for a in out)]) if out else since_id
    return out, cursor


def _activity_list_for_terminal_intent(
    self: ExplorationStore, node_id: int, since_id: int, limit: int = 0
) -> tuple[list[Activity], int]:
    """继承视图的增量读边界。

    状态校验与读取在同一条语句里完成,所以源意图在这两步之间被重开也不会暴露
    新的在途轨迹。thinking/usage 行永不继承。
    """
    size = limit if limit > 0 else 300
    rows = self.db.fetch_all(
        """SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=%s AND a.node_id=%s AND a.id>%s
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT %s""",
        (self.exp_id, node_id, since_id, size),
    )
    out = [_scan_activity_row(r, with_metadata=False) for r in rows]
    cursor = max([since_id, *(a.id for a in out)]) if out else since_id
    return out, cursor


@dataclass(slots=True)
class ActivitySessionFilter:
    """在一个任务的 activity 流里选中一个 UI 会话。

    恰好一个字段有意义:
      - ``main=True`` → 主 agent 会话(worker='mainagent'),按 MainSeg 分段
      - ``worker != ''`` → 按 worker 名过滤(Plan = 'planner')
      - ``node_id is not None`` → worker 会话,按 node_id(= intent id)过滤

    全空匹配整个任务(不做会话过滤)。
    """

    worker: str = ""
    node_id: int | None = None
    main: bool = False
    main_seg: int | None = None

    def cond(self) -> tuple[str, list[Any]]:
        """返回 (SQL 片段, 参数)。

        Go 用 ``argStart`` 生成 ``$N``;psycopg 按位置占位,所以只返回 ``%s``
        与参数,由调用方按顺序拼接。
        """
        if self.node_id is not None:
            return " AND node_id=%s", [self.node_id]
        if self.main:
            seg = 0 if self.main_seg is None else self.main_seg
            if seg == 0:
                # 原始段同时拥有 main_seg 为 NULL 的历史行
                return " AND worker='mainagent' AND COALESCE(main_seg,0)=0", []
            return " AND worker='mainagent' AND main_seg=%s", [seg]
        if self.worker:
            return " AND worker=%s", [self.worker]
        return "", []


def _activity_page(
    self: ExplorationStore, f: ActivitySessionFilter, before: int, limit: int = 0
) -> tuple[list[Activity], bool]:
    """按会话倒序分页,返回按 id **升序**排列的一页。

    只取摘要列;detail 由 ActivityDetail 懒加载。
    """
    size = limit if limit > 0 else 200
    cond_sql, cargs = f.cond()
    args: list[Any] = [self.exp_id, *cargs, before, before, size + 1]
    sql = (
        "SELECT " + ACTIVITY_COLS
        + "\nFROM activity WHERE exploration_id=%s" + cond_sql
        + " AND (%s <= 0 OR id < %s)"
        + "\nORDER BY id DESC LIMIT %s"
    )
    rows = self.db.fetch_all(sql, tuple(args))
    desc = [_scan_activity_row(r) for r in rows]
    has_more = len(desc) > size
    if has_more:
        desc = desc[:size]
    return list(reversed(desc)), has_more


def _activity_page_for_terminal_intent(
    self: ExplorationStore, node_id: int, before: int, limit: int = 0
) -> tuple[list[Activity], bool]:
    """继承会话历史边界:所有权 / 终态 / 行类型在同一条查询里判定。"""
    size = limit if limit > 0 else 200
    rows = self.db.fetch_all(
        """SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=%s AND a.node_id=%s
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (%s <= 0 OR a.id < %s)
	ORDER BY a.id DESC LIMIT %s""",
        (self.exp_id, node_id, before, before, size + 1),
    )
    desc = [_scan_activity_row(r, with_metadata=False) for r in rows]
    has_more = len(desc) > size
    if has_more:
        desc = desc[:size]
    return list(reversed(desc)), has_more


def _activity_max_id(self: ExplorationStore) -> int:
    """任务当前最大 activity id(空为 0)。

    这是给 SSE 的**任务级**快照游标:历史(id<=cursor)与实时尾(id>cursor)无缝衔接。
    """
    value = self.db.fetch_val(
        "SELECT MAX(id) FROM activity WHERE exploration_id=%s", (self.exp_id,)
    )
    return int(value or 0)


@dataclass(slots=True)
class MainSession:
    """主 agent 会话的一个可重置分段。

    seq=0 是原始会话(隐式、不落库);之后的分段由"新建会话"创建,
    任务图/资产/目标保持共享。
    """

    seq: int = 0
    created_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"seq": self.seq}
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        return out


def _current_main_seg(self: ExplorationStore) -> int:
    """当前最高的主会话分段(还没有则 0)。"""
    value = self.db.fetch_val(
        "SELECT COALESCE(MAX(seq),0) FROM main_sessions WHERE exploration_id=%s",
        (self.exp_id,),
    )
    return int(value or 0)


def _list_main_sessions(self: ExplorationStore) -> list[MainSession]:
    """全部主会话分段(新→旧),最后补上隐式的原始段 0。"""
    rows = self.db.fetch_all(
        "SELECT seq, created_at FROM main_sessions WHERE exploration_id=%s ORDER BY seq DESC",
        (self.exp_id,),
    )
    out = [MainSession(seq=int(r[0]), created_at=r[1]) for r in rows]
    out.append(MainSession(seq=0))   # 隐式原始会话(最旧)
    return out


def _new_main_session(self: ExplorationStore) -> MainSession:
    """创建下一个主会话分段并返回。

    只动 main_sessions,任务的探索图/资产/目标不受影响。
    """
    row = self.db.fetch_one(
        """
INSERT INTO main_sessions(exploration_id, seq)
VALUES (%s, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=%s),0)+1)
RETURNING seq, created_at""",
        (self.exp_id, self.exp_id),
    )
    if row is None:
        raise DbError("new main session: RETURNING 没有返回行")
    return MainSession(seq=int(row[0]), created_at=row[1])


def _activity_detail(self: ExplorationStore, activity_id: int) -> str:
    """懒加载一步的完整 detail。"""
    value = self.db.fetch_val(
        "SELECT detail FROM activity WHERE id=%s AND exploration_id=%s",
        (activity_id, self.exp_id),
    )
    return "" if value is None else str(value)


def scan_trace(rows: list[tuple[Any, ...]]) -> list[Activity]:
    """解析 trace 系列的摘要列(7 列)。"""
    return [
        Activity(
            id=int(r[0]),
            node_id=r[1],
            worker=str(r[2] or ""),
            kind=str(r[3] or ""),
            tool=str(r[4] or ""),
            is_error=bool(r[5]),
            summary=str(r[6] or ""),
        )
        for r in rows
    ]


def _activity_trace(self: ExplorationStore, node_id: int, limit: int = 0) -> list[Activity]:
    """列出某个 work 的步骤(仅摘要)。

    thinking/usage 行被丢弃:调用方要看的是这个 work 的动作与观察,
    不是模型内部推理或计费噪声。
    """
    size = limit if limit > 0 else 500
    rows = self.db.fetch_all(
        "SELECT " + TRACE_COLS
        + "\nFROM activity WHERE exploration_id=%s AND node_id=%s "
        "AND kind NOT IN ('thinking','usage')\nORDER BY id LIMIT %s",
        (self.exp_id, node_id, size),
    )
    return scan_trace(rows)


def _activity_trace_for_terminal_intent(
    self: ExplorationStore, node_id: int, limit: int = 0
) -> list[Activity]:
    """继承 work trace,仅当源意图在查询时仍是终态。"""
    size = limit if limit > 0 else 500
    rows = self.db.fetch_all(
        """SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=%s AND a.node_id=%s AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT %s""",
        (self.exp_id, node_id, size),
    )
    return scan_trace(rows)


def _activity_trace_search(
    self: ExplorationStore, node_id: int | None, q: str, limit: int = 0
) -> list[Activity]:
    """按关键字搜索步骤的 summary 或 detail(不区分大小写)。

    ``node_id=None`` 时搜索全部 work(node_id IS NOT NULL),不含 planner/main 步骤。
    """
    size = limit if limit > 0 else 100
    like = f"%{q}%"
    if node_id is not None:
        rows = self.db.fetch_all(
            "SELECT " + TRACE_COLS
            + "\nFROM activity WHERE exploration_id=%s AND node_id=%s "
            "AND kind NOT IN ('thinking','usage')\n"
            "AND (summary ILIKE %s OR detail ILIKE %s) ORDER BY id LIMIT %s",
            (self.exp_id, node_id, like, like, size),
        )
    else:
        rows = self.db.fetch_all(
            "SELECT " + TRACE_COLS
            + "\nFROM activity WHERE exploration_id=%s AND node_id IS NOT NULL "
            "AND kind NOT IN ('thinking','usage')\n"
            "AND (summary ILIKE %s OR detail ILIKE %s) ORDER BY id LIMIT %s",
            (self.exp_id, like, like, size),
        )
    return scan_trace(rows)


def _activity_trace_search_for_terminal_intent(
    self: ExplorationStore, node_id: int, q: str, limit: int = 0
) -> list[Activity]:
    """限定单个意图的继承搜索。"""
    size = limit if limit > 0 else 100
    like = f"%{q}%"
    rows = self.db.fetch_all(
        """SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=%s AND a.node_id=%s AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE %s OR a.detail ILIKE %s)
	ORDER BY a.id LIMIT %s""",
        (self.exp_id, node_id, like, like, size),
    )
    return scan_trace(rows)


def _activity_trace_search_terminal_intents(
    self: ExplorationStore, q: str, limit: int = 0
) -> list[Activity]:
    """跨全部终态意图搜索继承历史(不暴露 planner/main 与在跑 work)。"""
    size = limit if limit > 0 else 100
    like = f"%{q}%"
    rows = self.db.fetch_all(
        """SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=%s AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE %s OR a.detail ILIKE %s)
	ORDER BY a.id LIMIT %s""",
        (self.exp_id, like, like, size),
    )
    return scan_trace(rows)


@dataclass(slots=True)
class AssetRef:
    """引用某个资产的紧凑探索节点。"""

    id: int
    kind: str
    state: str
    summary: str = ""
    source_task_id: int = 0
    inherited: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "summary": self.summary,
        }
        if self.source_task_id:
            out["source_task_id"] = self.source_task_id
        if self.inherited:
            out["inherited"] = True
        return out


def _asset_refs(self: ExplorationStore, asset_id: int) -> list[AssetRef]:
    """本探索中锚定到该资产的 intent/fact/finding(新→旧)。"""
    if asset_id <= 0:
        return []
    rows = self.db.fetch_all(
        """
SELECT en.id, en.kind, en.state, en.payload
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id = %s AND en.exploration_id = %s AND en.kind IN ('intent','fact','finding')
ORDER BY en.id DESC""",
        (asset_id, self.exp_id),
    )
    out: list[AssetRef] = []
    for row in rows:
        payload = row[3]
        if isinstance(payload, (str, bytes, bytearray)):
            try:
                payload = json.loads(payload)
            except (ValueError, TypeError):
                payload = {}
        summary = ""
        if isinstance(payload, dict):
            for key in ("summary", "text"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    summary = value
                    break
        out.append(
            AssetRef(id=int(row[0]), kind=str(row[1]), state=str(row[2]), summary=summary)
        )
    return out


def _activity_trace_search_excluding(
    self: ExplorationStore, exclude_node_id: int, q: str, limit: int = 0
) -> list[Activity]:
    """搜索除自己以外的所有节点步骤。

    worker 的 search_all_worker_traces 用它排除自己的在途轨迹(那部分已在它的上下文里)。
    """
    if exclude_node_id <= 0:
        return _activity_trace_search(self, None, q, limit)
    size = limit if limit > 0 else 100
    like = f"%{q}%"
    rows = self.db.fetch_all(
        "SELECT " + TRACE_COLS
        + "\nFROM activity WHERE exploration_id=%s AND node_id IS NOT NULL AND node_id <> %s\n"
        "AND kind NOT IN ('thinking','usage')\n"
        "AND (summary ILIKE %s OR detail ILIKE %s) ORDER BY id LIMIT %s",
        (self.exp_id, exclude_node_id, like, like, size),
    )
    return scan_trace(rows)


def _activity_by_ids(self: ExplorationStore, ids: list[int]) -> list[Activity]:
    """按 id 取完整 detail(trace 下钻)。

    thinking 行永不返回;顺序按 id 升序,不是入参顺序。
    """
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    rows = self.db.fetch_all(
        "SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')\n"
        f"FROM activity WHERE exploration_id=%s AND kind<>'thinking' AND id IN ({marks}) ORDER BY id",
        tuple([self.exp_id, *ids]),
    )
    return [
        Activity(
            id=int(r[0]),
            node_id=r[1],
            kind=str(r[2] or ""),
            tool=str(r[3] or ""),
            is_error=bool(r[4]),
            detail=str(r[5] or ""),
        )
        for r in rows
    ]


def _activity_by_ids_for_terminal_intents(
    self: ExplorationStore, ids: list[int]
) -> list[Activity]:
    """继承视图的 detail 读边界。

    刻意排除:无 node 的 planner/main 行、非 intent 的 activity、源里仍在跑的 work、thinking。
    """
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    rows = self.db.fetch_all(
        "SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')\n"
        "FROM activity a\n"
        "JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id\n"
        "\t\tWHERE a.exploration_id=%s AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'\n"
        "  AND n.state IN ('done','blocked','exhausted','stopped')\n"
        f"  AND a.id IN ({marks}) ORDER BY a.id",
        tuple([self.exp_id, *ids]),
    )
    return [
        Activity(
            id=int(r[0]),
            node_id=r[1],
            kind=str(r[2] or ""),
            tool=str(r[3] or ""),
            is_error=bool(r[4]),
            detail=str(r[5] or ""),
        )
        for r in rows
    ]


def _add_standalone_finding(
    self: ExplorationStore,
    task_id: int,
    node_id: int,
    vulnclass: str,
    name: str,
    severity: str,
    summary: str,
    evidence: str,
    worker: str,
    asset_ids: list[int],
) -> int:
    """写一条独立 findings 表记录(跨任务删除存活)。

    task_id / node_id 可为 0(存 NULL)。实现委托给 ``DB.add_finding``,
    该方法在翻译 ``db/findings.go`` 时提供。
    """
    return self.db.add_finding(  # type: ignore[attr-defined]
        task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids
    )


ExplorationStore.token_stats_by_session = _token_stats_by_session  # type: ignore[attr-defined]
ExplorationStore.activity_list = _activity_list  # type: ignore[attr-defined]
ExplorationStore.activity_list_for_terminal_intent = _activity_list_for_terminal_intent  # type: ignore[attr-defined]
ExplorationStore.activity_page = _activity_page  # type: ignore[attr-defined]
ExplorationStore.activity_page_for_terminal_intent = _activity_page_for_terminal_intent  # type: ignore[attr-defined]
ExplorationStore.activity_max_id = _activity_max_id  # type: ignore[attr-defined]
ExplorationStore.current_main_seg = _current_main_seg  # type: ignore[attr-defined]
ExplorationStore.list_main_sessions = _list_main_sessions  # type: ignore[attr-defined]
ExplorationStore.new_main_session = _new_main_session  # type: ignore[attr-defined]
ExplorationStore.activity_detail = _activity_detail  # type: ignore[attr-defined]
ExplorationStore.activity_trace = _activity_trace  # type: ignore[attr-defined]
ExplorationStore.activity_trace_for_terminal_intent = _activity_trace_for_terminal_intent  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search = _activity_trace_search  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search_for_terminal_intent = _activity_trace_search_for_terminal_intent  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search_terminal_intents = _activity_trace_search_terminal_intents  # type: ignore[attr-defined]
ExplorationStore.asset_refs = _asset_refs  # type: ignore[attr-defined]
ExplorationStore.activity_trace_search_excluding = _activity_trace_search_excluding  # type: ignore[attr-defined]
ExplorationStore.activity_by_ids = _activity_by_ids  # type: ignore[attr-defined]
ExplorationStore.activity_by_ids_for_terminal_intents = _activity_by_ids_for_terminal_intents  # type: ignore[attr-defined]
ExplorationStore.add_standalone_finding = _add_standalone_finding  # type: ignore[attr-defined]
