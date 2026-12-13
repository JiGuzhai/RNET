"""冷节点压缩:轮次计数、cold_since_round、内容版本、摘要节点与 covers 边。

cold-digest §1/§2.3/§5:这些是"哪个摘要折叠了节点 X"的**唯一真源**。

其中 covers 边(digest → member)是关键:一个节点只要还挂着来自 active 摘要的
covers 边,就视为已被折叠。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .constants import (
    KIND_DIGEST,
    REL_COVERS,
    STATE_DIGEST_ACTIVE,
    STATE_DIGEST_SUPERSEDED,
)
from .db import DbError
from .exploration import NODE_COLS, Node, scan_nodes

def _bump_round(self: Any) -> int:
    """planner 轮次 +1 并返回新值。每次 planner 唤醒调一次。"""
    row = self.db.fetch_one(
        "UPDATE explorations SET round_no = round_no + 1 WHERE id=%s RETURNING round_no",
        (self.exp_id,),
    )
    if row is None:
        raise DbError("bump round: RETURNING 没有返回行")
    return int(row[0])


def _round_no(self: Any) -> int:
    """当前 planner 轮次。"""
    row = self.db.fetch_one("SELECT round_no FROM explorations WHERE id=%s", (self.exp_id,))
    if row is None:
        raise DbError("round no: 探索不存在")
    return int(row[0])


def _cold_stamps(self: Any) -> dict[int, int | None]:
    """所有可折叠节点(intent/fact)的 cold_since_round。

    返回 id → round(未盖章/仍热时为 None)。用于计算 ≥R 的防抖,以及知道本轮
    要设置/清除哪些章。
    """
    rows = self.db.fetch_all(
        "SELECT id, cold_since_round FROM exploration_nodes\n"
        "\t\tWHERE exploration_id=%s AND kind IN ('intent','fact')",
        (self.exp_id,),
    )
    return {
        int(row[0]): (None if row[1] is None else int(row[1]))
        for row in rows
    }


@dataclass(slots=True)
class StampOp:
    """一次 cold_since_round 变更:``set=True`` 盖成 round,否则清除。"""

    id: int = 0
    set: bool = False
    round: int = 0


def _apply_stamp_ops(self: Any, ops: list[StampOp]) -> None:
    """一个事务里批量写 cold_since_round。"""
    if not ops:
        return
    with self.db.transaction() as conn:
        for op in ops:
            if op.set:
                conn.execute(
                    "UPDATE exploration_nodes SET cold_since_round=%s WHERE id=%s AND exploration_id=%s",
                    (op.round, op.id, self.exp_id),
                )
            else:
                conn.execute(
                    "UPDATE exploration_nodes SET cold_since_round=NULL WHERE id=%s AND exploration_id=%s",
                    (op.id, self.exp_id),
                )


def _content_versions(self: Any) -> dict[int, int]:
    """id → content_version(§5.3 签名用)。"""
    rows = self.db.fetch_all(
        "SELECT id, content_version FROM exploration_nodes WHERE exploration_id=%s",
        (self.exp_id,),
    )
    return {int(row[0]): int(row[1] or 0) for row in rows}


def _active_digests(self: Any) -> list[Node]:
    """本探索存活的摘要节点(state='active'),最旧在前。"""
    rows = self.db.fetch_all(
        "SELECT " + NODE_COLS + " FROM exploration_nodes\n"
        "\t\tWHERE exploration_id=%s AND kind=%s AND state=%s ORDER BY id",
        (self.exp_id, KIND_DIGEST, STATE_DIGEST_ACTIVE),
    )
    return scan_nodes(rows)


def _add_digest(self: Any, payload: dict[str, Any], member_ids: list[int]) -> int:
    """一个事务里写摘要节点 + 它的 covers 边(digest→member)。

    ``payload`` 是摘要正文 + member_ids + generation + signature(cold-digest §1)。
    """
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    with self.db.transaction() as conn:
        row = conn.execute(
            """
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES (%s, %s, %s, 0, %s, 'compactor') RETURNING id""",
            (self.exp_id, KIND_DIGEST, raw, STATE_DIGEST_ACTIVE),
        ).fetchone()
        if row is None:
            raise DbError("add digest: RETURNING 没有返回 id")
        digest_id = int(row[0])
        for member_id in member_ids:
            if member_id == digest_id:
                continue
            conn.execute(
                """
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES (%s,%s,%s,%s)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
                (self.exp_id, digest_id, REL_COVERS, member_id),
            )
        return digest_id


def _covered_members(self: Any) -> dict[int, int]:
    """member → 覆盖它的 **active** 摘要 id(§6.1 第 1 点)。

    没有条目的节点当前未被折叠。若一个 member 同时挂着两个摘要的 covers 边
    (写入撕裂),**最小摘要 id 胜出**(确定性)——调用方按此去重。
    """
    rows = self.db.fetch_all(
        """
SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
WHERE e.exploration_id=%s AND e.rel=%s AND d.kind=%s AND d.state=%s
ORDER BY e.src_id""",
        (self.exp_id, REL_COVERS, KIND_DIGEST, STATE_DIGEST_ACTIVE),
    )
    out: dict[int, int] = {}
    for row in rows:
        member = int(row[0])
        digest = int(row[1])
        if member not in out:   # 先到者(最小 digest id)胜出
            out[member] = digest
    return out


def _digest_members(self: Any, digest_id: int) -> list[int]:
    """一个摘要覆盖的 member id(covers 边),升序。"""
    rows = self.db.fetch_all(
        "SELECT dst_id FROM exploration_edges\n"
        "\t\tWHERE exploration_id=%s AND src_id=%s AND rel=%s",
        (self.exp_id, digest_id, REL_COVERS),
    )
    return sorted(int(row[0]) for row in rows)


def _supersede_digests(self: Any, ids: list[int]) -> None:
    """让摘要退休(state→superseded)**并**删掉它们的 covers 边,原子完成。

    这样 active 覆盖集(``covered_members``)在大重压缩期间不会重复计数(§5.1)。
    摘要节点本身保留(node_detail 仍能解析)。
    """
    if not ids:
        return
    with self.db.transaction() as conn:
        for digest_id in ids:
            conn.execute(
                "DELETE FROM exploration_edges\n"
                "\t\t\tWHERE exploration_id=%s AND src_id=%s AND rel=%s",
                (self.exp_id, digest_id, REL_COVERS),
            )
            conn.execute(
                "UPDATE exploration_nodes SET state=%s WHERE id=%s AND exploration_id=%s AND kind=%s",
                (STATE_DIGEST_SUPERSEDED, digest_id, self.exp_id, KIND_DIGEST),
            )


def _node_assets(self: Any, ids: list[int]) -> dict[int, list[int]]:
    """node id → 它锚定的 asset id 列表(exploration_anchors)。

    用于按资产给冷摘要建索引(§6.2)。
    """
    out: dict[int, list[int]] = {}
    if not ids:
        return out
    marks = ",".join(["%s"] * len(ids))
    rows = self.db.fetch_all(
        "SELECT a.node_id, a.asset_id\n"
        "\t\tFROM exploration_anchors a\n"
        "\t\tJOIN exploration_nodes n ON n.id=a.node_id\n"
        "\t\tWHERE n.exploration_id=%s AND a.node_id IN (" + marks + ")",
        tuple([self.exp_id, *ids]),
    )
    for row in rows:
        out.setdefault(int(row[0]), []).append(int(row[1]))
    return out


def _bind(cls) -> None:  # noqa: ANN001
    cls.bump_round = _bump_round
    cls.round_no = _round_no
    cls.cold_stamps = _cold_stamps
    cls.apply_stamp_ops = _apply_stamp_ops
    cls.content_versions = _content_versions
    cls.active_digests = _active_digests
    cls.add_digest = _add_digest
    cls.covered_members = _covered_members
    cls.digest_members = _digest_members
    cls.supersede_digests = _supersede_digests
    cls.node_assets = _node_assets


from .exploration import ExplorationStore  # noqa: E402

_bind(ExplorationStore)