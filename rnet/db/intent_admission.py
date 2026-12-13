"""意图准入失败的补偿删除。

``DiscardOpenIntent`` 在任务准入失败时回滚刚创建的后继意图。调用方**必须**仍持有
任务执行闸,否则意图可能在"检查"与"删除"之间被领取。

边与锚点随节点级联删除;activity 要显式删——它的 node 外键是 ON DELETE SET NULL,
不删会留下一条 node_id 变 NULL 的孤儿活动。
"""

from __future__ import annotations


from .db import DbError
from .exploration import ExplorationStore


def _discard_open_intent(self: ExplorationStore, intent_id: int) -> None:
    """删除一个尚未被领取的 open 意图。"""
    with self.db.transaction() as conn:
        conn.execute(
            "DELETE FROM activity WHERE exploration_id=%s AND node_id=%s",
            (self.exp_id, intent_id),
        )
        cursor = conn.execute(
            "DELETE FROM exploration_nodes\n"
            "\t\tWHERE id=%s AND exploration_id=%s AND kind='intent' AND state='open'",
            (intent_id, self.exp_id),
        )
        if cursor.rowcount != 1:
            raise DbError(
                f"open intent {intent_id} was not available for admission rollback"
            )


ExplorationStore.discard_open_intent = _discard_open_intent  # type: ignore[attr-defined]