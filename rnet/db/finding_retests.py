"""漏洞复测:发起、进度、结论、收尾。

复测一旦对话轮次结束就是**不可变历史**。``snapshot`` 只给 agent 加载,
绝不随历史列表返回。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .conversation import CONV_COLS, Conversation, scan_conv
from .db import DB, DbError
from .findings import FINDING_FIXED
from .notification import set_finding_status_tx

#: 复测使用的 agent key。
FINDING_RETEST_AGENT_KEY = "retester"

#: 状态常量(内联在 SQL 里,这里显式命名便于阅读)。
RETEST_PENDING = "pending"
RETEST_RUNNING = "running"
RETEST_COMPLETED = "completed"
RETEST_FAILED = "failed"
RETEST_STOPPED = "stopped"


class RetestNotRunning(DbError):
    """本次复测已结束或尚未开始,需从漏洞详情重新发起。"""


@dataclass(slots=True)
class FindingRetest:
    """一次复测。"""

    id: int = 0
    finding_id: int = 0
    conversation_id: int | None = None
    status: str = ""
    verdict: str = ""
    notes: str = ""
    snapshot: str = ""      # JSON 文本;只在 agent 需要时加载
    summary: str = ""
    evidence: str = ""
    error: str = ""
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None

    def initial_message(self) -> str:
        """首条给 agent 的指令。"""
        message = (
            f"请复测漏洞 #{self.finding_id}。先调用 get_finding_retest_context "
            "读取本会话关联的原始证据与约束，再执行针对性验证，最后调用 "
            "record_finding_retest_result 保存结论。"
        )
        if self.notes:
            message += "\n\n本次复测补充说明：\n" + self.notes
        return message


#: 复测列(12 列,不含 snapshot)。
RETEST_COLS = (
    "id, finding_id, conversation_id, status, verdict, notes, summary, evidence, "
    "error, created_at, started_at, finished_at"
)


@dataclass(slots=True)
class ActiveFindingRetest:
    """发现列表轮询用的轻量状态。"""

    id: int = 0
    finding_id: int = 0
    conversation_id: int = 0
    status: str = ""


def _list_active_finding_retests(self: DB) -> list[ActiveFindingRetest]:
    """进行中的复测(有会话的)。"""
    rows = self.fetch_all(
        """SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id"""
    )
    return [
        ActiveFindingRetest(
            id=int(row[0]),
            finding_id=int(row[1]),
            conversation_id=int(row[2] or 0),
            status=str(row[3] or ""),
        )
        for row in rows
    ]


def scan_retest(row: tuple[Any, ...] | None) -> tuple[FindingRetest, bool]:
    """扫描一行复测。返回 (对象, 是否存在)。"""
    if row is None:
        return FindingRetest(), False
    return (
        FindingRetest(
            id=int(row[0]),
            finding_id=int(row[1]),
            conversation_id=None if row[2] is None else int(row[2]),
            status=str(row[3] or ""),
            verdict=str(row[4] or ""),
            notes=str(row[5] or ""),
            summary=str(row[6] or ""),
            evidence=str(row[7] or ""),
            error=str(row[8] or ""),
            created_at=row[9],
            started_at=row[10],
            finished_at=row[11],
        ),
        True,
    )


def _create_finding_retest(
    self: DB, finding_id: int, notes: str
) -> tuple[FindingRetest | None, Conversation | None, bool]:
    """原子地快照原始证据、建会话、落首条消息。

    返回 (复测, 会话, 是否新建)。已经有进行中的复测时返回它且不派发。
    漏洞行锁让多个客户端的并发点击去重。
    """
    with self.transaction() as conn:
        row = conn.execute(
            """SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), '未分类'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=%s FOR UPDATE OF f""",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise DbError("finding not found")
        title = str(row[0] or "")
        snapshot = row[1]
        if isinstance(snapshot, (bytes, bytearray)):
            snapshot = snapshot.decode("utf-8", "replace")
        if not isinstance(snapshot, str):
            snapshot = json.dumps(snapshot or {}, ensure_ascii=False, separators=(",", ":"))

        existing_row = conn.execute(
            "SELECT " + RETEST_COLS
            + " FROM finding_retests WHERE finding_id=%s AND status IN ('pending','running')",
            (finding_id,),
        ).fetchone()
        existing, found = scan_retest(existing_row)
        if found:
            return existing, None, False

        # 与普通对话同样的标题长度上限
        if len(title) > 100:
            title = title[:100]
        conv_row = conn.execute(
            "INSERT INTO conversations(agent_key,title) VALUES (%s,%s) RETURNING " + CONV_COLS,
            (FINDING_RETEST_AGENT_KEY, f"复测 #{finding_id} · {title}"),
        ).fetchone()
        conversation, ok = scan_conv(conv_row)
        if not ok:
            raise DbError("create retest conversation: RETURNING 没有返回行")

        retest_row = conn.execute(
            "INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) "
            "VALUES (%s,%s,%s,%s) RETURNING " + RETEST_COLS,
            (finding_id, conversation.id, (notes or "").strip(), snapshot),
        ).fetchone()
        retest, ok = scan_retest(retest_row)
        if not ok:
            raise DbError("create finding retest: RETURNING 没有返回行")

        conn.execute(
            """INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES (%s,%s,'user',%s,%s)""",
            (
                conversation.id,
                FINDING_RETEST_AGENT_KEY,
                f"请复测漏洞 #{finding_id}",
                retest.initial_message(),
            ),
        )
        return retest, conversation, True


def _list_finding_retests(self: DB, finding_id: int) -> list[FindingRetest]:
    """一条漏洞的全部复测(最新在前)。"""
    rows = self.fetch_all(
        "SELECT " + RETEST_COLS + " FROM finding_retests WHERE finding_id=%s ORDER BY id DESC",
        (finding_id,),
    )
    return [scan_retest(row)[0] for row in rows]


def _finding_retest_for_conversation(
    self: DB, conversation_id: int
) -> FindingRetest | None:
    """按会话找复测(含 snapshot)。"""
    row = self.fetch_one(
        "SELECT " + RETEST_COLS + " FROM finding_retests WHERE conversation_id=%s",
        (conversation_id,),
    )
    retest, found = scan_retest(row)
    if not found:
        return None
    snapshot_row = self.fetch_one(
        "SELECT snapshot FROM finding_retests WHERE id=%s", (retest.id,)
    )
    if snapshot_row is not None:
        snapshot = snapshot_row[0]
        if isinstance(snapshot, (bytes, bytearray)):
            snapshot = snapshot.decode("utf-8", "replace")
        retest.snapshot = snapshot if isinstance(snapshot, str) else json.dumps(snapshot or {})
    return retest


def _fail_pending_retest_for_conversation(self: DB, conversation_id: int, reason: str) -> None:
    """封印某会话里未完成的复测。

    这条路径上复测 id 未知,会话 id 是唯一句柄。没有它,一次瞬时读错误会让行
    永远停在 pending:发现列表一直显示"复测中",而每次"发起复测"都被去重到一个
    根本不存在的运行上。
    """
    self.exec(
        """UPDATE finding_retests SET status='failed', error=%s, finished_at=now()
		WHERE conversation_id=%s AND status IN ('pending','running')""",
        (reason, conversation_id),
    )


def _start_finding_retest(self: DB, retest_id: int) -> bool:
    """pending → running。返回是否真的抢到。"""
    return (
        self.exec(
            "UPDATE finding_retests SET status='running', started_at=now() "
            "WHERE id=%s AND status='pending'",
            (retest_id,),
        )
        == 1
    )


def _record_finding_retest_result(
    self: DB, conversation_id: int, verdict: str, summary: str, evidence: str
) -> None:
    """记录复测结论。

    永远不接受 finding_id:归属来自运行时会话。相同内容重试安全;第二个结论被拒。
    """
    if verdict not in ("reproduced", "fixed", "inconclusive"):
        raise DbError("verdict 必须为 reproduced / fixed / inconclusive")
    summary = (summary or "").strip()
    evidence = (evidence or "").strip()
    if not summary or not evidence:
        raise DbError("summary 与 evidence 不能为空；无法确认时说明实际检查及阻塞原因")
    if len(summary) > 16000 or len(evidence) > 128000:
        raise DbError("复测结论过长（summary ≤ 16KB，evidence ≤ 128KB）")
    affected = self.exec(
        """UPDATE finding_retests SET verdict=%s,summary=%s,evidence=%s
	WHERE conversation_id=%s AND status='running' AND (verdict='' OR (verdict=%s AND summary=%s AND evidence=%s))""",
        (verdict, summary, evidence, conversation_id, verdict, summary, evidence),
    )
    if affected == 0:
        raise RetestNotRunning(
            "本次复测已结束或尚未开始，请从漏洞详情发起新的复测"
        )


def _finish_finding_retest(self: DB, retest_id: int, status: str, reason: str) -> None:
    """封印复测结果。

    取消/失败**优先于**已暂存的结论——否则被中断的复测会伪装成"已修复"。
    只有新完成的 fixed 结论才更新分诊,且在同一事务里。
    """
    if status not in (RETEST_COMPLETED, RETEST_FAILED, RETEST_STOPPED):
        raise DbError("invalid terminal retest status")
    with self.transaction() as conn:
        # 先锁漏洞再锁复测,与创建/级联删除的顺序一致
        row = conn.execute(
            "SELECT f.id FROM findings f WHERE f.id="
            "(SELECT finding_id FROM finding_retests WHERE id=%s) FOR UPDATE OF f",
            (retest_id,),
        ).fetchone()
        if row is None:
            return   # 漏洞/复测已被删除
        finding_id = int(row[0])

        row = conn.execute(
            """UPDATE finding_retests SET
	status=CASE WHEN %s='completed' AND verdict='' THEN 'failed' ELSE %s END,
	error=CASE WHEN %s='completed' AND verdict='' THEN 'Agent 未保存复测结论，请查看会话后重新复测' ELSE %s END,
	finished_at=now() WHERE id=%s AND status IN ('pending','running') RETURNING status,verdict""",
            (status, status, status, reason, retest_id),
        ).fetchone()
        if row is None:
            return   # 重放不得覆盖后来的人工分诊决定
        final_status = str(row[0] or "")
        verdict = str(row[1] or "")

        if final_status == RETEST_COMPLETED and verdict == "fixed":
            # 走带通知的版本,与人工在详情页改状态共用同一套语义。
            # 此前这里是裸的 UPDATE:复测判「已修复」时状态确实变了,但配了
            # on_status_change 的渠道完全收不到推送——状态在界面上悄悄变了,
            # 运维要打开平台才知道。
            set_finding_status_tx(conn, finding_id, FINDING_FIXED)


def _recover_finding_retests(self: DB) -> None:
    """服务重启后把中断的复测标成 stopped。"""
    self.exec(
        "UPDATE finding_retests SET status='stopped', "
        "error='服务重启，复测已中断，请重新发起', finished_at=now() "
        "WHERE status IN ('pending','running')"
    )


DB.list_active_finding_retests = _list_active_finding_retests  # type: ignore[attr-defined]
DB.create_finding_retest = _create_finding_retest  # type: ignore[attr-defined]
DB.list_finding_retests = _list_finding_retests  # type: ignore[attr-defined]
DB.finding_retest_for_conversation = _finding_retest_for_conversation  # type: ignore[attr-defined]
DB.fail_pending_retest_for_conversation = _fail_pending_retest_for_conversation  # type: ignore[attr-defined]
DB.start_finding_retest = _start_finding_retest  # type: ignore[attr-defined]
DB.record_finding_retest_result = _record_finding_retest_result  # type: ignore[attr-defined]
DB.finish_finding_retest = _finish_finding_retest  # type: ignore[attr-defined]
DB.recover_finding_retests = _recover_finding_retests  # type: ignore[attr-defined]