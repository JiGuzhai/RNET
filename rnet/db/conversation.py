"""对话线程(chat)与对话活动。

对话与渗透探索图**相互独立**(schema.sql §I):它有自己的活动表
``conversation_activities``,复用 ``Activity`` 结构但忽略 ``node_id``。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, DbError
from .exploration import Activity, utf8_clean


@dataclass(slots=True)
class ConvTokenSummary:
    """一个对话的 token 合计(只算 kind='result' 行)。

    用来把对话用量并进看板的按配置/按天统计(那套原本只覆盖任务)。
    """

    llm_profile_id: int | None = None
    created_at: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0


def _conversation_token_summaries(self: DB) -> list[ConvTokenSummary]:
    """每个对话一行,带其 result 行的 token 合计。"""
    rows = self.fetch_all(
        """
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id"""
    )
    return [
        ConvTokenSummary(
            llm_profile_id=None if row[0] is None else int(row[0]),
            created_at=str(row[1] or ""),
            input_tokens=int(row[2] or 0),
            output_tokens=int(row[3] or 0),
            cache_read_tokens=int(row[4] or 0),
            cache_write_tokens=int(row[5] or 0),
        )
        for row in rows
    ]


@dataclass(slots=True)
class Conversation:
    """一条 ChatGPT 风格的对话线程,绑定一个 agent key。"""

    id: int = 0
    agent_key: str = ""
    title: str = ""
    llm_profile_id: int | None = None
    pinned: bool = False
    pinned_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "agent_key": self.agent_key,
            "title": self.title,
            "pinned": self.pinned,
        }
        if self.llm_profile_id is not None:
            out["llm_profile_id"] = self.llm_profile_id
        if self.pinned_at is not None:
            out["pinned_at"] = self.pinned_at.isoformat()
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at.isoformat()
        return out


@dataclass(slots=True)
class ConversationPatch:
    """只更新非 None 的字段。"""

    title: str | None = None
    pinned: bool | None = None


#: 对话列(7 列)。
CONV_COLS = "id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at"


def scan_conv(row: tuple[Any, ...] | None) -> tuple[Conversation, bool]:
    """扫描一行对话。返回 (对象, 是否存在)。"""
    if row is None:
        return Conversation(), False
    conversation = Conversation(
        id=int(row[0]),
        agent_key=str(row[1] or ""),
        title=str(row[2] or ""),
        llm_profile_id=None if row[3] is None else int(row[3]),
        pinned_at=row[4],
        created_at=row[5],
        updated_at=row[6],
    )
    conversation.pinned = row[4] is not None
    return conversation, True


def _lock_llm_profile_for_reference(conn: Any, profile_id: int | None) -> None:
    """给引用的 LLM 配置加 KEY SHARE 锁。

    这是"先子行后配置行"加锁协议的一半:调用方必须已持有引用它的子行锁,
    否则会与 DeleteProfile 形成死锁。
    """
    from .config import lock_llm_profile_for_reference

    lock_llm_profile_for_reference(conn, profile_id)


def _create_conversation(
    self: DB, agent_key: str, title: str, llm_profile_id: int | None = None
) -> Conversation:
    """开一个新对话线程(可指定 LLM 配置覆盖)。

    先插子行(不带 profile),再取 profile 锁,最后回填——与 DeleteProfile 的
    "子行 → 配置行"加锁协议一致,避免死锁。
    """
    with self.transaction() as conn:
        row = conn.execute(
            "INSERT INTO conversations(agent_key, title, llm_profile_id) VALUES (%s, %s, NULL)\n"
            "RETURNING " + CONV_COLS,
            (agent_key, title),
        ).fetchone()
        conversation, ok = scan_conv(row)
        if not ok:
            raise DbError("create conversation: RETURNING 没有返回行")
        _lock_llm_profile_for_reference(conn, llm_profile_id)
        if llm_profile_id is not None:
            row = conn.execute(
                "UPDATE conversations SET llm_profile_id=%s\nWHERE id=%s RETURNING " + CONV_COLS,
                (llm_profile_id, conversation.id),
            ).fetchone()
            conversation, ok = scan_conv(row)
            if not ok:
                raise DbError("create conversation: update 没有返回行")
        return conversation


def _update_conversation_profile(
    self: DB, conversation_id: int, llm_profile_id: int | None
) -> None:
    """设置(或清除)对话的 LLM 配置覆盖。"""
    with self.transaction() as conn:
        row = conn.execute(
            "SELECT id FROM conversations WHERE id=%s FOR UPDATE", (conversation_id,)
        ).fetchone()
        if row is None:
            # 保持原 UPDATE 语义:未知 id 是 no-op
            return
        _lock_llm_profile_for_reference(conn, llm_profile_id)
        conn.execute(
            "UPDATE conversations SET llm_profile_id=%s WHERE id=%s",
            (llm_profile_id, conversation_id),
        )


def _list_conversations(self: DB) -> list[Conversation]:
    """列出全部对话:置顶在前,其后按更新时间倒序。"""
    rows = self.fetch_all(
        "SELECT " + CONV_COLS + " FROM conversations\n"
        "ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC"
    )
    return [scan_conv(row)[0] for row in rows]


def _get_conversation(self: DB, conversation_id: int) -> Conversation | None:
    """取一条对话;不存在返回 None。"""
    row = self.fetch_one(
        "SELECT " + CONV_COLS + " FROM conversations WHERE id=%s", (conversation_id,)
    )
    conversation, ok = scan_conv(row)
    return conversation if ok else None


def _update_conversation(
    self: DB, conversation_id: int, patch: ConversationPatch
) -> Conversation | None:
    """部分更新标题/置顶,返回更新后的行。

    重复置顶已置顶的对话会保留原始置顶顺序(``COALESCE(pinned_at, now())``)。
    """
    row = self.fetch_one(
        "UPDATE conversations SET\n"
        "\ttitle = CASE WHEN %s::boolean THEN %s ELSE title END,\n"
        "\tpinned_at = CASE\n"
        "\t\tWHEN %s::boolean IS NULL THEN pinned_at\n"
        "\t\tWHEN %s::boolean THEN COALESCE(pinned_at, now())\n"
        "\t\tELSE NULL\n"
        "\tEND\n"
        "WHERE id=%s\n"
        "RETURNING " + CONV_COLS,
        (
            patch.title is not None,
            patch.title,
            None if patch.pinned is None else patch.pinned,
            None if patch.pinned is None else patch.pinned,
            conversation_id,
        ),
    )
    conversation, ok = scan_conv(row)
    return conversation if ok else None


def _rename_conversation(self: DB, conversation_id: int, title: str) -> None:
    """改标题(首条消息自动定名与老调用方用)。"""
    _update_conversation(self, conversation_id, ConversationPatch(title=title))


def _touch_conversation(self: DB, conversation_id: int) -> None:
    """bump updated_at,让线程浮到列表顶部。"""
    self.exec("UPDATE conversations SET updated_at=now() WHERE id=%s", (conversation_id,))


def _delete_conversation(self: DB, conversation_id: int) -> None:
    """删一条对话;其活动随外键级联。"""
    self.exec("DELETE FROM conversations WHERE id=%s", (conversation_id,))


def _delete_conversations(self: DB, ids: list[int]) -> list[int]:
    """一条语句删掉多条,返回真正存在的 id。"""
    if not ids:
        return []
    rows = self.fetch_all(
        "DELETE FROM conversations WHERE id=ANY(%s::bigint[]) RETURNING id", (ids,)
    )
    return [int(row[0]) for row in rows]


def _append_conv_activity(self: DB, conv_id: int, activity: Activity) -> int:
    """记录对话的一步(人类消息或 agent 执行),返回 id。

    与 ``ExplorationStore.append_activity`` 对应,但以 conversation_id 为键;
    复用 Activity 结构(``node_id`` 在此被忽略)。
    """
    row = self.fetch_one(
        """
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES (%s,NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),%s,NULLIF(%s,''),NULLIF(%s,''),%s,%s,%s,%s)
RETURNING id""",
        (
            conv_id,
            utf8_clean(activity.worker or ""),
            utf8_clean(activity.kind or ""),
            utf8_clean(activity.tool or ""),
            utf8_clean(activity.tool_use_id or ""),
            activity.is_error,
            utf8_clean(activity.summary or ""),
            utf8_clean(activity.detail or ""),
            activity.input_tokens,
            activity.output_tokens,
            activity.cache_read_tokens,
            activity.cache_write_tokens,
        ),
    )
    if row is None:
        raise DbError("append conv activity: RETURNING 没有返回 id")
    return int(row[0])


#: 摘要列集(不含 detail,detail 由 conv_activity_detail 懒加载)。
_CONV_ACTIVITY_COLS = (
    "id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), "
    "is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, "
    "cache_read_tokens, cache_write_tokens, COALESCE(detail,'')"
)


def _activity_from_row(row: tuple[Any, ...]) -> Activity:
    return Activity(
        id=int(row[0]),
        worker=str(row[1] or ""),
        kind=str(row[2] or ""),
        tool=str(row[3] or ""),
        tool_use_id=str(row[4] or ""),
        is_error=bool(row[5]),
        summary=str(row[6] or ""),
        created_at=row[7],
        input_tokens=int(row[8] or 0),
        output_tokens=int(row[9] or 0),
        cache_read_tokens=int(row[10] or 0),
        cache_write_tokens=int(row[11] or 0),
        detail=str(row[12] or "") if len(row) > 12 else "",
    )


def _conv_activity_list(
    self: DB, conv_id: int, since_id: int = 0, limit: int = 0
) -> tuple[list[Activity], int]:
    """返回 since_id 之后(不含)的步骤,并给出新游标。"""
    size = limit if limit > 0 else 500
    rows = self.fetch_all(
        "SELECT " + _CONV_ACTIVITY_COLS
        + "\nFROM conversation_activities WHERE conversation_id=%s AND id>%s ORDER BY id LIMIT %s",
        (conv_id, since_id, size),
    )
    cursor = since_id
    out: list[Activity] = []
    for row in rows:
        activity = _activity_from_row(row)
        if activity.id > cursor:
            cursor = activity.id
        out.append(activity)
    return out, cursor


def _conv_activity_page(
    self: DB, conv_id: int, before: int = 0, limit: int = 0
) -> tuple[list[Activity], bool]:
    """反向分页:返回 before 之前的至多 limit 步,**按 id 升序**。

    多取一行判断"还有没有更早的历史";``has_more`` 让客户端在向上滚动时知道
    何时停止加载。
    """
    size = limit if limit > 0 else 200
    rows = self.fetch_all(
        "SELECT " + _CONV_ACTIVITY_COLS
        + """
FROM conversation_activities
WHERE conversation_id=%s AND (%s <= 0 OR id < %s)
ORDER BY id DESC LIMIT %s""",
        (conv_id, before, before, size + 1),
    )
    desc = [_activity_from_row(row) for row in rows]
    has_more = len(desc) > size
    if has_more:
        desc = desc[:size]
    # 新→旧 反转成 旧→新
    return list(reversed(desc)), has_more


def _conv_activity_detail(self: DB, conv_id: int, activity_id: int) -> str:
    """懒加载某一步的完整 detail。"""
    row = self.fetch_one(
        "SELECT detail FROM conversation_activities WHERE id=%s AND conversation_id=%s",
        (activity_id, conv_id),
    )
    return "" if row is None else str(row[0] or "")


DB.conversation_token_summaries = _conversation_token_summaries  # type: ignore[attr-defined]
DB.create_conversation = _create_conversation  # type: ignore[attr-defined]
DB.update_conversation_profile = _update_conversation_profile  # type: ignore[attr-defined]
DB.list_conversations = _list_conversations  # type: ignore[attr-defined]
DB.get_conversation = _get_conversation  # type: ignore[attr-defined]
DB.update_conversation = _update_conversation  # type: ignore[attr-defined]
DB.rename_conversation = _rename_conversation  # type: ignore[attr-defined]
DB.touch_conversation = _touch_conversation  # type: ignore[attr-defined]
DB.delete_conversation = _delete_conversation  # type: ignore[attr-defined]
DB.delete_conversations = _delete_conversations  # type: ignore[attr-defined]
DB.append_conv_activity = _append_conv_activity  # type: ignore[attr-defined]
DB.conv_activity_list = _conv_activity_list  # type: ignore[attr-defined]
DB.conv_activity_page = _conv_activity_page  # type: ignore[attr-defined]
DB.conv_activity_detail = _conv_activity_detail  # type: ignore[attr-defined]