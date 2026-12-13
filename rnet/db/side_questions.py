"""旁路提问(侧问)的持久化。

``sidequestion`` 包(Parent/Snapshot/Exchange/Memory)尚未翻译,本文件先定义它们的
**最小等价物**;翻译该包时改为导入即可,字段与 JSON 标签保持一致。
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .db import DB, DbError
from .exploration import jsonb_clean


class SideBusy(DbError):
    """当前会话已有旁路问题正在回答。"""


class SideParentGone(DbError):
    """旁路父会话已删除或归档。"""


@dataclass(slots=True)
class Parent:
    """旁路问题的父级归属。"""

    conversation_id: int = 0
    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0

    def key(self) -> str:
        """会话 key。"""
        if self.conversation_id > 0:
            return f"conv-{self.conversation_id}"
        if self.intent_id > 0:
            return f"task-{self.task_id}-exp-{self.exploration_id}-worker-i{self.intent_id}"
        return f"task-{self.task_id}-exp-{self.exploration_id}-main"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.conversation_id:
            out["conversation_id"] = self.conversation_id
        if self.task_id:
            out["task_id"] = self.task_id
        if self.exploration_id:
            out["exploration_id"] = self.exploration_id
        if self.intent_id:
            out["intent_id"] = self.intent_id
        return out


@dataclass(slots=True)
class SideModel:
    """模型配置身份(不含凭据/代理地址)。"""

    profile_id: int = 0
    name: str = ""
    format: str = ""
    model: str = ""
    identity: str = ""
    streaming: bool = False
    window_tokens: int = 0


@dataclass(slots=True)
class Snapshot:
    """一次旁路捕获的快照。"""

    parent: Parent = field(default_factory=Parent)
    run_id: int = 0
    version: int = 0
    captured_at: datetime | None = None
    model: SideModel = field(default_factory=SideModel)
    request: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "parent": self.parent.to_dict(),
            "run_id": self.run_id,
            "version": self.version,
            "model": {
                "profile_id": self.model.profile_id,
                "name": self.model.name,
                "format": self.model.format,
                "model": self.model.model,
                "identity": self.model.identity,
                "streaming": self.model.streaming,
                "window_tokens": self.model.window_tokens,
            },
            "request": self.request,
        }
        if self.captured_at is not None:
            out["captured_at"] = self.captured_at.isoformat()
        return out


@dataclass(slots=True)
class Exchange:
    """一次旁路问答。"""

    id: str = ""
    session_key: str = ""
    client_id: str = ""
    generation: int = 0
    question: str = ""
    answer: str = ""
    status: str = ""
    error: str = ""
    model: dict[str, Any] = field(default_factory=dict)
    snapshot_at: datetime | None = None
    created_at: datetime | None = None
    sequence: int = 0
    usage: dict[str, Any] = field(default_factory=dict)
    ordinal: int = 0
    context: dict[str, Any] = field(default_factory=dict)

    def running(self) -> bool:
        return self.status == "running"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "client_request_id": self.client_id,
            "question": self.question,
            "answer": self.answer,
            "status": self.status,
            "model": self.model,
            "sequence": self.sequence,
            "ordinal": self.ordinal,
            "usage": self.usage,
            "context": self.context,
        }
        if self.error:
            out["error"] = self.error
        if self.snapshot_at is not None:
            out["snapshot_at"] = self.snapshot_at.isoformat()
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        return out


def lock_side_parent(conn: Any, parent: Parent) -> None:
    """锁住真实父级(先父后侧会话,并覆盖软删除)。

    延迟的 checkpoint 不能在归档清理之后重建数据。
    """
    if parent.conversation_id > 0:
        row = conn.execute(
            "SELECT id FROM conversations WHERE id=%s FOR SHARE", (parent.conversation_id,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT id FROM tasks WHERE id=%s AND exploration_id=%s "
            "AND deleted_at IS NULL AND archived_at IS NULL FOR SHARE",
            (parent.task_id, parent.exploration_id),
        ).fetchone()
        if row is not None and parent.intent_id > 0:
            row = conn.execute(
                "SELECT id FROM exploration_nodes WHERE id=%s AND exploration_id=%s "
                "AND kind='intent' AND state<>'stopped' FOR SHARE",
                (parent.intent_id, parent.exploration_id),
            ).fetchone()
    if row is None:
        raise SideParentGone("旁路父会话已删除或归档")


def nullable_side_id(value: int) -> int | None:
    """0 → NULL。"""
    return None if value == 0 else value


def _save_side_snapshot(self: DB, snapshot: Snapshot) -> None:
    """保存旁路快照(按 (run_id, version) 单调)。"""
    payload = json.dumps(snapshot.to_dict(), ensure_ascii=False, separators=(",", ":"))
    cleaned = jsonb_clean(payload.encode("utf-8"))
    if isinstance(cleaned, (bytes, bytearray)):
        cleaned = cleaned.decode("utf-8", "replace")
    with self.transaction() as conn:
        lock_side_parent(conn, snapshot.parent)
        conn.execute(
            """INSERT INTO side_question_sessions(session_key,conversation_id,task_id,exploration_id,intent_id,run_id,version,snapshot)
VALUES(%s,%s,%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT(session_key) DO UPDATE SET run_id=EXCLUDED.run_id,version=EXCLUDED.version,snapshot=EXCLUDED.snapshot
WHERE (side_question_sessions.run_id,side_question_sessions.version)<(EXCLUDED.run_id,EXCLUDED.version)""",
            (
                snapshot.parent.key(),
                nullable_side_id(snapshot.parent.conversation_id),
                nullable_side_id(snapshot.parent.task_id),
                nullable_side_id(snapshot.parent.exploration_id),
                nullable_side_id(snapshot.parent.intent_id),
                snapshot.run_id,
                snapshot.version,
                cleaned,
            ),
        )


def _side_snapshot(self: DB, key: str) -> Snapshot | None:
    """按会话 key 取快照。"""
    row = self.fetch_one(
        "SELECT snapshot FROM side_question_sessions WHERE session_key=%s", (key,)
    )
    if row is None:
        return None
    raw = row[0]
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    data = json.loads(raw) if isinstance(raw, str) else (raw or {})
    return _snapshot_from_dict(data)


def _snapshot_from_dict(data: dict[str, Any]) -> Snapshot:
    parent_data = data.get("parent") or {}
    model_data = data.get("model") or {}
    # jsonb 里的 captured_at 是 Snapshot.to_dict() 写的 ISO 字符串(捕获时用的是
    # aware UTC, 形如 2026-01-01T00:00:00+00:00; 老数据/Go 端也可能是 RFC3339 的 Z)。
    # 读回时必须还原成 datetime,否则 side_executor 再次 save_side_snapshot 时
    # Snapshot.to_dict() 的 captured_at.isoformat() 会炸。时区按原字符串保留,
    # 不做 UTC 强转(naive 字符串仍旧 naive)。
    captured_at: datetime | None = None
    raw_captured = data.get("captured_at")
    if isinstance(raw_captured, datetime):
        captured_at = raw_captured
    elif isinstance(raw_captured, str):
        text = raw_captured.strip()
        if text:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                captured_at = datetime.fromisoformat(text)
            except ValueError:
                captured_at = None
    request_data = data.get("request")
    return Snapshot(
        parent=Parent(
            conversation_id=int(parent_data.get("conversation_id") or 0),
            task_id=int(parent_data.get("task_id") or 0),
            exploration_id=int(parent_data.get("exploration_id") or 0),
            intent_id=int(parent_data.get("intent_id") or 0),
        ),
        run_id=int(data.get("run_id") or 0),
        version=int(data.get("version") or 0),
        captured_at=captured_at,
        model=SideModel(
            profile_id=int(model_data.get("profile_id") or 0),
            name=str(model_data.get("name") or ""),
            format=str(model_data.get("format") or ""),
            model=str(model_data.get("model") or ""),
            identity=str(model_data.get("identity") or ""),
            streaming=bool(model_data.get("streaming")),
            window_tokens=int(model_data.get("window_tokens") or 0),
        ),
        request=request_data if isinstance(request_data, dict) else {},
    )


#: 侧问请求列(15 列)。
SIDE_COLS = (
    "id,ordinal,session_key,generation,client_id,question,answer,status,error,"
    "model,snapshot_at,created_at,sequence,usage,context_info"
)


def scan_side(row: tuple[Any, ...] | None) -> tuple[Exchange, bool]:
    """扫描一行侧问。返回 (对象, 是否存在)。"""
    if row is None:
        return Exchange(), False
    model_raw, usage_raw, info_raw = row[9], row[13], row[14]
    for value in (model_raw, usage_raw, info_raw):
        pass

    def parse(value: Any, default: Any) -> Any:
        if value is None:
            return default
        if isinstance(value, (bytes, bytearray)):
            value = value.decode("utf-8", "replace")
        if isinstance(value, str):
            try:
                return json.loads(value)
            except ValueError:
                return default
        return value

    return (
        Exchange(
            id=str(row[0] or ""),
            ordinal=int(row[1] or 0),
            session_key=str(row[2] or ""),
            generation=int(row[3] or 0),
            client_id=str(row[4] or ""),
            question=str(row[5] or ""),
            answer=str(row[6] or ""),
            status=str(row[7] or ""),
            error=str(row[8] or ""),
            model=parse(model_raw, {}),
            snapshot_at=row[10],
            created_at=row[11],
            sequence=int(row[12] or 0),
            usage=parse(usage_raw, {}),
            context=parse(info_raw, {}),
        ),
        True,
    )


def _parse_side(row: tuple[Any, ...] | None) -> Exchange | None:
    exchange, found = scan_side(row)
    return exchange if found else None


def _existing_side_request(self: DB, key: str, client_id: str) -> Exchange | None:
    """同会话同代同 client_id 的已存在请求。"""
    return _parse_side(
        self.fetch_one(
            "SELECT " + SIDE_COLS + " FROM side_question_requests "
            "WHERE session_key=%s AND client_id=%s AND generation="
            "(SELECT generation FROM side_question_sessions WHERE session_key=%s)",
            (key, client_id, key),
        )
    )


def _side_request(self: DB, request_id: str) -> Exchange | None:
    """按 id 取侧问。"""
    return _parse_side(
        self.fetch_one(
            "SELECT " + SIDE_COLS + " FROM side_question_requests WHERE id=%s", (request_id,)
        )
    )


def _current_side_request(self: DB, key: str) -> Exchange | None:
    """该会话正在运行的侧问。"""
    return _parse_side(
        self.fetch_one(
            "SELECT " + SIDE_COLS + " FROM side_question_requests "
            "WHERE session_key=%s AND status='running'",
            (key,),
        )
    )


def _side_history(
    self: DB, key: str, before: int = 0, limit: int = 0
) -> list[Exchange]:
    """历史分页(ordinal 倒序)。"""
    rows = self.fetch_all(
        "SELECT " + SIDE_COLS + " FROM side_question_requests "
        "WHERE session_key=%s AND (%s::bigint=0 OR ordinal<%s) ORDER BY ordinal DESC LIMIT %s",
        (key, before, before, limit),
    )
    return [scan_side(row)[0] for row in rows]


def _side_replay(self: DB, key: str) -> list[Exchange]:
    """回放最近 20 条已完成,反转成旧→新。"""
    rows = self.fetch_all(
        "SELECT " + SIDE_COLS + " FROM side_question_requests "
        "WHERE session_key=%s AND status='completed' ORDER BY ordinal DESC LIMIT 20",
        (key,),
    )
    return [scan_side(row)[0] for row in reversed(rows)]


def _start_side_request(
    self: DB, snapshot: Snapshot, client_id: str, question: str
) -> tuple[Exchange, bool]:
    """开始一次侧问。返回 (请求, 是否新建)。

    同一 client_id 重放同内容 → 返回已有请求;内容不同 → 拒绝。
    同会话已有 running → ``SideBusy``。
    """
    with self.transaction() as conn:
        lock_side_parent(conn, snapshot.parent)
        key = snapshot.parent.key()
        row = conn.execute(
            "SELECT generation FROM side_question_sessions WHERE session_key=%s FOR UPDATE",
            (key,),
        ).fetchone()
        if row is None:
            raise SideParentGone("旁路父会话已删除或归档")
        generation = int(row[0] or 0)

        existing_row = conn.execute(
            "SELECT " + SIDE_COLS + " FROM side_question_requests "
            "WHERE session_key=%s AND generation=%s AND client_id=%s",
            (key, generation, client_id),
        ).fetchone()
        existing, found = scan_side(existing_row)
        if found:
            if existing.question != question:
                raise DbError("同一请求 ID 不能用于不同问题")
            return existing, False

        busy_row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM side_question_requests WHERE session_key=%s AND status='running')",
            (key,),
        ).fetchone()
        if busy_row is not None and busy_row[0]:
            raise SideBusy("当前会话已有旁路问题正在回答")

        model_raw = json.dumps(
            {
                "profile_id": snapshot.model.profile_id,
                "name": snapshot.model.name,
                "format": snapshot.model.format,
                "model": snapshot.model.model,
                "identity": snapshot.model.identity,
                "streaming": snapshot.model.streaming,
                "window_tokens": snapshot.model.window_tokens,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        row = conn.execute(
            "INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at) "
            "VALUES(%s,%s,%s,%s,%s,'running',%s,%s) RETURNING " + SIDE_COLS,
            (
                str(uuid.uuid4()),
                key,
                generation,
                client_id,
                question,
                model_raw,
                # snapshot_at 是 NOT NULL;Go 的 time.Time 零值也不会是 NULL
                snapshot.captured_at or datetime.now(timezone.utc),
            ),
        ).fetchone()
        created, ok = scan_side(row)
        if not ok:
            raise DbError("start side request: RETURNING 没有返回行")
        return created, True


def _update_side_request(self: DB, exchange: Exchange) -> bool:
    """条件更新(不能复活已删历史、也不能用迟到的回调覆盖终态取消)。"""
    usage = json.dumps(exchange.usage or {}, ensure_ascii=False, separators=(",", ":"))
    info = json.dumps(exchange.context or {}, ensure_ascii=False, separators=(",", ":"))
    affected = self.exec(
        """UPDATE side_question_requests r SET answer=%s,status=%s,error=%s,sequence=%s,usage=%s,context_info=%s
WHERE r.id=%s AND r.status='running' AND r.sequence<%s AND EXISTS(SELECT 1 FROM side_question_sessions s WHERE s.session_key=r.session_key AND s.generation=r.generation)""",
        (
            exchange.answer,
            exchange.status,
            exchange.error,
            exchange.sequence,
            usage,
            info,
            exchange.id,
            exchange.sequence,
        ),
    )
    return affected == 1


def _clear_side_history(self: DB, key: str) -> None:
    """清空历史:代 +1、内存清空、删请求。"""
    with self.transaction() as conn:
        conn.execute(
            "UPDATE side_question_sessions SET generation=generation+1,memory='{}' WHERE session_key=%s",
            (key,),
        )
        conn.execute("DELETE FROM side_question_requests WHERE session_key=%s", (key,))


def _side_memory(self: DB, exchange: Exchange) -> dict[str, Any]:
    """取当前代的旁路记忆。"""
    row = self.fetch_one(
        "SELECT s.memory FROM side_question_sessions s JOIN side_question_requests r ON r.session_key=s.session_key\n"
        "WHERE r.id=%s AND r.generation=s.generation AND s.generation=%s AND r.status='running'",
        (exchange.id, exchange.generation),
    )
    if row is None:
        raise SideParentGone("旁路父会话已删除或归档")
    raw = row[0]
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    return json.loads(raw) if isinstance(raw, str) else (raw or {})


def _side_replay_page(
    self: DB, exchange: Exchange, after: int
) -> list[Exchange]:
    """已获准请求之前的所有未总结成功问答(分页)。"""
    rows = self.fetch_all(
        "SELECT " + SIDE_COLS + " FROM side_question_requests "
        "WHERE session_key=%s AND generation=%s\n"
        "AND status='completed' AND ordinal>%s AND ordinal<%s ORDER BY ordinal LIMIT 20",
        (exchange.session_key, exchange.generation, after, exchange.ordinal),
    )
    return [scan_side(row)[0] for row in rows]


def _save_side_memory(self: DB, exchange: Exchange, memory: dict[str, Any]) -> None:
    """保存旁路记忆(父已消失时报错)。"""
    raw = json.dumps(memory or {}, ensure_ascii=False, separators=(",", ":"))
    affected = self.exec(
        "UPDATE side_question_sessions s SET memory=%s WHERE s.session_key=%s AND s.generation=%s\n"
        "AND EXISTS(SELECT 1 FROM side_question_requests r WHERE r.id=%s AND r.session_key=s.session_key AND r.generation=s.generation AND r.status='running')",
        (raw, exchange.session_key, exchange.generation, exchange.id),
    )
    if affected == 0:
        raise SideParentGone("旁路父会话已删除或归档")


def _interrupt_side_requests(self: DB) -> None:
    """服务重启:把 running 的侧问标成 interrupted。"""
    self.exec(
        "UPDATE side_question_requests SET status='interrupted',"
        "error='服务重启，回答已中断',sequence=sequence+1 WHERE status='running'"
    )


DB.save_side_snapshot = _save_side_snapshot  # type: ignore[attr-defined]
DB.side_snapshot = _side_snapshot  # type: ignore[attr-defined]
DB.existing_side_request = _existing_side_request  # type: ignore[attr-defined]
DB.side_request = _side_request  # type: ignore[attr-defined]
DB.current_side_request = _current_side_request  # type: ignore[attr-defined]
DB.side_history = _side_history  # type: ignore[attr-defined]
DB.side_replay = _side_replay  # type: ignore[attr-defined]
DB.start_side_request = _start_side_request  # type: ignore[attr-defined]
DB.update_side_request = _update_side_request  # type: ignore[attr-defined]
DB.clear_side_history = _clear_side_history  # type: ignore[attr-defined]
DB.side_memory = _side_memory  # type: ignore[attr-defined]
DB.side_replay_page = _side_replay_page  # type: ignore[attr-defined]
DB.save_side_memory = _save_side_memory  # type: ignore[attr-defined]
DB.interrupt_side_requests = _interrupt_side_requests  # type: ignore[attr-defined]