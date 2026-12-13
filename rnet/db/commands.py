"""工具执行记录与 LLM 调用记录。

``commandFilter`` 里 ``$N`` 被复用(``u.tool ILIKE $N OR u.detail ILIKE $N``),
psycopg 的位置占位不能复用,所以参数要按出现次数重复追加。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, coordinate_with_schema_migration


@dataclass(slots=True)
class CommandRecord:
    """activity 表里配对的一组 tool_use + tool_result。

    覆盖**所有**工具,不只 Bash;``command`` 是原始工具输入(JSON)。
    """

    id: int = 0
    exp_id: int = 0
    worker: str = ""
    tool: str = ""
    command: str = ""
    output: str = ""
    is_error: bool = False
    created_at: datetime | None = None


def command_filter(exp_id: int | None, q: str) -> tuple[str, list[Any]]:
    """构造工具执行列表与统计共用的 WHERE。

    共用保证"摘要描述的行"与"表格翻页的行"永远一致。
    """
    where = "WHERE u.kind = 'tool_use'"
    args: list[Any] = []
    if exp_id is not None:
        where += " AND u.exploration_id = %s"
        args.append(exp_id)
    if q:
        where += " AND (u.tool ILIKE %s OR u.detail ILIKE %s)"
        pattern = "%" + q + "%"
        args.extend([pattern, pattern])
    return where, args


@dataclass(slots=True)
class ToolStat:
    """一个工具的执行计数。"""

    tool: str = ""
    total: int = 0
    errors: int = 0


def _tool_stats(self: DB, exp_id: int | None = None, q: str = "") -> list[ToolStat]:
    """按工具统计执行次数。

    **刻意不分页**:统计描述的是整个筛选结果,不是当前这一页。
    """
    where, args = command_filter(exp_id, q)
    rows = self.fetch_all(
        """
SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*) AS total,
       COUNT(*) FILTER (WHERE COALESCE(r.is_error,false)) AS errors
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
"""
        + where
        + """
GROUP BY 1
ORDER BY total DESC, tool ASC""",
        tuple(args),
    )
    return [
        ToolStat(tool=str(row[0] or ""), total=int(row[1] or 0), errors=int(row[2] or 0))
        for row in rows
    ]


def _list_commands(
    self: DB, exp_id: int | None = None, q: str = "", page: int = 0, size: int = 0
) -> tuple[list[CommandRecord], int]:
    """分页列出工具执行(跨所有探索)。"""
    page_size = size if size > 0 else 50
    current = page if page >= 0 else 0
    offset = current * page_size
    where, args = command_filter(exp_id, q)

    row = self.fetch_one("SELECT COUNT(*) FROM activity u " + where, tuple(args))
    total = int(row[0] or 0) if row else 0

    data_args = [*args, page_size, offset]
    rows = self.fetch_all(
        """
SELECT u.id, u.exploration_id, COALESCE(u.worker,''), COALESCE(u.tool,''), COALESCE(u.detail,''),
       COALESCE(r.detail,''), COALESCE(r.is_error, false), u.created_at
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
"""
        + where
        + """
ORDER BY u.id DESC
LIMIT %s OFFSET %s""",
        tuple(data_args),
    )
    out = [
        CommandRecord(
            id=int(r[0]),
            exp_id=int(r[1]),
            worker=str(r[2] or ""),
            tool=str(r[3] or ""),
            command=str(r[4] or ""),
            output=str(r[5] or ""),
            is_error=bool(r[6]),
            created_at=r[7],
        )
        for r in rows
    ]
    return out, total


@dataclass(slots=True)
class LLMRecord:
    """一次记录下来的 LLM 调用(请求 + 响应)。"""

    id: int = 0
    ts: datetime | None = None
    model: str = ""
    profile_name: str = ""
    session_id: str = ""
    task_id: str = ""
    worker: str = ""
    latency_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    status: str = ""
    error: str = ""
    request_body: str = ""
    response_body: str = ""
    #: 与 provider 之间**未经处理**的原始 HTTP 体(buildBody() 发出的完整请求,
    #: 含 tool schema;以及原始 SSE 帧)。上面的 request_body/response_body 是
    #: 归一化视图,会丢掉 tool schema 与 tool_use 块。
    raw_request: str = ""
    raw_response: str = ""


LLM_RECORDS_SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_records (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ DEFAULT now(),
    model         TEXT,
    profile_name  TEXT,
    session_id    TEXT,
    task_id       TEXT,
    worker        TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT,
    raw_request   TEXT,
    raw_response  TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
CREATE INDEX IF NOT EXISTS idx_llm_records_session ON llm_records(session_id);
"""

#: 给已存在的表补列。
LLM_RECORDS_MIGRATE = """
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS task_id TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS worker TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS profile_name TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_request TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_response TEXT;
"""


def _ensure_llm_records_table(self: DB) -> None:
    """建表 + 补列(幂等)。"""
    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        conn.execute(LLM_RECORDS_SCHEMA)
        conn.execute(LLM_RECORDS_MIGRATE)


def _insert_llm_record(self: DB, record: LLMRecord) -> None:
    """存一条 LLM 调用记录。"""
    self.exec(
        """
INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            record.model,
            null_if_empty(record.profile_name),
            record.session_id,
            null_if_empty(record.task_id),
            null_if_empty(record.worker),
            record.latency_ms,
            record.input_tokens,
            record.output_tokens,
            record.cache_read,
            record.cache_write,
            record.status,
            null_if_empty(record.error),
            null_if_empty(record.request_body),
            null_if_empty(record.response_body),
            null_if_empty(record.raw_request),
            null_if_empty(record.raw_response),
        ),
    )


def _list_llm_records(
    self: DB, model: str = "", session: str = "", task: str = "", page: int = 0, size: int = 0
) -> tuple[list[LLMRecord], int]:
    """分页列出 LLM 记录(可选过滤)。"""
    page_size = size if size > 0 else 50
    current = page if page >= 0 else 0
    offset = current * page_size

    where = "WHERE true"
    args: list[Any] = []
    if model:
        where += " AND model = %s"
        args.append(model)
    if session:
        where += " AND session_id ILIKE %s"
        args.append("%" + session + "%")
    if task:
        where += " AND COALESCE(task_id,'') = %s"
        args.append(task)

    row = self.fetch_one("SELECT COUNT(*) FROM llm_records " + where, tuple(args))
    total = int(row[0] or 0) if row else 0

    rows = self.fetch_all(
        """SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(worker,''),
		COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0), COALESCE(cache_read,0), COALESCE(cache_write,0),
		COALESCE(status,''), COALESCE(error,'')
		FROM llm_records """
        + where
        + " ORDER BY id DESC LIMIT %s OFFSET %s",
        tuple([*args, page_size, offset]),
    )
    return [_record_from_list_row(r) for r in rows], total


def _record_from_list_row(row: tuple[Any, ...]) -> LLMRecord:
    return LLMRecord(
        id=int(row[0]),
        ts=row[1],
        model=str(row[2] or ""),
        profile_name=str(row[3] or ""),
        session_id=str(row[4] or ""),
        task_id=str(row[5] or ""),
        worker=str(row[6] or ""),
        latency_ms=int(row[7] or 0),
        input_tokens=int(row[8] or 0),
        output_tokens=int(row[9] or 0),
        cache_read=int(row[10] or 0),
        cache_write=int(row[11] or 0),
        status=str(row[12] or ""),
        error=str(row[13] or ""),
    )


@dataclass(slots=True)
class ModelTokenStat:
    """一个模型在一个任务里的用量(由 llm_usage 台账汇总)。"""

    model: str = ""
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0


@dataclass(slots=True)
class LLMTask:
    """一个有 LLM 记录的任务及其记录数。"""

    task_id: str = ""
    count: int = 0


def _llm_tasks(self: DB) -> list[LLMTask]:
    """列出非空 task_id 及记录数(最新在前)。"""
    rows = self.fetch_all(
        """SELECT task_id, COUNT(*) AS n FROM llm_records
WHERE COALESCE(task_id,'') <> '' GROUP BY task_id ORDER BY MAX(id) DESC"""
    )
    return [LLMTask(task_id=str(r[0] or ""), count=int(r[1] or 0)) for r in rows]


def _delete_llm_records(self: DB, task: str) -> int:
    """按精确 task_id 删除全部 LLM 记录,返回删除行数。"""
    return self.exec("DELETE FROM llm_records WHERE COALESCE(task_id,'') = %s", (task,))


def _get_llm_record(self: DB, record_id: int) -> LLMRecord | None:
    """取单条记录(含完整请求/响应体)。"""
    row = self.fetch_one(
        """SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(worker,''),
		COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0), COALESCE(cache_read,0), COALESCE(cache_write,0),
		COALESCE(status,''), COALESCE(error,''), request_body, response_body, raw_request, raw_response
		FROM llm_records WHERE id=%s""",
        (record_id,),
    )
    if row is None:
        return None
    record = _record_from_list_row(row[:14])
    record.request_body = str(row[14] or "")
    record.response_body = str(row[15] or "")
    record.raw_request = str(row[16] or "")
    record.raw_response = str(row[17] or "")
    return record


def null_if_empty(value: str) -> str | None:
    """空串 → NULL。"""
    return None if value == "" else value


DB.tool_stats = _tool_stats  # type: ignore[attr-defined]
DB.list_commands = _list_commands  # type: ignore[attr-defined]
DB.ensure_llm_records_table = _ensure_llm_records_table  # type: ignore[attr-defined]
DB.insert_llm_record = _insert_llm_record  # type: ignore[attr-defined]
DB.list_llm_records = _list_llm_records  # type: ignore[attr-defined]
DB.llm_tasks = _llm_tasks  # type: ignore[attr-defined]
DB.delete_llm_records = _delete_llm_records  # type: ignore[attr-defined]
DB.get_llm_record = _get_llm_record  # type: ignore[attr-defined]