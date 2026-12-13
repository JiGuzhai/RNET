"""LLM 用量台账:写入与按模型/配置/天/裁判聚合。

``llm_usage`` 是**永远在线**的计量台账,和 ``llm_records``(存完整请求/响应体、
是可关闭的调试功能)是两回事:每次补全调用写一行,**成功和失败都写**,所以
被中断/失败的运行也有完整账。只记维度(model / profile / task / agent),
绝不记 prompt 或响应内容。

``ModelTokenStat`` 定义在 ````,这里直接复用。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .commands import ModelTokenStat
from .db import DB, DbError, coordinate_with_schema_migration


@dataclass(slots=True)
class LLMUsage:
    """一条轻量计量行。"""

    task_id: str = ""
    exploration_id: int = 0
    worker: str = ""       # worker / planner / mainagent / goals
    model: str = ""
    profile_name: str = ""
    latency_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    status: str = ""       # ok | error


#: 计量表 DDL。
LLM_USAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task  ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp   ON llm_usage(exploration_id);
"""


def _ensure_llm_usage_table(self: DB) -> None:
    """建计量表(幂等)。"""
    with self.transaction() as conn:
        coordinate_with_schema_migration(conn)
        conn.execute(LLM_USAGE_SCHEMA)


def _insert_llm_usage(self: DB, usage: LLMUsage) -> None:
    """追加一条计量行。best-effort:丢失一条计量行绝不能打断 LLM 调用。"""
    exploration_id = usage.exploration_id if usage.exploration_id > 0 else None
    self.exec(
        """
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF(%s,''),%s,NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),%s,%s,%s,%s,%s,%s)""",
        (
            usage.task_id,
            exploration_id,
            usage.worker,
            usage.model,
            usage.profile_name,
            usage.latency_ms,
            usage.input_tokens,
            usage.output_tokens,
            usage.cache_read,
            usage.cache_write,
            usage.status,
        ),
    )


def _token_by_model(self: DB, task_id: str) -> list[ModelTokenStat]:
    """按模型聚合一个任务的 token(用得多的在前)。

    因为每次调用(含失败)都计量,所以即使有 per-agent 模型绑定、池轮换/故障转移、
    或被中断的运行,数字依然准。
    """
    rows = self.fetch_all(
        """
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE COALESCE(task_id,'') = %s
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model""",
        (task_id,),
    )
    return [
        ModelTokenStat(
            model=str(row[0] or ""),
            calls=int(row[1] or 0),
            input_tokens=int(row[2] or 0),
            output_tokens=int(row[3] or 0),
            cache_read_tokens=int(row[4] or 0),
            cache_write_tokens=int(row[5] or 0),
        )
        for row in rows
    ]


@dataclass(slots=True)
class ProfileUsage:
    """整张台账按 LLM 配置聚合的 token 花费。"""

    profile_name: str = ""
    calls: int = 0
    tasks: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0


def _archived(self: DB) -> list[Any]:
    fn = getattr(self, "archived_task_aggregates", None)
    return fn() if callable(fn) else []


def _usage_by_profile(self: DB) -> list[ProfileUsage]:
    """全库按配置名聚合 token 花费(用得多的在前)。

    ``profile_name`` 可能为空(env / 未持久化配置的调用)。
    结果会合并冷归档里的同维度数据,避免历史总量随归档消失。
    """
    rows = self.fetch_all(
        """
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC"""
    )
    out = [
        ProfileUsage(
            profile_name=str(row[0] or ""),
            calls=int(row[1] or 0),
            tasks=int(row[2] or 0),
            input_tokens=int(row[3] or 0),
            output_tokens=int(row[4] or 0),
            cache_read_tokens=int(row[5] or 0),
            cache_write_tokens=int(row[6] or 0),
        )
        for row in rows
    ]
    by_name: dict[str, ProfileUsage] = {p.profile_name: p for p in out}
    for aggregate in _archived(self):
        for cold in getattr(aggregate, "token_profiles", []):
            name = _cold_value(cold, "profile_name", "")
            current = by_name.get(name) or ProfileUsage(profile_name=name)
            current.profile_name = name
            current.calls += _cold_value(cold, "calls", 0)
            current.tasks += _cold_value(cold, "tasks", 0)
            current.input_tokens += _cold_value(cold, "input_tokens", 0)
            current.output_tokens += _cold_value(cold, "output_tokens", 0)
            current.cache_read_tokens += _cold_value(cold, "cache_read_tokens", 0)
            current.cache_write_tokens += _cold_value(cold, "cache_write_tokens", 0)
            by_name[name] = current
    merged = list(by_name.values())
    merged.sort(key=lambda p: (-(p.input_tokens + p.output_tokens), p.profile_name))
    return merged


def _cold_value(cold: Any, key: str, default: Any) -> Any:
    """冷的归档统计可能是 dict(JSON 解出)或 dataclass(已结构化)。"""
    if isinstance(cold, dict):
        return cold.get(key, default)
    return getattr(cold, key, default)


@dataclass(slots=True)
class ProfileDayUsage:
    """(配置, UTC 日)的 token 桶。

    与基于 activity 的图不同,这里的 ts 是**真实调用时间**,所以是每天实际消耗,
    不是按任务创建日分桶。
    """

    profile_name: str = ""
    date: str = ""      # YYYY-MM-DD(UTC)
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0


def _usage_daily(self: DB, days: int = 0) -> list[ProfileDayUsage]:
    """过去 ``days`` 天按 (配置, 日) 分桶(默认 365)。"""
    window = 365 if days <= 0 else days
    rows = self.fetch_all(
        """
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage
WHERE ts >= now() - (%s * interval '1 day')
GROUP BY profile_name, day
ORDER BY day""",
        (window,),
    )
    out = [
        ProfileDayUsage(
            profile_name=str(row[0] or ""),
            date=str(row[1] or ""),
            input_tokens=int(row[2] or 0),
            output_tokens=int(row[3] or 0),
            cache_read_tokens=int(row[4] or 0),
        )
        for row in rows
    ]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=window)).strftime("%Y-%m-%d")
    by_key: dict[str, ProfileDayUsage] = {
        p.profile_name + "\x00" + p.date: p for p in out
    }
    for aggregate in _archived(self):
        for cold in getattr(aggregate, "token_daily", []):
            date = str(_cold_value(cold, "date", ""))
            if date < cutoff:
                continue
            name = str(_cold_value(cold, "profile_name", ""))
            key = name + "\x00" + date
            current = by_key.get(key) or ProfileDayUsage(profile_name=name, date=date)
            current.input_tokens += _cold_value(cold, "input_tokens", 0)
            current.output_tokens += _cold_value(cold, "output_tokens", 0)
            current.cache_read_tokens += _cold_value(cold, "cache_read_tokens", 0)
            by_key[key] = current
    merged = list(by_key.values())
    merged.sort(key=lambda p: (p.date, p.profile_name))
    return merged


@dataclass(slots=True)
class JudgeDayUsage:
    """拦截兜底裁判的某日 token 桶。"""

    date: str = ""
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(slots=True)
class JudgeUsage:
    """兜底裁判的累计花费 + 近期每日序列。"""

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    daily: list[JudgeDayUsage] = field(default_factory=list)


def _judge_usage_stats(self: DB, days: int = 0) -> JudgeUsage:
    """兜底裁判的全时段合计 + 每日序列(默认 30 天)。

    ``days`` 只限制每日序列;合计是全时段的。
    """
    window = 30 if days <= 0 else days
    usage = JudgeUsage(daily=[])
    row = self.fetch_one(
        """
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'"""
    )
    if row is None:
        raise DbError("judge usage: aggregate 查询没有返回行")
    usage.calls = int(row[0] or 0)
    usage.input_tokens = int(row[1] or 0)
    usage.output_tokens = int(row[2] or 0)
    usage.cache_read_tokens = int(row[3] or 0)
    usage.cache_write_tokens = int(row[4] or 0)

    rows = self.fetch_all(
        """
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= now() - (%s * interval '1 day')
GROUP BY day
ORDER BY day""",
        (window,),
    )
    usage.daily = [
        JudgeDayUsage(
            date=str(r[0] or ""),
            calls=int(r[1] or 0),
            input_tokens=int(r[2] or 0),
            output_tokens=int(r[3] or 0),
        )
        for r in rows
    ]
    return usage


def parse_exp_id(value: str) -> int:
    """会话串里的 exploration id 段 → int64(空/非数字 → 0)。"""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return parsed if parsed >= 0 else 0


DB.ensure_llm_usage_table = _ensure_llm_usage_table  # type: ignore[attr-defined]
DB.insert_llm_usage = _insert_llm_usage  # type: ignore[attr-defined]
DB.token_by_model = _token_by_model  # type: ignore[attr-defined]
DB.usage_by_profile = _usage_by_profile  # type: ignore[attr-defined]
DB.usage_daily = _usage_daily  # type: ignore[attr-defined]
DB.judge_usage_stats = _judge_usage_stats  # type: ignore[attr-defined]