"""Skill 调用台账:记录、按 skill 聚合、缺失清单、最近调用。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .db import DB


@dataclass(slots=True)
class SkillUsage:
    """一次 Skill 调用。

    只记维度(哪个 skill / agent / 任务 / 会话),**不记调用方 args 文本**;
    ``args_len`` 保留,以便在不存 prompt 内容的前提下区分"空上下文 vs 实内容"。

    行刻意比任务长寿:``skill_usage`` 没有外键,删任务不影响 skill 统计
    (与 llm_usage 同理)。
    """

    skill: str = ""
    agent_key: str = ""
    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0
    session_id: str = ""
    args_len: int = 0
    found: bool = False


def _null_if_zero(value: int) -> int | None:
    """0 → NULL(表示"不适用")。"""
    return value if value > 0 else None


def _insert_skill_usage(self: DB, usage: SkillUsage) -> None:
    """追加一条台账。best-effort:调用方记录错误后继续。

    丢失一条计量行绝不能打断 skill 调用本身。
    """
    self.exec(
        """
INSERT INTO skill_usage(skill, agent_key, task_id, exploration_id, intent_id, session_id, args_len, found)
VALUES (%s, NULLIF(%s,''), %s, %s, %s, NULLIF(%s,''), %s, %s)""",
        (
            usage.skill,
            usage.agent_key,
            _null_if_zero(usage.task_id),
            _null_if_zero(usage.exploration_id),
            _null_if_zero(usage.intent_id),
            usage.session_id,
            usage.args_len,
            usage.found,
        ),
    )


@dataclass(slots=True)
class SkillStat:
    """一个 skill 的聚合用量。"""

    skill: str = ""
    calls: int = 0
    tasks: int = 0            # 加载过它的不同任务数(不含 chat)
    agents: list[str] = field(default_factory=list)
    last_used: datetime | None = None


def _split_agents(raw: str | None) -> list[str]:
    """agent key 用逗号拼回来,这里拆开。"""
    if not raw:
        return []
    return raw.split(",")


def _skill_stats(self: DB) -> list[SkillStat]:
    """按 skill 聚合整张台账(最常用在前)。

    从没被调用的 skill 不在结果里 —— 调用方要跟磁盘上的 skill 列表合并。
    只统计解析成功的调用;找不到的由 missing_skill_stats 单独报告。
    """
    rows = self.fetch_all(
        """
SELECT skill, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill"""
    )
    out = [
        SkillStat(
            skill=str(row[0] or ""),
            calls=int(row[1] or 0),
            tasks=int(row[2] or 0),
            agents=_split_agents(row[3]),
            last_used=row[4],
        )
        for row in rows
    ]
    aggregate = getattr(self, "archived_task_aggregates", None)
    archived = aggregate() if callable(aggregate) else []
    from .task_archive_aggregate_stats import merge_archived_skill_stats

    return merge_archived_skill_stats(out, archived, False)


def _missing_skill_stats(self: DB, limit: int = 0) -> list[SkillStat]:
    """模型要了但不存在的能力清单(最常被要的在前)。"""
    size = 20 if limit <= 0 or limit > 200 else limit
    rows = self.fetch_all(
        """
SELECT skill, COUNT(*) AS calls,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE NOT found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill"""
    )
    out = [
        SkillStat(
            skill=str(row[0] or ""),
            calls=int(row[1] or 0),
            tasks=0,
            agents=_split_agents(row[2]),
            last_used=row[3],
        )
        for row in rows
    ]
    aggregate = getattr(self, "archived_task_aggregates", None)
    archived = aggregate() if callable(aggregate) else []
    from .task_archive_aggregate_stats import merge_archived_skill_stats

    out = merge_archived_skill_stats(out, archived, True)
    return out[:size] if len(out) > size else out


@dataclass(slots=True)
class SkillCall:
    """一个 skill 最近调用列表里的一行。"""

    ts: datetime | None = None
    agent_key: str = ""
    task_id: int = 0
    session_id: str = ""
    args_len: int = 0


def _recent_skill_calls(self: DB, skill: str, limit: int = 0) -> list[SkillCall]:
    """某个 skill 最近调用(最新在前)。"""
    size = 50 if limit <= 0 or limit > 200 else limit
    rows = self.fetch_all(
        """
SELECT ts, COALESCE(agent_key,''), COALESCE(task_id,0), COALESCE(session_id,''), args_len
FROM skill_usage
WHERE skill = %s AND found
ORDER BY ts DESC
LIMIT %s""",
        (skill, size),
    )
    return [
        SkillCall(
            ts=row[0],
            agent_key=str(row[1] or ""),
            task_id=int(row[2] or 0),
            session_id=str(row[3] or ""),
            args_len=int(row[4] or 0),
        )
        for row in rows
    ]


def _skill_calls_by_task(self: DB, task_id: int) -> list[SkillStat]:
    """某个任务的 skill 加载次数(最常用在前)。"""
    rows = self.fetch_all(
        """
SELECT skill, COUNT(*) AS calls, MAX(ts) AS last_used
FROM skill_usage
WHERE task_id = %s AND found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill""",
        (task_id,),
    )
    return [
        SkillStat(
            skill=str(row[0] or ""),
            calls=int(row[1] or 0),
            tasks=0,
            agents=[],
            last_used=row[2],
        )
        for row in rows
    ]


DB.insert_skill_usage = _insert_skill_usage  # type: ignore[attr-defined]
DB.skill_stats = _skill_stats  # type: ignore[attr-defined]
DB.missing_skill_stats = _missing_skill_stats  # type: ignore[attr-defined]
DB.recent_skill_calls = _recent_skill_calls  # type: ignore[attr-defined]
DB.skill_calls_by_task = _skill_calls_by_task  # type: ignore[attr-defined]