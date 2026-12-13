"""冷归档聚合:读回、合并进热统计。

归档包的 ``aggregate_stats`` 里有一个紧凑、**非敏感**的统计段。字段是**增量式**的:
新增看板维度时旧包仍可读(缺的字段当作空)。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .db import DB
from .skill_usage import SkillStat


@dataclass(slots=True)
class TaskArchiveAggregate:
    """冷归档 manifest 里的统计段。

    字段全部可缺省 —— 旧格式包只带部分维度。
    """

    token_profiles: list[Any] = field(default_factory=list)
    token_daily: list[Any] = field(default_factory=list)
    skills: dict[str, int] = field(default_factory=dict)
    skill_stats: list[SkillStat] = field(default_factory=list)
    missing_skill_stats: list[SkillStat] = field(default_factory=list)
    tools: dict[str, int] = field(default_factory=dict)
    finding_stats: Any = None


def _skill_stat_from_dict(data: dict[str, Any]) -> SkillStat:
    agents = data.get("agents")
    return SkillStat(
        skill=str(data.get("skill") or ""),
        calls=int(data.get("calls") or 0),
        tasks=int(data.get("tasks") or 0),
        agents=[str(a) for a in agents] if isinstance(agents, list) else [],
        last_used=data.get("last_used"),
    )


def _archived_task_aggregates(self: DB) -> list[TaskArchiveAggregate]:
    """把冷归档里的原始统计 JSON 解成结构体。"""
    raw_items = self.archived_aggregate_stats()
    out: list[TaskArchiveAggregate] = []
    for raw in raw_items:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        try:
            item = json.loads(raw) if isinstance(raw, str) else (raw or {})
        except ValueError as exc:
            raise ValueError("invalid archived aggregate stats") from exc
        out.append(
            TaskArchiveAggregate(
                token_profiles=list(item.get("token_profiles") or []),
                token_daily=list(item.get("token_daily") or []),
                skills=dict(item.get("skills") or {}),
                skill_stats=[_skill_stat_from_dict(s) for s in (item.get("skill_stats") or [])],
                missing_skill_stats=[
                    _skill_stat_from_dict(s) for s in (item.get("missing_skill_stats") or [])
                ],
                tools=dict(item.get("tools") or {}),
                finding_stats=item.get("finding_stats"),
            )
        )
    return out


def merge_agent_keys(current: list[str], incoming: list[str]) -> list[str]:
    """合并两组 agent key(去重保序)。"""
    seen: set[str] = set()
    out: list[str] = []
    for group in (current, incoming):
        for key in group:
            if not key or key in seen:
                continue
            seen.add(key)
            out.append(key)
    return out


def merge_archived_skill_stats(
    live: list[SkillStat], archived: list[TaskArchiveAggregate], missing: bool
) -> list[SkillStat]:
    """把冷归档的 skill 统计合进热统计。

    ``missing=True`` 时合并"缺失清单",否则合并正常调用统计。
    v1 格式包只有调用次数 map(没有 agent/时间维度),这里用 ``tasks=1`` 兜住。
    """
    by_name: dict[str, SkillStat] = {stat.skill: stat for stat in live}
    for aggregate in archived:
        # 复制一份,避免 append 污染归档对象本身
        cold_stats = list(aggregate.missing_skill_stats if missing else aggregate.skill_stats)
        if not missing and not cold_stats:
            for skill, calls in aggregate.skills.items():
                cold_stats.append(SkillStat(skill=skill, calls=calls, tasks=1))
        for cold in cold_stats:
            current = by_name.get(cold.skill) or SkillStat(skill=cold.skill)
            current.calls += cold.calls
            current.tasks += cold.tasks
            current.agents = merge_agent_keys(current.agents, cold.agents)
            if cold.last_used is not None and (
                current.last_used is None or cold.last_used > current.last_used
            ):
                current.last_used = cold.last_used
            by_name[cold.skill] = current
    out = list(by_name.values())
    out.sort(key=lambda stat: (-stat.calls, stat.skill))
    return out


DB.archived_task_aggregates = _archived_task_aggregates  # type: ignore[attr-defined]