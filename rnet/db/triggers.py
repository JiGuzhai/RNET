"""自定义 agent 的触发器、调度水位线与跨探索事件查询。

六种触发条件可同时开启:interval / on_finding / on_goal_met / on_task_timeout /
on_tool_call / on_task_create。``tool_names`` 把工具调用触发限定在非空工具集合
(on_tool_call 时空集合在 API 层被拒绝)。

所有"since"查询都用**单调递增的 id 水位线**,保证重启后不重复触发。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .db import DB


@dataclass(slots=True)
class AgentTrigger:
    """挂在自定义 agent 上的一条触发器。"""

    id: int = 0
    agent_key: str = ""
    enabled: bool = False
    interval_sec: int = 0
    on_finding: bool = False
    on_goal_met: bool = False
    on_task_timeout: bool = False
    on_tool_call: bool = False
    on_task_create: bool = False
    interval_message: str = ""
    finding_message: str = ""
    goal_message: str = ""
    task_timeout_message: str = ""
    tool_call_message: str = ""
    task_create_message: str = ""
    tool_names: list[str] = field(default_factory=list)
    last_fire: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "agent_key": self.agent_key,
            "enabled": self.enabled,
            "interval_sec": self.interval_sec,
            "on_finding": self.on_finding,
            "on_goal_met": self.on_goal_met,
            "on_task_timeout": self.on_task_timeout,
            "on_tool_call": self.on_tool_call,
            "on_task_create": self.on_task_create,
            "interval_message": self.interval_message,
            "finding_message": self.finding_message,
            "goal_message": self.goal_message,
            "task_timeout_message": self.task_timeout_message,
            "tool_call_message": self.tool_call_message,
            "task_create_message": self.task_create_message,
            "tool_names": self.tool_names,
        }
        if self.last_fire is not None:
            out["last_fire"] = self.last_fire.isoformat()
        return out


#: 触发器列(17 列)。
TRIGGER_COLS = (
    "id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, "
    "on_tool_call, on_task_create, interval_message, finding_message, goal_message, "
    "task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire"
)


def marshal_tool_names(names: list[str]) -> str:
    """把工具 key 列表编码成 JSON 文本。

    空列表存 ``""``(不是 ``"null"``/``"[]"``),让列默认值保持干净。
    """
    if not names:
        return ""
    try:
        return json.dumps(names, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return ""


def scan_trigger(row: tuple[Any, ...] | None) -> tuple[AgentTrigger, bool]:
    """扫描一行触发器。返回 (对象, 是否存在)。"""
    if row is None:
        return AgentTrigger(), False
    raw_names = row[15]
    if isinstance(raw_names, (bytes, bytearray)):
        raw_names = raw_names.decode("utf-8", "replace")
    names: list[str] = []
    if raw_names:
        try:
            parsed = json.loads(raw_names) if isinstance(raw_names, str) else raw_names
            if isinstance(parsed, list):
                names = [str(n) for n in parsed]
        except (TypeError, ValueError):
            names = []
    return (
        AgentTrigger(
            id=int(row[0]),
            agent_key=str(row[1] or ""),
            enabled=bool(row[2]),
            interval_sec=int(row[3] or 0),
            on_finding=bool(row[4]),
            on_goal_met=bool(row[5]),
            on_task_timeout=bool(row[6]),
            on_tool_call=bool(row[7]),
            on_task_create=bool(row[8]),
            interval_message=str(row[9] or ""),
            finding_message=str(row[10] or ""),
            goal_message=str(row[11] or ""),
            task_timeout_message=str(row[12] or ""),
            tool_call_message=str(row[13] or ""),
            task_create_message=str(row[14] or ""),
            tool_names=names,
            last_fire=row[16],
        ),
        True,
    )


def _create_trigger(self: DB, trigger: AgentTrigger) -> AgentTrigger:
    """插入一条触发器。"""
    row = self.fetch_one(
        """
INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING """
        + TRIGGER_COLS,
        (
            trigger.agent_key,
            trigger.enabled,
            trigger.interval_sec,
            trigger.on_finding,
            trigger.on_goal_met,
            trigger.on_task_timeout,
            trigger.on_tool_call,
            trigger.on_task_create,
            trigger.interval_message,
            trigger.finding_message,
            trigger.goal_message,
            trigger.task_timeout_message,
            trigger.tool_call_message,
            trigger.task_create_message,
            marshal_tool_names(trigger.tool_names),
        ),
    )
    created, ok = scan_trigger(row)
    if not ok:
        raise ValueError("create trigger: RETURNING 没有返回行")
    return created


def _update_trigger(self: DB, trigger: AgentTrigger) -> None:
    """更新触发器的字段(不含 last_fire)。"""
    self.exec(
        "UPDATE agent_triggers SET enabled=%s, interval_sec=%s, on_finding=%s, on_goal_met=%s, "
        "on_task_timeout=%s, on_tool_call=%s, on_task_create=%s, interval_message=%s, "
        "finding_message=%s, goal_message=%s, task_timeout_message=%s, tool_call_message=%s, "
        "task_create_message=%s, tool_names=%s WHERE id=%s",
        (
            trigger.enabled,
            trigger.interval_sec,
            trigger.on_finding,
            trigger.on_goal_met,
            trigger.on_task_timeout,
            trigger.on_tool_call,
            trigger.on_task_create,
            trigger.interval_message,
            trigger.finding_message,
            trigger.goal_message,
            trigger.task_timeout_message,
            trigger.tool_call_message,
            trigger.task_create_message,
            marshal_tool_names(trigger.tool_names),
            trigger.id,
        ),
    )


def _delete_trigger(self: DB, trigger_id: int) -> None:
    """删除一条触发器。"""
    self.exec("DELETE FROM agent_triggers WHERE id=%s", (trigger_id,))


def _query_triggers(self: DB, sql: str, params: tuple[Any, ...] = ()) -> list[AgentTrigger]:
    """执行一条触发器查询。"""
    return [scan_trigger(row)[0] for row in self.fetch_all(sql, params)]


def _list_triggers_for(self: DB, agent_key: str) -> list[AgentTrigger]:
    """某 agent 的触发器。"""
    return _query_triggers(
        self,
        "SELECT " + TRIGGER_COLS + " FROM agent_triggers WHERE agent_key=%s ORDER BY id",
        (agent_key,),
    )


def _list_enabled_triggers(self: DB) -> list[AgentTrigger]:
    """全部启用的触发器(给调度器)。"""
    return _query_triggers(self, "SELECT " + TRIGGER_COLS + " FROM agent_triggers WHERE enabled ORDER BY id")


def _touch_trigger_fire(self: DB, trigger_id: int) -> None:
    """记录 interval 触发器的触发时间(now)。"""
    self.exec("UPDATE agent_triggers SET last_fire=now() WHERE id=%s", (trigger_id,))


def _mark_trigger_fired(self: DB, trigger_id: int) -> None:
    """记录一次触发(``last_fire=now()``),供调度器观测与幂等排查。"""
    self.exec("UPDATE agent_triggers SET last_fire=now() WHERE id=%s", (trigger_id,))


def _delete_triggers_for_agent(self: DB, agent_key: str) -> None:
    """删掉某 agent 的全部触发器(删除自定义 agent 时)。"""
    self.exec("DELETE FROM agent_triggers WHERE agent_key=%s", (agent_key,))


# ---------------------------------------------------------------- scheduler_state

def _get_sched_state(self: DB, key: str) -> str:
    """读一个调度水位线(scheduler_state 表)。"""
    row = self.fetch_one("SELECT value FROM scheduler_state WHERE key=%s", (key,))
    return "" if row is None else str(row[0] or "")


def _set_sched_state(self: DB, key: str, value: str) -> None:
    """写一个调度水位线。"""
    self.exec(
        "INSERT INTO scheduler_state(key,value) VALUES (%s,%s)\n"
        "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
        (key, value),
    )


# ---------------------------------------------------------------- 事件查询

@dataclass(slots=True)
class TaskEvent:
    """一条 finding/goal 事件,带所属任务信息。"""

    node_id: int = 0
    task_id: int = 0
    task_description: str = ""
    task_goal: str = ""
    summary: str = ""        # finding 摘要 / goal 文本
    vulnclass: str = ""      # 仅 finding
    severity: str = ""       # 仅 finding
    tool: str = ""           # 仅工具调用:工具名
    tool_input: str = ""     # 仅工具调用:入参(JSON 文本)
    tool_output: str = ""    # 仅工具调用:返回内容
    tool_is_err: bool = False   # 仅工具调用:返回是否为错误


def _payload_fields(payload: Any) -> dict[str, Any]:
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        try:
            return json.loads(payload) if payload else {}
        except ValueError:
            return {}
    return payload if isinstance(payload, dict) else {}


def _new_findings_since(self: DB, last_id: int) -> list[TaskEvent]:
    """node id > lastID 的全部 finding(跨存活任务)。

    按 id 排序;单调水位线 → 不会重复触发。
    """
    rows = self.fetch_all(
        """
SELECT n.id, t.id, t.description, t.goal, n.payload
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='finding' AND n.id > %s AND t.deleted_at IS NULL
ORDER BY n.id""",
        (last_id,),
    )
    out: list[TaskEvent] = []
    for row in rows:
        payload = _payload_fields(row[4])
        out.append(
            TaskEvent(
                node_id=int(row[0]),
                task_id=int(row[1]),
                task_description=str(row[2] or ""),
                task_goal=str(row[3] or ""),
                summary=str(payload.get("summary") or ""),
                vulnclass=str(payload.get("vulnclass") or ""),
                severity=str(payload.get("severity") or ""),
            )
        )
    return out


def _timed_out_tasks_since(self: DB, last_id: int) -> list[TaskEvent]:
    """id > lastID 且 status='timeout' 的任务。"""
    rows = self.fetch_all(
        """
SELECT id, description, goal FROM tasks
WHERE status='timeout' AND deleted_at IS NULL AND id > %s
ORDER BY id""",
        (last_id,),
    )
    out: list[TaskEvent] = []
    for row in rows:
        task_id = int(row[0])
        goal = str(row[2] or "")
        out.append(
            TaskEvent(
                node_id=task_id,   # task id 兼作水位线用的 NodeID
                task_id=task_id,
                task_description=str(row[1] or ""),
                task_goal=goal,
                summary=goal,
            )
        )
    return out


def _new_tasks_since(self: DB, last_id: int) -> list[TaskEvent]:
    """id > lastID 的新建任务(排除已删)。

    触发器驱动的 agent 运行是**对话**不是任务,所以不会在自己的输出上重复触发。
    """
    rows = self.fetch_all(
        """
SELECT id, description, goal FROM tasks
WHERE deleted_at IS NULL AND id > %s
ORDER BY id""",
        (last_id,),
    )
    out: list[TaskEvent] = []
    for row in rows:
        task_id = int(row[0])
        goal = str(row[2] or "")
        out.append(
            TaskEvent(
                node_id=task_id,
                task_id=task_id,
                task_description=str(row[1] or ""),
                task_goal=goal,
                summary=goal,
            )
        )
    return out


def _new_tool_calls_since(self: DB, last_id: int) -> list[TaskEvent]:
    """id > lastID 的已完成工具调用(tool_result 行)。

    由 tool_result 驱动(工具已结束,入参与出参都在),再 join 回配对的 tool_use
    拿入参。只扫任务执行活动——触发器驱动的 agent 运行记在
    ``conversation_activities``,所以工具调用触发不会在自己的输出上重复触发。
    """
    rows = self.fetch_all(
        """
SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), COALESCE(r.detail,''), r.is_error
FROM activity r
JOIN tasks t ON t.exploration_id = r.exploration_id
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
WHERE r.kind='tool_result' AND r.id > %s AND r.tool <> '' AND t.deleted_at IS NULL
ORDER BY r.id""",
        (last_id,),
    )
    return [
        TaskEvent(
            node_id=int(row[0]),
            task_id=int(row[1]),
            task_description=str(row[2] or ""),
            task_goal=str(row[3] or ""),
            tool=str(row[4] or ""),
            tool_input=str(row[5] or ""),
            tool_output=str(row[6] or ""),
            tool_is_err=bool(row[7]),
        )
        for row in rows
    ]


def _met_goals(self: DB) -> list[TaskEvent]:
    """全部已达成目标(跨存活任务)。

    调度器用持久化的 fired-set 过滤掉已经触发过的。
    """
    rows = self.fetch_all(
        """
SELECT n.id, t.id, t.description, t.goal, n.payload
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL
ORDER BY n.id"""
    )
    out: list[TaskEvent] = []
    for row in rows:
        payload = _payload_fields(row[4])
        text = str(payload.get("text") or "")
        out.append(
            TaskEvent(
                node_id=int(row[0]),
                task_id=int(row[1]),
                task_description=str(row[2] or ""),
                task_goal=str(row[3] or ""),
                summary=text or str(payload.get("summary") or ""),
            )
        )
    return out


DB.create_trigger = _create_trigger  # type: ignore[attr-defined]
DB.update_trigger = _update_trigger  # type: ignore[attr-defined]
DB.delete_trigger = _delete_trigger  # type: ignore[attr-defined]
DB.list_triggers_for = _list_triggers_for  # type: ignore[attr-defined]
DB.list_enabled_triggers = _list_enabled_triggers  # type: ignore[attr-defined]
DB.touch_trigger_fire = _touch_trigger_fire  # type: ignore[attr-defined]
DB.mark_trigger_fired = _mark_trigger_fired  # type: ignore[attr-defined]
DB.delete_triggers_for_agent = _delete_triggers_for_agent  # type: ignore[attr-defined]
DB.get_sched_state = _get_sched_state  # type: ignore[attr-defined]
DB.set_sched_state = _set_sched_state  # type: ignore[attr-defined]
DB.new_findings_since = _new_findings_since  # type: ignore[attr-defined]
DB.timed_out_tasks_since = _timed_out_tasks_since  # type: ignore[attr-defined]
DB.new_tasks_since = _new_tasks_since  # type: ignore[attr-defined]
DB.new_tool_calls_since = _new_tool_calls_since  # type: ignore[attr-defined]
DB.met_goals = _met_goals  # type: ignore[attr-defined]