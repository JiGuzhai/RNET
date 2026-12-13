"""任务 / 会话目录树（CLI 主视图）。

层级：

    tasks
    └─ 该任务归属的 conversations
       └─ （展开时）最近几条消息

**归属判定**（conversations 表没有 task_id，只能按约定推导）：

1. ``finding_retests.conversation_id`` → ``findings.task_id``（复测会话）；
2. 会话标题里含 ``task#<id>``（console 的 ``_ensure_conversation`` 命名约定）。

其余会话归到「未归属会话」。

节点只显示 **id / 状态 / 标题**；展开与关闭由调用方传入的状态集合控制：

- ``collapsed_tasks``: 被显式收起的分支任务 id；
- ``expanded_convs``: 被显式展开的会话 id（展开后显示最近消息）。
"""

from __future__ import annotations

import re
from typing import Any

from . import read
from . import term as termlib
from .table import display_width

#: 会话标题里的任务约定：``task#224``。
_TASK_TAG = re.compile(r"task#(\d+)")

#: 状态列宽。
_STATUS_W = 10
#: 展开会话时显示最近几条消息。
_MSG_LIMIT = 3


def _text(value: Any, fallback: str = "-") -> str:
    text = " ".join(str(value or "").split())
    return text or fallback


def load(db: Any) -> dict[str, Any]:
    """读任务、会话与归属关系；任何查询失败都降级为空列表。"""
    tasks: list[dict[str, Any]] = []
    convs: list[dict[str, Any]] = []
    links: dict[int, tuple[int, str]] = {}
    try:
        rows = db.fetch_all(
            "select id, status, name, goal from tasks where deleted_at is null order by id desc"
        ) or []
        tasks = [
            {"id": int(r[0]), "status": str(r[1] or ""), "name": r[2], "goal": r[3]}
            for r in rows
        ]
    except Exception:  # noqa: BLE001 - 树视图不能因查询失败崩掉
        tasks = []
    try:
        rows = db.fetch_all(
            "select id, agent_key, title, updated_at from conversations order by id desc"
        ) or []
        convs = [
            {"id": int(r[0]), "agent": str(r[1] or ""), "title": r[2], "updated": r[3]}
            for r in rows
        ]
    except Exception:  # noqa: BLE001
        convs = []
    try:
        rows = db.fetch_all(
            "select fr.id, fr.conversation_id, fr.finding_id, f.task_id, fr.status "
            "from finding_retests fr join findings f on f.id = fr.finding_id "
            "where fr.conversation_id is not null order by fr.id"
        ) or []
        retests = [
            {
                "retest_id": int(r[0]),
                "conv_id": int(r[1]),
                "finding_id": int(r[2]),
                "task_id": int(r[3]),
                "status": str(r[4] or ""),
            }
            for r in rows
        ]
    except Exception:  # noqa: BLE001
        retests = []

    # 执行流摘要：一条按 exploration_id 聚合的查询（planner round / worker / intent），
    # 不做 N+1。0 activity 的任务不出现在 traces 里。
    traces: dict[int, dict[str, int]] = {}
    try:
        rows = db.fetch_all(
            """
WITH act AS (
  SELECT exploration_id,
         COUNT(*) AS total,
         COUNT(*) FILTER (WHERE worker='planner' AND kind='round') AS planner_rounds,
         COUNT(DISTINCT worker) FILTER (WHERE worker LIKE 'work#%%') AS workers
  FROM activity
  GROUP BY exploration_id
), intents AS (
  SELECT exploration_id, COUNT(*) FILTER (WHERE kind='intent') AS intent_count
  FROM exploration_nodes
  GROUP BY exploration_id
)
SELECT t.id,
       COALESCE(act.total, 0),
       COALESCE(act.planner_rounds, 0),
       COALESCE(act.workers, 0),
       COALESCE(intents.intent_count, 0)
FROM tasks t
LEFT JOIN act ON act.exploration_id = t.exploration_id
LEFT JOIN intents ON intents.exploration_id = t.exploration_id
WHERE t.deleted_at IS NULL
"""
        ) or []
        for row in rows:
            total = int(row[1] or 0)
            if total <= 0:
                continue
            traces[int(row[0])] = {
                "activity": total,
                "planner_rounds": int(row[2] or 0),
                "workers": int(row[3] or 0),
                "intents": int(row[4] or 0),
            }
    except Exception:  # noqa: BLE001 - 摘要失败不影响树主体
        traces = {}

    # 同一 finding 的多次复测：只保留最近一条做树节点，其余折叠成「+N 历史」。
    latest_by_finding: dict[int, int] = {}
    for item in retests:
        fid = item["finding_id"]
        if fid not in latest_by_finding or item["retest_id"] > latest_by_finding[fid]:
            latest_by_finding[fid] = item["retest_id"]
    history_count: dict[int, int] = {}
    by_conv: dict[int, dict[str, Any]] = {}
    for item in retests:
        if item["retest_id"] != latest_by_finding.get(item["finding_id"]):
            continue
        by_conv[item["conv_id"]] = item
        history_count[item["conv_id"]] = sum(
            1
            for other in retests
            if other["finding_id"] == item["finding_id"]
            and other["retest_id"] != item["retest_id"]
        )

    by_task: dict[int, list[dict[str, Any]]] = {}
    orphans: list[dict[str, Any]] = []
    retest_conv_ids = {item["conv_id"] for item in retests}
    for conv in convs:
        cid = conv["id"]
        parent = 0
        status = "-"
        history = 0
        if cid in by_conv:
            item = by_conv[cid]
            parent = item["task_id"]
            status = item["status"]
            history = history_count.get(cid, 0)
        elif cid in retest_conv_ids:
            # 同一 finding 的旧复测会话：已折叠进最近节点的 (+N 历史)，
            # 不再作为独立会话出现，也不进「未归属会话」。
            continue
        else:
            match = _TASK_TAG.search(str(conv["title"] or ""))
            if match:
                parent = int(match.group(1))
        conv["status"] = status
        conv["history"] = history
        if parent > 0:
            by_task.setdefault(parent, []).append(conv)
        else:
            orphans.append(conv)
    return {
        "tasks": tasks,
        "by_task": by_task,
        "orphans": orphans,
        "traces": traces,
        "conversations": len(convs),
        "retests": len(retests),
    }


def _task_title(task: dict[str, Any]) -> str:
    return _text(task.get("name") or task.get("goal"), "(无标题)")


def _conv_title(conv: dict[str, Any]) -> str:
    return _text(conv.get("title"), "(无标题)")


def _node(kind: str, node_id: int, status: str, title: str) -> str:
    """节点行：任务 ``t<id>``、会话 ``c<id>``（复合编号，避免两表撞号）。"""
    label = ("t%d" if kind == "tsk" else "c%d") % int(node_id)
    return "%-7s %-*s %s" % (label, _STATUS_W, _text(status), title)


def render(
    db: Any,
    *,
    collapsed_tasks: set[int] | None = None,
    expanded_convs: set[int] | None = None,
    width: int | None = None,
) -> str:
    """渲染整棵树。"""
    collapsed = collapsed_tasks or set()
    expanded = expanded_convs or set()
    data = load(db)
    tasks: list[dict[str, Any]] = data["tasks"]
    by_task: dict[int, list[dict[str, Any]]] = data["by_task"]
    orphans: list[dict[str, Any]] = data["orphans"]
    limit = int(width or termlib.term_width())

    total_convs = sum(len(v) for v in by_task.values()) + len(orphans)
    lines: list[str] = ["tasks %d   conversations %d" % (len(tasks), total_convs)]
    if not tasks:
        lines.append("(没有任务；new \"<目标>\" 建一个)")

    traces: dict[int, dict[str, int]] = data.get("traces") or {}
    for index, task in enumerate(tasks):
        last = index == len(tasks) - 1
        branch = "└─ " if last else "├─ "
        kids = by_task.get(task["id"], [])
        summary = traces.get(task["id"])
        is_collapsed = task["id"] in collapsed
        has_children = bool(kids) or summary is not None
        marker = ("▸ " if is_collapsed else "▾ ") if has_children else "  "
        lines.append(branch + marker + _node("tsk", task["id"], task["status"], _task_title(task)))
        child_prefix = "   " if last else "│  "
        entries: list[tuple[str, Any]] = []
        if summary is not None:
            entries.append(("trace", summary))
        entries.extend(("conv", conv) for conv in kids)
        if is_collapsed and has_children:
            continue
        for cindex, (kind, payload) in enumerate(entries):
            clast = cindex == len(entries) - 1
            cbranch = "└─ " if clast else "├─ "
            if kind == "trace":
                # 执行流做成编号节点 x<task_id>（可 cd 进入），不再是括号提示行。
                text = "执行流   planner %d 轮 · 意图 %d · worker %d" % (
                    payload["planner_rounds"],
                    payload["intents"],
                    payload["workers"],
                )
                lines.append(child_prefix + cbranch + "%-9s %s" % ("x%d" % task["id"], text))
                continue
            conv = payload
            conv_open = conv["id"] in expanded
            cmarker = "▾ " if (conv_open and _has_messages(db, conv["id"])) else "  "
            title = _conv_title(conv)
            suffix = ""
            if conv.get("history"):
                suffix = "  (+%d 历史)" % int(conv["history"])
            # 给尾部折叠计数预留宽度，避免长标题把 (+N 历史) 截掉。
            title_budget = max(8, limit - 29 - display_width(suffix))
            title = termlib.truncate(title, title_budget) + suffix
            lines.append(
                child_prefix + cbranch + cmarker
                + _node("conv", conv["id"], conv["status"], title)
            )
            if conv_open:
                _append_messages(lines, db, conv["id"], child_prefix + ("   " if clast else "│  "))
    if orphans:
        lines.append("")
        lines.append("未归属会话 %d" % len(orphans))
        for index, conv in enumerate(orphans):
            last = index == len(orphans) - 1
            branch = "└─ " if last else "├─ "
            conv_open = conv["id"] in expanded
            cmarker = "▾ " if (conv_open and _has_messages(db, conv["id"])) else "  "
            lines.append(branch + cmarker + _node("conv", conv["id"], conv["status"], _conv_title(conv)))
            if conv_open:
                _append_messages(lines, db, conv["id"], "   " if last else "│  ")
    return "\n".join(termlib.truncate(line, limit) for line in lines)


def _has_messages(db: Any, conv_id: int) -> bool:
    try:
        return bool(read.messages(db, int(conv_id), 1))
    except Exception:  # noqa: BLE001
        return False


def _append_messages(lines: list[str], db: Any, conv_id: int, prefix: str) -> None:
    try:
        messages = read.messages(db, int(conv_id), _MSG_LIMIT)
    except Exception:  # noqa: BLE001
        messages = []
    for message in messages:
        role = {"user": "you", "assistant": "agent", "tool": "tool"}.get(
            str(message.get("role") or ""), str(message.get("role") or "")
        )
        text = " ".join(str(message.get("text") or "").split())
        lines.append(
            "%s   · %s %-5s %s"
            % (prefix, str(message.get("time") or "")[-5:], role, text)
        )


__all__ = ["load", "render"]