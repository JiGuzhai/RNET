"""任务分类命令。

    categories                       列表（带任务数）
    categories show <id>             看该分类下的任务
    categories add <名>              新建
    categories rename <id> <名>      改名
    categories set-task <任务id> <分类id|名称>   把一个任务归类
    categories rm <id>               删除（任务回到未分类）

依赖：``rnet.db.task_categories``（create/list/get/rename/delete/set_task_category）。
"""

from __future__ import annotations

from typing import Any

HELP = {
    "categories": (
        "任务分类：list | show <id> | add <名> | rename <id> <名> | "
        "set-task <task_id> <分类id|名称> | rm <id>"
    ),
}

VIEW_NAMES: tuple[str, ...] = ()


def _list(session: Any) -> str:
    rows = list(session.db.list_task_categories() or [])
    if not rows:
        return "没有分类。用 categories add <名称> 新建"
    lines = ["%d categories" % len(rows), ""]
    lines.append("%-5s %-24s %s" % ("id", "name", "tasks"))
    for item in rows:
        lines.append("%-5d %-24s %d" % (item.id, item.name[:24], item.task_count))
    return "\n".join(lines)


def _show(session: Any, raw_id: str) -> str:
    category = session.db.get_task_category(int(str(raw_id).lstrip("#")))
    if category is None:
        return "没有分类 #%s" % raw_id
    tasks = [
        task
        for task in (session.db.list_tasks() or [])
        if int(getattr(task, "category_id", 0) or 0) == int(category.id)
    ]
    lines = [
        "category #%d  %s   %d 个任务" % (category.id, category.name, len(tasks)),
        "",
    ]
    if not tasks:
        lines.append("  -")
    else:
        lines.append("%-6s %-9s %s" % ("id", "status", "goal"))
        for task in tasks:
            lines.append(
                "%-6d %-9s %s"
                % (
                    int(task.id),
                    str(getattr(task, "status", "") or "-")[:9],
                    str(getattr(task, "goal", "") or getattr(task, "description", "") or "")[:60],
                )
            )
    return "\n".join(lines)


def _resolve_category(session: Any, raw: str) -> Any:
    text = str(raw or "").strip().lstrip("#")
    if not text:
        return None
    if text.isdigit():
        return session.db.get_task_category(int(text))
    lowered = text.lower()
    for category in session.db.list_task_categories() or []:
        if category.name.lower() == lowered:
            return category
    return None


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if cmd != "categories":
        return None
    sub = rest[0].lower() if rest else ""
    try:
        if sub in ("", "list"):
            return _list(session)
        if sub == "show":
            if len(rest) < 2:
                return "用法: categories show <id>"
            return _show(session, rest[1])
        if sub == "add":
            if len(rest) < 2:
                return "用法: categories add <名称>"
            item = session.db.create_task_category(" ".join(rest[1:]))
            return "已新建分类 #%d  %s" % (item.id, item.name)
        if sub == "rename":
            if len(rest) < 3:
                return "用法: categories rename <id> <新名称>"
            item = session.db.rename_task_category(
                int(str(rest[1]).lstrip("#")), " ".join(rest[2:]).strip()
            )
            return "已重命名分类 #%d -> %s" % (item.id, item.name)
        if sub == "set-task":
            if len(rest) < 3:
                return "用法: categories set-task <task_id> <分类id|名称>"
            task_id = int(str(rest[1]).lstrip("#"))
            task = session.db.get_task(task_id)
            if task is None:
                return "任务不存在: #%d" % task_id
            category = _resolve_category(session, rest[2])
            if category is None:
                return "找不到分类: %s（先 categories 看列表）" % rest[2]
            session.db.set_task_category(task_id, int(category.id))
            return "任务 #%d -> 分类 #%d  %s" % (task_id, category.id, category.name)
        if sub == "rm":
            if len(rest) < 2:
                return "用法: categories rm <id>"
            removed = session.db.delete_task_category(int(str(rest[1]).lstrip("#")))
            return ("已删除分类 #%s" % rest[1]) if removed else ("没有分类 #%s" % rest[1])
        return "用法: " + HELP["categories"]
    except ValueError:
        return "id 必须是数字"
    except Exception as exc:  # noqa: BLE001
        return "分类操作失败: %s: %s" % (type(exc).__name__, str(exc)[:150])


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict | None:
    if cmd != "categories":
        return None
    sub = rest[0].lower() if rest else ""
    if sub in ("", "list"):
        return {
            "view": "categories",
            "categories": [
                item.to_dict() for item in session.db.list_task_categories() or []
            ],
        }
    if sub == "show" and len(rest) >= 2:
        category = session.db.get_task_category(int(str(rest[1]).lstrip("#")))
        if category is None:
            return {"view": "categories", "category": None, "tasks": []}
        tasks = [
            task
            for task in (session.db.list_tasks() or [])
            if int(getattr(task, "category_id", 0) or 0) == int(category.id)
        ]
        return {
            "view": "categories",
            "category": category.to_dict(),
            "tasks": [
                {
                    "id": int(task.id),
                    "status": str(getattr(task, "status", "") or ""),
                    "goal": str(
                        getattr(task, "goal", "")
                        or getattr(task, "description", "")
                        or ""
                    ),
                }
                for task in tasks
            ],
        }
    return None