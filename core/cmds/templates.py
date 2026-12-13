"""任务模板命令（命令模块样板）。

    templates                  列表
    templates show <id>        看描述/目标/分类/规则
    templates apply <id>       用模板建任务（进表单预填，可改）
    templates save <id> <名>   把任务创建参数存成模板
    templates edit <id>        交互式改 名称/分类/描述/目标/规则
    templates rename <id> <名> 只改名称
    templates rm <id>          删除

依赖：``rnet.db.task_templates``（create/list/get/patch/delete）。
"""

from __future__ import annotations

from typing import Any

HELP = {
    "templates": (
        "任务模板：list | show <id> | apply <id> | save <task_id> <名> | "
        "edit <id> | rename <id> <名> | rm <id>"
    ),
}

VIEW_NAMES: tuple[str, ...] = ()


def _template_line(session: Any, item: Any) -> str:
    return "%-5d %-24s %-12s %d" % (
        item.id,
        item.name[:24],
        session._category_label(item.category_id)[:12],
        len(item.intercept_rules),
    )


def _list(session: Any) -> str:
    rows = list(session.db.list_task_templates() or [])
    if not rows:
        return "没有模板。用 templates save <task_id> <名称> 保存一个"
    lines = ["%d templates" % len(rows), ""]
    lines.append("%-5s %-24s %-12s %s" % ("id", "name", "category", "rules"))
    lines.extend(_template_line(session, item) for item in rows)
    return "\n".join(lines)


def _show(session: Any, raw_id: str) -> str:
    item = session.db.get_task_template(int(str(raw_id).lstrip("#")))
    if item is None:
        return "没有模板 #%s" % raw_id
    lines = [
        "template #%d  %s" % (item.id, item.name),
        "",
        "分类: " + session._category_label(item.category_id),
        "描述: " + (item.description or "-"),
        "目标: " + (item.goal or "-"),
        "",
        "规则:",
    ]
    if item.intercept_rules:
        lines.extend(
            "  %s %s (%s)" % (rule.action, rule.pattern, rule.kind)
            for rule in item.intercept_rules
        )
    else:
        lines.append("  -")
    return "\n".join(lines)


def _apply(session: Any, raw_id: str) -> str:
    from rnet.db.task_intercept import TaskInterceptRuleInput

    item = session.db.get_task_template(int(str(raw_id).lstrip("#")))
    if item is None:
        return "没有模板 #%s" % raw_id
    print("应用模板 #%d  %s（表单已预填，可改完再确认）" % (item.id, item.name))
    return session._new_form(
        {
            "name": item.name,
            "category": session._category_label(item.category_id),
            "category_id": item.category_id,
            "description": item.description,
            "goal": item.goal,
            "intercept_rules": [
                TaskInterceptRuleInput(
                    enabled=rule.enabled,
                    action=rule.action,
                    kind=rule.kind,
                    pattern=rule.pattern,
                    note=rule.note,
                )
                for rule in item.intercept_rules
            ],
        }
    )


def _save(session: Any, rest: list[str]) -> str:
    if len(rest) < 3:
        return "用法: templates save <task_id> <名称>"
    from rnet.db.task_intercept import TaskInterceptRuleInput
    from rnet.db.task_templates import TaskTemplateInput

    task_id = int(str(rest[1]).lstrip("#"))
    name = " ".join(rest[2:]).strip()
    task = session.db.get_task(task_id)
    if task is None:
        return "任务不存在: #%d" % task_id
    rules: list[TaskInterceptRuleInput] = []
    try:
        for rule in session.db.assets().list_task_intercept_rules(task_id) or []:
            rules.append(
                TaskInterceptRuleInput(
                    enabled=rule.enabled,
                    action=rule.action,
                    kind=rule.kind,
                    pattern=rule.pattern,
                    note=rule.note,
                )
            )
    except Exception:  # noqa: BLE001 - 规则读不到不影响保存主体
        rules = []
    item = session.db.create_task_template(
        TaskTemplateInput(
            name=name,
            description=task.description or task.goal,
            goal=task.goal or task.description,
            category_id=task.category_id,
            intercept_rules=rules,
        )
    )
    return "已保存模板 #%d  %s（规则 %d 条）" % (item.id, item.name, len(rules))


def _edit(session: Any, raw_id: str) -> str:
    """交互式编辑：名称/分类/描述/目标/规则，Enter 一律保留原值。"""
    from rnet.db.task_intercept import TaskInterceptRuleInput
    from rnet.db.task_templates import TaskTemplatePatch

    item = session.db.get_task_template(int(str(raw_id).lstrip("#")))
    if item is None:
        return "没有模板 #%s" % raw_id
    try:
        print("编辑模板 #%d  %s（Enter 保留原值，Ctrl-C 取消）" % (item.id, item.name))
        name = (
            session._form_ask(
                session._form_label(1, "名称", "Enter 保留", item.name, total=5)
            ).strip()
            or item.name
        )

        categories = list(session.db.list_task_categories() or [])
        if categories:
            print("      现有分类：")
            for pos, category in enumerate(categories, 1):
                print(
                    "        %d) %-14s %d 个任务"
                    % (pos, category.name[:14], category.task_count)
                )
        raw_cat = session._form_ask(
            session._form_label(
                2,
                "分类",
                "Enter 保留 / a 新建 / id 或名称",
                session._category_label(item.category_id),
                total=5,
            )
        ).strip()
        category_id = item.category_id
        if raw_cat:
            if raw_cat.lower() == "a":
                new_name = session._form_ask("新分类名称").strip()
                if new_name:
                    category_id = int(session.db.create_task_category(new_name).id)
                    print("      已新建分类 #%d %s" % (category_id, new_name))
            elif raw_cat.isdigit():
                pos = int(raw_cat)
                if 1 <= pos <= len(categories):
                    category_id = int(categories[pos - 1].id)
                else:
                    print("      没有第 %d 个分类，保持原值" % pos)
            else:
                for category in categories:
                    if category.name.lower() == raw_cat.lower():
                        category_id = int(category.id)
                        break
                else:
                    print("      找不到分类 %s，保持原值" % raw_cat)

        description = session._form_multiline(
            3, "描述", "Enter 保留原值，多行；空行结束", item.description, total=5
        )
        goal = session._form_goal(item.goal, total=5)

        rules: list[TaskInterceptRuleInput] = [
            TaskInterceptRuleInput(
                enabled=rule.enabled,
                action=rule.action,
                kind=rule.kind,
                pattern=rule.pattern,
                note=rule.note,
            )
            for rule in item.intercept_rules
        ]
        print("[5/5] 拦截规则  b <域名/IP> 追加拦截 / a 追加允许；直接 Enter 保留现有规则")
        for rule in rules:
            print("        (现有) %s %s" % (rule.action, rule.pattern))
        while True:
            raw_rule = session._form_line().strip()
            if not raw_rule:
                break
            action = "block"
            pattern = raw_rule
            if " " in raw_rule:
                head, rest_text = raw_rule.split(None, 1)
                if head.lower() in ("b", "block"):
                    action, pattern = "block", rest_text
                elif head.lower() in ("a", "allow"):
                    action, pattern = "allow", rest_text
            pattern = pattern.strip()
            if not pattern:
                continue
            rule = TaskInterceptRuleInput(
                enabled=True,
                action=action,
                kind=session._rule_kind(pattern),
                pattern=pattern,
                note="console edit",
            )
            rules.append(rule)
            print("        + %s %s (%s)" % (action, pattern, rule.kind))

        answer = session._form_ask("→ 保存修改？[Y/n]: ").strip().lower()
        if answer not in ("", "y", "yes", "1", "true"):
            return "已取消，未修改"
    except Exception as exc:  # noqa: BLE001 - _FormCancel 也走这里
        if type(exc).__name__ == "_FormCancel":
            print("")
            return "已取消，未修改"
        return "编辑失败: %s: %s" % (type(exc).__name__, str(exc)[:150])

    item = session.db.patch_task_template(
        item.id,
        TaskTemplatePatch(
            name=name,
            description=description,
            goal=goal,
            category_id=category_id,
            set_category_id=True,
            intercept_rules=rules,
            set_intercept_rules=True,
        ),
    )
    return "已更新模板 #%d  %s（规则 %d 条）" % (
        item.id,
        item.name,
        len(item.intercept_rules),
    )


def _rename(session: Any, rest: list[str]) -> str:
    if len(rest) < 3:
        return "用法: templates rename <id> <新名称>"
    from rnet.db.task_templates import TaskTemplatePatch

    item = session.db.patch_task_template(
        int(str(rest[1]).lstrip("#")),
        TaskTemplatePatch(name=" ".join(rest[2:]).strip()),
    )
    return "已重命名模板 #%d -> %s" % (item.id, item.name)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if cmd != "templates":
        return None
    sub = rest[0].lower() if rest else ""
    try:
        if sub in ("", "list"):
            return _list(session)
        if sub == "show":
            if len(rest) < 2:
                return "用法: templates show <id>"
            return _show(session, rest[1])
        if sub == "apply":
            if len(rest) < 2:
                return "用法: templates apply <id>"
            return _apply(session, rest[1])
        if sub == "save":
            return _save(session, rest)
        if sub == "edit":
            if len(rest) < 2:
                return "用法: templates edit <id>"
            return _edit(session, rest[1])
        if sub == "rename":
            return _rename(session, rest)
        if sub == "rm":
            if len(rest) < 2:
                return "用法: templates rm <id>"
            removed = session.db.delete_task_template(int(str(rest[1]).lstrip("#")))
            return ("已删除模板 #%s" % rest[1]) if removed else ("没有模板 #%s" % rest[1])
        return "用法: " + HELP["templates"]
    except ValueError:
        return "id 必须是数字"
    except Exception as exc:  # noqa: BLE001
        return "模板操作失败: %s: %s" % (type(exc).__name__, str(exc)[:150])


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict | None:
    if cmd != "templates":
        return None
    sub = rest[0].lower() if rest else ""
    if sub in ("", "list"):
        return {
            "view": "templates",
            "templates": [item.to_dict() for item in session.db.list_task_templates() or []],
        }
    if sub == "show" and len(rest) >= 2:
        item = session.db.get_task_template(int(str(rest[1]).lstrip("#")))
        return {
            "view": "templates",
            "template": item.to_dict() if item is not None else None,
        }
    return None