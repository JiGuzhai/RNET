"""所有视图：纯文本，交给 console 显示。

每个 ``view_*`` 返回一段字符串；参数都走 ``args``，支持
``--sort`` / ``--limit`` / ``--task`` 这类开关。
"""

from __future__ import annotations

from typing import Any

from . import config
from . import read
from . import term as termlib
from .table import Column, Table, num_col, text_col, time_col, yesno_col


# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------
def parse_args(args: list[str]) -> tuple[dict[str, str], list[str]]:
    """把 ``--k v`` 拆成字典，剩下的当位置参数。"""
    opts: dict[str, str] = {}
    rest: list[str] = []
    index = 0
    while index < len(args):
        item = args[index]
        if item.startswith("--"):
            key = item[2:]
            if "=" in key:
                key, value = key.split("=", 1)
                opts[key] = value
            elif index + 1 < len(args) and not args[index + 1].startswith("--"):
                opts[key] = args[index + 1]
                index += 1
            else:
                opts[key] = "1"
        else:
            rest.append(item)
        index += 1
    return opts, rest


def _tw(margin: int = 2) -> int:
    """表格总宽：跟随终端宽度（COLUMNS 可注入）。"""
    return max(40, termlib.term_width() - margin)


def _desc(text: Any, reserve: int = 20, minimum: int = 16) -> str:
    """描述列截断：吃终端剩余宽度，ASCII ``..`` 结尾。"""
    return termlib.truncate(text, max(minimum, termlib.term_width() - reserve))


def _limit(opts: dict[str, str], default: int = 0) -> int:
    try:
        return int(opts.get("limit", "0"))
    except ValueError:
        return default


def _sort(table: Table, opts: dict[str, str], default: str, known: set[str]) -> Table:
    key = opts.get("sort", default)
    if key not in known:
        key = default
    return table.sort(key, reverse=opts.get("reverse", "") in ("1", "true", "yes"))


# ---------------------------------------------------------------------------
# 总览
# ---------------------------------------------------------------------------
def view_dash(db, data_dir: str) -> str:
    ov = read.overview(db, data_dir)
    lines = ["data   " + config.display_path(data_dir), ""]
    tasks = Table(
        [num_col("id", "id", 6), text_col("status", "status", 9), time_col("created", "created"), text_col("goal", "goal", 0)]
    ).extend(ov["tasks"][-6:])
    lines.append("tasks       %d   %s" % (
        len(ov["tasks"]),
        "  ".join("%s=%d" % kv for kv in sorted(ov["task_status"].items())) or "-",
    ))
    if ov["tasks"]:
        # 表格是多行文本：必须拆成独立行再交给逐行截断，否则整块会被当成
        # 一行截掉，表头后面所有数据行都消失（tasks 只显示表头就是这个 bug）。
        lines.extend(tasks.render(total=_tw()).splitlines())
    lines.append("")
    # findings / traffic / agents / llm 是同一组摘要，彼此不留空行；
    # 上面与 tasks 表、下面与 conversations 表各用一个空行分隔。
    lines.append("findings    %d   %s" % (
        len(ov["findings"]),
        "  ".join("%s=%d" % kv for kv in sorted(ov["severity"].items())) or "-",
    ))
    tr = ov["traffic"]
    lines.append("traffic     %d exchanges   %d hosts   last %s" % (tr["total"], tr["hosts"], tr["last"]))
    lines.append("agents      %d   tools %d   mcp %d" % (ov["agents"], ov["tools"], ov["mcp"]))
    lines.append("llm         %d profiles   active %s" % (ov["profiles"], ov["active_profile"]))
    convs = ov["conversations"]
    if convs:
        lines.append("")
        lines.append("conversations")
        table = Table(
            [num_col("id", "id", 6), text_col("agent", "agent", 11), time_col("updated", "updated"), text_col("title", "title", 0)]
        ).extend(convs[-5:])
        lines.extend(table.render(total=_tw()).splitlines())
    width = termlib.term_width()
    return "\n".join(termlib.truncate(line, width) for line in lines)


# ---------------------------------------------------------------------------
# 任务
# ---------------------------------------------------------------------------
def view_tasks(db, args: list[str]) -> str:
    opts, _rest = parse_args(args)
    rows = read.tasks(db)
    status = opts.get("status", "")
    if status:
        rows = [r for r in rows if r["status"] == status]
    table = Table(
        [
            num_col("id", "id", 6),
            text_col("status", "status", 9),
            text_col("category", "category", 10),
            time_col("created", "created"),
            text_col("goal", "goal", 0),
        ]
    ).extend(rows)
    _sort(table, opts, "id", {"id", "status", "category", "created", "goal"})
    table.keep(_limit(opts))
    head = "%d tasks" % len(rows)
    if status:
        head += "   status=" + status
    if not table.rows:
        return head + "\n\n  -"
    return head + "\n\n" + table.render(total=_tw())


def view_task(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    if rest:
        task_id = int(rest[0].lstrip("#"))
    elif opts.get("id"):
        task_id = int(opts["id"].lstrip("#"))
    else:
        return "用法: task <id>"
    item = read.task(db, task_id)
    if not item:
        return "没有任务 t%d" % task_id
    lines = ["t%d  [%s]  %s" % (item["id"], item["status"], item["created"]), "     " + item["goal"], ""]

    goals = read.nodes(db, item["exp_id"], "goal", "text")
    if goals:
        table = Table([text_col("state", "state", 8), text_col("text", "goal", 60)]).extend(goals)
        lines.append("goals")
        lines.append(table.render(total=_tw()))
        lines.append("")

    intents = read.nodes(db, item["exp_id"], "intent", "summary")
    events, _cursor = read.activity(db, item["exp_id"], 0, 400)
    steps: dict[int, int] = {}
    for event in events:
        if event["node_id"]:
            steps[int(event["node_id"])] = steps.get(int(event["node_id"]), 0) + 1
    if intents:
        for row in intents:
            row["steps"] = steps.get(int(row["id"]), 0)
        table = Table(
            [
                num_col("id", "id", 6),
                text_col("state", "state", 8),
                num_col("steps", "steps", 6),
                text_col("text", "intent", 52),
            ]
        ).extend(intents)
        lines.append("intents")
        lines.append(table.render(total=_tw()))
        lines.append("")

    findings = read.findings(db, task_id=str(task_id))
    if findings:
        table = Table(
            [
                num_col("id", "id", 6),
                text_col("severity", "severity", 10),
                text_col("vulnclass", "class", 12),
                text_col("status", "status", 10),
                text_col("summary", "summary", 0),
            ]
        ).extend(findings)
        lines.append("findings")
        lines.append(table.render(total=_tw()))
        lines.append("")

    convs = [c for c in read.conversations(db, 200) if ("task#%d" % task_id) in c["title"]]
    if convs:
        table = Table([num_col("id", "id", 6), text_col("agent", "agent", 11), time_col("updated", "updated"), text_col("title", "title", 32)]).extend(convs)
        lines.append("conversations")
        lines.append(table.render(total=_tw()))
    return "\n".join(lines).rstrip()


def tree_text(db, task_id: int, conv_id: int = 0) -> str:
    item = read.task(db, task_id)
    if not item:
        return "没有任务 t%d" % task_id
    lines = ["t%d  [%s]  %s" % (item["id"], item["status"], item["created"]), "     " + item["goal"], ""]
    goals = read.nodes(db, item["exp_id"], "goal", "text")
    intents = read.nodes(db, item["exp_id"], "intent", "summary")
    events, _cursor = read.activity(db, item["exp_id"], 0, 400)
    by_node: dict = {}
    for event in events:
        by_node.setdefault(event["node_id"], []).append(event)

    lines.append("|-- goals")
    for goal in goals:
        lines.append("|   %-7s %s" % (goal["state"], termlib.truncate(goal["text"], max(16, termlib.term_width() - 14))))
    if not goals:
        lines.append("|   -")

    lines.append("|-- intents")
    for intent in intents:
        lines.append("|   #%-4d %-7s %s" % (intent["id"], intent["state"], termlib.truncate(intent["text"], max(16, termlib.term_width() - 20))))
        counts: dict[str, int] = {}
        for step in by_node.get(intent["id"], []):
            name = step["worker"] or "?"
            counts[name] = counts.get(name, 0) + 1
        for name, count in sorted(counts.items()):
            lines.append("|   |   %-10s %d steps" % (name, count))
    if not intents:
        lines.append("|   -")

    findings = read.findings(db, task_id=str(task_id))
    lines.append("|-- findings")
    for finding in findings:
        lines.append(
            "|   #%-4d %-9s %-10s %s"
            % (finding["id"], finding["severity"], finding["vulnclass"], termlib.truncate(finding["summary"], max(16, termlib.term_width() - 34)))
        )
    if not findings:
        lines.append("|   -")

    if conv_id:
        lines.append("`-- c%d" % conv_id)
        for message in read.messages(db, conv_id, 30):
            role = {"user": "you", "assistant": "agent", "tool": "tool"}.get(message["role"], message["role"])
            lines.append("    %-6s %s" % (role, termlib.truncate(message["text"].replace("\n", " "), max(16, termlib.term_width() - 16))))
    return "\n".join(lines)


def tail_lines(db, task_id: int, n: int = 200, *, only_errors: bool = False, pattern: str = "") -> list[str]:
    item = read.task(db, task_id)
    if not item:
        return []
    events, _cursor = read.activity(db, item["exp_id"], 0, n)
    out = []
    for event in events:
        if only_errors and not event["is_error"]:
            continue
        if pattern and pattern.lower() not in (event["summary"] + event["tool"]).lower():
            continue
        out.append(
            "%s %-8s %-9s %s"
            % (
                "!" if event["is_error"] else " ",
                event["time"][-5:],
                termlib.truncate(event["tool"] or event["kind"], 9),
                termlib.truncate(event["summary"].replace("\n", " "), max(16, termlib.term_width() - 30)),
            )
        )
    return out


# ---------------------------------------------------------------------------
# 漏洞
# ---------------------------------------------------------------------------
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def view_findings(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    task_filter = opts.get("task", rest[0] if rest else "")
    sev = opts.get("sev", opts.get("severity", ""))
    rows = read.findings(db, task_id=task_filter)
    if sev:
        rows = [r for r in rows if r["severity"] == sev]
    table = Table(
        [
            num_col("id", "id", 6),
            text_col("severity", "severity", 10),
            text_col("vulnclass", "class", 12),
            text_col("status", "status", 10),
            text_col("summary", "summary", 0),
        ]
    ).extend(rows)
    sort_key = opts.get("sort", "id")
    if sort_key == "severity":
        table.rows.sort(key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), -int(r["id"])))
    else:
        _sort(table, opts, "id", {"id", "severity", "class", "vulnclass", "status", "summary"})
    table.keep(_limit(opts))
    head = "%d findings" % len(rows)
    if task_filter:
        head += "   task #" + str(task_filter)
    if sev:
        head += "   sev=" + sev
    if not table.rows:
        return head + "\n\n  -"
    return head + "\n\n" + table.render(total=_tw())


# ---------------------------------------------------------------------------
# 流量
# ---------------------------------------------------------------------------
def view_traffic(db, args: list[str], data_dir: str) -> str:
    opts, rest = parse_args(args)
    host_filter = opts.get("host", rest[0] if rest else "")
    summary = read.traffic_summary(data_dir)
    hosts = read.traffic_hosts(data_dir, 200)
    if host_filter:
        hosts = [h for h in hosts if host_filter.lower() in h["host"].lower()]
    table = Table([text_col("host", "host", 0), num_col("count", "hits", 6)]).extend(hosts)
    table.keep(_limit(opts))
    lines = [
        "%d exchanges   %d hosts   last %s" % (summary["total"], summary["hosts"], summary["last"]),
        "",
    ]
    lines.append(table.render(total=_tw()) if table.rows else "  -")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 会话
# ---------------------------------------------------------------------------
def view_convs(db, args: list[str]) -> str:
    opts, _rest = parse_args(args)
    rows = read.conversations(db, 200)
    table = Table(
        [
            num_col("id", "id", 6),
            text_col("agent", "agent", 11),
            time_col("updated", "updated"),
            text_col("title", "title", 0),
        ]
    ).extend(rows)
    _sort(table, opts, "id", {"id", "agent", "updated", "title"})
    table.keep(_limit(opts))
    if not table.rows:
        return "no conversations"
    return "%d conversations\n\n%s" % (len(rows), table.render(total=_tw()))


def view_conv(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    if not rest:
        return "用法: conv <id>"
    conv_id = int(rest[0].lstrip("#"))
    messages = read.messages(db, conv_id, 200)
    if not messages:
        return "c%d 没有消息" % conv_id
    lines = ["c%d   %d messages" % (conv_id, len(messages)), ""]
    for message in messages:
        role = {"user": "you", "assistant": "agent", "tool": "tool"}.get(message["role"], message["role"])
        text = message["text"].replace("\n", " ")
        lines.append("%-6s %-5s %s" % (role, message["time"][-5:], termlib.truncate(text, max(16, termlib.term_width() - 20))))
        # 摘要会被截断；有 detail 时整段缩进展示，正文不截断。
        detail = str(message.get("detail") or "").strip("\n")
        if detail.strip():
            for line in detail.splitlines():
                lines.append("       | " + line if line.strip() else "       |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 配置类
# ---------------------------------------------------------------------------
def view_agents(db, _args: list[str]) -> str:
    rows = read.agents(db)
    table = Table(
        [
            text_col("key", "key", 12),
            text_col("name", "name", 12),
            text_col("role", "role", 11),
            yesno_col("enabled", "on", 4),
            yesno_col("web_search", "web", 4),
        ]
    ).extend(rows)
    if not rows:
        return "no agents"
    return "%d agents\n\n%s" % (len(rows), table.render())


def view_tools(db, args: list[str]) -> str:
    opts, _rest = parse_args(args)
    rows = read.tools(db, bool(opts.get("off")))
    if not rows:
        return "no tools"
    table = Table(
        [
            text_col("key", "key", 24),
            yesno_col("on", "on", 4),
            text_col("name", "description", 52),
        ]
    ).extend(rows)
    return "%d tools\n\n%s" % (len(rows), table.render())


def view_prompts(db, _args: list[str]) -> str:
    rows = read.prompts(db)
    table = Table(
        [
            text_col("key", "key", 12),
            text_col("name", "name", 12),
            num_col("chars", "chars", 7),
            text_col("src", "from", 8),
        ]
    ).extend(rows)
    if not rows:
        return "no prompts"
    return "%d prompts (db current)\n\n%s" % (len(rows), table.render())


#: ``settings`` 视图列出的全部可调项。
#:
#: 分三组：抓包/搜索（面向使用者）、拦截判定与重试（运维）、调度与行编辑器。
#: 代码里读取的 key 都收在这里，避免「能 set 但看不见当前值」。
SETTING_KEYS = (
    # 抓包 / 搜索
    "traffic_capture",
    "agent_traffic_binding",
    "web_search_enabled",
    "web_search_backend",
    "brave_search_api_key",
    "tavily_search_api_key",
    "global_proxy",
    "web_search_proxy",
    # 拦截判定（LLM judge）
    "llm_judge_enabled",
    "llm_judge_profile_id",
    "llm_judge_prompt",
    "llm_judge_fail_action",
    "llm_judge_timeout_seconds",
    "llm_judge_ask_timeout_action",
    "llm_judge_ask_timeout_seconds",
    "llm_retry_policy",
    "intercept_enabled_tools",
    # 调度 / 界面
    "task_concurrency_enabled",
    "task_concurrency_limit",
    "workers",
    "workers.concurrency",
    "workers.queue_max",
    "budget.agent_turns",
    "budget.worker_turns",
    "tui_line_editor",
)


def view_settings(db, _args: list[str]) -> str:
    rows = []
    for key in SETTING_KEYS:
        value, ok = db.get_setting(key)
        shown = str(value) if ok and str(value).strip() else "-"
        if "key" in key and shown != "-":
            shown = "..." + shown[-4:]
        rows.append({"key": key, "value": shown})
    table = Table([text_col("key", "key", 34), text_col("value", "value", 30)]).extend(rows)
    return "settings\n\n" + table.render()


def view_llm(db, _args: list[str]) -> str:
    rows = [
        {
            "id": item["id"],
            "on": bool(item["active"]),
            "name": item["name"] or "-",
            "format": item["format"] or "-",
            "model": item["model"] or "-",
            "base_url": item["base_url"] or "-",
        }
        for item in read.llm_profiles(db)
    ]
    if not rows:
        return "no llm profiles"
    table = Table(
        [
            Column("on", "*", width=2, fmt=lambda raw: "*" if raw else " "),
            num_col("id", "id", 5),
            text_col("name", "name", 16),
            text_col("format", "format", 8),
            text_col("model", "model", 18),
            text_col("base_url", "base_url", 34),
        ]
    ).extend(rows)
    return "%d profiles\n\n%s" % (len(rows), table.render(total=_tw()))


# ---------------------------------------------------------------------------
# 资产图 / 公司 / 执行流
# ---------------------------------------------------------------------------
def view_assets(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    task_id = int((rest[0] if rest else opts.get("task", "0")).lstrip("#") or 0)
    if not task_id:
        rows = read.tasks(db)
        if not rows:
            return "没有任务"
        task_id = int(rows[-1]["id"])
    if opts.get("summary"):
        from . import asset_graph

        return asset_graph.render_summary(db, task_id, _limit(opts) or 1000)
    typ = opts.get("type", "")
    data = read.assets(db, task_id, typ, _limit(opts) or 100)
    lines = [
        "t%d  assets" % task_id,
        "",
        "untested  %d" % len(data["untested"]),
    ]
    if data["untested"]:
        table = Table(
            [num_col("id", "id", 6), text_col("type", "type", 12), text_col("label", "label", 0)]
        ).extend(data["untested"])
        lines.append(table.render(total=_tw()))
    else:
        lines.append("  -")

    lines.append("")
    lines.append("task scope  %d" % len(data["scope"]))
    if data["scope"]:
        table = Table(
            [text_col("kind", "kind", 12), text_col("value", "value", 0), text_col("reason", "reason", 0)]
        ).extend(data["scope"])
        lines.append(table.render(total=_tw()))
    else:
        lines.append("  -")
    return "\n".join(lines)


def view_scope(db, args: list[str]) -> str:
    """本任务的测试范围（授权边界）。"""
    opts, rest = parse_args(args)
    task_id = int((rest[0] if rest else opts.get("task", "0")).lstrip("#") or 0)
    if not task_id:
        rows = read.tasks(db)
        if not rows:
            return "没有任务"
        task_id = int(rows[-1]["id"])
    data = read.assets(db, task_id, opts.get("type", ""), 1)
    scope = data.get("scope") or []
    if not scope:
        return "t%d scope\n\n  -" % task_id
    table = Table(
        [
            text_col("kind", "kind", 12),
            text_col("value", "value", 44),
            text_col("reason", "reason", 22),
        ]
    ).extend(scope)
    return "t%d scope  %d 条\n\n%s" % (task_id, len(scope), table.render(total=_tw()))


def view_asset_graph(db, args: list[str]) -> str:
    """资产图：``assetgraph [task] [--dot]``。"""
    from . import asset_graph

    opts, rest = parse_args(args)
    task_id = int((rest[0] if rest else opts.get("task", "0")).lstrip("#") or 0)
    limit = _limit(opts) or 200
    if opts.get("dot"):
        return asset_graph.render_dot(db, task_id, limit)
    out = asset_graph.render_tree(db, task_id, limit)
    return ("t%d asset graph\n\n" % task_id + out) if task_id else out


def view_companies(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    query = opts.get("q", rest[0] if rest else "")
    rows = read.companies(db, query)
    if not rows:
        return "no companies"
    lines = ["%d companies" % len(rows), ""]
    for item in rows:
        lines.append("t%d  %s   assets=%d" % (item["id"], item["name"], item["assets"]))
        for scope in item["scope"][:12]:
            lines.append("    - " + scope)
        if not item["scope"]:
            lines.append("    -")
    return "\n".join(lines)


def view_traces(db, args: list[str]) -> str:
    opts, rest = parse_args(args)
    task_id = int((rest[0] if rest else opts.get("task", "0")).lstrip("#") or 0)
    node_id = int(opts.get("node", "0") or 0)
    if not task_id:
        rows = read.tasks(db)
        if not rows:
            return "没有任务"
        task_id = int(rows[-1]["id"])
    rows = read.traces(db, task_id, node_id, _limit(opts) or 60)
    if not rows:
        return "no traces"
    head = "t%d traces" % task_id
    if node_id:
        head += "   node #%d" % node_id
    table = Table(
        [
            text_col("id", "id", 8),
            text_col("worker", "worker", 10),
            text_col("tool", "tool", 10),
            text_col("summary", "summary", 52),
        ]
    ).extend(
        [
            {
                "id": "a%d" % int(row["id"]),
                "worker": ("!" if row["is_error"] else " ") + termlib.truncate(row["worker"], 9),
                "tool": termlib.truncate(row["tool"], 10),
                "summary": termlib.truncate(row["summary"].replace("\n", " "), max(16, termlib.term_width() - 30)),
            }
            for row in rows
        ]
    )
    return head + "\n\n" + table.render(total=_tw())


# ---------------------------------------------------------------------------
# 双图可视化
# ---------------------------------------------------------------------------
KIND_ORDER = ("goal", "intent", "fact", "finding", "digest", "hint")


def _graph_index(data: dict) -> tuple[dict, dict, dict]:
    nodes = {int(n["id"]): n for n in data["nodes"]}
    outgoing: dict = {}
    incoming: dict = {}
    for edge in data["edges"]:
        outgoing.setdefault(edge["src"], []).append(edge)
        incoming.setdefault(edge["dst"], []).append(edge)
    return nodes, outgoing, incoming


def view_graph(db, args: list[str]) -> str:
    """把探索图渲染成树；``--dot`` 输出 Graphviz。"""
    opts, rest = parse_args(args)
    task_id = int((rest[0] if rest else opts.get("task", "0")).lstrip("#") or 0)
    if not task_id:
        tasks_now = read.tasks(db)
        if not tasks_now:
            return "没有任务"
        task_id = int(tasks_now[-1]["id"])
    data = read.graph(db, task_id)
    if opts.get("format") == "dot" or opts.get("dot"):
        return _graph_dot(data, task_id)
    return _graph_ascii(data, task_id)


def _graph_dot(data: dict, task_id: int) -> str:
    lines = ['digraph task_%d {' % task_id, "  rankdir=LR;", '  node [shape=box, fontname="monospace"];']
    styles = {
        "goal": "color=blue",
        "intent": "color=green",
        "fact": "color=black",
        "finding": "color=red",
        "hint": "color=orange",
        "digest": "color=gray",
    }
    for node in data["nodes"]:
        label = "t%d %s\n%s" % (
            node["id"], node["state"],
            termlib.truncate(node["text"], 40).replace('"', "'"))
        lines.append(
            '  n%d [label="%s", %s];'
            % (node["id"], label.replace("\n", "\\n"), styles.get(node["kind"], ""))
        )
    for edge in data["edges"]:
        lines.append('  n%d -> n%d [label="%s"];' % (edge["src"], edge["dst"], edge["rel"]))
    lines.append("}")
    return "\n".join(lines)


def _graph_ascii(data: dict, task_id: int) -> str:
    item = data["task"] or {}
    nodes, outgoing, _incoming = _graph_index(data)
    by_kind: dict = {}
    for node in data["nodes"]:
        by_kind.setdefault(node["kind"], []).append(node)

    counts = "  ".join("%s=%d" % (k, len(by_kind.get(k, []))) for k in KIND_ORDER if by_kind.get(k))
    lines = [
        "t%d  [%s]  %s" % (task_id, item.get("status", "?"), termlib.truncate(item.get("goal", ""), max(20, termlib.term_width() - 20))),
        "graph: " + (counts or "empty") + "   edges=%d" % len(data["edges"]),
        "",
    ]

    def show(node: dict, prefix: str, last: bool) -> None:
        marker = "`- " if last else "|- "
        lines.append(
            "%s%s#%d [%s] %s" % (prefix, marker, node["id"], node["state"], termlib.truncate(node["text"], max(20, termlib.term_width() - 20)))
        )
        children = [e for e in outgoing.get(node["id"], []) if e["dst"] in nodes]
        for index, edge in enumerate(children):
            child = nodes[edge["dst"]]
            show(child, prefix + ("   " if last else "|  "), index == len(children) - 1)

    has_incoming = {e["dst"] for e in data["edges"]}
    roots = [
        n for n in data["nodes"]
        if n["kind"] in ("goal", "intent", "fact") and n["id"] not in has_incoming
    ]
    if not roots:
        roots = by_kind.get("goal", []) + by_kind.get("intent", [])[:5]
    for index, root in enumerate(roots[:20]):
        show(root, "", index == len(roots[:20]) - 1)

    orphans = [
        n for n in data["nodes"]
        if n["kind"] in ("fact", "finding", "hint", "digest")
        and n["state"] != "origin"
        and not any(e["dst"] == n["id"] for e in data["edges"])
    ]
    if orphans:
        lines.append("")
        lines.append("未连到意图的节点:")
        for node in orphans[:15]:
            lines.append("  #%d [%s/%s] %s" % (
                node["id"], node["kind"], node["state"],
                termlib.truncate(node["text"], max(20, termlib.term_width() - 20))))
    if not data["nodes"]:
        lines.append("  -")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 帮助
# ---------------------------------------------------------------------------
def view_help(module_help: dict[str, str] | None = None) -> str:
    """命令总览；``module_help`` 非空时追加 ``[ modules ]`` 分组。"""
    text = """\
dash                      总览
tasks                     任务列表        --status X --sort K --limit N
task <id>                 任务详情
watch <id>                实时监视任务
say <文本>                对当前任务说话
to <conv> say <文本>      对指定会话说话
new <目标>                新建任务        -f <文件> 读目标
stop <id> / rm <id>       停止 / 删除
findings                  漏洞            --task ID --sev X --sort severity
traffic                   流量            --host X --limit N
convs / conv <id>         会话列表 / 会话内容
agents / tools / prompts  智能体 / 工具 / 提示词
settings / set <k> <v>    开关
llm [use <id>] [test]     LLM 配置
report [task]             导出报告
save <文件>               把当前屏幕存成文本
clear                     清屏
back                      返回上一个视图
refresh                   重画
help [命令]               帮助
quit                      退出"""
    if module_help:
        extra = ["", "[ modules ]"]
        for name in sorted(module_help):
            extra.append("%-26s %s" % (name, termlib.truncate(str(module_help[name]), max(20, termlib.term_width() - 30))))
        text = text + "\n" + "\n".join(extra)
    return text