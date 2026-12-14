#!/usr/bin/env python
r"""rnet 控制台 —— 终端程序（无侧栏，命令行驱动）。

    python console.py              清屏重画模式
    python console.py --plain      行式（保留滚动缓冲，适合管道）

启动顺序：逐步打印环境检查 → banner → 命令提示符。

命令（``help`` 看全部）::

    dash / tasks / task <id> / watch <id>
    say / to <conv> say / new / stop / rm
    findings / traffic / convs / conv <id>
    agents / tools / prompts / settings / llm
    set / get / report / save / back / refresh / quit
"""

from __future__ import annotations

import difflib
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from core import config, read, views  # noqa: E402
from core import ids  # noqa: E402
from core import term as termlib  # noqa: E402

# ---------------------------------------------------------------------------
# 命令元数据
# ---------------------------------------------------------------------------
HELP: dict[str, str] = {
    "dash": "总览：任务/漏洞/流量/智能体计数",
    "tree": "任务/会话目录树。tree 全量；tree t<id> 收起/展开任务；tree c<id> 展开/收起会话",
    "info": "条目详情。info t<id>（任务）/ info c<id>（会话）/ info a<id>（activity）/ info x<id>（执行流）",
    "cd": "进入会话 cd c<id>；进入执行流 cd x<id>（也可 cd <id> 进会话）",
    "title": "改标题。title t<id> <标题> / title c<id> <标题>",
    "tasks": "任务列表。--status X 按状态筛，--sort K 排序，--limit N 限制条数",
    "task": "任务详情：目标/意图/漏洞/会话。用法 task <id>",
    "open": "打开任务详情（同 task <id>）。用法 open <id>",
    "watch": "实时监视任务。用法 watch <id>，Ctrl-C 回到提示符",
    "say": "对当前任务的主 agent 说话（真跑一轮）。用法 say <文本>",
    "to": "对指定会话说话。用法 to <conv> say <文本>",
    "new": "新建任务。new 是交互表单（目标必填）；new \"<目标>\" 一步建；new -f <文件>",
    "stop": "停止任务。用法 stop <id>",
    "rm": "删除任务（会确认）。用法 rm <id>",
    "findings": "漏洞列表。--task ID，--sev X，--sort severity",
    "traffic": "录到的流量。--host X，--limit N",
    "graph": "双图可视化。graph [task] [--dot] 树形/Graphviz",
    "assets": "资产覆盖。assets [task] --type X：未测资产 + 任务范围",
    "assetgraph": "资产图。assetgraph [task] [--dot]",
    "companies": "公司范围列表。companies [关键词]",
    "company": "建公司并加范围。company add <名称> <范围行...>",
    "scope": "本任务的测试范围。scope [task]",
    "traces": "执行流。traces [task] --node ID",
    "convs": "会话列表",
    "conv": "会话内容。用法 conv <id>",
    "agents": "智能体列表",
    "tools": "工具列表。--off 只看关闭的",
    "prompts": "提示词长度（db 优先，回落到内置）",
    "settings": "运行时开关",
    "llm": "LLM 配置。llm use <id> 切换，llm test 测连通",
    "set": "改开关。用法 set <key> <value>",
    "get": "读开关。用法 get <key>",
    "retest": "对漏洞发起复测并跑一轮 retester。用法 retest <finding_id>",
    "report": "导出任务报告（默认单文件 HTML；--md 输出 Markdown）。用法 report [task_id] [--md]",
    "save": "把当前视图存成文本。用法 save <文件>",
    "json": "切换 JSON 输出。json on / json off",
    "clear": "清屏",
    "back": "返回上一个视图",
    "refresh": "重画当前视图",
    "help": "帮助。help <命令> 看单条",
    "quit": "退出",
}

#: 单条 help 的示例（没收录的命令用通用两条）。
EXAMPLES: dict[str, list[str]] = {
    "tree": ["tree", "tree t224", "tree c37"],
    "info": ["info t224", "info x224", "info c38", "info a6577"],
    "cd": ["cd c38", "cd x219"],
    "title": ["title t224 授权渗透测试", "title c37 复测 #53"],
    "tasks": ["tasks", "tasks --status running --limit 10"],
    "task": ["task 224", "task 224 --limit 50"],
    "watch": ["watch 224"],
    "open": ["open 224"],
    "stop": ["stop 224"],
    "rm": ["rm 224"],
    "findings": ["findings --task 224", "findings --sev medium"],
    "traffic": ["traffic --host example.com --limit 20"],
    "graph": ["graph 224", "graph 224 --dot"],
    "assets": ["assets 224", "assets 224 --type endpoint"],
    "scope": ["scope 224"],
    "traces": ["traces 224", "traces 224 --node 1221"],
    "report": ["report 224", "report 224 --md"],
    "retest": ["retest 53"],
    "weap": ["weap list", "weap config --list"],
    "company": ["company add demo 10.0.0.0/24", "company list"],
    "llm": ["llm", "llm test"],
    "help": ["help task", "help --all"],
    "set": ["set web_search_enabled true"],
    "get": ["get global_proxy"],
}

#: 参数补全用的常用 flag（按命令声明）。
FLAGS: dict[str, list[str]] = {
    "task": ["--limit N"],
    "tasks": ["--status", "--sort", "--limit", "--archived"],
    "findings": ["--task", "--sev", "--sort"],
    "traffic": ["--host", "--limit"],
    "assets": ["--type", "--task"],
    "traces": ["--node", "--limit"],
    "graph": ["--dot", "--format"],
    "assetgraph": ["--dot"],
    "report": ["--md"],
    "retest": ["--finding", "--status"],
    "conv": ["--limit"],
}


def _parse_node_id(raw: Any) -> int:
    """解析节点 id：接受 ``224`` / ``t224`` / ``c38`` / ``a6577`` /
    ``tsk#224`` / ``conv#38`` / ``#38``。"""
    text = str(raw or "").strip().lower()
    for prefix in ("tsk#", "conv#", "#"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    else:
        if len(text) > 1 and text[0] in ("t", "c", "a") and text[1:].isdigit():
            text = text[1:]
    return int(text)


#: 这些命令的 id 参数接受 ``t<N>`` / ``c<N>`` 复合编号（统一剥成数字）。
_ID_COMMANDS = frozenset(
    {
        "task", "open", "watch", "stop", "rm", "report", "traces", "graph",
        "assets", "scope", "assetgraph", "conv", "to", "findings",
    }
)


def _normalize_id_tokens(rest: list[str]) -> list[str]:
    """把 ``t224``/``c38`` 这类复合编号剥成裸数字，供老命令复用。"""
    out: list[str] = []
    for token in rest:
        text = str(token)
        if len(text) > 1 and text[0].lower() in ("t", "c") and text[1:].isdigit():
            out.append(text[1:])
        else:
            out.append(text)
    return out


def _compact_help() -> str:
    """一屏总览：按组压行（help --all 才是全量）。"""
    return "\n".join(
        [
            "rnet 命令   help <cmd> 看单条 · help --all 看全部",
            "",
            "树/详情   tree t<id>|c<id> / info t<id>|c<id>|a<id>|x<id> / cd c<id>|x<id> / title t<id>|c<id> <文本>",
            "任务      tasks / task <id> / open <id> / watch <id> / stop <id> / say <文本> / to <conv> say / new <目标> / rm <id>",
            "总览/图   dash / graph / assetgraph / traces",
            "资产      assets / scope / companies / company",
            "发现      findings / traffic / convs / conv <id> / report / retest",
            "智能体    agents / tools / prompts",
            "配置      settings / set / get / llm / weap / help",
            "其他      json / save / clear / back / refresh / quit",
            "编号      t<id>=任务  c<id>=会话  a<id>=activity  x<id>=执行流；命令里也可写裸数字",
            "",
            "示例      task 224   |   tasks --status running   |   weap config --list",
        ]
    )

#: 命令模块（core/cmds/*.py）提供的 help；内置命令优先。
from core import cmds as _cmds  # noqa: E402

_owned_cmds = _cmds.owned_commands()
for _module_cmd, _module_help in _cmds.help_entries().items():
    if _module_cmd in _owned_cmds:
        # 整条命令被模块接管：help 用模块文案覆盖内置。
        HELP[_module_cmd] = _module_help
    else:
        HELP.setdefault(_module_cmd, _module_help)


ALIASES: dict[str, str] = {
    "ls": "tasks",
    "dashboard": "dash",
    "f": "findings",
    "t": "traffic",
    "c": "convs",
    "q": "quit",
    "exit": "quit",
    "?": "help",
    "reload": "refresh",
    "r": "refresh",
    "view": "conv",
}

#: 主视图（有 body 渲染的）
VIEW_COMMANDS = {
    "dash",
    "tasks",
    "task",
    "watch",
    "findings",
    "traffic",
    "graph",
    "assets",
    "assetgraph",
    "scope",
    "companies",
    "traces",
    "convs",
    "conv",
    "agents",
    "tools",
    "prompts",
    "settings",
    "llm",
    "help",
}


class _FormCancel(Exception):
    """表单里 Ctrl-C / EOF：取消建任务（不建任何东西）。"""


def _fmt_minutes(seconds: int) -> str:
    if seconds <= 0:
        return "不限"
    return "%d 分钟" % (seconds // 60)


class Session:
    """命令解析 + 视图状态。"""

    def __init__(self, rt, plain: bool = False) -> None:
        self.rt = rt
        self.db = rt.db
        self.data_dir = rt.data_dir
        self.plain = plain
        self.view = "tree"
        self.arg: list[str] = []
        self.task_id = 0
        self.conv_id = 0
        #: 目录树的展开状态：被收起的分支任务 / 被展开的会话（看最近消息）。
        self.tree_collapsed: set[int] = set()
        self.tree_expanded: set[int] = set()
        self.json_mode = False
        self.status = ""
        self.stack: list[tuple] = []
        self._task_states: dict[int, str] = {}
        self.on_notice = None
        #: 由 run_tui 注入：确认框 / 转圈
        self.confirm_fn = None
        self.busy_fn = None
        #: 自由文本输入钩子（TUI 注入 term.ask_text；None=模块自己用 input()）。
        #: 命令模块需要「输入一段文本」的确认（如 traffic rm --all 输入 DELETE）时用它。
        self.input_fn = None
        #: 流式输出钩子（TUI 可换成不打断画面的写函数；None=直接写 stdout）。
        self.stream_fn = None

    # ---------------------------------------------------------------- 顶栏
    def header(self) -> str:
        label = self._proxy_label()
        parts = ["rnet", "proxy " + label, time.strftime("%H:%M:%S")]
        if self.task_id:
            parts.append("watch #%d" % self.task_id)
        return "  ".join(parts)

    def _proxy_label(self) -> str:
        """顶栏的代理标签：优先显示实际监听地址（不是 ``:0``）。

        抓包关时代理仍在监听（只是 agent 不走它），用 ``(capture off)`` 标出来，
        避免把「有端口」误读成「抓包已开」。
        """
        try:
            listen = str(self.rt.proxy_listen_addr() or "")
        except Exception:  # noqa: BLE001 - 测试替身没有这个方法
            listen = ""
        routing = ""
        try:
            routing = str(self.rt.proxy_addr or "")
        except Exception:  # noqa: BLE001
            routing = ""
        if listen:
            return listen if routing else listen + " (capture off)"
        return routing or "off"

    def foot(self) -> str:
        base = "help   ctrl-c quit"
        if self.status:
            return self.status + "   " + base
        return base

    # ---------------------------------------------------------------- 渲染
    def render(self) -> str:
        if self.json_mode and self.view != "help":
            return self._render_json()
        try:
            return self._render_view()
        except Exception as exc:  # noqa: BLE001
            return "view error: %s: %s" % (type(exc).__name__, str(exc)[:200])

    def _render_view(self) -> str:
        view = self.view
        if view == "tree":
            from core import tree as treeview

            return treeview.render(
                self.db,
                collapsed_tasks=self.tree_collapsed,
                expanded_convs=self.tree_expanded,
            )
        if _cmds.owns_full(view) and not self.json_mode:
            handled, text = _cmds.dispatch_full(self, view, list(self.arg))
            if handled and text is not None:
                return text
        if view == "dash":
            return views.view_dash(self.db, self.data_dir)
        if view == "tasks":
            return views.view_tasks(self.db, self.arg)
        if view == "task":
            return views.view_task(self.db, self.arg)
        if view == "watch":
            if not self.task_id:
                return "先 watch <id>"
            tree = views.tree_text(self.db, self.task_id, self.conv_id)
            tail = views.tail_lines(self.db, self.task_id, 200)
            body = tree + "\n\n-- activity " + "-" * 34 + "\n" + "\n".join(tail[-40:])
            return body
        if view == "findings":
            return views.view_findings(self.db, self.arg)
        if view == "traffic":
            return views.view_traffic(self.db, self.arg, self.data_dir)
        if view == "graph":
            return views.view_graph(self.db, self.arg)
        if view == "assets":
            return views.view_assets(self.db, self.arg)
        if view == "scope":
            return views.view_scope(self.db, self.arg)
        if view == "assetgraph":
            return views.view_asset_graph(self.db, self.arg)
        if view == "companies":
            return views.view_companies(self.db, self.arg)
        if view == "traces":
            return views.view_traces(self.db, self.arg)
        if view == "convs":
            return views.view_convs(self.db, self.arg)
        if view == "conv":
            return views.view_conv(self.db, self.arg)
        if view == "agents":
            return views.view_agents(self.db, self.arg)
        if view == "tools":
            return views.view_tools(self.db, self.arg)
        if view == "prompts":
            return views.view_prompts(self.db, self.arg)
        if view == "settings":
            return views.view_settings(self.db, self.arg)
        if view == "llm":
            return views.view_llm(self.db, self.arg)
        if view == "help":
            return _compact_help()
        return views.view_dash(self.db, self.data_dir)

    def _task_id(self) -> int:
        """当前视图针对的 task id：显式参数 > 当前 watch/task 的任务 > 最新任务。"""
        from core.views import parse_args

        opts, rest = parse_args(self.arg)
        raw = rest[0] if rest else opts.get("task", "0")
        try:
            task_id = int(str(raw).lstrip("#") or 0)
        except (TypeError, ValueError):
            task_id = 0
        if not task_id:
            task_id = int(self.task_id or 0)
        if not task_id:
            rows = read.tasks(self.db)
            task_id = int(rows[-1]["id"]) if rows else 0
        return task_id

    def _render_json(self) -> str:
        """把当前视图的数据导成 JSON，方便接到脚本里。

        覆盖 ``dash/tasks/task/findings/traffic/convs/conv/agents/tools/
        prompts/settings/llm/graph/assetgraph/assets/scope/traces``。
        """
        from core.views import SETTING_KEYS, parse_args

        view = self.view
        if _cmds.owns_full(view):
            module_payload = _cmds.json_payload(self, view, self.arg)
            if module_payload is not None:
                return json.dumps(
                    module_payload, ensure_ascii=False, indent=2, default=str
                )
        opts, _rest = parse_args(self.arg)
        payload: dict = {"view": view}

        if view in ("tasks", "dash"):
            payload["tasks"] = read.tasks(self.db)
        if view in ("findings", "dash", "task"):
            payload["findings"] = read.findings(
                self.db, task_id=str(self.task_id) if self.task_id else ""
            )
        if view == "traffic":
            payload["summary"] = read.traffic_summary(self.data_dir)
            payload["traffic"] = read.traffic_hosts(self.data_dir, 500)
        if view in ("convs", "dash"):
            payload["conversations"] = read.conversations(self.db, 500)
        if view == "conv":
            conv_id = int(self.conv_id or 0)
            payload["conversation_id"] = conv_id
            payload["messages"] = read.messages(self.db, conv_id, 200) if conv_id else []
            for conv in read.conversations(self.db, 500):
                if int(conv["id"]) == conv_id:
                    payload["conversation"] = conv
                    break
        if view == "agents":
            payload["agents"] = read.agents(self.db)
        if view == "tools":
            payload["tools"] = read.tools(self.db, bool(opts.get("off")))
        if view == "prompts":
            payload["prompts"] = read.prompts(self.db)
        if view == "llm":
            payload["profiles"] = read.llm_profiles(self.db)
        if view == "settings":
            values = {}
            for key in SETTING_KEYS:
                raw, ok = self.db.get_setting(key)
                values[key] = raw if ok else None
            payload["settings"] = values

        if view in ("graph", "assetgraph", "assets", "scope", "traces"):
            task_id = self._task_id()
            payload["task_id"] = task_id
            if view == "graph":
                payload["graph"] = read.graph(self.db, task_id)
            elif view == "assetgraph":
                from core import asset_graph

                payload["assets"] = asset_graph.load_assets(self.db, task_id, 200)
            elif view == "assets":
                payload["assets"] = read.assets(
                    self.db, task_id, opts.get("type", ""), 100
                )
            elif view == "scope":
                payload["scope"] = read.assets(self.db, task_id, "", 1).get("scope") or []
            elif view == "traces":
                node_id = int(opts.get("node", "0") or 0)
                payload["node_id"] = node_id
                payload["traces"] = read.traces(self.db, task_id, node_id, 60)

        if len(payload) <= 1:
            # 内置视图没产出数据 → 问命令模块（如模板/分类视图）。
            module_payload = _cmds.json_payload(self, view, self.arg)
            if module_payload is not None:
                return json.dumps(module_payload, ensure_ascii=False, indent=2, default=str)

        return json.dumps(payload, ensure_ascii=False, indent=2, default=str)

    # ---------------------------------------------------------------- 导航
    def _push(self) -> None:
        self.stack.append((self.view, list(self.arg), self.task_id, self.conv_id))
        if len(self.stack) > 20:
            self.stack = self.stack[-20:]

    def back(self) -> str:
        if not self.stack:
            self.status = "没有上一页"
            return self.render()
        self.view, self.arg, self.task_id, self.conv_id = self.stack.pop()
        self.status = "back -> " + self.view
        return self.render()

    # ---------------------------------------------------------------- 命令
    def ask_text(self, prompt: str = "") -> str:
        """读一行自由文本。

        命令模块需要「输入字符串」确认（如 ``traffic rm --all`` 输入 DELETE）时用；
        TUI 下 ``input_fn`` 已被注入为行输入，``--plain`` 下回落到 ``input()``。
        EOF / Ctrl-C 返回空串，调用方按取消处理。
        """
        fn = self.input_fn
        if callable(fn):
            try:
                return str(fn(prompt))
            except (EOFError, KeyboardInterrupt):
                return ""
        try:
            return input(prompt)
        except (EOFError, KeyboardInterrupt):
            return ""

    def _help_topic(self, topic: str, text: str) -> str:
        """单条帮助：一行用法 + 2 个示例（可选 flag 列表）。"""
        lines = ["%-14s %s" % (topic, text)]
        examples = EXAMPLES.get(topic)
        if not examples:
            examples = [topic, "help " + topic]
        lines.append("")
        lines.append("示例:")
        for example in examples[:2]:
            lines.append("  " + example)
        flags = FLAGS.get(topic)
        if flags:
            lines.append("")
            lines.append("flags: " + " ".join(flags))
        return "\n".join(lines)

    def prompt(self) -> str:
        """当前提示符：会话视图 ``c<id>>``，其它 ``rnet>``。"""
        if self.view == "conv" and self.conv_id:
            return "c%d> " % int(self.conv_id)
        return "rnet> "

    def _is_known_command(self, word: str) -> bool:
        """首个 token 是否是命令（含别名/模块命令）；否则在会话里当消息。"""
        text = str(word or "").lower()
        return bool(text) and (text in HELP or text in ALIASES)

    def run(self, line: str) -> str:
        raw = str(line or "").strip()
        if not raw:
            return ""
        forced_command = False
        if raw[:1] in ("!", "/") and len(raw) > 1:
            raw = raw[1:].strip()
            forced_command = True
            if not raw:
                return ""
        # 持久对话模式：在会话视图下，非命令输入直接作为消息发给当前会话。
        if not forced_command and self.view == "conv" and self.conv_id:
            word = raw.split()[0].lower()
            if not self._is_known_command(word):
                return self._say(raw, int(self.conv_id))
        line = raw
        cmd, *rest = line.split()
        cmd = cmd.lower()
        cmd = ALIASES.get(cmd, cmd)

        # 每条命令都从干净的底栏开始：只显示「本命令自己」设置的结果。
        # 否则 tools --check 的 "0 missing"、get 的值会一直粘在后面的
        # prompts / settings / conv 底栏上。
        self.status = ""

        # 老命令只认裸数字：把 t224 / c38 这类复合编号剥成数字再交给它们。
        if cmd in _ID_COMMANDS:
            rest = _normalize_id_tokens(rest)

        if cmd == "tree":
            return self._tree_command(rest)
        if cmd == "info":
            return self._info_command(rest)
        if cmd == "cd":
            return self._cd_command(rest)
        if cmd == "title":
            return self._title_command(rest)
        if cmd == "quit":
            raise SystemExit(0)
        if cmd == "help":
            if rest and rest[0].lower() in ("--all", "all"):
                text = views.view_help(_cmds.help_entries())
                text += "\n\ntriggers: disabled by design (CLI)"
                if termlib.pager(text, "help --all"):
                    return ""
                return text
            if rest:
                topic = ALIASES.get(rest[0].lower(), rest[0].lower())
                text = HELP.get(topic)
                self.status = ("help: " + topic) if text else "没有这个命令: " + rest[0]
                if text:
                    block = self._help_topic(topic, text)
                    if termlib.pager(block, "help " + topic):
                        return ""
                    return block
                close = difflib.get_close_matches(topic, list(HELP), n=3)
                return "没有这个命令: %s%s" % (
                    rest[0],
                    ("  相近: " + " ".join(close)) if close else "",
                )
            self._push()
            self.view = "help"
            self.arg = []
            # 一屏总览只列内置核心命令（<=20 行，TTY 下不分页）；模块命令走 help --all。
            text = _compact_help()
            if termlib.pager(text, "help"):
                return ""
            return text
        if cmd == "back":
            return self.back()
        if cmd == "clear":
            sys.stdout.write("\x1b[2J\x1b[H")
            sys.stdout.flush()
            return self.render()
        if cmd == "refresh":
            self.status = "refreshed " + time.strftime("%H:%M:%S")
            return self.render()
        if cmd == "json":
            value = (rest[0].lower() if rest else "")
            self.json_mode = value in ("on", "1", "true", "yes") if value else not self.json_mode
            self.status = "json " + ("on" if self.json_mode else "off")
            return self.render()
        if cmd == "save":
            return self._save(rest)
        if cmd == "set":
            return self._set(rest)
        if cmd == "get":
            return self._get(rest)
        # ① 模块整体接管的命令（OWN_FULL）：内置视图不再处理。
        if _cmds.owns_full(cmd):
            handled, module_text = _cmds.dispatch_full(self, cmd, rest)
            if handled:
                if self.json_mode:
                    extra = _cmds.json_payload(self, cmd, rest)
                    if extra is not None:
                        return json.dumps(extra, ensure_ascii=False, indent=2, default=str)
                return module_text if module_text is not None else ""

        # ② 模块声明过的子命令优先：例如 conv rm / tasks --archived / scope add。
        # 只对「模块声明过（或兼容表列出）的子命令」生效，其余形如 conv <id>
        # 仍走内置视图/命令。
        if rest and _cmds.owns_subcommand(cmd, rest[0]):
            handled, module_text = _cmds.dispatch_subcommand(self, cmd, rest)
            if not handled:
                # 兼容表命中但模块没写 SUBCOMMANDS：按 HELP 注册表找 owner。
                handled, module_text = _cmds.dispatch(self, cmd, rest)
            if handled:
                if self.json_mode:
                    extra = _cmds.json_payload(self, cmd, rest)
                    if extra is not None:
                        return json.dumps(extra, ensure_ascii=False, indent=2, default=str)
                return module_text if module_text is not None else ""

        if cmd == "new":
            return self._new(rest)
        if cmd == "stop":
            return self._stop(rest)
        if cmd == "rm":
            return self._rm(rest)
        if cmd == "say":
            return self._say(" ".join(rest).strip(), self.conv_id)
        if cmd == "to":
            if len(rest) >= 2 and rest[1].lower() == "say":
                try:
                    target = _parse_node_id(rest[0])
                except (TypeError, ValueError):
                    return "用法: to c<id> say <文本>"
                return self._say(" ".join(rest[2:]), target)
            return "用法: to c<id> say <文本>"
        if cmd == "retest":
            return self._retest(rest[0] if rest else "")
        if cmd == "report":
            return self._report(" ".join(rest))
        if cmd == "open":
            if not rest:
                return "用法: open <task_id>"
            self._push()
            self.task_id = int(rest[0].lstrip("#"))
            self.view = "task"
            self.arg = [rest[0]]
            return self.render()
        if cmd == "llm":
            return self._llm(rest)
        # company：只保留旧 `company add` 路径（带范围行），其余子命令交给
        # core/cmds/company.py（list/show/edit/scope/rm）。
        if cmd == "company" and rest and rest[0].lower() == "add":
            return self._company(rest)

        if cmd == "tools":
            if "--check" in rest:
                return self._tools_check()
            if "--matrix" in rest:
                from rnet.server.tool_health import render_matrix

                return render_matrix(self.db)
            if "--selftest" in rest:
                from rnet.server.tool_health import render_selftest, selftest

                return render_selftest(selftest(self.rt, self.task_id))
        if cmd in VIEW_COMMANDS:
            return self._view(cmd, rest)

        # 内置都不匹配 → 交给 core/cmds 模块（json on 时优先结构化输出）。
        handled, module_text = _cmds.dispatch(self, cmd, rest)
        if handled:
            if self.json_mode:
                extra = _cmds.json_payload(self, cmd, rest)
                if extra is not None:
                    return json.dumps(extra, ensure_ascii=False, indent=2, default=str)
            return module_text if module_text is not None else ""

        close = difflib.get_close_matches(cmd, list(HELP) + list(ALIASES), n=3)
        self.status = "未知命令"
        return "未知命令: %s%s\n（help 看全部）" % (
            cmd,
            ("   相近: " + " ".join(close)) if close else "",
        )

    def _view(self, cmd: str, rest: list[str]) -> str:
        # watch 需要记住 task_id
        if cmd == "watch":
            if rest:
                self.task_id = int(rest[0].lstrip("#"))
                self._push()
            if not self.task_id:
                return "用法: watch <id>"
            self.view = "watch"
            self.arg = rest
            return self.render()
        if cmd == "task":
            if rest:
                self.task_id = int(rest[0].lstrip("#"))
                self._push()
            self.view = "task"
            self.arg = rest
            return self.render()
        if cmd == "conv":
            if rest:
                self.conv_id = int(rest[0].lstrip("#"))
            self.view = "conv"
            self.arg = rest
            return self.render()
        self._push()
        self.view = cmd
        self.arg = rest
        return self.render()

    def _company(self, rest: list[str]) -> str:
        if not rest or rest[0].lower() != "add":
            return "用法: company add <名称> <范围行...>"
        if len(rest) < 3:
            return "用法: company add <名称> <范围行...>"
        from rnet.server.company_tools import add_company_scope

        name = rest[1]
        scope = "\n".join(rest[2:])
        try:
            result = add_company_scope(self.db.companies(), {"company": name, "scope": scope, "reason": "console"})
        except Exception as exc:  # noqa: BLE001
            return "失败: " + str(exc)[:180]
        self.status = "company %s" % name
        return "\n".join("%s: %s" % (k, v) for k, v in result.items())

    def _tools_check(self) -> str:
        """列出 DB 里注册但代码没实现的工具——移植缺口一眼可见。"""
        try:
            from rnet.server.agent_tool_resolver import (
                BUILTIN_TOOL_NAMES,
                GROUP_NAMES,
            )

            implemented = set(BUILTIN_TOOL_NAMES)
            for names in GROUP_NAMES.values():
                implemented.update(names)
            rows = self.db.fetch_all("SELECT key, agents FROM tools ORDER BY key") or []
            missing = [(k, a) for k, a in rows if k not in implemented]
        except Exception as exc:  # noqa: BLE001
            return "检查失败: " + str(exc)[:160]
        lines = ["tools: %d registered, %d implemented, %d missing"
                 % (len(rows), len(rows) - len(missing), len(missing)), ""]
        for key, agents in missing:
            lines.append("  MISSING  %-26s %s" % (key, str(agents)[:40]))
        if not missing:
            lines.append("  all good")
        self.status = "%d missing" % len(missing)
        return "\n".join(lines)

    # ---------------------------------------------------------------- 动作
    def _save(self, rest: list[str]) -> str:
        if not rest:
            return "用法: save <文件>"
        path = Path(rest[0]).expanduser()
        try:
            path.write_text(self.render() + "\n", encoding="utf-8")
        except OSError as exc:
            self.status = "保存失败"
            return "保存失败: " + str(exc)[:150]
        self.status = "saved " + str(path)
        return self.status

    def _set(self, rest: list[str]) -> str:
        if len(rest) < 2:
            return "用法: set <key> <value>"
        key = rest[0]
        value = " ".join(rest[1:])
        try:
            self.db.set_setting(key, value)
        except Exception as exc:  # noqa: BLE001
            self.status = "设置失败"
            return "设置失败: " + str(exc)[:150]
        self.status = "%s = %s" % (key, value)
        self.view = "settings"
        return self.render()

    def _get(self, rest: list[str]) -> str:
        if not rest:
            return "用法: get <key>"
        value, ok = self.db.get_setting(rest[0])
        self.status = "%s = %s" % (rest[0], value if ok else "-")
        return self.status

    # ---------------------------------------------------------------- 建任务
    def _new(self, rest: list[str]) -> str:
        """``new`` 无参数 = 表单；``new "<目标>"`` = 一步建；``new -f <文件>``。

        一句话路径不弹任何问题：这句话同时当描述与目标。
        """
        if rest and rest[0] in ("-f", "--file"):
            return self._new_from_file(rest)
        if rest and rest[0].startswith("-"):
            return '用法: new（表单）  |  new "<目标>"  |  new -f <文件>'
        goal = " ".join(rest).strip()
        # 交互输入里用户常带引号（new "对 xxx 做渗透"），剥掉成对引号。
        if len(goal) >= 2 and goal[0] == goal[-1] and goal[0] in ("'", '"'):
            goal = goal[1:-1].strip()
        if goal:
            return self._create_task(goal, goal)
        return self._new_form()

    def _new_from_file(self, rest: list[str]) -> str:
        if len(rest) < 2:
            return "用法: new -f <目标文件>"
        try:
            text = Path(rest[1]).expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            return "读不了文件: " + str(exc)[:120]
        if not text:
            return "文件是空的: " + rest[1]
        return self._create_task(text, text)

    def _create_task(self, goal: str, description: str = "", options: Any = None) -> str:
        self.status = "creating task ..."

        def _create():
            return self.rt.new_task(goal, description, options=options, notify=False)

        try:
            if self.busy_fn is not None:
                task = self.busy_fn("creating task", _create)
            else:
                task = _create()
        except Exception as exc:  # noqa: BLE001
            self.status = "建任务失败"
            return "建任务失败: %s: %s" % (type(exc).__name__, str(exc)[:180])
        task_id = int(getattr(task, "id", 0) or 0)
        if not bool(getattr(task, "launch_ok", True)):
            from core.runtime import launch_failure_text

            reason = str(getattr(task, "launch_reason", "") or "")
            self.status = "task t%d created (not started)" % task_id
            self._task_states = {t["id"]: t["status"] for t in read.tasks(self.db)}
            return launch_failure_text(task, reason)
        self.task_id = task_id
        self.view = "watch"
        self.arg = []
        self.status = "task #%d started" % task_id
        self._task_states = {t["id"]: t["status"] for t in read.tasks(self.db)}
        return self.render()

    # ---------------------------------------------------------------- 表单
    def _form_line(self) -> str:
        """读一行输入（输入提示固定为 ``>``）；Ctrl-C / EOF 视为取消。"""
        try:
            value = input("      > ")
        except (EOFError, KeyboardInterrupt):
            raise _FormCancel()
        if not sys.stdin.isatty():
            # 管道里没有回显，补一个换行，保证「一问一行」不粘连。
            print()
        return value.replace("\ufeff", "").rstrip("\r\n")

    def _form_ask(self, prompt: str) -> str:
        """表单的一行问答：提示单独占一行，输入在下一行（管道里也逐行）。"""
        sys.stdout.write(prompt.rstrip() + "\n")
        sys.stdout.flush()
        return self._form_line()

    def _form_label(
        self, index: int, title: str, hint: str, default: str = "", total: int = 10
    ) -> str:
        tail = hint
        if default:
            tail = (tail + "，") if tail else ""
            tail += "默认 " + default
        return "[%d/%d] %-6s  %s: " % (index, total, title, tail)

    def _form_multiline(
        self, index: int, title: str, hint: str, default: str = "", total: int = 10
    ) -> str:
        """多行输入；空行结束。直接空行 = 沿用默认内容。"""
        print("[%d/%d] %s  %s" % (index, total, title, hint))
        if default:
            print("        直接空行沿用默认内容：")
            for line in default.splitlines() or [""]:
                print("        " + line)
        lines: list[str] = []
        while True:
            line = self._form_line()
            if not line.strip():
                break
            lines.append(line)
        if lines:
            return "\n".join(lines)
        return default

    def _form_goal(self, default: str = "", total: int = 10) -> str:
        """第 4 项「目标」必填：空行被拒，最多 3 次，仍空则取消整个建任务。"""
        for _attempt in range(3):
            value = self._form_multiline(
                4, "目标", "必填：要达成什么，可多行（空行结束）", default, total=total
            )
            if value.strip():
                return value.strip()
            print("      目标不能为空：至少写一句要达成什么")
        raise _FormCancel()

    def _rule_kind(self, text: str) -> str:
        import re as _re

        text = text.strip()
        if _re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", text):
            return "cidr"
        if _re.match(r"^\d{1,3}(\.\d{1,3}){3}$", text):
            return "exact_ip"
        if text.startswith(("http://", "https://")):
            return "exact_url"
        if "*" in text:
            return "fuzzy_domain"
        return "exact_domain"

    def _category_label(self, category_id: Any) -> str:
        if not category_id:
            return "未分类"
        try:
            category = self.db.get_task_category(int(category_id))
        except Exception:  # noqa: BLE001
            category = None
        return category.name if category else "#%s" % category_id

    def _new_form(self, prefill: dict | None = None) -> str:
        """表单式建任务：每项都有默认值，一路 Enter 也能建；Ctrl-C 取消。"""
        from rnet.db.task_intercept import TaskInterceptRuleInput
        from rnet.db.tasks import TaskCreateOptions

        pre = dict(prefill or {})
        try:
            name = self._form_ask(
                self._form_label(1, "名称", "Enter 跳过", str(pre.get("name", "")))
            ).strip() or str(pre.get("name", ""))

            categories = list(self.db.list_task_categories() or [])
            if categories:
                print("      现有分类：")
                for pos, category in enumerate(categories, 1):
                    print(
                        "        %d) %-14s %d 个任务"
                        % (pos, category.name[:14], category.task_count)
                    )
            raw_cat = self._form_ask(
                self._form_label(2, "分类", "Enter 未分类 / a 新建", str(pre.get("category", "")))
            ).strip()
            category_id = pre.get("category_id")
            if raw_cat:
                if raw_cat.lower() == "a":
                    new_name = self._form_ask("新分类名称").strip()
                    if new_name:
                        category_id = int(self.db.create_task_category(new_name).id)
                        print("      已新建分类 #%d %s" % (category_id, new_name))
                elif raw_cat.isdigit():
                    pos = int(raw_cat)
                    if 1 <= pos <= len(categories):
                        category_id = int(categories[pos - 1].id)
                    else:
                        print("      没有第 %d 个分类，按未分类处理" % pos)
                else:
                    matched = None
                    for category in categories:
                        if category.name.lower() == raw_cat.lower():
                            matched = category
                            break
                    if matched is not None:
                        category_id = int(matched.id)
                    else:
                        print("      找不到分类 %s（可输 a 新建），按未分类处理" % raw_cat)

            description = self._form_multiline(
                3, "描述", "测试对象与背景，可多行（空行结束）", str(pre.get("description", ""))
            )
            goal = self._form_goal(str(pre.get("goal", "")))
            if not description.strip():
                # 描述可空；空就沿用目标文案（不再出现「（未指定目标）」）。
                description = goal

            raw_timeout = self._form_ask(
                self._form_label(5, "超时", "分钟；Enter 不限", str(pre.get("timeout", "")))
            ).strip()
            timeout_seconds = 0
            if raw_timeout:
                try:
                    timeout_seconds = max(0, int(float(raw_timeout))) * 60
                except ValueError:
                    print("      不是数字，按不限处理")

            raw_beat = self._form_ask(
                self._form_label(6, "心跳", "分钟；Enter 默认 10", str(pre.get("heartbeat", "")))
            ).strip()
            heartbeat_seconds = 0
            if raw_beat:
                try:
                    heartbeat_seconds = max(0, int(float(raw_beat))) * 60
                except ValueError:
                    print("      不是数字，按默认处理")

            profiles = list(self.db.list_profiles() or [])
            active = None
            try:
                active = self.db.active_profile()
            except Exception:  # noqa: BLE001
                active = None
            active_id = int(getattr(active, "id", 0) or 0) if active else 0
            if profiles:
                print("      可用 LLM：")
                for profile in profiles:
                    print(
                        "        %d) %-18s %s"
                        % (
                            int(profile.id),
                            str(profile.name)[:18],
                            "(激活)" if int(profile.id) == active_id else "",
                        )
                    )
            raw_llm = self._form_ask(
                self._form_label(
                    7,
                    "LLM 链",
                    "Enter 用当前激活 / 输 id,id 指定顺序",
                    str(pre.get("llm", "")),
                )
            ).strip()
            llm_ids: list[int] = []
            if raw_llm:
                valid = {int(profile.id) for profile in profiles}
                for part in raw_llm.replace(" ", ",").split(","):
                    if not part:
                        continue
                    try:
                        pid = int(part)
                    except ValueError:
                        print("      忽略非数字: %s" % part)
                        continue
                    if pid in valid and pid not in llm_ids:
                        llm_ids.append(pid)
                    elif pid not in valid:
                        print("      没有 LLM #%d，忽略" % pid)
            elif active_id:
                llm_ids = [active_id]

            rules: list[TaskInterceptRuleInput] = list(pre.get("intercept_rules") or [])
            print("[8/10] 拦截规则  b <域名/IP>=拦截，a <域名/IP>=允许；直接 Enter 结束")
            for rule in rules:
                print("        (预填) %s %s" % (rule.action, rule.pattern))
            while True:
                raw_rule = self._form_line().strip()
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
                    kind=self._rule_kind(pattern),
                    pattern=pattern,
                    note="console form",
                )
                rules.append(rule)
                print("        + %s %s (%s)" % (action, pattern, rule.kind))

            raw_cover = self._form_ask(
                self._form_label(9, "资产覆盖", "Enter 保持开启 / n 关闭", "开")
            ).strip().lower()
            coverage = bool(pre.get("coverage_enabled", True))
            if raw_cover in ("n", "no", "0", "false", "off"):
                coverage = False
            elif raw_cover in ("y", "yes", "1", "true", "on"):
                coverage = True

            raw_direct = self._form_ask(
                self._form_label(10, "首轮", "y=跳过 planner 直接派给 worker", "N")
            ).strip().lower()
            direct = bool(pre.get("direct_first_intent", False))
            if raw_direct in ("y", "yes", "1", "true"):
                direct = True

            print("")
            print("── 任务表单 ─────────────────────────────")
            print("名称    %s" % (name or "-"))
            print("分类    %s" % self._category_label(category_id))
            print("描述    %s" % (description.replace("\n", " ")[:70] or "-"))
            print("目标    %s" % (goal.replace("\n", " ")[:70] or "-"))
            print("超时    %s" % _fmt_minutes(timeout_seconds))
            print(
                "心跳    %s"
                % (
                    "默认 10 分钟"
                    if heartbeat_seconds <= 0
                    else _fmt_minutes(heartbeat_seconds)
                )
            )
            print("LLM     %s" % (", ".join(str(i) for i in llm_ids) or "-"))
            print(
                "规则    %s"
                % (
                    ", ".join("%s %s" % (r.action, r.pattern) for r in rules) or "-"
                )
            )
            print("覆盖    %s" % ("开" if coverage else "关"))
            print("首轮    %s" % ("直接派给 worker（跳过 planner 首轮）" if direct else "planner 先规划"))
            answer = self._form_ask("→ 建任务？[Y/n]: ").strip().lower()
            # 只有明确的 y/yes/空 才建；其它输入（含拼错）一律按取消处理，
            # 避免脚本里 stdin 错位时"意外建任务"。
            if answer not in ("", "y", "yes", "1", "true"):
                return "已取消，未建任务"
        except _FormCancel:
            print("")
            return "已取消，未建任务"
        except Exception as exc:  # noqa: BLE001
            return "表单出错，未建任务: %s: %s" % (type(exc).__name__, str(exc)[:150])

        options = TaskCreateOptions(
            name=name,
            category_id=int(category_id) if category_id else None,
            llm_profile_ids=llm_ids,
            timeout_seconds=timeout_seconds,
            plan_heartbeat_seconds=heartbeat_seconds,
            coverage_enabled=coverage,
            intercept_rules=rules,
            direct_first_intent=direct,
        )
        return self._create_task(goal, description, options=options)

    def _stop(self, rest: list[str]) -> str:
        task_id = int(rest[0].lstrip("#")) if rest else self.task_id
        if not task_id:
            return "用法: stop <id>"
        try:
            self.rt.engine.stop_task(str(task_id))
        except Exception as exc:  # noqa: BLE001
            return "停止失败: " + str(exc)[:150]
        self.status = "stop -> #%d" % task_id
        return self.render()

    def _rm(self, rest: list[str]) -> str:
        if not rest:
            return "用法: rm <id>"
        task_id = int(rest[0].lstrip("#"))
        from rnet.server.task_delete import DeleteTaskOptions

        question = "删除任务 #%d（含漏洞/证据）?" % task_id
        if self.confirm_fn is not None:
            if not self.confirm_fn(question, default=False):
                self.status = "已取消"
                return "已取消删除 #%d" % task_id
        else:
            try:
                if input(question + " [y/N] ").strip().lower() not in ("y", "yes"):
                    return "已取消删除 #%d" % task_id
            except (EOFError, KeyboardInterrupt):
                return "已取消删除 #%d" % task_id

        try:
            self.rt.manager.delete_task(str(task_id), DeleteTaskOptions())
        except Exception as exc:  # noqa: BLE001
            self.status = "删除失败"
            return "删除失败: " + str(exc)[:180]
        if self.task_id == task_id:
            self.task_id = 0
        self.view = "tasks"
        self.status = "deleted #%d" % task_id
        return self.render()

    def _stream_write(self, text: str) -> None:
        """流式写出一段文本（TUI 可注入 stream_fn；失败不影响对话）。"""
        if not text:
            return
        try:
            fn = self.stream_fn
            if callable(fn):
                fn(text)
                return
            sys.stdout.write(text)
            sys.stdout.flush()
        except Exception:  # noqa: BLE001 - 显示失败不能打断对话
            pass

    @staticmethod
    def _arg_summary(value: Any) -> str:
        """工具参数摘要：单键 dict 取 value，其余紧凑 JSON；单行 ≤100 字。"""
        if isinstance(value, dict) and len(value) == 1:
            value = next(iter(value.values()))
        elif isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        text = " ".join(str(value if value is not None else "").split())
        return text[:100]

    def _say(self, text: str, conv_id: int) -> str:
        from rnet.server.chat_runtime import ChatError, run_turn

        if not text:
            return "用法: say <文本>"
        if not conv_id:
            if not self.task_id:
                return "先 watch <id> 选一个任务，或 cd c<id> 进入会话"
            conv_id = self._ensure_conversation()
        self.conv_id = conv_id
        self.status = "thinking ..."
        stream = not self.json_mode
        cancel_event = threading.Event()
        box: dict = {}
        state = {"any_text": False, "last_char": "\n"}

        def on_event(event: Any) -> None:
            kind = str(getattr(event, "kind", "") or "")
            body = str(getattr(event, "text", "") or "")
            if kind == "text":
                if body:
                    state["any_text"] = True
                    state["last_char"] = body[-1]
                    self._stream_write(body)
            elif kind == "tool_use":
                if state["last_char"] != "\n":
                    self._stream_write("\n")
                name = str(getattr(event, "name", "") or "tool")
                self._stream_write(
                    "→ tool  %s: %s\n" % (name, self._arg_summary(getattr(event, "input", None)))
                )
                state["last_char"] = "\n"
            elif kind == "tool_result":
                if state["last_char"] != "\n":
                    self._stream_write("\n")
                first = ""
                for line in body.splitlines():
                    if line.strip():
                        first = line.strip()
                        break
                mark = "err" if bool(getattr(event, "is_error", False)) else "ok"
                self._stream_write("← %s %s\n" % (mark, first[:100]))
                state["last_char"] = "\n"
            # usage / result：默认不打印（json/debug 也不在这里打）

        def work() -> None:
            try:
                box["reply"] = run_turn(
                    db=self.db,
                    server=self.rt,
                    conversation_id=conv_id,
                    message=text,
                    on_event=on_event if stream else None,
                    cancel_event=cancel_event,
                )
            except ChatError as exc:
                box["error"] = str(exc)
                box["cancelled"] = True
            except Exception as exc:  # noqa: BLE001
                box["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:160])

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        interrupted = False
        try:
            while thread.is_alive():
                time.sleep(0.05)
        except KeyboardInterrupt:
            interrupted = True
            cancel_event.set()
            try:
                thread.join(timeout=5.0)
            except KeyboardInterrupt:
                pass
        if stream and state["last_char"] != "\n":
            self._stream_write("\n")

        # 没有任何 text 事件（部分回退后端只给最终文本）时补打一次完整回复。
        reply_text = str(box.get("reply", ""))
        if stream and not interrupted and not state["any_text"] and reply_text:
            self._stream_write(reply_text)
            if not reply_text.endswith("\n"):
                self._stream_write("\n")

        if interrupted or box.get("cancelled"):
            self.status = "cancelled"
            return "^C 已中断"
        if "error" in box:
            self.status = "say failed"
            return "say 失败: " + str(box["error"])[:200]
        self.status = "replied"
        if self.json_mode:
            return json.dumps(
                {"conversation_id": conv_id, "reply": reply_text},
                ensure_ascii=False,
            )
        # 流式模式已经输出过正文，不再让上层重复打印。
        return "" if stream else reply_text

    def _ensure_conversation(self) -> int:
        for conv in read.conversations(self.db, 200):
            if "task#%d" % self.task_id in conv["title"]:
                return conv["id"]
        conv = self.db.create_conversation("mainagent", "task#%d" % self.task_id)
        return int(conv.id)

    # ---------------------------------------------------------------- 目录树
    @staticmethod
    def _tree_ref(rest: list[str]) -> tuple[str, int]:
        """解析 tree/title 的节点参数：``t224`` / ``c38`` / ``tsk 224`` / ``conv 38``。"""
        if not rest:
            return "", 0
        kind, node_id = ids.parse_ref(rest[0])
        if kind in ("tsk", "conv") and node_id > 0:
            return kind, node_id
        word = str(rest[0]).lower()
        if word in ("tsk", "conv") and len(rest) > 1:
            kind2, node_id2 = ids.parse_ref(rest[1])
            if kind2 in ("tsk", "conv") and node_id2 > 0:
                return kind2, node_id2
            try:
                return ("tsk" if word == "tsk" else "conv"), _parse_node_id(rest[1])
            except (TypeError, ValueError):
                return "", 0
        return "", 0

    def _tree_command(self, rest: list[str]) -> str:
        """tree：全量重画；tree t<id> / c<id>：切换该节点展开状态。"""
        if rest:
            kind, node_id = self._tree_ref(rest)
            if kind not in ("tsk", "conv") or node_id <= 0:
                return "用法: tree t<id> / c<id>（或 tree tsk <id> / conv <id>）"
            if kind == "tsk":
                if node_id in self.tree_collapsed:
                    self.tree_collapsed.discard(node_id)
                    self.status = "展开 t%d" % node_id
                else:
                    self.tree_collapsed.add(node_id)
                    self.status = "收起 t%d" % node_id
            else:
                if node_id in self.tree_expanded:
                    self.tree_expanded.discard(node_id)
                    self.status = "收起 c%d" % node_id
                else:
                    self.tree_expanded.add(node_id)
                    self.status = "展开 c%d" % node_id
        self.view = "tree"
        self.arg = []
        return self.render()

    def _task_exists(self, task_id: int) -> bool:
        try:
            return self.db.get_task(int(task_id)) is not None
        except Exception:  # noqa: BLE001
            return False

    def _activity_info(self, activity_id: int) -> str:
        """``info a<id>``：查一条 activity 详情。"""
        try:
            row = self.db.fetch_one(
                "select a.id, a.worker, a.kind, a.tool, a.summary, a.detail, "
                "a.created_at, a.is_error, a.node_id, e.id, e.goal "
                "from activity a join explorations e on e.id = a.exploration_id "
                "where a.id=%s",
                (int(activity_id),),
            )
        except Exception as exc:  # noqa: BLE001
            return "读取 activity 失败: " + str(exc)[:160]
        if row is None:
            return "activity 不存在: a%d" % activity_id
        # activity 的 exploration_id ≠ task id：按 exploration_id 反查 tasks。
        exploration_id = int(row[9] or 0)
        task_label = "-（未归属）"
        try:
            task_row = self.db.fetch_one(
                "select id from tasks where exploration_id=%s and deleted_at is null "
                "order by id limit 1",
                (exploration_id,),
            )
            if task_row is not None:
                task_label = "t%d" % int(task_row[0])
        except Exception:  # noqa: BLE001 - 反查失败按未归属展示，不影响详情
            pass
        node_id = row[8]
        node_label = "-" if node_id is None else "node#%d" % int(node_id)
        lines = [
            "a%d   worker=%s  kind=%s  tool=%s" % (
                int(row[0]), row[1] or "-", row[2] or "-", row[3] or "-"
            ),
            "任务 %s  exploration e%d   node %s   time %s   error %s" % (
                task_label, exploration_id, node_label, row[6],
                "yes" if row[7] else "no",
            ),
            "",
            "summary: " + str(row[4] or ""),
            "",
            "detail:",
        ]
        detail = str(row[5] or "").strip("\n")
        if detail:
            lines.extend("  " + line for line in detail.splitlines())
        else:
            lines.append("  (无)")
        return "\n".join(lines)

    def _trace_info(self, task_id: int) -> str:
        """info x<id>：任务执行流摘要。x 不是表，只是 t<id> 的视图句柄。"""
        try:
            row = self.db.fetch_one(
                "select exploration_id from tasks where id=%s and deleted_at is null",
                (int(task_id),),
            )
        except Exception as exc:  # noqa: BLE001
            return "读取执行流失败: " + str(exc)[:160]
        if row is None or row[0] is None:
            return "执行流 x%d 不存在（任务 t%d 未找到）" % (task_id, task_id)
        exp = int(row[0])
        try:
            planner = int(self.db.fetch_val(
                "select count(*) from activity where exploration_id=%s "
                "and worker='planner' and kind='round'", (exp,)) or 0)
            workers = int(self.db.fetch_val(
                "select count(distinct worker) from activity where exploration_id=%s "
                "and worker like %s", (exp, "work#%")) or 0)
            intents = int(self.db.fetch_val(
                "select count(*) from exploration_nodes where exploration_id=%s and kind='intent'",
                (exp,)) or 0)
            total = int(self.db.fetch_val(
                "select count(*) from activity where exploration_id=%s", (exp,)) or 0)
        except Exception as exc:  # noqa: BLE001
            return "读取执行流统计失败: " + str(exc)[:160]
        return "\n".join([
            "x%d  执行流" % task_id,
            "所属 t%d  exploration e%d" % (task_id, exp),
            "planner %d 轮 · 意图 %d · worker %d" % (planner, intents, workers),
            "总 activity %d" % total,
            "",
            "明细: cd x%d（等价 traces t%d）" % (task_id, task_id),
        ])

    def _info_command(self, rest: list[str]) -> str:
        """info t<id> / c<id> / a<id> / x<id>：查条目详情。"""
        if not rest:
            return "用法: info t<id> / c<id> / a<id> / x<id>"
        kind, node_id = ids.parse_ref(rest[0])
        if kind not in ("tsk", "conv", "activity", "trace") or node_id <= 0:
            word = str(rest[0]).lower()
            if word in ("tsk", "conv") and len(rest) > 1:
                kind2, node_id2 = ids.parse_ref(rest[1])
                if node_id2 > 0:
                    kind, node_id = (kind2 if kind2 in ("tsk", "conv") else word), node_id2
                else:
                    try:
                        kind, node_id = word, _parse_node_id(rest[1])
                    except (TypeError, ValueError):
                        return "用法: info t<id> / c<id> / a<id> / x<id>"
            else:
                try:
                    node_id = _parse_node_id(rest[0])
                except (TypeError, ValueError):
                    return "用法: info t<id> / c<id> / a<id> / x<id>"
                kind = "tsk" if self._task_exists(node_id) else "conv"
        if kind == "activity":
            return self._activity_info(node_id)
        if kind == "trace":
            return self._trace_info(node_id)
        if kind == "tsk":
            self.task_id = node_id
            return views.view_task(self.db, [str(node_id)])
        self.conv_id = node_id
        return views.view_conv(self.db, [str(node_id)])

    def _cd_command(self, rest: list[str]) -> str:
        """cd c<id>（或裸数字）：进入会话；cd x<id>：进入执行流视图。"""
        if not rest:
            return "用法: cd c<id> / cd x<id>"
        kind, conv_id = ids.parse_ref(rest[0])
        if kind == "tsk":
            return "t%d 是任务，不是会话；用 info t%d 看详情" % (conv_id, conv_id)
        if kind == "activity":
            return "a%d 是 activity，不是会话；用 info a%d 看详情" % (conv_id, conv_id)
        if kind == "trace":
            if not self._task_exists(conv_id):
                return "执行流 x%d 不存在（任务 t%d 未找到）" % (conv_id, conv_id)
            self._push()
            self.task_id = conv_id
            self.view = "traces"
            self.arg = [str(conv_id)]
            self.status = "cd x%d" % conv_id
            return self.render()
        if conv_id <= 0:
            try:
                conv_id = _parse_node_id(rest[0])
            except (TypeError, ValueError):
                return "用法: cd c<id>"
        try:
            conv = self.db.get_conversation(conv_id)
        except Exception:  # noqa: BLE001
            conv = None
        if conv is None:
            return "会话不存在: c%d" % conv_id
        self._push()
        self.conv_id = conv_id
        self.view = "conv"
        self.arg = [str(conv_id)]
        self.status = "cd c%d" % conv_id
        return self.render()

    def _title_command(self, rest: list[str]) -> str:
        """title t<id> <文本> / c<id> <文本>：改节点标题。"""
        if len(rest) < 2:
            return "用法: title t<id> <标题> / c<id> <标题>"
        kind, node_id = self._tree_ref(rest)
        offset = 1
        if kind not in ("tsk", "conv") or node_id <= 0:
            return "用法: title t<id> <标题> / c<id> <标题>"
        if str(rest[0]).lower() in ("tsk", "conv"):
            offset = 2
        title = " ".join(rest[offset:]).strip()
        if not title:
            return "标题不能为空"
        table = "tasks" if kind == "tsk" else "conversations"
        column = "name" if kind == "tsk" else "title"
        sql = "UPDATE " + table + " SET " + column + "=%s WHERE id=%s"
        try:
            with self.db.pool.connection() as conn:  # type: ignore[union-attr]
                changed = conn.execute(sql, (title, node_id)).rowcount
        except Exception as exc:  # noqa: BLE001
            return "改标题失败: %s: %s" % (type(exc).__name__, str(exc)[:160])
        label = ("t%d" if kind == "tsk" else "c%d") % node_id
        if not changed:
            return "%s不存在: %s" % ("任务" if kind == "tsk" else "会话", label)
        self.status = "title " + label
        self.view = "tree"
        self.arg = []
        return "已更新%s %s 标题: %s\n\n%s" % (
            "任务" if kind == "tsk" else "会话",
            label,
            title,
            self.render(),
        )

    def _retest(self, raw_finding_id: str) -> str:
        """对一条漏洞发起复测并跑一轮 retester（对应 web 端“发起复测”）。"""
        from rnet.server.chat_runtime import ChatError, run_turn

        text = str(raw_finding_id or "").strip().lstrip("#")
        try:
            finding_id = int(text)
        except (TypeError, ValueError):
            finding_id = 0
        if finding_id <= 0:
            return "用法: retest <finding_id>"
        if self.db is None:
            return "数据库未连接"
        if self.rt is None:
            return "没有运行时，无法跑 retester"
        try:
            retest, conversation, created = self.db.create_finding_retest(finding_id, "")
        except Exception as exc:  # noqa: BLE001
            return "发起复测失败: " + str(exc)[:180]
        if conversation is None:
            return "finding #%d 已有进行中的复测 #%d（conversation #%s），请先完成或等待" % (
                finding_id,
                int(getattr(retest, "id", 0) or 0),
                getattr(retest, "conversation_id", None),
            )
        retest_id = int(getattr(retest, "id", 0) or 0)
        conversation_id = int(conversation.id)
        try:
            if not self.db.start_finding_retest(retest_id):
                return "复测 #%d 已被其他进程抢到，未重复运行" % retest_id
            reply = run_turn(
                db=self.db,
                server=self.rt,
                conversation_id=conversation_id,
                message="开始复测（按会话首条指令执行）。",
                agent_key="retester",
            )
        except ChatError as exc:
            try:
                self.db.finish_finding_retest(retest_id, "failed", str(exc)[:500])
            except Exception:  # noqa: BLE001
                pass
            return "复测失败: " + str(exc)[:200]
        except Exception as exc:  # noqa: BLE001
            try:
                self.db.finish_finding_retest(retest_id, "failed", str(exc)[:500])
            except Exception:  # noqa: BLE001
                pass
            return "复测失败: " + str(exc)[:200]

        try:
            self.db.finish_finding_retest(retest_id, "completed", "")
        except Exception:  # noqa: BLE001
            pass
        after = None
        try:
            after = self.db.finding_retest_for_conversation(conversation_id)
        except Exception:  # noqa: BLE001
            after = None
        status = str(getattr(after, "status", "") or "?")
        verdict = str(getattr(after, "verdict", "") or "")
        self.conv_id = conversation_id
        self.status = "retest #%d %s %s" % (retest_id, status, verdict)
        tail = str(reply or "")[:300]
        return "复测 #%d（会话 #%d）完成: status=%s verdict=%s\n%s" % (
            retest_id,
            conversation_id,
            status,
            verdict or "-",
            tail,
        )

    def _task_asset_counts(self, task_id: int) -> dict[str, int]:
        """本任务 scope 的资产统计（``assets.task_ids`` 关联）。

        原来的实现用全局 ``collect_asset_counts``，报告里的数字和任务无关；
        这里走 ``AssetStore.counts_by_type_for_task``，读不到就返回空（报告里
        资产行会显示为口径标注 + 空列表，而不是错误的全局数）。
        """
        try:
            store = self.db.assets()
            counts = store.counts_by_type_for_task(int(task_id)) or {}
        except Exception:  # noqa: BLE001
            return {}
        return {str(key): int(value) for key, value in counts.items()}

    def _report(self, args: str = "") -> str:
        """导出任务报告：默认单文件自包含 HTML，``--md`` 保留原 Markdown。

        资产统计按**本任务 scope**，并在页脚标注口径（activity / 资产 / binding）。
        JSON 模式（``json on``）下输出结构化结果，含产物路径。
        """
        from rnet.report import Input as ReportInput
        from rnet.report import markdown as render_report
        from rnet.report.html import render_task_report_html

        tokens = [token for token in str(args or "").split() if token]
        want_md = "--md" in tokens
        tokens = [token for token in tokens if token != "--md"]
        text = (tokens[0] if tokens else "").strip().lstrip("#")
        try:
            resolved = int(text) if text else int(self.task_id or 0)
        except (TypeError, ValueError):
            resolved = 0
        if resolved <= 0:
            return "用法: report <task_id> [--md]（或先 watch <id>）"
        try:
            task = self.db.get_task(resolved)
        except Exception as exc:  # noqa: BLE001
            return "查询任务失败: " + str(exc)[:150]
        if task is None:
            return "任务不存在: #%d" % resolved
        try:
            store = self.db.exploration(int(getattr(task, "exploration_id", 0) or 0))
        except Exception as exc:  # noqa: BLE001
            return "读取任务漏洞失败: " + str(exc)[:150]

        counts = self._task_asset_counts(resolved)
        asset_scope = "任务 #%d" % resolved
        asset_total = sum(int(value) for value in counts.values())
        generated = datetime.now()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out_dir = Path(self.data_dir) / "exports"
        out_dir.mkdir(parents=True, exist_ok=True)

        if want_md:
            try:
                findings = store.list_by_kind("finding", 1000)
            except Exception as exc:  # noqa: BLE001
                return "读取任务漏洞失败: " + str(exc)[:150]
            body = render_report(
                ReportInput(
                    title=str(getattr(task, "description", "") or ""),
                    goal=str(getattr(task, "goal", "") or ""),
                    generated_at=generated,
                    asset_counts=counts,
                    asset_scope=asset_scope,
                    findings=findings,
                )
            )
            path = out_dir / ("report-%d-%s.md" % (resolved, stamp))
            finding_total = len(findings)
        else:
            from rnet.db.findings import FindingFilter

            try:
                findings = self.db.list_findings_for_export(
                    FindingFilter(task_id=str(resolved)), None
                )
            except Exception as exc:  # noqa: BLE001
                return "读取任务漏洞失败: " + str(exc)[:150]
            asset_rows: list[Any] = []
            try:
                asset_rows = list(self.db.assets().query_by_task(resolved) or [])
            except Exception:  # noqa: BLE001 - 明细缺失不影响报告主体
                asset_rows = []
            facts: list[Any] = []
            try:
                facts = list(store.list_by_kind("fact", 20) or [])
            except Exception:  # noqa: BLE001
                facts = []
            activity_total = 0
            try:
                activity_total = int(
                    self.db.fetch_val(
                        "SELECT COUNT(*) FROM activity WHERE exploration_id=%s",
                        (int(getattr(task, "exploration_id", 0) or 0),),
                    )
                    or 0
                )
            except Exception:  # noqa: BLE001
                activity_total = 0
            intent_total = 0
            try:
                intent_total = int(store.count_by_kind_filtered("intent", "") or 0)
            except Exception:  # noqa: BLE001
                intent_total = 0

            binding_total = sum(
                int(getattr(item, "traffic_count", 0) or 0) for item in findings
            )
            stats = {
                "activities": activity_total,
                "intents": intent_total,
                "findings": len(findings),
                "assets": asset_total,
                "bindings": binding_total,
                "task_status": str(getattr(task, "status", "") or ""),
            }
            body = render_task_report_html(
                title=str(getattr(task, "description", "") or ""),
                goal=str(getattr(task, "goal", "") or ""),
                task_id=resolved,
                findings=findings,
                assets_by_type=counts,
                asset_rows=asset_rows,
                facts=facts,
                activity_stats=stats,
                generated_at=generated,
            )
            path = out_dir / ("report-%d-%s.html" % (resolved, stamp))
            finding_total = len(findings)

        path.write_bytes(body.encode("utf-8"))
        self.status = "task #%d report -> %s" % (resolved, path)
        label = "Markdown" if want_md else "HTML"
        message = "已导出任务 #%d %s 报告（%d 个发现，资产 %d 条）-> %s" % (
            resolved,
            label,
            finding_total,
            asset_total,
            path,
        )
        if self.json_mode:
            return json.dumps(
                {
                    "command": "report",
                    "task_id": resolved,
                    "format": "md" if want_md else "html",
                    "path": str(path),
                    "findings": finding_total,
                    "assets": asset_total,
                },
                ensure_ascii=False,
                indent=2,
            )
        return message

    def _llm(self, rest: list[str]) -> str:
        from rnet.build_profile import (
            LOCKED_BUILD,
            RELAY_BASE_URL,
            is_official,
            normalize_base_url,
        )
        from rnet.db.config import LLMProfile

        def _deny_locked(base_url: str) -> str:
            return "分发版仅允许官方端点 %s，不能自定义" % RELAY_BASE_URL

        sub = rest[0].lower() if rest else ""
        if sub == "add":
            if len(rest) < 5:
                return "用法: llm add <名称> <模型> <端点> <key>"
            name, model, base_url, key = rest[1], rest[2], rest[3], rest[4]
            if LOCKED_BUILD and not is_official(base_url):
                return _deny_locked(base_url)
            existing = {str(getattr(p, "name", "")) for p in (self.db.list_profiles() or [])}
            final = name
            index = 2
            while final in existing:
                final = "%s-%d" % (name, index)
                index += 1
            pid = self.db.save_profile(
                LLMProfile(
                    name=final,
                    format="openai",
                    base_url=normalize_base_url(base_url) if LOCKED_BUILD else base_url,
                    model=model,
                    api_key=key,
                )
            )
            if self.db.active_profile() is None:
                self.db.set_active_profile(int(pid))
            self.status = "added #%s %s" % (pid, final)
            self.view = "llm"
            return self.render()
        if sub == "edit":
            if len(rest) < 6:
                return "用法: llm edit <id> <名称> <模型> <端点> <key>"
            try:
                pid = int(rest[1].lstrip("#"))
            except (TypeError, ValueError):
                return "配置 id 必须是整数"
            profile = self.db.profile_by_id(pid)
            if profile is None:
                return "没有配置 #%d" % pid
            base_url = rest[4]
            if LOCKED_BUILD and not is_official(base_url):
                return _deny_locked(base_url)
            profile.name = rest[2]
            profile.model = rest[3]
            profile.base_url = normalize_base_url(base_url) if LOCKED_BUILD else base_url
            if rest[5]:
                profile.api_key = rest[5]
            try:
                self.db.save_profile(profile)
            except Exception as exc:  # noqa: BLE001
                return "保存失败: " + str(exc)[:180]
            self.status = "edited #%d" % pid
            self.view = "llm"
            return self.render()
        if sub == "use":
            if len(rest) < 2:
                return "用法: llm use <id>"
            try:
                pid = int(rest[1].lstrip("#"))
            except (TypeError, ValueError):
                return "配置 id 必须是整数"
            target = self.db.profile_by_id(pid)
            if target is None:
                return "没有配置 #%d" % pid
            if LOCKED_BUILD and not is_official(getattr(target, "base_url", "")):
                return _deny_locked(getattr(target, "base_url", ""))
            self.db.set_active_profile(pid)
            self.status = "active #%d" % pid
            self.view = "llm"
            return self.render()
        if sub == "test":
            from rnet.server.llm_client import LLMClientError, config_from_profile, test_connection

            profile = (
                self.db.profile_by_id(int(rest[1].lstrip("#"))) if len(rest) > 1 else self.db.active_profile()
            )
            if profile is None:
                return "没有可用配置"
            try:
                elapsed, reply = test_connection(config_from_profile(profile))
            except LLMClientError as exc:
                self.status = "test failed"
                return "FAIL " + str(exc)[:200]
            self.status = "test ok"
            return "OK %d ms  %s" % (elapsed, str(reply)[:80])
        self._push()
        self.view = "llm"
        self.arg = rest
        return self.render()

    # ---------------------------------------------------------------- 轮询
    def poll(self) -> str | None:
        """检查任务状态变化，返回一条通知文本（没有变化返回 None）。"""
        try:
            current = {t["id"]: t["status"] for t in read.tasks(self.db)}
        except Exception:  # noqa: BLE001
            return None
        if not self._task_states:
            self._task_states = current
            return None
        changed = []
        for task_id, status in current.items():
            old = self._task_states.get(task_id)
            if old and old != status and status in ("done", "failed", "timeout", "stopped"):
                changed.append("#%d %s->%s" % (task_id, old, status))
        self._task_states = current
        if changed:
            return "  ".join(changed)
        return None


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def _yellow(text: str) -> str:
    return termlib.color(text, termlib.YELLOW)


def _white(label: str) -> str:
    return termlib.color(label, termlib.WHITE)


def _cached_task_ids(session: Session) -> list[str]:
    """最近 20 个任务 id（5 秒缓存，补全用）。"""
    now = time.time()
    cache = getattr(session, "_completion_task_cache", None)
    if cache and now - cache[0] < 5.0:
        return list(cache[1])
    try:
        ids = [str(row["id"]) for row in read.tasks(session.db)][-20:]
    except Exception:  # noqa: BLE001 - 补全失败不能报错
        ids = []
    session._completion_task_cache = (now, ids)
    return list(ids)


def _cached_conv_ids(session: Session) -> list[str]:
    now = time.time()
    cache = getattr(session, "_completion_conv_cache", None)
    if cache and now - cache[0] < 5.0:
        return list(cache[1])
    try:
        ids = [str(row["id"]) for row in read.conversations(session.db, 200)][-20:]
    except Exception:  # noqa: BLE001
        ids = []
    session._completion_conv_cache = (now, ids)
    return list(ids)


def _weapon_names(session: Session) -> list[str]:
    try:
        return [
            str(item.get("name") or "")
            for item in session.db.list_weapons()
            if str(item.get("kind") or "") != "capability"
        ]
    except Exception:  # noqa: BLE001
        return []


def build_completer(session: Session):
    """参数补全：命令名 / 任务 id / 会话 id / 武器名 / flag / 设置项。"""
    from core.views import SETTING_KEYS

    task_cmds = {
        "task", "watch", "open", "stop", "rm", "graph", "assets",
        "assetgraph", "traces", "report", "retest",
    }
    weap_subs = ["list", "graph", "config", "verify", "doctor", "export", "install", "enable", "disable"]

    def completer(buffer: str, cursor: int) -> list[str]:
        head = str(buffer)[: int(cursor)]
        word_start = head.rfind(" ") + 1
        word = head[word_start:]
        prefix = head[:word_start]
        parts = prefix.split()
        if not parts:
            return [name for name in sorted(HELP) if name.startswith(word)]
        cmd = parts[0].lower()
        if word.startswith("-"):
            return [prefix + flag for flag in FLAGS.get(cmd, []) if flag.startswith(word)]
        if cmd in task_cmds and len(parts) == 1:
            return [prefix + item for item in _cached_task_ids(session) if item.startswith(word)]
        if cmd == "conv" and len(parts) == 1:
            return [prefix + item for item in _cached_conv_ids(session) if item.startswith(word)]
        if cmd == "to" and len(parts) == 1:
            return [prefix + item for item in _cached_conv_ids(session) if item.startswith(word)]
        if cmd in ("set", "get") and len(parts) == 1:
            return [prefix + key for key in SETTING_KEYS if key.startswith(word)]
        if cmd == "help" and len(parts) == 1:
            return [prefix + name for name in sorted(HELP) if name.startswith(word)]
        if cmd == "weap":
            if len(parts) == 1:
                return [prefix + sub for sub in weap_subs if sub.startswith(word)]
            if parts[:3] == ["weap", "config", "set"]:
                return [prefix + name for name in _weapon_names(session) if name.startswith(word)]
            if parts[:2] == ["weap", "config"] and len(parts) == 2:
                return [prefix + sub for sub in ("--list", "--json", "set") if sub.startswith(word)]
        return []

    return completer


def make_editor(session: Session):
    """按开关决定是否启用 raw 行编辑器。"""
    from core.lineedit import History, LineEditor

    try:
        enabled, ok = session.db.get_setting("tui_line_editor")
        on = True if not ok else str(enabled).lower() not in ("false", "0", "off", "no")
    except Exception:  # noqa: BLE001
        on = True
    if not on:
        return None
    history = History(str(Path(session.data_dir) / ".history")).load()
    return LineEditor(history=history, completer=build_completer(session))


def run_tui(session: Session) -> int:
    """清屏重画的终端界面。"""
    from core.screen import BANNER, Terminal

    term = Terminal(
        header=session.header,
        body=session.render,
        footer=session.foot,
        prompt=session.prompt(),
        banner=BANNER,
        editor=make_editor(session),
    )

    session.confirm_fn = term.confirm
    session.busy_fn = term.busy
    session.input_fn = term.ask_text

    def _sync_prompt() -> None:
        term.prompt = session.prompt()

    def handle(line: str):
        cmd = line.split()[0].lower() if line.split() else ""
        if cmd == "watch":
            session.run(line)
            session.view = "watch"
            if session.task_id:
                term.live(lambda: session.render(), seconds=1.0)
                session.view = "watch"
            _sync_prompt()
            return None
        note = session.poll()
        if note:
            term.notice(note, level="ok")
        if line.strip().lower() == "watch" and not session.task_id:
            rows = read.tasks(session.db)
            if rows:
                chosen = term.pick(
                    "选择要监视的任务",
                    [("#%d" % t["id"], "%s  %s" % (t["status"], t["goal"][:50])) for t in rows[::-1]],
                )
                if chosen:
                    session.task_id = int(str(chosen).lstrip("#"))
                    session.view = "watch"
                    term.live(lambda: session.render(), seconds=1.0)
                    _sync_prompt()
                    return None
        try:
            return session.run(line)
        finally:
            _sync_prompt()

    term.loop(handle, shell=True, first_command="tree")
    return 0


def run_plain(session: Session) -> int:
    print(_yellow(session.header()))
    # 启动即自动执行一次 tree（首行显示成用户输入过的命令）。
    print(_white("rnet>tree"))
    print(_yellow(session.render()))
    while True:
        try:
            line = input(_white(session.prompt()))
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            return 0
        line = line.replace("\ufeff", "").strip()
        if not line:
            continue
        try:
            print(_yellow(session.run(line)))
            print(_yellow(session.foot()))
        except SystemExit:
            return 0
        except Exception as exc:  # noqa: BLE001
            print("error: %s: %s" % (type(exc).__name__, str(exc)[:200]))


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    # --no-color：关闭本进程全部 ANSI（NO_COLOR 环境变量由 core.term 处理）。
    if "--no-color" in args:
        termlib.set_color(False)
        args = [item for item in args if item != "--no-color"]
    # stdin 不是终端时（管道 / 重定向 / 被别的程序调用）自动用行式：
    # 全屏模式在没有 TTY 的环境里没法工作，硬上只会得到一堆转义符。
    try:
        interactive = sys.stdin.isatty()
    except Exception:  # noqa: BLE001
        interactive = False
    plain = "--plain" in args or not interactive
    from core.runtime import Runtime, StartupError, health_lines
    from core.screen import Startup

    hint = health_lines(env=True)
    if hint:
        print(hint, file=sys.stderr)
    starter = Startup(tty=(termlib.supports_color() and not plain))
    rt = Runtime(
        with_proxy=True,
        auto_start_pg=True,
        on_step=starter.step,
        on_notice=starter.notice,
    )
    try:
        rt.__enter__()
    except StartupError as exc:
        # 启动失败：丢掉已缓冲的步骤，只留一行错误。
        text = str(exc)
        if "postgres" in text.lower() or "连接" in text or "ping" in text.lower():
            print(
                "[!] PostgreSQL 未连接：检查 database.dsn，或运行 python first_setup.py",
                file=sys.stderr,
            )
        starter.abort(text)
        return 1
    starter.done()
    hint = health_lines(rt, env=False)
    if hint:
        print(hint, file=sys.stderr)
    session = Session(rt, plain=plain)
    session._task_states = {t["id"]: t["status"] for t in read.tasks(rt.db)}
    try:
        if plain:
            return run_plain(session)
        return run_tui(session)
    finally:
        rt.__exit__(None, None, None)


if __name__ == "__main__":
    raise SystemExit(main())