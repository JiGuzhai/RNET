"""工具目录:JSON schema 默认值注入 + 漏洞流量绑定的提示词拼装(对应
``toolcatalog.go`` / ``finding_workflow.go`` 的纯逻辑)。

``inject_defaults`` 在调用前把 schema 声明的**标量**默认值填进输入:①只填
string/integer/number/boolean(数组/对象默认值跳过 —— 深合并还是替换没有正确答案);
②只填"缺失/null/空串",模型显式传的 ``0`` / ``false`` 不覆盖;③非对象输入原样返回。

``strip_traffic_parameters`` 关闭流量绑定时要把 ``traffic_refs`` / ``evidence_hint_id``
从 schema 删干净,**包括嵌套在 ``hints.items`` 里的那份**(递归),否则模型会看到接受参数
但实际无效的 schema。

``finding_workflow_guidance`` 只做提示词拼装(不走 ``actool.CoreTool``),条件嵌套才是
容易写错的地方,抽出来才能独立测。"""

from __future__ import annotations

import json
from typing import Any, Callable

#: 漏洞编号约定的说明(所有与证据相关的工具都带)。
FINDING_ID_GUIDANCE = (
    "\n\n**漏洞编号约定**：finding_id 是独立漏洞记录 ID；finding_node_id 是探索节点 ID。"
    "list_findings / list_task_findings / node_detail / get_task_node_detail 的 id "
    "保留为探索节点 ID，应从同一返回的 finding_id 读取独立编号。"
    "get_finding_traffic / bind_finding_traffic 用独立 finding_id。"
    "旧 update_finding_report 的 finding_id 参数仍传 finding_node_id。"
    "不要把 report_finding 第一行的数字用于证据工具，也不要遇到编号错误后猜测其他数字。"
)

#: ``report_finding`` 的流量交接说明。
REPORT_FINDING_NOTE = (
    "\n默认由报告 Agent 在编写报告前核对并绑定流量。上报者在 evidence 中保留验证命令、"
    "关键输出、已有的真实流量 ID 及其用途，供报告 Agent 对照执行记录核实；无需为绑定额外查包。"
    "兼容显式即时绑定：traffic_refs 或 evidence_hint_id 可提交已核实的引用，"
    "后者读取本任务指定 hint 的结构化引用；任一无效则本次上报全部失败。"
    "TCP/无包不需要这些可选参数。返回 finding_id 与 finding_node_id 分别表示独立记录和探索节点。"
)

#: ``add_hint`` / ``add_task_hint`` 的流量交接说明。
HINT_NOTE = (
    "\n交接已确认漏洞时，在对应提示的 traffic_refs 中保留已核实流量的 ID、用途、说明和顺序"
    "（单条放顶层，批量放对应 hints 元素），并在 text 中说明它证明的具体漏洞。"
    "调用方不能只交接文字而丢弃已有流量引用。未核实的候选不能作为证据传递。"
)

#: 主 guidance 块。
TRAFFIC_HANDOFF_GUIDANCE = (
    "\n\n**流量证据交接（可选）**：自动绑定默认由报告 Agent 在漏洞入库后、编写报告前完成。"
    "上报者应在 evidence 保留验证命令、关键输出、已有真实流量 ID 及其用途，任务中带 intent_id，"
    "便于报告 Agent 追溯；不必为了绑定额外查包。Auto / Planner 代为上报时不要丢弃执行者已有的引用。"
    "add_hint / add_task_hint 可用 traffic_refs 交接；显式即时绑定仍兼容 report_finding 的 "
    "traffic_refs / evidence_hint_id。TCP 或无包时正常登记，不能猜测 ID，也不能仅为补包重复探测。"
)

#: 平台对话无任务上下文时的补充说明。
CHAT_NO_CONTEXT_GUIDANCE = (
    "\n平台对话没有任务上下文时，不直接调用 report_finding；"
    "通过 add_task_hint 向已有对应任务交接，由任务 Agent 登记，并用 list_task_findings 核对结果。"
)

#: 判定目标完成前的提醒。
GOAL_BEFORE_WRITEBACK_GUIDANCE = (
    "\n判定目标完成前，先完成本次已有证据的上报/交接。"
    "不要在证据交接尚未完成时仅因文字漏洞已登记就结束任务、取消 Worker；"
    "无包不要求等待或强行抓包。"
)

#: 报告前的自动关联说明(三个工具齐全时)。
AUTO_BIND_GUIDANCE = (
    "\n\n**报告前自动关联流量（已开启）**：你负责为本次触发的漏洞核对并绑定流量，再撰写报告。"
    "先从 report_finding 返回 JSON 或 get_task_node_detail / list_task_findings 取得明确的 "
    "finding_id 与 finding_node_id。读取漏洞详情、对应意图的执行记录及已有证据清单，"
    "优先使用上报者交接的真实 ID。若本次验证为 HTTP 且流量工具可用，用 traffic_search 筛选候选，"
    "再用 traffic_get 逐条核实请求/响应确实支持该漏洞；域名和时间只用于筛选，不证明归属。"
    "将确认的证据按复现顺序用 bind_finding_traffic(finding_id, traffic_refs) 关联，"
    "选择 baseline / proof / verification / supporting 并说明用途。"
    "只能操作本次漏洞，不重复创建漏洞或重新探测目标。"
    "绑定成功后重新调用 get_finding_traffic 获取最新 version，读取所需正文，"
    "再将实际读取的 version 作为 evidence_version 传给 update_finding_report"
    "（其 finding_id 参数仍用 finding_node_id）。已有绑定不必重复追加。"
    "TCP、未采集、工具不可用或没有确切匹配时，跳过自动绑定，依据文字/命令证据正常写报告并说明原因，"
    "不得为凑齐流量而猜测。绑定失败不宣称成功；保留已有证据并在报告说明未绑定原因。"
)

#: hint 工具共享的 traffic_refs 参数 schema。
HINT_TRAFFIC_SCHEMA: dict[str, Any] = {
    "type": "array",
    "description": (
        "可选：已核实且对应本提示中具体漏洞的流量引用，保留顺序；"
        "交接后 report_finding 可传 evidence_hint_id 携带这些引用。"
    ),
    "items": {
        "type": "object",
        "properties": {
            "traffic_id": {"type": "string", "description": "真实流量 ID"},
            "role": {
                "type": "string",
                "description": "baseline / proof / verification / supporting",
            },
            "note": {"type": "string", "description": "该流量支持什么结论"},
        },
        "required": ["traffic_id"],
    },
}

#: 需要剥掉流量参数的工具。
TRAFFIC_SCHEMA_TOOLS: frozenset[str] = frozenset(
    {"report_finding", "add_hint", "add_task_hint"}
)

#: 关闭绑定时 reporter 也要丢弃的流量工具。
REPORTER_TRAFFIC_TOOLS: frozenset[str] = frozenset(
    {"traffic_search", "traffic_get", "traffic_blob"}
)

#: 需要附加 ``FINDING_ID_GUIDANCE`` 的工具。
FINDING_ID_TOOLS: frozenset[str] = frozenset(
    {
        "get_finding_traffic",
        "bind_finding_traffic",
        "list_findings",
        "list_task_findings",
        "node_detail",
        "get_task_node_detail",
        "update_finding_report",
    }
)


def is_empty_json(raw: Any) -> bool:
    """这个 JSON 值是否"空"。对应 ``isEmptyJSON``。

    **只有** ``null`` 和空串算空。``0`` / ``false`` / ``[]`` / ``{}``
    都是模型的真实意图,不该被默认值覆盖。
    """
    if raw is None:
        return True
    if isinstance(raw, str):
        return raw.strip() in ("null", '""', "")
    return False


def scalar_defaults(schema: dict[str, Any]) -> dict[str, Any]:
    """提取 schema 里标量参数的默认值。对应 ``scalarDefaults``。

    只取 ``string`` / ``integer`` / ``number`` / ``boolean`` 四类。
    数组/对象默认值跳过 —— 合并语义有歧义。
    """
    if not isinstance(schema, dict):
        return {}
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return {}

    out: dict[str, Any] = {}
    for name, raw_prop in properties.items():
        if not isinstance(raw_prop, dict):
            continue
        if "default" not in raw_prop:
            continue
        default_value = raw_prop.get("default")
        if default_value is None:
            continue
        if raw_prop.get("type") in ("string", "integer", "number", "boolean"):
            out[name] = default_value
    return out


def inject_defaults(payload: Any, schema: dict[str, Any]) -> Any:
    """把 schema 声明的标量默认值填进输入。对应 ``injectDefaults``。

    ``payload`` 可以是 dict(已解析)或 JSON 字符串。
    只填**缺失 / null / 空串**的字段;结构(名称/类型/必填)不动。
    """
    defaults = scalar_defaults(schema)
    if not defaults:
        return payload

    if isinstance(payload, str):
        text = payload
        if not text.strip():
            data: dict[str, Any] = {}
        else:
            try:
                parsed = json.loads(text)
            except ValueError:
                return payload   # 非对象输入:不动它
            if not isinstance(parsed, dict):
                return payload
            data = parsed
    elif isinstance(payload, dict):
        data = dict(payload)
    else:
        return payload

    changed = False
    for key, default_value in defaults.items():
        if key not in data or is_empty_json(data.get(key)):
            data[key] = default_value
            changed = True

    if not changed:
        return payload
    return data if isinstance(payload, dict) else json.dumps(data, ensure_ascii=False)


def strip_traffic_parameters(schema: dict[str, Any]) -> dict[str, Any]:
    """从 schema 里删掉流量相关参数(**原地**,含递归)。对应 ``stripTrafficParameters``。

    删两处:

    - ``properties`` 里的 ``traffic_refs`` / ``evidence_hint_id``
    - ``required`` 里的同名项

    并**递归**处理 ``properties.hints.items`` —— 否则嵌套的 hints 元素
    还会声明一个实际无效的参数。
    """
    if not isinstance(schema, dict):
        return schema

    properties = schema.get("properties")
    if isinstance(properties, dict):
        properties.pop("traffic_refs", None)
        properties.pop("evidence_hint_id", None)

        hints = properties.get("hints")
        if isinstance(hints, dict) and isinstance(hints.get("items"), dict):
            strip_traffic_parameters(hints["items"])

    required = schema.get("required")
    if isinstance(required, list):
        schema["required"] = [
            key for key in required if key not in ("traffic_refs", "evidence_hint_id")
        ]

    return schema


def finding_traffic_binding_enabled(resolver: Callable[[], bool] | None = None) -> bool:
    """流量绑定功能是否开启。对应 ``findingTrafficBindingEnabled``。

    **设置缺失视为关闭**(nil 或返回 false)。

    Go 的注释:

    > Consulted at assembly **and again on writes** so an already-running session
    > cannot keep binding after the user switches the feature off.

    也就是说:装配时查一次,**写入时还要再查** —— 用户中途关掉功能后,
    已经在跑的会话不能再绑定。
    """
    if resolver is None:
        return False
    try:
        return bool(resolver())
    except Exception:  # noqa: BLE001
        return False


def finding_workflow_guidance(tool_names: set[str] | frozenset[str]) -> str:
    """按可用工具集合拼装 guidance 文本。对应 ``findingWorkflowTools`` 的文本部分。

    条件嵌套(从 Go 逐字对照):

    ```
    if report_finding or add_task_hint or add_hint:
        guidance = TRAFFIC_HANDOFF_GUIDANCE
        if add_task_hint and not add_hint:
            guidance += CHAT_NO_CONTEXT_GUIDANCE
        if prove_goal or goal_met:
            guidance += GOAL_BEFORE_WRITEBACK_GUIDANCE
    if update_finding_report and bind_finding_traffic and get_finding_traffic:
        guidance += AUTO_BIND_GUIDANCE
    if guidance or get_finding_traffic or update_finding_report:
        guidance += FINDING_ID_GUIDANCE
    ```

    注意最后一个条件:**即使没有主 guidance**,只要有证据工具也要附编号约定。
    """
    names = set(tool_names or ())
    guidance = ""

    if names & {"report_finding", "add_task_hint", "add_hint"}:
        guidance = TRAFFIC_HANDOFF_GUIDANCE
        if "add_task_hint" in names and "add_hint" not in names:
            guidance += CHAT_NO_CONTEXT_GUIDANCE
        if names & {"prove_goal", "goal_met"}:
            guidance += GOAL_BEFORE_WRITEBACK_GUIDANCE

    if {"update_finding_report", "bind_finding_traffic", "get_finding_traffic"} <= names:
        guidance += AUTO_BIND_GUIDANCE

    if guidance or names & {"get_finding_traffic", "update_finding_report"}:
        guidance += FINDING_ID_GUIDANCE

    return guidance


def tool_note(tool_name: str) -> str:
    """返回某工具描述后面要追加的注记。对应 ``findingWorkflowTools`` 里的 note。

    没有注记时返回空串。
    """
    if tool_name == "report_finding":
        return REPORT_FINDING_NOTE
    if tool_name in ("add_hint", "add_task_hint"):
        return HINT_NOTE
    if tool_name in FINDING_ID_TOOLS:
        return FINDING_ID_GUIDANCE
    return ""


__all__ = [
    "AUTO_BIND_GUIDANCE",
    "CHAT_NO_CONTEXT_GUIDANCE",
    "FINDING_ID_GUIDANCE",
    "FINDING_ID_TOOLS",
    "GOAL_BEFORE_WRITEBACK_GUIDANCE",
    "HINT_NOTE",
    "HINT_TRAFFIC_SCHEMA",
    "REPORTER_TRAFFIC_TOOLS",
    "REPORT_FINDING_NOTE",
    "TRAFFIC_HANDOFF_GUIDANCE",
    "TRAFFIC_SCHEMA_TOOLS",
    "finding_traffic_binding_enabled",
    "finding_workflow_guidance",
    "inject_defaults",
    "is_empty_json",
    "scalar_defaults",
    "strip_traffic_parameters",
    "tool_note",
]