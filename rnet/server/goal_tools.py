"""目标分解器的 3 个受管工具(``set_goals`` / ``set_constraints`` / ``add_task_scope``)。

对应 ARTEX:

- ``agent/tools.go:1449-1614`` —— ``addOneGoal`` / ``setGoals`` / ``addOneConstraint`` /
  ``setConstraints``;
- ``agent/tools_insert.go:427-483`` —— ``addTaskScope``。

三者都是 **writeTool**:工具名、参数 schema(参数名/类型/required)与 Go 原文一致;
写入分别落到探索图(goal 节点)、``task_constraints``、``task_scope``。

**注入方式**:与 :mod:`rnet.server.finding_retests` 的复测工具相同 ——
用 :class:`rnet.kernel.tools.custom.CustomTool` 构造,由调用方用
``temporary_tools()`` 包住内核运行,作用域结束自动回收。目标分解器在
``engine._split_goals`` 里把本模块返回的工具列表下发给内核。

``GoalSplitTools`` 除了是 ``list[CustomTool]``,还记录本次工具调用写入的目标/约束/
范围,因为工具会**直接落库**(与 ARTEX ``set_goals`` 语义一致:写完再从 store 读回),
``_split_goals`` 用这些记录决定是否还要走 JSON 兜底、以及是否要由调用方补写。
"""

from __future__ import annotations

import json
from typing import Any

from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult

#: 拆解器写节点/约束时的 origin(对应 Go 的 ``ToolSet.worker`` = "goals")。
ORIGIN = "goals"

#: goal 挂到任务根(origin fact)下的边关系。
REL_SPAWNS = "spawns"

#: add_task_scope 写 task_scope 时的 source(对应 Go ``AddAgentScope(..., "agent")``)。
SCOPE_SOURCE = "agent"

#: 工具名(顺序与提示词一致)。测试/调用方用它断言下发列表。
GOAL_TOOL_NAMES: tuple[str, ...] = ("set_goals", "set_constraints", "add_task_scope")


# ================================================================ schema 原文
# 说明:ARTEX 的 ``obj(props)`` 没有 required 参数时**不生成 required**,所以下面三个
# schema 都只有 type/properties;必填性由 handler 的 text/value 校验兜底(与 Go 一致)。

SET_GOALS_DESCRIPTION = (
    "给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"
    "★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"
    "vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。"
)
SET_GOALS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "goals": {
            "type": "array",
            "description": (
                "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,"
                "一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。"
            ),
            "items": {"type": "object"},
        },
        "text": {"type": "string", "description": "[单条] 一个独立可验证的最终目标"},
        "vulnclass": {
            "type": "string",
            "description": "[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空",
        },
    },
}

SET_CONSTRAINTS_DESCRIPTION = (
    "给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"
    "约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"
    "★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"
    "只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。"
)
SET_CONSTRAINTS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "constraints": {
            "type": "array",
            "description": (
                "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,"
                "一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。"
            ),
            "items": {"type": "object"},
        },
        "text": {"type": "string", "description": "[单条] 一条操作约束的内容"},
        "type": {
            "type": "string",
            "description": "[单条] allow(允许)或 deny(禁止);缺省按 deny 处理",
        },
    },
}

ADD_TASK_SCOPE_DESCRIPTION = (
    "把测试范围加入【本任务】——这是本任务的授权边界，也是资产测试覆盖度的分母。\n"
    "kind 支持：company(整个公司名下资产) / root_domain(整个根域，含所有子域) / subdomain(单个精确子域) / ip / cidr / icp / keyword。\n"
    "说明：worker 逐个碰到的主机会被系统【自动】加进范围(精确子域)；本工具用于【主动扩大】——把整个根域/整个公司纳入，或补充指定某子域/IP。\n"
    "value：company 传公司名或 id(公司须已存在)；root_domain/subdomain 传域名；ip/cidr 传 IP 或网段；icp/keyword 传备案号或企业关键词。\n"
    "务必给 reason 说明依据(可审计)。多条用 entries 数组。"
)
ADD_TASK_SCOPE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "entries": {
            "type": "array",
            "description": (
                "批量：[{kind, value}]。kind∈company/root_domain/subdomain/ip/cidr/icp/keyword。"
            ),
            "items": {"type": "object"},
        },
        "kind": {
            "type": "string",
            "description": "[单条] company / root_domain / subdomain / ip / cidr / icp / keyword",
        },
        "value": {
            "type": "string",
            "description": "[单条] 公司名或id / 域名 / IP / CIDR / ICP / 关键词",
        },
        "reason": {"type": "string", "description": "加入依据(用于审计)，务必填写"},
    },
}


class GoalSplitTools(list):
    """目标分解工具列表 + 本次工具调用写入的产物。

    子类 ``list`` 是为了让 ``goal_split_tools(server, task_id) -> list[CustomTool]``
    的契约成立;额外属性只用于 ``_split_goals`` 回读(不参与内核协议)。
    """

    def __init__(self) -> None:
        super().__init__()
        #: set_goals 成功写入的目标(与 JSON 兜底同结构:{text,vuln_class})。
        self.goals: list[dict[str, str]] = []
        #: set_constraints 成功写入的约束 id。
        self.constraints: list[int] = []
        #: add_task_scope 成功写入的范围行(与工具返回的 added 项同结构)。
        self.scopes: list[dict[str, Any]] = []


# ================================================================ DB 装配
def _db_of(source: Any) -> Any | None:
    """从 server / manager / DB 本身解析出 DB。"""
    if source is None:
        return None
    raw = getattr(source, "pg", None)
    if raw is not None:
        db = raw() if callable(raw) else raw
        if db is not None:
            return db
    # 直接传 DB(测试/内部调用)
    if hasattr(source, "exploration") and hasattr(source, "assets"):
        return source
    return None


def _task_of(db: Any, task_id: int) -> Any | None:
    if task_id <= 0:
        return None
    try:
        return db.get_task(int(task_id))
    except Exception:  # noqa: BLE001
        return None


def _store_of(db: Any, task: Any) -> Any | None:
    """任务对应的 ExplorationStore(优先运行态 task.store)。"""
    if task is None:
        return None
    store = getattr(task, "store", None)
    if store is not None:
        return store
    exp_id = int(getattr(task, "exploration_id", 0) or getattr(task, "exp_id", 0) or 0)
    if exp_id <= 0:
        return None
    try:
        return db.exploration(exp_id)
    except Exception:  # noqa: BLE001
        return None


def _asset_store_of(db: Any) -> Any | None:
    try:
        return db.assets()
    except Exception:  # noqa: BLE001
        return None


# ================================================================ 工具 handler
def _payload_dict(payload: Any) -> dict[str, Any]:
    return payload if isinstance(payload, dict) else {}


def _make_set_goals(store: Any, recorder: GoalSplitTools) -> Any:
    def _set_goals(payload: dict[str, Any], workdir: str) -> ToolResult:
        if store is None:
            return ToolResult.fail("set_goals 未启用: ExplorationStore 未初始化")
        data = _payload_dict(payload)
        raw_items = data.get("goals")
        batch = isinstance(raw_items, list) and len(raw_items) > 0
        items: list[Any] = list(raw_items) if batch else [
            {"text": data.get("text"), "vulnclass": data.get("vulnclass")}
        ]
        ids: list[int] = []
        errs: dict[str, str] = {}
        for index, item in enumerate(items):
            text = str(item.get("text") or "").strip() if isinstance(item, dict) else ""
            if not text:
                ids.append(0)
                errs[str(index)] = "text 不能为空"
                continue
            node_payload: dict[str, Any] = {"text": text}
            vulnclass = (
                str(item.get("vulnclass") or "").strip() if isinstance(item, dict) else ""
            )
            if vulnclass:
                node_payload["vulnclass"] = vulnclass
            try:
                goal_id = int(store.add_goal(node_payload, ORIGIN))
                if goal_id > 0:
                    origin = store.origin_fact_id()
                    if origin > 0:
                        store.link(origin, REL_SPAWNS, goal_id)
                ids.append(goal_id)
                recorder.goals.append({"text": text, "vuln_class": vulnclass})
            except Exception as exc:  # noqa: BLE001
                ids.append(0)
                errs[str(index)] = str(exc) or exc.__class__.__name__
        if not batch:
            bad = errs.get("0")
            if bad is not None:
                return ToolResult.fail(bad)
            return ToolResult.ok(f"goal added: {ids[0]}")
        out: dict[str, Any] = {"ids": ids}
        if errs:
            out["errors"] = errs
        return ToolResult.ok(json.dumps(out, ensure_ascii=False))

    return _set_goals


def _make_set_constraints(store: Any, recorder: GoalSplitTools) -> Any:
    def _set_constraints(payload: dict[str, Any], workdir: str) -> ToolResult:
        if store is None:
            return ToolResult.fail("set_constraints 未启用: ExplorationStore 未初始化")
        data = _payload_dict(payload)
        raw_items = data.get("constraints")
        batch = isinstance(raw_items, list) and len(raw_items) > 0
        items: list[Any] = list(raw_items) if batch else [
            {"text": data.get("text"), "type": data.get("type")}
        ]
        ids: list[int] = []
        errs: dict[str, str] = {}
        for index, item in enumerate(items):
            text = str(item.get("text") or "").strip() if isinstance(item, dict) else ""
            if not text:
                ids.append(0)
                errs[str(index)] = "text 不能为空"
                continue
            kind = str(item.get("type") or "").strip().lower() if isinstance(item, dict) else ""
            if not kind:
                kind = "deny"  # 未标注类型时按禁止处理:更保守(与 Go 一致)
            if kind not in ("allow", "deny"):
                ids.append(0)
                errs[str(index)] = "type 必须是 allow 或 deny"
                continue
            try:
                constraint_id = int(store.add_constraint(kind, text, ORIGIN))
                ids.append(constraint_id)
                recorder.constraints.append(constraint_id)
            except Exception as exc:  # noqa: BLE001
                ids.append(0)
                errs[str(index)] = str(exc) or exc.__class__.__name__
        if not batch:
            bad = errs.get("0")
            if bad is not None:
                return ToolResult.fail(bad)
            return ToolResult.ok(f"constraint added: {ids[0]}")
        out: dict[str, Any] = {"ids": ids}
        if errs:
            out["errors"] = errs
        return ToolResult.ok(json.dumps(out, ensure_ascii=False))

    return _set_constraints


def _make_add_task_scope(asset_store: Any, task_id: int, recorder: GoalSplitTools) -> Any:
    def _add_task_scope(payload: dict[str, Any], workdir: str) -> ToolResult:
        if asset_store is None:
            return ToolResult.fail("add_task_scope 未启用: AssetStore 未初始化")
        if task_id <= 0:
            return ToolResult.fail("add_task_scope 需要任务上下文(当前无 task)")
        data = _payload_dict(payload)
        raw_items = data.get("entries")
        batch = isinstance(raw_items, list) and len(raw_items) > 0
        items: list[Any] = list(raw_items) if batch else [
            {"kind": data.get("kind"), "value": data.get("value")}
        ]
        reason = str(data.get("reason") or "")
        added: list[dict[str, Any]] = []
        errs: dict[str, str] = {}
        for index, item in enumerate(items):
            kind = str(item.get("kind") or "").strip() if isinstance(item, dict) else ""
            value = str(item.get("value") or "") if isinstance(item, dict) else ""
            try:
                scope = asset_store.add_agent_scope(task_id, kind, value, reason, SCOPE_SOURCE)
                item_out = {
                    "kind": scope.kind,
                    "domain": scope.domain,
                    "net": scope.net,
                    "value": scope.value,
                    "company_id": scope.company_id,
                }
                added.append(item_out)
                recorder.scopes.append(item_out)
            except Exception as exc:  # noqa: BLE001
                errs[str(index)] = str(exc) or exc.__class__.__name__
        out: dict[str, Any] = {"added": added}
        if errs:
            out["errors"] = errs
        return ToolResult.ok(json.dumps(out, ensure_ascii=False))

    return _add_task_scope


# ================================================================ 工厂
def goal_split_tools(server: Any, task_id: int) -> GoalSplitTools:
    """目标分解器可用的工具列表(``set_goals`` / ``set_constraints`` / ``add_task_scope``)。

    - ``server``:``rnet.server.app.Server``、manager(有 ``pg``)或 DB 本身;
    - ``task_id``:当前任务 id,``add_task_scope`` 写 ``task_scope.task_id`` 用。

    ``set_goals`` / ``set_constraints`` 依赖任务的 ExplorationStore;``add_task_scope``
    额外依赖 AssetStore + 有效任务上下文(与 ARTEX 的条件一致:缺 asset store 时
    ARTEX 也不追加该工具)。
    """
    tools = GoalSplitTools()
    db = _db_of(server)
    if db is None:
        return tools
    task = _task_of(db, task_id)
    store = _store_of(db, task)
    if store is None:
        return tools
    tools.append(
        CustomTool(
            name="set_goals",
            description=SET_GOALS_DESCRIPTION,
            input_schema=SET_GOALS_SCHEMA,
            fn=_make_set_goals(store, tools),
        )
    )
    tools.append(
        CustomTool(
            name="set_constraints",
            description=SET_CONSTRAINTS_DESCRIPTION,
            input_schema=SET_CONSTRAINTS_SCHEMA,
            fn=_make_set_constraints(store, tools),
        )
    )
    asset_store = _asset_store_of(db)
    if task is not None and int(task_id) > 0 and asset_store is not None:
        tools.append(
            CustomTool(
                name="add_task_scope",
                description=ADD_TASK_SCOPE_DESCRIPTION,
                input_schema=ADD_TASK_SCOPE_SCHEMA,
                fn=_make_add_task_scope(asset_store, int(task_id), tools),
            )
        )
    return tools


__all__ = [
    "ADD_TASK_SCOPE_DESCRIPTION",
    "ADD_TASK_SCOPE_SCHEMA",
    "GOAL_TOOL_NAMES",
    "GoalSplitTools",
    "ORIGIN",
    "REL_SPAWNS",
    "SCOPE_SOURCE",
    "SET_CONSTRAINTS_DESCRIPTION",
    "SET_CONSTRAINTS_SCHEMA",
    "SET_GOALS_DESCRIPTION",
    "SET_GOALS_SCHEMA",
    "goal_split_tools",
]