"""worker agent 的写工具(对应 ARTEX ``agent/tools.go`` 的 worker write tools)。

当前只补 ``report_finding`` —— 它是 reporter 触发器的**触发源**
(``on_tool_call=true, tool_names=["report_finding"]``,见 ``db/db.py`` 的
``_seed_reporter_agent``)。Go 版把它挂在 ``ToolSet`` 上、由 ``ToolResolve`` 按
agent 绑定下发;Python 侧没有 ToolResolve,所以这里按 task 构造同
name / description / schema / 返回格式的 :class:`CustomTool`,交给
``kernel.tools.custom.temporary_tools`` 挂进当前内核运行。

**返回文案与 Go 逐字一致**:第一行 ``finding recorded: <node_id>``,第二行是 JSON
``{"finding_id","finding_node_id","traffic","evidence_status","evidence_note"?}``。

**尚未覆盖**:Go 的 ``findingRecorder``(按 traffic_refs 抓流量快照 -> 
``PreparedTrafficEvidence``)在 Python 侧还没翻译。默认(auto binding 关闭)按 Go
行为直接忽略 traffic 参数;**开启绑定且有引用时**返回 Go 的同款错误
``流量证据存储不可用；未登记漏洞``,而不是静默丢证据。
"""

from __future__ import annotations

import json
from datetime import timezone
from typing import Any

from ..agent.tool_catalog import finding_traffic_binding_enabled
from ..db.finding_traffic import (
    FindingTraffic,
    RecordFindingInput,
    TrafficRef,
    normalize_traffic_refs,
    record_finding_tx,
)
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult
from .finding_evidence import record_finding_with_traffic, traffic_store_of

#: 工具名。reporter 触发器按这个名字监听，**不能改**。
REPORT_FINDING_TOOL_NAME = "report_finding"

#: 工具描述 —— **逐字**对应 ARTEX ``agent/tools.go`` 的 ``addFinding``。
REPORT_FINDING_DESCRIPTION = (
    "记录确认的漏洞，用 evidence 提供命令输出、日志等可验证证据。任务上下文传当前 intent_id。"
    "返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。"
)

#: ``traffic_refs`` 参数描述 —— 逐字对应 ARTEX 的 schema。
_TRAFFIC_REFS_DESCRIPTION = (
    "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。"
    "TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。"
    "不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / "
    "verification 补充验证 / supporting 辅助证据。"
)

#: 参数 schema —— 逐字抄 ARTEX ``addFinding`` 的 ``obj(...)``。
REPORT_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "vulnclass": {"type": "string", "description": "漏洞类别"},
        "name": {"type": "string", "description": "漏洞名称"},
        "severity": {"type": "string", "description": "critical|high|medium|low"},
        "summary": {"type": "string", "description": "发现摘要"},
        "intent_id": {"type": "integer", "description": "当前任务的意图 id"},
        "asset_ids": {
            "type": "array",
            "items": {"type": "integer"},
            "description": "受影响资产 id",
        },
        "evidence": {"type": "string", "description": "证据/PoC 文本"},
        "evidence_hint_id": {
            "type": "integer",
            "description": (
                "可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；"
                "不能引用继承提示或其他漏洞的提示"
            ),
        },
        "traffic_refs": {
            "type": "array",
            "description": _TRAFFIC_REFS_DESCRIPTION,
            "items": {
                "type": "object",
                "properties": {
                    "traffic_id": {
                        "type": "string",
                        "description": "traffic_search 返回的真实流量 ID",
                    },
                    "role": {
                        "type": "string",
                        "enum": ["baseline", "proof", "verification", "supporting"],
                    },
                    "note": {"type": "string", "description": "该流量如何支持漏洞结论"},
                },
                "required": ["traffic_id"],
            },
        },
    },
    "required": ["vulnclass", "severity", "summary"],
}

#: 无任务上下文时的报错 —— 逐字对应 ARTEX。
NO_TASK_CONTEXT_ERROR = (
    "report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，"
    "并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"
)
#: auto binding 开启但证据存储不可用时的报错 —— 逐字对应 ARTEX。
TRAFFIC_STORE_UNAVAILABLE_ERROR = "流量证据存储不可用；未登记漏洞"
#: 绑定为空时的提示 —— 逐字对应 ARTEX（绑定开着 / 关着两种）。
NOT_BOUND_NOTE = (
    "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，"
    "请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
)
BINDING_DISABLED_NOTE = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"

#: 自动流量绑定的设置键（对应 Go 的 ``settingAgentTrafficBinding``）。
TRAFFIC_BINDING_SETTING = "agent_traffic_binding"


def _db_of(server: Any) -> Any:
    """从 Server / Engine / Manager / 测试替身里取 DB 句柄。取不到返回 None。"""
    pg = getattr(server, "pg", None)
    if callable(pg):
        try:
            return pg()
        except Exception:  # noqa: BLE001
            return None
    if pg is not None:
        return pg
    manager = getattr(server, "manager", None)
    db = getattr(manager, "pg", None)
    if db is not None:
        return db
    return getattr(server, "db", None)


def _as_int(value: Any) -> int:
    """宽松转整数：对应 Go 的 ``pid()``（数字或数字字符串，其它当 0）。"""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return 0
    return 0


def _as_int_list(value: Any) -> list[int]:
    """对应 Go 的 ``pidList()``：只保留转出来 > 0 的 id。"""
    if not isinstance(value, list):
        return []
    out: list[int] = []
    for item in value:
        number = _as_int(item)
        if number > 0:
            out.append(number)
    return out


def _refs_of(value: Any) -> list[TrafficRef]:
    """把 payload 里的 ``traffic_refs`` 归一化成 ``TrafficRef`` 列表。"""
    if not isinstance(value, list):
        return []
    refs: list[TrafficRef] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("traffic_refs 里每一项都必须是对象")
        refs.append(
            TrafficRef(
                traffic_id=str(item.get("traffic_id") or ""),
                role=str(item.get("role") or ""),
                note=str(item.get("note") or ""),
            )
        )
    return refs


def _refs_from_hint(store: Any, hint_id: int) -> list[TrafficRef]:
    """取提示节点里携带的结构化 ``traffic_refs``。

    对应 Go 的 ``findingRefsFromHint``：只认**本任务的 hint 节点**
    （继承提示不能直接用于绑定）。
    """
    node = store.get_node(hint_id)
    if node is None or str(getattr(node, "kind", "")) != "hint":
        raise ValueError(
            f"evidence_hint_id={hint_id} 必须是本任务的提示节点（继承提示不可直接用于绑定）"
        )
    payload = getattr(node, "payload", None)
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            payload = {}
    if not isinstance(payload, dict):
        return []
    return _refs_of(payload.get("traffic_refs"))


def _go_time(value: Any) -> str:
    """``datetime`` -> Go ``time.Time`` 的 RFC3339（UTC 用 Z 结尾）。"""
    if value is None:
        return ""
    if not hasattr(value, "isoformat"):
        return str(value)
    moment = value
    if getattr(moment, "tzinfo", None) is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _snapshot_dict(snapshot: Any) -> dict[str, Any]:
    """``TrafficEvidenceSnapshot`` -> Go JSON 形状。

    Go 在返回前把 ``req_head`` / ``resp_head`` 置空（omitempty 后不出现），
    这里保持一致。"""
    return {
        "id": str(getattr(snapshot, "id", "") or ""),
        "source_traffic_id": str(getattr(snapshot, "source_traffic_id", "") or ""),
        "captured_at": int(getattr(snapshot, "captured_at", 0) or 0),
        "url": str(getattr(snapshot, "url", "") or ""),
        "method": str(getattr(snapshot, "method", "") or ""),
        "status": int(getattr(snapshot, "status", 0) or 0),
        "content_type": str(getattr(snapshot, "content_type", "") or ""),
        "req_hash": str(getattr(snapshot, "req_hash", "") or ""),
        "resp_hash": str(getattr(snapshot, "resp_hash", "") or ""),
        "req_len": int(getattr(snapshot, "req_len", 0) or 0),
        "resp_len": int(getattr(snapshot, "resp_len", 0) or 0),
        "created_at": _go_time(getattr(snapshot, "created_at", None)),
    }


def _traffic_dict(traffic: Any) -> dict[str, Any]:
    """``FindingTraffic`` -> Go JSON 形状（id 字段是 string）。"""
    if traffic is None:
        return None  # type: ignore[return-value]
    bindings: list[dict[str, Any]] = []
    for binding in getattr(traffic, "bindings", None) or []:
        item: dict[str, Any] = {
            "id": str(getattr(binding, "id", 0) or 0),
            "finding_id": str(getattr(binding, "finding_id", 0) or 0),
            "snapshot_id": str(getattr(binding, "snapshot_id", "") or ""),
            "role": str(getattr(binding, "role", "") or ""),
            "note": str(getattr(binding, "note", "") or ""),
            "position": int(getattr(binding, "position", 0) or 0),
            "created_at": _go_time(getattr(binding, "created_at", None)),
        }
        snapshot = getattr(binding, "snapshot", None)
        if snapshot is not None:
            item["snapshot"] = _snapshot_dict(snapshot)
        bindings.append(item)
    return {
        "finding_id": str(getattr(traffic, "finding_id", 0) or 0),
        "version": int(getattr(traffic, "version", 0) or 0),
        "report_version": int(getattr(traffic, "report_version", 0) or 0),
        "bindings": bindings,
    }


def _record_report_finding(
    db: Any,
    task_id: int,
    worker: str,
    payload: dict[str, Any],
    store: Any = None,
) -> ToolResult:
    """tool fn：落库并在第一行保留 node id 契约（对应 Go ``addFinding``）。"""
    try:
        if task_id <= 0:
            return ToolResult.fail(NO_TASK_CONTEXT_ERROR)
        task = db.get_task(task_id)
        if task is None:
            return ToolResult.fail("任务不存在")
        exploration_id = int(getattr(task, "exploration_id", 0) or 0)
        if exploration_id <= 0:
            return ToolResult.fail("任务不存在")

        auto_binding = finding_traffic_binding_enabled(
            lambda: db.get_bool(TRAFFIC_BINDING_SETTING, False)
        )
        explicit_refs = _refs_of(payload.get("traffic_refs")) if auto_binding else []
        hint_id = _as_int(payload.get("evidence_hint_id")) if auto_binding else 0
        refs: list[TrafficRef] = []
        if auto_binding:
            hint_refs = _refs_from_hint(db.exploration(exploration_id), hint_id) if hint_id > 0 else []
            refs = normalize_traffic_refs([*explicit_refs, *hint_refs])
            if refs and store is None:
                # Go:有 refs 但没有 findingRecorder 时明确报错,不静默丢证据。
                return ToolResult.fail(TRAFFIC_STORE_UNAVAILABLE_ERROR)

        input_ = RecordFindingInput(
            task_id=task_id,
            exploration_id=exploration_id,
            intent_id=_as_int(payload.get("intent_id")),
            vulnclass=str(payload.get("vulnclass") or ""),
            name=str(payload.get("name") or ""),
            severity=str(payload.get("severity") or ""),
            summary=str(payload.get("summary") or ""),
            evidence=str(payload.get("evidence") or ""),
            worker=worker,
            asset_ids=_as_int_list(payload.get("asset_ids")),
        )
        if refs:
            # FindingRecorder:refs -> 快照 -> 与漏洞同一事务落库。
            recorded = record_finding_with_traffic(db, input_, refs, store)
        else:
            with db.transaction() as conn:
                recorded = record_finding_tx(conn, input_, prepared=[])

        traffic = _traffic_dict(recorded.traffic)
        bound = bool(traffic and traffic.get("bindings"))
        result: dict[str, Any] = {
            "finding_id": str(recorded.finding_id),
            "finding_node_id": str(recorded.node_id),
            "traffic": traffic,
            "evidence_status": "bound" if bound else "not_bound",
        }
        if not bound:
            result["evidence_note"] = (
                NOT_BOUND_NOTE if auto_binding else BINDING_DISABLED_NOTE
            )
        raw = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        # 第一行保留 node id 契约（reporter 触发器/旧调用方依赖它）。
        return ToolResult.ok(f"finding recorded: {recorded.node_id}\n{raw}")
    except Exception as exc:  # noqa: BLE001 - 与 Go 一样把错误文本交给模型
        return ToolResult.fail(str(exc))


def report_finding_tool(
    server: Any, task_id: int, *, worker: str = "worker"
) -> CustomTool | None:
    """构造 ``report_finding`` 工具；没有 DB 时返回 None。"""
    db = _db_of(server)
    if db is None:
        return None
    numeric_task = _as_int(task_id)
    store = traffic_store_of(server)
    return CustomTool(
        name=REPORT_FINDING_TOOL_NAME,
        description=REPORT_FINDING_DESCRIPTION,
        input_schema=dict(REPORT_FINDING_SCHEMA),
        fn=lambda payload, _workdir: _record_report_finding(
            db, numeric_task, str(worker or "worker"), payload, store
        ),
    )


def worker_tools(
    server: Any, task_id: int, *, worker: str = "worker"
) -> list[CustomTool]:
    """worker agent 可用的写工具（目前是 ``report_finding``）。

    接入方式（在 ``engine.py::_call_worker`` 里）::

        from .worker_tools import worker_tools
        ...
        tools=["Read", "Write", "LS", "Glob", "Grep", "Bash", "report_finding"],
        ...
        with temporary_tools(worker_tools(self, task.id, worker=name)):
            return run_once(request)
    """
    tool = report_finding_tool(server, task_id, worker=worker)
    return [tool] if tool is not None else []


__all__ = [
    "BINDING_DISABLED_NOTE",
    "NOT_BOUND_NOTE",
    "NO_TASK_CONTEXT_ERROR",
    "REPORT_FINDING_DESCRIPTION",
    "REPORT_FINDING_SCHEMA",
    "REPORT_FINDING_TOOL_NAME",
    "TRAFFIC_BINDING_SETTING",
    "TRAFFIC_STORE_UNAVAILABLE_ERROR",
    "report_finding_tool",
    "worker_tools",
]