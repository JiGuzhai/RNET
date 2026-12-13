"""FindingRecorder:把 ``traffic_refs`` 变成 ``PreparedTrafficEvidence``。

对应 ARTEX ``evidence.Store``(``evidence/store.go``)与 ``agent.FindingRecorder``
接口。Go 的三段流程:

- ``prepare(refs)``:``NormalizeTrafficRefs`` → ``Traffic.ReadEvidence``(按 id 顺序)
  → 每条核算正文 sha256(校验长度 / 原始 blob 哈希)→ 组
  ``TrafficEvidenceSnapshot`` → ``Normalize`` → ``TrafficSnapshotID``;
- ``Record(in, refs)``:``WithEvidenceTx`` → ``LockTaskEvidenceTx`` → ``prepare``
  → ``RecordFindingTx(..., prepared)``;
- ``Bind(findingID, refs)``:``WithEvidenceTx`` → ``LockFindingEvidenceTx`` →
  ``prepare`` → ``AddFindingTrafficTx`` → ``FindingTrafficTx``。

**agents never synthesize or copy evidence bodies themselves.** 本模块只从 traffic
SQLite 读已经录下来的交换;正文只参与 sha256,不复制进 PG —— Python 的
``traffic_evidence_snapshots`` 表契约本来就是「元数据 + 正文哈希」,不存正文副本。

**``agent_traffic_binding`` 的真实语义(照 ARTEX)** ——它是「自动绑定」总开关,
不是「是否允许 agent 传 refs」的独立开关:

- **关闭**:``report_finding`` 的 ``traffic_refs`` / ``evidence_hint_id`` 被直接
  忽略(``tools.go`` 里的 ``a.TrafficRefs, a.EvidenceHintID = nil, nil``),reporter
  也拿不到 ``bind_finding_traffic``;报告文案退回「已关闭,可在页面人工关联」;
- **开启**:``report_finding`` 接受显式 refs,reporter 可用
  ``bind_finding_traffic`` 事后补绑;
- 装配时查一次、**写入时再查一次**(用户中途关闭后,已在跑的会话也不能再绑)。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Any

from ..agent.tool_catalog import HINT_TRAFFIC_SCHEMA
from ..db.finding_traffic import (
    FindingTraffic,
    PreparedTrafficEvidence,
    TrafficEvidenceSnapshot,
    TrafficRef,
    add_finding_traffic_tx,
    finding_traffic_tx,
    lock_finding_evidence_tx,
    lock_task_evidence_tx,
    normalize_snapshot,
    normalize_traffic_refs,
    record_finding_tx,
    traffic_snapshot_id,
)
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult
from ..traffic.evidence import read_evidence

log = logging.getLogger(__name__)

#: 自动流量绑定设置键(对应 Go ``settingAgentTrafficBinding``)。
TRAFFIC_BINDING_SETTING = "agent_traffic_binding"

#: 有 refs 但 traffic store 不可用 —— 逐字对应 ARTEX ``tools.go``。
TRAFFIC_STORE_UNAVAILABLE_ERROR = "流量证据存储不可用；未登记漏洞"
#: ``bind_finding_traffic`` 在开关关闭时的报错 —— 逐字对应 ARTEX。
BIND_DISABLED_ERROR = (
    "Agent 自动绑定流量已关闭；请在系统设置开启，或使用页面人工绑定。"
)
#: refs 为空 —— 逐字对应 ARTEX。
BIND_EMPTY_REFS_ERROR = "补绑需要至少一条已核实的 traffic_refs；无流量无需调用此工具"
#: finding_id 非法 —— 逐字对应 ARTEX。
BIND_INVALID_ID_ERROR = "finding_id 必须为独立漏洞记录 ID；不是探索节点 ID"
#: finding 不存在 —— 对应 ARTEX ``db.ErrFindingNotFound`` 的文案。
BIND_NOT_FOUND_ERROR = (
    "漏洞不存在：finding_id={finding_id}。证据工具使用独立漏洞记录 ID，"
    "请从 list_task_findings / get_task_node_detail 的 finding_id 字段读取；"
    "不要传 id / finding_node_id"
)
#: 当前任务不可读该漏洞 / 继承漏洞只读 —— 对应 ARTEX ``agentFindingTrafficAccess``。
BIND_FORBIDDEN_ERROR = "当前任务不可读取该漏洞"
BIND_INHERITED_READONLY_ERROR = "继承漏洞的流量证据只读，请到来源任务修改"

#: ``bind_finding_traffic`` 描述 —— 逐字对应 ARTEX ``server/finding_workflow.go``。
BIND_FINDING_DESCRIPTION = (
    "为已登记漏洞补绑经核实的真实 HTTP 流量。finding_id 使用独立漏洞记录 ID；"
    "不要传探索节点 ID。同批引用全部成功或全部失败，重复引用不覆盖已有说明。"
    "补绑会使已有报告标记待更新；不要为补包重新探测或重复创建漏洞。"
)

#: ``bind_finding_traffic`` schema —— 逐字对应 ARTEX ``toolBindFindingTraffic``。
BIND_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "finding_id": {
            "type": "string",
            "description": (
                "独立漏洞记录 ID，从 list_task_findings / get_task_node_detail "
                "的 finding_id 字段读取"
            ),
        },
        "traffic_refs": HINT_TRAFFIC_SCHEMA,
    },
    "required": ["finding_id", "traffic_refs"],
}


# ---------------------------------------------------------------- 小工具
def _as_int(value: Any) -> int:
    """宽松转 int(数字 / 数字字符串),对应 Go ``parseProfileID``。"""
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


def _refs_of(value: Any) -> list[TrafficRef]:
    """payload 里的 ``traffic_refs`` -> ``TrafficRef`` 列表。"""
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


def _db_of(server: Any) -> Any:
    getter = getattr(server, "pg", None)
    db = None
    if callable(getter):
        try:
            db = getter()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        manager = getattr(server, "manager", None)
        db = getattr(manager, "pg", None)
    if db is None:
        db = getattr(server, "db", None)
    return db


def traffic_store_of(server: Any) -> Any:
    """从 Server / Engine / Manager 上找 ``TrafficService``(带已打开的索引)。

    抓包关闭 / 未启动时 ``connection`` 为 None -> 返回 None(调用方按 Go 报
    ``流量证据存储不可用``)。
    """
    for holder in (server, getattr(server, "manager", None)):
        store = getattr(holder, "traffic", None)
        if store is not None and getattr(store, "connection", None) is not None:
            return store
    return None


def _store_parts(store: Any) -> tuple[Any, str]:
    """取 ``(sqlite connection, traffic_dir)``;兼容 ``(conn, dir)`` 元组。"""
    if isinstance(store, (tuple, list)) and len(store) >= 2:
        return store[0], str(store[1] or "")
    connection = getattr(store, "connection", None)
    traffic_dir = str(getattr(store, "traffic_dir", "") or "")
    return connection, traffic_dir


# ---------------------------------------------------------------- prepare
def evidence_dir_of(store: Any) -> str:
    """证据正文私有目录(与 traffic 并列)。

    ARTEX 的 ``evidence.New(pg, tr, filepath.Join(s.m.dir, "evidence"))``:
    流量根目录是 ``<data>/traffic``,证据目录就是 ``<data>/evidence``。这里从
    store 的 ``traffic_dir`` 推同一个位置 —— 不依赖 server.work_dir(两者在
    嵌入式/测试环境可能不一致),保证写入与读取用同一路径。
    """
    _, traffic_dir = _store_parts(store)
    if not traffic_dir:
        return ""
    return os.path.join(os.path.dirname(os.path.abspath(traffic_dir)), "evidence")


def evidence_store_of(store: Any, evidence_dir: str = "") -> Any:
    """构造证据正文存储(``EvidenceStore``)。目录不可推导时返回 ``None``。"""
    base = str(evidence_dir or "") or evidence_dir_of(store)
    if not base:
        return None
    try:
        from ..evidence import EvidenceStore

        os.makedirs(base, exist_ok=True)
        return EvidenceStore(base)
    except Exception as exc:  # noqa: BLE001 - 抓包/证据存储不可用不能拖垮主流程
        log.warning("[evidence] 证据正文目录不可用: %s", exc)
        return None


def _hash_body(body: bytes, expected_len: Any, expected_hash: Any) -> str:
    """核算一侧正文的 sha256;长度/原始哈希不符时报错(对应 Go ``writeBody``)。"""
    actual = len(body)
    expected = int(expected_len or 0)
    if actual != expected:
        raise RuntimeError(f"正文不完整: 预期 {expected} 字节，读取 {actual} 字节")
    digest = hashlib.sha256(body).hexdigest()
    if expected_hash and digest != str(expected_hash).strip().lower():
        raise RuntimeError("原始流量正文哈希不匹配")
    return digest


def prepare_traffic_evidence(
    store: Any,
    refs: list[TrafficRef] | None,
    *,
    evidence_dir: str = "",
) -> list[PreparedTrafficEvidence]:
    """把 refs 按 id 从 traffic SQLite 读成 ``PreparedTrafficEvidence``。

    照 Go ``evidence.Store.prepare``:
    - 先 ``NormalizeTrafficRefs``(去重、默认 role=supporting、非法 role 报错);
    - refs 为空 -> 返回 ``[]``(不要求 store);
    - 按 refs 顺序逐条读 exchange;缺 id / 长度不符 / blob 哈希不符 -> 抛错
      (**不跳过**);
    - 每条 snapshot 先 ``normalize_snapshot`` 再算 ``traffic_snapshot_id``。
    """
    normalized = normalize_traffic_refs(list(refs or []))
    if not normalized:
        return []
    connection, traffic_dir = _store_parts(store)
    if connection is None:
        raise RuntimeError(TRAFFIC_STORE_UNAVAILABLE_ERROR)
    by_id: dict[str, TrafficRef] = {ref.traffic_id: ref for ref in normalized}
    prepared: list[PreparedTrafficEvidence] = []
    # 正文私有副本:与 traffic 分离,traffic GC 后仍能证明漏洞(对应 Go writeBody)。
    # 目录不可推导(纯 tuple 无 traffic_dir 的旧测试)时跳过副本,保持兼容。
    evidence_store = evidence_store_of(store, evidence_dir)

    def consume(exchange: Any) -> None:
        exchange_id = str(getattr(exchange, "id", "") or "")
        request_body = exchange.request_bytes()
        response_body = exchange.response_bytes()
        req_hash = _hash_body(request_body, getattr(exchange, "req_len", 0), getattr(exchange, "req_hash", ""))
        resp_hash = _hash_body(
            response_body, getattr(exchange, "resp_len", 0), getattr(exchange, "resp_hash", "")
        )
        if evidence_store is not None:
            # 内容寻址 + 同 hash 去重(已存在则校验后复用);失败即绑定失败(同 Go)。
            evidence_store.write_body(request_body, len(request_body), req_hash)
            evidence_store.write_body(response_body, len(response_body), resp_hash)
        snapshot = TrafficEvidenceSnapshot(
            source_traffic_id=exchange_id,
            captured_at=int(getattr(exchange, "ts", 0) or 0),
            url=str(getattr(exchange, "url", "") or ""),
            method=str(getattr(exchange, "method", "") or ""),
            status=int(getattr(exchange, "status", 0) or 0),
            content_type=str(getattr(exchange, "content_type", "") or ""),
            req_head=str(getattr(exchange, "req_head", "") or ""),
            resp_head=str(getattr(exchange, "resp_head", "") or ""),
            req_hash=req_hash,
            resp_hash=resp_hash,
            req_len=int(getattr(exchange, "req_len", 0) or 0),
            resp_len=int(getattr(exchange, "resp_len", 0) or 0),
        )
        snapshot = normalize_snapshot(snapshot)
        snapshot.id = traffic_snapshot_id(snapshot)
        ref = by_id.get(exchange_id)
        if ref is None:  # read_evidence 只会回调我们请求的 id;防御性兜底
            raise RuntimeError(f"流量 {exchange_id}: 不在本次引用列表")
        prepared.append(PreparedTrafficEvidence(ref=ref, snapshot=snapshot))

    read_evidence(
        connection,
        traffic_dir,
        [ref.traffic_id for ref in normalized],
        consume,
        read_only=True,
    )
    return prepared


# ---------------------------------------------------------------- Record
def record_finding_with_traffic(
    db: Any,
    in_: Any,
    refs: list[TrafficRef] | None,
    store: Any,
    *,
    evidence_dir: str = "",
) -> Any:
    """``WithEvidenceTx`` 内 lock task -> prepare -> ``record_finding_tx``。

    对应 Go ``evidence.Store.Record``。返回 ``RecordedFinding``(带 traffic)。
    """
    normalized = normalize_traffic_refs(list(refs or []))
    box: dict[str, Any] = {}

    def run(conn: Any) -> None:
        lock_task_evidence_tx(conn, int(getattr(in_, "task_id", 0) or 0))
        prepared = (
            prepare_traffic_evidence(store, normalized, evidence_dir=evidence_dir)
            if normalized
            else []
        )
        box["recorded"] = record_finding_tx(conn, in_, prepared=prepared)

    db.with_evidence_tx(run)
    recorded = box.get("recorded")
    if recorded is None:
        raise RuntimeError("记录漏洞失败")
    return recorded


# ---------------------------------------------------------------- Bind
def _check_finding_access(db: Any, task_id: int, finding_id: int) -> None:
    """对应 Go ``agentFindingTrafficAccess``:存在 + 任务来源链 + 继承只读。"""
    if finding_id <= 0:
        raise ValueError(BIND_INVALID_ID_ERROR)
    finding = db.get_finding(finding_id)
    if finding is None:
        raise ValueError(BIND_NOT_FOUND_ERROR.format(finding_id=finding_id))
    if task_id <= 0:
        return
    task = db.get_task(task_id)
    if task is None:
        raise ValueError("任务不存在")
    owner = int(getattr(finding, "task_id", 0) or 0)
    sources = {int(item) for item in (getattr(task, "source_task_ids", None) or [])}
    allowed = owner == task_id or owner in sources
    if not allowed:
        raise ValueError(BIND_FORBIDDEN_ERROR)
    if owner != task_id:
        raise ValueError(BIND_INHERITED_READONLY_ERROR)


def bind_finding_traffic(
    db: Any,
    store: Any,
    task_id: int,
    finding_id: int,
    refs: list[TrafficRef] | None,
    *,
    evidence_dir: str = "",
) -> FindingTraffic:
    """给已登记漏洞补绑流量(对应 Go ``evidence.Store.Bind``)。"""
    _check_finding_access(db, int(task_id or 0), int(finding_id or 0))
    normalized = normalize_traffic_refs(list(refs or []))
    if not normalized:
        raise ValueError(BIND_EMPTY_REFS_ERROR)
    if store is None:
        raise RuntimeError(TRAFFIC_STORE_UNAVAILABLE_ERROR)
    box: dict[str, Any] = {}

    def run(conn: Any) -> None:
        lock_finding_evidence_tx(conn, int(finding_id))
        prepared = prepare_traffic_evidence(
            store, normalized, evidence_dir=evidence_dir
        )
        add_finding_traffic_tx(conn, int(finding_id), prepared)
        box["traffic"] = finding_traffic_tx(conn, int(finding_id))

    db.with_evidence_tx(run)
    traffic = box.get("traffic")
    if traffic is None:
        raise RuntimeError("补绑流量失败")
    return traffic


def _json_ok(payload: Any) -> ToolResult:
    try:
        return ToolResult.ok(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        )
    except Exception as exc:  # noqa: BLE001
        return ToolResult.fail(f"序列化结果失败: {exc}")


# ---------------------------------------------------------------- 工具
def bind_finding_traffic_tool(
    server: Any, task_id: Any
) -> CustomTool | None:
    """构造 reporter 的 ``bind_finding_traffic`` 工具(对应 Go 同名工具)。

    装配建议(本任务边界外,报告里给出接入行):在
    ``server/agent_tool_resolver.py::_reporter_tools`` 或
    ``reporter_tools.reporter_tools`` 末尾追加::

        from .finding_evidence import bind_finding_traffic_tool
        tool = bind_finding_traffic_tool(server, task_id)
        if tool is not None and db.get_bool("agent_traffic_binding", False):
            tools.append(tool)
    """
    db = _db_of(server)
    if db is None:
        return None
    numeric_task = _as_int(task_id)

    def _run(payload: dict[str, Any], _workdir: str) -> ToolResult:
        try:
            # 写入时再查一次开关(对应 Go:运行中途关闭后也不能再绑)
            if not db.get_bool(TRAFFIC_BINDING_SETTING, False):
                return ToolResult.fail(BIND_DISABLED_ERROR)
            finding_id = _as_int(payload.get("finding_id"))
            refs = _refs_of(payload.get("traffic_refs"))
            if finding_id <= 0:
                return ToolResult.fail(BIND_INVALID_ID_ERROR)
            if not refs:
                return ToolResult.fail(BIND_EMPTY_REFS_ERROR)
            store = traffic_store_of(server)
            traffic = bind_finding_traffic(db, store, numeric_task, finding_id, refs)
            from .reporter_tools import _traffic_summary  # 同一 JSON 形状(Go trafficSummary)

            return _json_ok(_traffic_summary(traffic))
        except Exception as exc:  # noqa: BLE001 - 与 Go 一样错误文本交给模型
            return ToolResult.fail(str(exc))

    return CustomTool(
        name="bind_finding_traffic",
        description=BIND_FINDING_DESCRIPTION,
        input_schema=dict(BIND_FINDING_SCHEMA),
        fn=_run,
    )


__all__ = [
    "BIND_DISABLED_ERROR",
    "BIND_EMPTY_REFS_ERROR",
    "BIND_FINDING_DESCRIPTION",
    "BIND_FINDING_SCHEMA",
    "BIND_INHERITED_READONLY_ERROR",
    "BIND_INVALID_ID_ERROR",
    "BIND_NOT_FOUND_ERROR",
    "BIND_FORBIDDEN_ERROR",
    "TRAFFIC_BINDING_SETTING",
    "TRAFFIC_STORE_UNAVAILABLE_ERROR",
    "bind_finding_traffic",
    "bind_finding_traffic_tool",
    "evidence_dir_of",
    "evidence_store_of",
    "prepare_traffic_evidence",
    "record_finding_with_traffic",
    "traffic_store_of",
]