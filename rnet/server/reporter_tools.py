"""reporter agent 的 8 个工具(只读 7 个 + 写报告 1 个)。

对应 ARTEX ``server/finding_traffic.go::toolGetFindingTraffic`` 与
``server/orchestration.go`` 的 ``toolUpdateFindingReport`` / ``toolGetTaskGraph`` /
``toolListTaskFindings`` / ``toolGetTaskNodeDetail`` / ``toolGetWorkerTrace`` /
``toolListWorkerTraces`` / ``toolSearchWorkerTraces``。

reporter 的触发消息要求:先 ``get_finding_traffic(finding_id)`` 读 ``version``,
再用 ``update_finding_report(finding_id=finding_node_id, report,
evidence_version=version)`` 写报告 —— 版本不匹配时数据库乐观锁会拒绝写入,
避免用旧证据覆盖新报告。工具是 ``CustomTool`` 闭包,经 ``temporary_tools``
注入 reporter 那一轮内核调用。
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from ..agent.graph_overview import graph_overview_data
from ..agent.overview import compact_finding, inherited_map
from ..agent.related_overview import related_task_overviews
from ..db.finding_traffic import EvidenceConflict, FindingNotFound
from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult
from .support import rfc3339

log = logging.getLogger(__name__)

#: ``get_task_worker_trace`` 一次最多取几个 step 的完整内容(对应 Go ``maxStepIDs``)。
MAX_TRACE_STEP_IDS = 5
#: trace 摘要的截断长度(对应 Go ``traceSteps`` 的 100)。
TRACE_SUMMARY_CHARS = 100
#: ``get_finding_traffic`` 单次正文预览的默认/最大字节数。
PREVIEW_DEFAULT_BYTES = 8192


# ---------------------------------------------------------------- 公共小工具
def _json_ok(payload: Any) -> ToolResult:
    try:
        return ToolResult.ok(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        )
    except Exception as exc:  # noqa: BLE001
        return ToolResult.fail(f"序列化结果失败: {exc}")


def _db_of(server: Any) -> Any:
    getter = getattr(server, "pg", None)
    db = None
    if callable(getter):
        try:
            db = getter()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        db = getattr(server, "db", None)
    return db


def _int_param(payload: dict[str, Any], key: str, default: int = 0) -> int:
    raw = payload.get(key)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _str_param(payload: dict[str, Any], key: str, default: str = "") -> str:
    raw = payload.get(key)
    return default if raw is None else str(raw)


def _first_line(text: Any, limit: int) -> str:
    value = str(text or "").strip()
    for separator in ("\r", "\n"):
        index = value.find(separator)
        if index >= 0:
            value = value[:index]
            break
    return value if len(value) <= limit else value[:limit] + "…"


def _payload_of(node: Any) -> dict[str, Any]:
    payload = getattr(node, "payload", None)
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


# ---------------------------------------------------------------- 任务/store
def _resolve_task_store(db: Any, raw_task_id: Any) -> tuple[Any, Any]:
    """按 ``task_id`` 取任务行与探索 store。失败抛 ``ValueError``。"""
    text = str(raw_task_id or "").strip()
    if not text:
        raise ValueError("task_id 为必填")
    try:
        task_id = int(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"task 不存在: {text}") from exc
    if task_id <= 0:
        raise ValueError(f"task 不存在: {text}")
    task = db.get_task(task_id)
    if task is None:
        raise ValueError(f"task 不存在: {text}")
    store = db.exploration(int(getattr(task, "exploration_id", 0) or 0))
    return task, store


def _asset_store_of(db: Any) -> Any:
    if db is None:
        return None
    getter = getattr(db, "assets", None)
    if not callable(getter):
        return None
    try:
        return getter()
    except Exception:  # noqa: BLE001
        return None


def _task_graph(db: Any, task_id: int, store: Any) -> dict[str, Any]:
    """复用 ``graph_overview_data`` 生成指定任务的战况快照。"""
    asset_store = _asset_store_of(db)
    coverage_disabled = False
    if asset_store is not None and task_id > 0:
        try:
            coverage_disabled = not bool(asset_store.coverage_enabled(task_id))
        except Exception:  # noqa: BLE001
            coverage_disabled = False
    return graph_overview_data(
        store,
        asset_store,
        task_id,
        coverage_disabled,
        lambda: related_task_overviews(store, asset_store),
    )


def _list_findings_payload(db: Any, store: Any, task_id: int) -> list[dict[str, Any]]:
    """指定任务的确认漏洞列表(格式同 ARTEX ``listFindings``)。"""
    nodes = store.list_by_kind_with_sources("finding", 500)
    populate = getattr(db, "populate_finding_traffic_ids", None)
    if callable(populate):
        populate(nodes)
    try:
        intent_of = store.finding_intents_with_sources()
    except Exception:  # noqa: BLE001
        intent_of = {}
    out: list[dict[str, Any]] = []
    for node in nodes:
        entry = compact_finding(node)
        node_id = int(getattr(node, "id", 0) or 0)
        finding_id = int(getattr(node, "finding_id", 0) or 0)
        if finding_id > 0:
            entry["finding_id"] = finding_id
            entry["finding_node_id"] = node_id
            entry["traffic_count"] = int(getattr(node, "traffic_count", 0) or 0)
        entry["task_id"] = (
            int(getattr(node, "source_task_id", 0) or 0)
            if bool(getattr(node, "inherited", False))
            else int(task_id)
        )
        intent_id = intent_of.get(node_id)
        if intent_id:
            entry["intent_id"] = int(intent_id)
        out.append(entry)
    return out


def _trace_steps(activities: list[Any]) -> list[dict[str, Any]]:
    """摘要型步骤流(对应 Go ``traceSteps``)。"""
    steps: list[dict[str, Any]] = []
    for activity in activities:
        step: dict[str, Any] = {
            "step_id": int(getattr(activity, "id", 0) or 0),
            "kind": str(getattr(activity, "kind", "") or ""),
            "tool": str(getattr(activity, "tool", "") or ""),
            "is_error": bool(getattr(activity, "is_error", False)),
            "summary": _first_line(getattr(activity, "summary", ""), TRACE_SUMMARY_CHARS),
        }
        if bool(getattr(activity, "inherited", False)):
            inherited_map(step, int(getattr(activity, "source_task_id", 0) or 0))
        steps.append(step)
    return steps
# ---------------------------------------------------------------- 证据存储
def _traffic_store(server: Any) -> Any:
    """找已打开的 TrafficService(server 或 manager 上)。"""
    for holder in (server, getattr(server, "manager", None)):
        store = getattr(holder, "traffic", None)
        if store is not None:
            return store
    return None


def _traffic_parts(store: Any) -> tuple[Any, str]:
    """取 ``(sqlite connection, traffic_dir)``;兼容 ``(conn, dir)`` 元组。"""
    if isinstance(store, (tuple, list)) and len(store) >= 2:
        return store[0], str(store[1] or "")
    return getattr(store, "connection", None), str(
        getattr(store, "traffic_dir", "") or ""
    )


def _evidence_base_dir(server: Any) -> str:
    """证据私有目录:优先由 traffic 目录推导(与写入侧一致),否则 work_dir/evidence。"""
    _, traffic_dir = _traffic_parts(_traffic_store(server))
    if traffic_dir:
        return os.path.join(
            os.path.dirname(os.path.abspath(traffic_dir)), "evidence"
        )
    work_dir = (
        str(getattr(server, "work_dir", "") or "")
        or os.environ.get("RNET_DATA_DIR", "")
        or os.path.join(os.getcwd(), "data")
    )
    return os.path.join(work_dir, "evidence")


def _evidence_store(server: Any) -> Any:
    """证据正文存储。目录不存在/不可用返回 None(调用方回退 traffic 原位置)。"""
    try:
        from ..evidence import EvidenceStore
    except Exception:  # noqa: BLE001
        return None
    base_dir = _evidence_base_dir(server)
    if not os.path.isdir(base_dir):
        return None
    try:
        return EvidenceStore(base_dir)
    except Exception:  # noqa: BLE001
        return None


def _read_traffic_body(server: Any, snapshot: Any, side: str) -> bytes | None:
    """回退读 traffic 原位置(兼容私有副本出现之前的历史数据)。

    返回 ``None`` 表示原流量也已不可用(行被删/blob 被 GC)。若只剩录制器
    内联的 8 KiB 预览(``len != snapshot 记录长度``),同样视为不可用 ——
    不能把截断内容当成完整证据。
    """
    store = _traffic_store(server)
    connection, traffic_dir = _traffic_parts(store)
    source_id = str(getattr(snapshot, "source_traffic_id", "") or "")
    if connection is None or not source_id:
        return None
    box: dict[str, bytes] = {}

    def consume(exchange: Any) -> None:
        box["body"] = (
            exchange.request_bytes() if side == "request" else exchange.response_bytes()
        )

    try:
        from ..traffic.evidence import read_evidence

        read_evidence(connection, traffic_dir, [source_id], consume, read_only=True)
    except Exception as exc:  # noqa: BLE001 - 原流量被 GC/删除
        log.debug("[evidence] 回退 traffic 正文失败(%s): %s", source_id, exc)
        return None
    body = box.get("body")
    if body is None:
        return None
    expected = int(
        getattr(snapshot, "req_len" if side == "request" else "resp_len", 0) or 0
    )
    if expected > 0 and len(body) != expected:
        # read_evidence 在 blob 缺失时会退回内联预览 —— 这是截断的,不能算证据。
        return None
    return body


def _slice_preview(raw: bytes, total: int, offset: int, length: int) -> dict[str, Any]:
    """按 offset/length 切预览,并处理 UTF-8 边界与二进制判定。"""
    # 不切断多字节字符:下一页从完整 UTF-8 rune 边界继续。
    if offset + len(raw) < total and len(raw) >= 4:
        start = len(raw) - 1
        while start > 0 and raw[start] & 0xC0 == 0x80:
            start -= 1
        try:
            raw[start:].decode("utf-8")
        except UnicodeDecodeError:
            raw = raw[:start]
    binary = b"\x00" in raw
    if not binary and offset == 0:
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            binary = True
    preview: dict[str, Any] = {
        "offset": offset,
        "total": int(total),
        "next_offset": offset + len(raw),
        "truncated": offset + len(raw) < total,
        "binary": bool(binary),
    }
    if binary:
        preview["content"] = f"[二进制正文，{total} 字节；请下载查看]"
    else:
        preview["content"] = raw.decode("utf-8", "replace")
    return preview


def _read_evidence_preview(
    server: Any, snapshot: Any, side: str, offset: int, length: int
) -> dict[str, Any]:
    """读证据正文的一段(对应 Go ``readEvidencePreview``)。

    **优先私有副本**(``<data>/evidence/blobs/...``);没有则回退 traffic 原
    位置(兼容历史数据)。两处都没有时如实报错,不返回空正文。
    """
    if offset < 0 or length < 0:
        raise ValueError("offset / length 不能为负数")
    if length == 0 or length > PREVIEW_DEFAULT_BYTES:
        length = PREVIEW_DEFAULT_BYTES
    digest = str(
        getattr(snapshot, "req_hash" if side == "request" else "resp_hash", "") or ""
    )
    expected_total = int(
        getattr(snapshot, "req_len" if side == "request" else "resp_len", 0) or 0
    )
    if not digest:
        return {
            "content": "",
            "offset": offset,
            "total": expected_total,
            "next_offset": offset,
            "truncated": False,
            "binary": False,
        }

    store = _evidence_store(server)
    if store is not None:
        try:
            handle, total = store.open_body(digest)
        except Exception:  # noqa: BLE001 - 私有副本缺失/损坏 → 回退 traffic
            handle = None
        if handle is not None:
            try:
                if offset > total:
                    raise ValueError("offset 超出正文长度")
                handle.seek(offset)
                raw = handle.read(length)
            finally:
                try:
                    handle.close()
                except Exception:  # noqa: BLE001
                    pass
            return _slice_preview(raw, total, offset, length)

    body = _read_traffic_body(server, snapshot, side)
    if body is None:
        raise RuntimeError(
            f"证据正文不可用：私有副本与原始流量均缺失（hash={digest}）"
        )
    total = len(body)
    if offset > total:
        raise ValueError("offset 超出正文长度")
    return _slice_preview(body[offset : offset + length], total, offset, length)


def _time_text(value: Any) -> str:
    """时间字段容错:库里的 jsonb 快照 created_at 是 ISO 字符串。"""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return rfc3339(value)
    except Exception:  # noqa: BLE001
        return ""


def _snapshot_dict(snapshot: Any) -> dict[str, Any]:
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
        "created_at": _time_text(getattr(snapshot, "created_at", None)),
    }


def _traffic_summary(traffic: Any) -> dict[str, Any]:
    """清单模式:头部不返回(对应 Go ``trafficSummary``)。"""
    bindings: list[dict[str, Any]] = []
    for binding in getattr(traffic, "bindings", None) or []:
        snapshot = getattr(binding, "snapshot", None)
        bindings.append(
            {
                "id": str(int(getattr(binding, "id", 0) or 0)),
                "finding_id": str(int(getattr(binding, "finding_id", 0) or 0)),
                "snapshot_id": str(getattr(binding, "snapshot_id", "") or ""),
                "role": str(getattr(binding, "role", "") or ""),
                "note": str(getattr(binding, "note", "") or ""),
                "position": int(getattr(binding, "position", 0) or 0),
                "created_at": _time_text(getattr(binding, "created_at", None)),
                "snapshot": _snapshot_dict(snapshot) if snapshot is not None else {},
            }
        )
    return {
        "finding_id": str(int(getattr(traffic, "finding_id", 0) or 0)),
        "version": int(getattr(traffic, "version", 0) or 0),
        "report_version": int(getattr(traffic, "report_version", 0) or 0),
        "bindings": bindings,
    }

def reporter_tools(server: Any, task_id: Any) -> list[CustomTool]:
    """构造 reporter agent 的 8 个工具(闭包绑定 ``server`` 与触发任务 id)。"""
    bound_task_id = int(task_id or 0)

    # ------------------------------------------------------ get_finding_traffic
    def _get_finding_traffic(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接，无法读取流量证据")
        finding_id = _int_param(payload, "finding_id", 0)
        if finding_id <= 0:
            return ToolResult.fail("finding_id 必须为独立漏洞记录 ID；不是探索节点 ID")
        try:
            finding = db.get_finding(finding_id)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"读取漏洞失败: {exc}")
        if finding is None:
            return ToolResult.fail(
                f"finding_id={finding_id} 不存在。证据工具使用独立漏洞记录 ID，"
                "请从 list_task_findings / get_task_node_detail 的 finding_id 字段读取"
            )
        if bound_task_id > 0:
            try:
                from .findings import finding_provenance_in_task

                context_task = db.get_task(bound_task_id)
                if context_task is None:
                    return ToolResult.fail("任务不存在")
                _source, _inherited, allowed = finding_provenance_in_task(
                    bound_task_id,
                    getattr(context_task, "source_task_ids", None),
                    getattr(finding, "task_id", None),
                )
            except Exception as exc:  # noqa: BLE001
                return ToolResult.fail(f"校验漏洞归属失败: {exc}")
            if not allowed:
                return ToolResult.fail("当前任务不可读取该漏洞")
        raw_binding = payload.get("binding_id")
        if raw_binding in (None, ""):
            try:
                traffic = db.get_finding_traffic(finding_id)
            except Exception as exc:  # noqa: BLE001
                return ToolResult.fail(str(exc))
            return _json_ok(_traffic_summary(traffic))

        binding_id = _int_param(payload, "binding_id", 0)
        if binding_id <= 0:
            return ToolResult.fail("binding_id 无效")
        side = _str_param(payload, "side", "response") or "response"
        if side not in ("request", "response"):
            return ToolResult.fail("side 只能是 request 或 response")
        offset = _int_param(payload, "offset", 0)
        length = _int_param(payload, "length", 0)
        try:
            traffic = db.get_finding_traffic(finding_id)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        binding = None
        for item in getattr(traffic, "bindings", None) or []:
            if int(getattr(item, "id", 0) or 0) == binding_id:
                binding = item
                break
        if binding is None:
            return ToolResult.fail(f"绑定 {binding_id} 不存在或不属于该漏洞")
        snapshot = getattr(binding, "snapshot", None)
        if snapshot is None:
            return ToolResult.fail("流量快照缺失")
        try:
            preview = _read_evidence_preview(server, snapshot, side, offset, length)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        head = str(
            getattr(snapshot, "req_head" if side == "request" else "resp_head", "") or ""
        )
        return _json_ok({"binding_id": str(binding_id), "head": head, "body": preview})

    # ------------------------------------------------------ update_finding_report
    def _update_finding_report(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接，无法写入报告")
        node_id = _int_param(payload, "finding_id", 0)
        if node_id <= 0:
            return ToolResult.fail("finding_id 无效")
        report = _str_param(payload, "report", "")
        raw_version = payload.get("evidence_version")
        version: int | None
        if raw_version is None or raw_version == "":
            version = None
        else:
            try:
                version = int(raw_version)
            except (TypeError, ValueError):
                return ToolResult.fail("evidence_version 无效")
        try:
            updated = db.set_finding_report_version_by_node_id(node_id, report, version)
        except (EvidenceConflict, FindingNotFound) as exc:
            return ToolResult.fail(str(exc))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        if int(updated or 0) == 0:
            return ToolResult.fail(
                f"未找到 finding_id={node_id} 对应的漏洞记录(先用 report_finding 登记)"
            )
        return ToolResult.ok(f"finding {node_id} report updated ({len(report)} chars)")

    # ------------------------------------------------------ get_task_node_detail
    def _get_task_node_detail(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            _task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        node_id = _int_param(payload, "id", 0)
        if node_id <= 0:
            return ToolResult.fail("id 必填")
        try:
            node = store.get_node_with_sources(node_id)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        if node is None:
            return ToolResult.fail(
                f"未找到探索节点 {node_id}。若你想查的是资产，请用 list_assets / "
                "asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给该工具）。"
            )
        populate = getattr(db, "populate_finding_traffic_ids", None)
        if callable(populate):
            try:
                populate([node])
            except Exception as exc:  # noqa: BLE001
                return ToolResult.fail(str(exc))
        return _json_ok(node.to_dict())
    # ------------------------------------------------------ list_task_findings
    def _list_task_findings(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        try:
            entries = _list_findings_payload(db, store, int(getattr(task, "id", 0) or 0))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"读取漏洞失败: {exc}")
        return _json_ok(entries)

    # ------------------------------------------------------ get_task_graph
    def _get_task_graph(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        try:
            data = _task_graph(db, int(getattr(task, "id", 0) or 0), store)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"生成任务图谱概览失败: {exc}")
        return _json_ok(data)

    # ------------------------------------------------------ get_task_worker_trace
    def _get_task_worker_trace(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            _task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        intent_id = _int_param(payload, "intent_id", 0)
        if intent_id <= 0:
            return ToolResult.fail("intent_id 必填")
        try:
            intent_node = store.get_node_with_sources(intent_id)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        if intent_node is None or str(getattr(intent_node, "kind", "")) != "intent":
            return ToolResult.fail("intent_id 不属于该任务或其直接关联任务")

        raw_step_ids = payload.get("step_ids")
        if isinstance(raw_step_ids, (list, tuple)) and raw_step_ids:
            wanted: list[int] = []
            seen: set[int] = set()
            for raw in raw_step_ids:
                try:
                    value = int(raw)
                except (TypeError, ValueError):
                    continue
                if value <= 0 or value in seen:
                    continue
                seen.add(value)
                wanted.append(value)
            omitted = wanted[MAX_TRACE_STEP_IDS:]
            wanted = wanted[:MAX_TRACE_STEP_IDS]
            try:
                activities = store.activity_by_ids_with_sources(wanted)
            except Exception as exc:  # noqa: BLE001
                return ToolResult.fail(str(exc))
            inherited = bool(getattr(intent_node, "inherited", False))
            source_task_id = int(getattr(intent_node, "source_task_id", 0) or 0)
            steps: list[dict[str, Any]] = []
            for activity in activities:
                node_id = getattr(activity, "node_id", None)
                if node_id is None or int(node_id) != intent_id:
                    continue
                if bool(getattr(activity, "inherited", False)) != inherited:
                    continue
                if (
                    inherited
                    and int(getattr(activity, "source_task_id", 0) or 0) != source_task_id
                ):
                    continue
                step: dict[str, Any] = {
                    "step_id": int(getattr(activity, "id", 0) or 0),
                    "kind": str(getattr(activity, "kind", "") or ""),
                    "tool": str(getattr(activity, "tool", "") or ""),
                    "is_error": bool(getattr(activity, "is_error", False)),
                    "detail": str(getattr(activity, "detail", "") or ""),
                }
                if inherited:
                    inherited_map(step, source_task_id)
                steps.append(step)
            result: dict[str, Any] = {
                "intent_id": intent_id,
                "steps": steps,
                "returned_step_ids": wanted,
            }
            if omitted:
                result["omitted_step_ids"] = omitted
                result["notice"] = (
                    f"每次最多取 {MAX_TRACE_STEP_IDS} 个步骤的完整内容，本次已返回前 "
                    f"{len(wanted)} 个（{wanted}），未取的 {len(omitted)} 个为 {omitted}。"
                    "若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 "
                    "step_id 再调一次。"
                )
            if inherited:
                inherited_map(result, source_task_id)
            return _json_ok(result)

        query = _str_param(payload, "q", "").strip()
        limit = _int_param(payload, "limit", 0)
        try:
            if query:
                activities = store.activity_trace_search_with_sources(
                    intent_id, query, limit
                )
            else:
                activities = store.activity_trace_with_sources(intent_id, limit)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        result = {"intent_id": intent_id, "steps": _trace_steps(activities)}
        if bool(getattr(intent_node, "inherited", False)):
            inherited_map(result, int(getattr(intent_node, "source_task_id", 0) or 0))
        return _json_ok(result)

    # ------------------------------------------------------ list_task_worker_traces
    def _list_task_worker_traces(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            _task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        limit = _int_param(payload, "limit", 50)
        if limit <= 0:
            limit = 50
        query = _str_param(payload, "q", "").strip().lower()
        run_states = {"running", "done", "exhausted", "blocked", "stopped"}
        try:
            intents = store.list_by_kind_with_sources("intent", 500)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        works: list[dict[str, Any]] = []
        for node in intents:
            state = str(getattr(node, "state", "") or "")
            inherited = bool(getattr(node, "inherited", False))
            if inherited and state == "running":
                continue
            if state not in run_states:
                continue
            summary = str(_payload_of(node).get("summary") or "")
            if query and query not in summary.lower():
                continue
            item: dict[str, Any] = {
                "intent_id": int(getattr(node, "id", 0) or 0),
                "summary": summary,
                "state": state,
            }
            if inherited:
                inherited_map(item, int(getattr(node, "source_task_id", 0) or 0))
            works.append(item)
            if len(works) >= limit:
                break
        return _json_ok({"works": works})

    # ------------------------------------------------------ search_task_worker_traces
    def _search_task_worker_traces(payload: dict[str, Any], workdir: str) -> ToolResult:
        db = _db_of(server)
        if db is None:
            return ToolResult.fail("管理后台数据源(PostgreSQL)未连接")
        try:
            _task, store = _resolve_task_store(db, payload.get("task_id"))
        except ValueError as exc:
            return ToolResult.fail(str(exc))
        query = _str_param(payload, "q", "").strip()
        if not query:
            return ToolResult.fail("q 必填")
        limit = _int_param(payload, "limit", 0)
        try:
            activities = store.activity_trace_search_all_with_sources(0, query, limit)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        hits: list[dict[str, Any]] = []
        for activity in activities:
            node_id = getattr(activity, "node_id", None)
            hit: dict[str, Any] = {
                "intent_id": int(node_id) if node_id is not None else 0,
                "step_id": int(getattr(activity, "id", 0) or 0),
                "worker": str(getattr(activity, "worker", "") or ""),
                "kind": str(getattr(activity, "kind", "") or ""),
                "tool": str(getattr(activity, "tool", "") or ""),
                "is_error": bool(getattr(activity, "is_error", False)),
                "summary": _first_line(
                    getattr(activity, "summary", ""), TRACE_SUMMARY_CHARS
                ),
            }
            if bool(getattr(activity, "inherited", False)):
                inherited_map(hit, int(getattr(activity, "source_task_id", 0) or 0))
            hits.append(hit)
        return _json_ok({"query": query, "hits": hits})
    return [
        CustomTool(
            name="get_finding_traffic",
            description=(
                "读取漏洞已绑定的真实流量证据，不依赖捕获开关。finding_id 使用 "
                "report_finding JSON 返回的独立漏洞记录 ID（不是第一行的探索节点 ID）。"
                "先不传 binding_id 获取清单及 version；空清单是正常情况，TCP 等非 HTTP "
                "漏洞或未采集时仍可依据文字/命令证据编写报告，不强制绑定。有绑定时按 "
                "binding_id、side(request/response)、offset 分段读取正文。写报告时将读取的 "
                "version 作为 evidence_version 传给 update_finding_report，后者 finding_id "
                "仍使用探索节点 ID。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string", "description": "独立漏洞记录 ID"},
                    "binding_id": {
                        "type": "string",
                        "description": "清单里的绑定 ID，省略则返回清单",
                    },
                    "side": {
                        "type": "string",
                        "description": "request 或 response，默认 response",
                    },
                    "offset": {"type": "integer"},
                    "length": {"type": "integer"},
                },
                "required": ["finding_id"],
            },
            fn=_get_finding_traffic,
        ),
        CustomTool(
            name="update_finding_report",
            description=(
                "为已登记的漏洞写入/更新【详细报告】(Markdown 全文,整段覆盖旧内容)。"
                'finding_id 传 report_finding 返回的那个 id("finding recorded: <id>" 里的数字)。'
                "报告建议包含:漏洞概述、影响与危害、复现步骤、证据/PoC、修复建议。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "finding_id": {
                        "type": "integer",
                        "description": "目标漏洞 id(report_finding 返回的 id)",
                    },
                    "report": {
                        "type": "string",
                        "description": "详细报告全文,Markdown 格式",
                    },
                    "evidence_version": {
                        "type": "integer",
                        "description": "get_finding_traffic 返回的证据 version；用于防止报告覆盖新的证据变更",
                    },
                },
                "required": ["finding_id", "report"],
            },
            fn=_update_finding_report,
        ),
        CustomTool(
            name="get_task_node_detail",
            description=(
                "读指定任务里某个探索图节点的完整内容(发现/事实/意图/目标：摘要 + 详情/"
                "证据/PoC)。id 为探索节点 id(如 report_finding 返回、或 list_task_findings "
                "里的 id)。写漏洞报告前用它取该漏洞的完整证据。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 id"},
                    "id": {"type": "integer", "description": "探索图节点 id(非资产 id)"},
                },
                "required": ["task_id", "id"],
            },
            fn=_get_task_node_detail,
        ),
        CustomTool(
            name="list_task_findings",
            description=(
                "读指定任务的确认漏洞(含 flag/PoC；每条带 id/task_id/intent_id/vulnclass/"
                "severity/摘要/状态)，用 task_id 指定任务。"
            ),
            input_schema={
                "type": "object",
                "properties": {"task_id": {"type": "string", "description": "任务 id"}},
                "required": ["task_id"],
            },
            fn=_list_task_findings,
        ),
        CustomTool(
            name="get_task_graph",
            description=(
                "读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，"
                "用 task_id 指定任务。"
            ),
            input_schema={
                "type": "object",
                "properties": {"task_id": {"type": "string", "description": "任务 id"}},
                "required": ["task_id"],
            },
            fn=_get_task_graph,
        ),
        CustomTool(
            name="get_task_worker_trace",
            description=(
                "看指定任务里某个 work(意图)的执行过程：get_task_worker_trace(task_id, "
                "intent_id) 看步骤摘要；再带 step_ids=[...] 取那几步完整内容(一次最多 5 个,"
                "多传只返回前 5 个)。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 id"},
                    "intent_id": {
                        "type": "integer",
                        "description": "意图 id(该任务里的 work)",
                    },
                    "step_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "可选：要取完整内容的步骤 id(一次最多 5 个,多传只返回前 5 个,其余在 omitted_step_ids 里列出)",
                    },
                },
                "required": ["task_id", "intent_id"],
            },
            fn=_get_task_worker_trace,
        ),
        CustomTool(
            name="list_task_worker_traces",
            description=(
                "列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得"
                "翻看(再用 get_task_worker_trace)。"
            ),
            input_schema={
                "type": "object",
                "properties": {"task_id": {"type": "string", "description": "任务 id"}},
                "required": ["task_id"],
            },
            fn=_list_task_worker_traces,
        ),
        CustomTool(
            name="search_task_worker_traces",
            description=(
                "在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "任务 id"},
                    "q": {"type": "string", "description": "搜索关键字"},
                },
                "required": ["task_id", "q"],
            },
            fn=_search_task_worker_traces,
        ),
    ]


__all__ = [
    "MAX_TRACE_STEP_IDS",
    "PREVIEW_DEFAULT_BYTES",
    "TRACE_SUMMARY_CHARS",
    "reporter_tools",
]