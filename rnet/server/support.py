"""提纯后的共用支撑层。

原先是三个文件，删掉 HTTP/UI 部分后只剩这些真正的逻辑，合并到这里：

===========================  ======  =========================================
原文件                        行数    提纯后剩下什么
===========================  ======  =========================================
``dto.py``                   1022    ``rfc3339()`` —— 其余 1000 行是前端 JSON 形状
``findings_export.py``        280    漏洞导出打包 + 任务报告渲染
``intercept_rules.py``        152    拦截规则校验（本身已是纯逻辑）
===========================  ======  =========================================

导出函数返回 ``(字节, content-type, 文件名)``，由调用方决定写文件还是回 HTTP ——
这一层不认识 Request / Response。
"""

from __future__ import annotations

import io
import ipaddress
import json
import logging
import os
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..db.task_intercept import TaskInterceptRuleInput

log = logging.getLogger(__name__)


# ===========================================================================
# 时间格式化（原 dto.py）
# ===========================================================================
def rfc3339(value: datetime | None) -> str:
    """时间 → RFC3339(UTC)。

    Go 的 ``time.Format(time.RFC3339)`` 在 UTC 时区输出 ``...Z``，没有小数秒。
    """
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ===========================================================================
# 漏洞导出 / 任务报告（原 findings_export.py）
# ===========================================================================
#: 支持导出的格式。
EXPORT_FORMATS = ("md-single", "md-zip", "csv", "json")
#: 漏洞选取范围。
EXPORT_SCOPES = ("selected", "all", "filtered", "")
#: 报告里统计的资产类型。
REPORT_ASSET_TYPES = ("root_domain", "ip", "subdomain", "app", "service", "endpoint")


def _timestamp(moment: datetime | None = None) -> str:
    """文件名时间戳（Go 的 ``20060102-150405``）。"""
    return (moment or datetime.now()).strftime("%Y%m%d-%H%M%S")


def parse_ids(raw: str) -> tuple[list[int], str | None]:
    """解析逗号分隔的 id 列表。返回 ``(ids, 错误文案)``。"""
    ids: list[int] = []
    for part in (raw or "").split(","):
        trimmed = part.strip()
        if not trimmed:
            continue
        try:
            value = int(trimmed)
        except ValueError:
            return [], "bad finding id: " + trimmed
        if value <= 0:
            return [], "bad finding id: " + trimmed
        ids.append(value)
    return ids, None


def evidence_store_for(data_dir: str) -> Any:
    """按 ``<data_dir>/evidence`` 打开证据存储；目录不存在返回 ``None``。"""
    try:
        from ..evidence import EvidenceStore
    except Exception:  # noqa: BLE001
        return None
    base_dir = os.path.join(str(data_dir or ""), "evidence")
    if not os.path.isdir(base_dir):
        return None
    try:
        return EvidenceStore(base_dir)
    except Exception:  # noqa: BLE001
        return None


def _iso_time(value: Any) -> str:
    """时间 → RFC3339（与 Go 的 ``time.Time`` JSON 序列化一致）。"""
    if not isinstance(value, datetime):
        return "" if value is None else str(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _snapshot_manifest(snapshot: Any) -> dict[str, Any]:
    """``TrafficEvidenceSnapshot`` → 与 Go JSON tag 同名字段。"""
    return {
        "id": str(getattr(snapshot, "id", "") or ""),
        "source_traffic_id": str(getattr(snapshot, "source_traffic_id", "") or ""),
        "captured_at": int(getattr(snapshot, "captured_at", 0) or 0),
        "url": str(getattr(snapshot, "url", "") or ""),
        "method": str(getattr(snapshot, "method", "") or ""),
        "status": int(getattr(snapshot, "status", 0) or 0),
        "content_type": str(getattr(snapshot, "content_type", "") or ""),
        "req_head": str(getattr(snapshot, "req_head", "") or ""),
        "resp_head": str(getattr(snapshot, "resp_head", "") or ""),
        "req_hash": str(getattr(snapshot, "req_hash", "") or ""),
        "resp_hash": str(getattr(snapshot, "resp_hash", "") or ""),
        "req_len": int(getattr(snapshot, "req_len", 0) or 0),
        "resp_len": int(getattr(snapshot, "resp_len", 0) or 0),
        "created_at": _iso_time(getattr(snapshot, "created_at", None)),
    }


def _binding_manifest(binding: Any) -> dict[str, Any]:
    """``FindingTrafficBinding`` → 对应 Go 的 manifest.json（id 为字符串）。"""
    snapshot = getattr(binding, "snapshot", None)
    return {
        "id": str(int(getattr(binding, "id", 0) or 0)),
        "finding_id": str(int(getattr(binding, "finding_id", 0) or 0)),
        "snapshot_id": str(getattr(binding, "snapshot_id", "") or ""),
        "role": str(getattr(binding, "role", "") or ""),
        "note": str(getattr(binding, "note", "") or ""),
        "position": int(getattr(binding, "position", 0) or 0),
        "created_at": _iso_time(getattr(binding, "created_at", None)),
        "snapshot": _snapshot_manifest(snapshot) if snapshot is not None else {},
    }


def _attach_evidence(archive: zipfile.ZipFile, store: Any, finding: Any) -> int:
    """把一条漏洞的流量证据写进 zip，返回写入的文件数。

    对齐 Go ``server/finding_traffic_export.go::writeFindingsZipEntries``:
    每条绑定写 ``manifest.json`` + ``<side>.http``（头 + 正文）+ ``<side>.bin``
    （纯正文），并让 ``.http`` 的状态行/头与正文之间保留空行。

    按需读：``open_body`` 取不到（文件不在）就跳过该 side，不抛异常 ——
    证据可以被 GC，导出不该因为某个附件丢失而整包失败。
    """
    if store is None:
        return 0
    finding_id = int(getattr(finding, "id", 0) or 0)
    written = 0
    for binding in getattr(finding, "traffic_bindings", None) or []:
        snapshot = getattr(binding, "snapshot", None)
        if snapshot is None:
            continue
        binding_id = int(getattr(binding, "id", 0) or 0)
        prefix = "evidence/" + str(finding_id) + "/" + str(binding_id) + "/"
        manifest = json.dumps(_binding_manifest(binding), ensure_ascii=False, indent=2)
        archive.writestr(prefix + "manifest.json", manifest + "\n")
        written += 1
        for suffix, digest, head in (
            ("request", getattr(snapshot, "req_hash", "") or "", getattr(snapshot, "req_head", "") or ""),
            ("response", getattr(snapshot, "resp_hash", "") or "", getattr(snapshot, "resp_head", "") or ""),
        ):
            if not digest:
                continue
            try:
                # EvidenceStore.open_body 返回 (文件对象, 大小)
                opened = store.open_body(str(digest))
                handle = opened[0] if isinstance(opened, tuple) else opened
                try:
                    body = handle.read()
                finally:
                    close = getattr(handle, "close", None)
                    if callable(close):
                        close()
            except Exception:  # noqa: BLE001 - 文件缺失/被 GC，跳过
                continue
            head_bytes = (str(head).rstrip("\r\n") + "\n\n").encode("utf-8")
            archive.writestr(prefix + suffix + ".http", head_bytes + body)
            archive.writestr(prefix + suffix + ".bin", body)
            written += 2
    return written


def _finding_json(finding: Any) -> dict[str, Any]:
    """一条漏洞的 JSON 形态（导出用）。

    ``DBFinding.to_dict()`` 已经给了字段；这里补 ``ts`` 并清掉大段报文头，
    避免导出文件过大。
    """
    for binding in getattr(finding, "traffic_bindings", None) or []:
        snapshot = getattr(binding, "snapshot", None)
        if snapshot is None:
            continue
        if hasattr(snapshot, "req_head"):
            snapshot.req_head = ""
        if hasattr(snapshot, "resp_head"):
            snapshot.resp_head = ""

    to_dict = getattr(finding, "to_dict", None)
    out = to_dict() if callable(to_dict) else {}
    out["ts"] = rfc3339(getattr(finding, "created_at", None))
    # JSON 导出必须带流量证据引用（md/csv 已有）。Go 的 FindingDTO 用
    # ``traffic_bindings,omitempty``；这里同样只在有绑定时出现，且只给
    # 结构化摘要，不带报文头/正文，避免导出文件被撑大。
    bindings: list[dict[str, Any]] = []
    for binding in getattr(finding, "traffic_bindings", None) or []:
        snapshot = getattr(binding, "snapshot", None)
        bindings.append(
            {
                "id": str(int(getattr(binding, "id", 0) or 0)),
                "role": str(getattr(binding, "role", "") or ""),
                "source_traffic_id": str(
                    getattr(snapshot, "source_traffic_id", "") or ""
                ),
                "req_hash": str(getattr(snapshot, "req_hash", "") or ""),
                "resp_hash": str(getattr(snapshot, "resp_hash", "") or ""),
            }
        )
    if bindings:
        out["traffic_bindings"] = bindings
    return out


def export_findings(
    findings: list[Any],
    export_format: str,
    *,
    now: datetime | None = None,
    evidence_store: Any = None,
) -> tuple[bytes, str, str]:
    """把漏洞列表导出成字节流。

    返回 ``(内容, content-type, 建议文件名)``。未知格式抛 ``ValueError``。
    """
    from ..report import (
        finding_filename,
        findings_csv,
        findings_markdown,
        single_finding_markdown,
    )

    moment = now or datetime.now()
    stamp = _timestamp(moment)

    if export_format == "md-single":
        body = findings_markdown(findings, moment)
        return (
            body.encode("utf-8"),
            "text/markdown; charset=utf-8",
            "findings-" + stamp + ".md",
        )

    if export_format == "md-zip":
        buffer = io.BytesIO()
        used: dict[str, int] = {}
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for finding in findings:
                base = finding_filename(finding)
                seen = used.get(base, 0)
                # 与 Go ``writeFindingsZipEntries`` 一致：同名（例如超长标题被
                # 截断后 id 丢尾）不能互相覆盖，追加 -2/-3 后缀。
                name = base
                if seen > 0:
                    stem = base[:-3] if base.endswith(".md") else base
                    name = f"{stem}-{seen + 1}.md"
                used[base] = seen + 1
                archive.writestr(name, single_finding_markdown(finding, moment))
                _attach_evidence(archive, evidence_store, finding)
        return buffer.getvalue(), "application/zip", "findings-" + stamp + ".zip"

    if export_format == "csv":
        # findings_csv 自带 UTF-8 BOM 并返回 bytes；兼容只返回 str 的实现。
        csv_body = findings_csv(findings)
        if isinstance(csv_body, str):
            csv_body = csv_body.encode("utf-8")
        return csv_body, "text/csv; charset=utf-8", "findings-" + stamp + ".csv"

    if export_format == "json":
        payload = [_finding_json(f) for f in findings]
        return (
            json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            "application/json; charset=utf-8",
            "findings-" + stamp + ".json",
        )

    raise ValueError("bad format: " + str(export_format))


def build_report(
    *,
    title: str,
    goal: str,
    findings: list[Any],
    asset_counts: dict[str, int] | None = None,
    generated_at: datetime | None = None,
) -> str:
    """渲染一份 Markdown 任务报告（原 ``GET /api/report`` 的纯逻辑部分）。"""
    from ..report import Input, markdown

    return markdown(
        Input(
            title=title or "",
            goal=goal or "",
            generated_at=generated_at or datetime.now(),
            asset_counts=dict(asset_counts or {}),
            findings=list(findings or []),
        )
    )


def collect_asset_counts(db: Any) -> dict[str, int]:
    """统计报告里要展示的各类资产数量；读不到就当没有。"""
    counts: dict[str, int] = {}
    try:
        assets = db.assets()
        for asset_type in REPORT_ASSET_TYPES:
            nodes = assets.query_by_type(asset_type, 100000, 0)
            if nodes:
                counts[asset_type] = len(nodes)
    except Exception:  # noqa: BLE001
        return {}
    return counts


# ===========================================================================
# 拦截规则校验（原 intercept_rules.py）
# ===========================================================================
#: 自由文本 kind：不做格式校验（执行层决定怎么解读）。
FREE_TEXT_KINDS = frozenset(
    {"exact_domain", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url"}
)

#: 严格格式 kind。
STRICT_KINDS = frozenset({"exact_ip", "cidr"})


class RuleValidationError(ValueError):
    """规则校验失败；消息可直接展示给用户。"""


@dataclass(slots=True)
class AssetInterceptRuleReq:
    """一条资产拦截规则请求。"""

    enabled: bool = False
    kind: str = ""
    pattern: str = ""
    note: str = ""


@dataclass(slots=True)
class TaskInterceptRuleReq:
    """一条任务级拦截规则请求。"""

    enabled: bool = False
    action: str = ""     # block | allow
    kind: str = ""
    pattern: str = ""
    note: str = ""


def validate_asset_intercept_rule_req(rule: AssetInterceptRuleReq) -> None:
    """归一化并校验一条资产规则（原地 trim ``pattern``）。"""
    rule.pattern = rule.pattern.strip()
    if not rule.pattern:
        raise RuleValidationError("pattern 不能为空")
    if rule.kind in FREE_TEXT_KINDS:
        return
    if rule.kind == "exact_ip":
        try:
            ipaddress.ip_address(rule.pattern)
        except ValueError as exc:
            raise RuleValidationError(
                "exact_ip 不是有效 IP 地址：" + rule.pattern
            ) from exc
        return
    if rule.kind == "cidr":
        # Go 的 net.ParseCIDR 要求带 "/"；Python 的 ip_network 会自动补 /32，
        # 所以必须先显式检查，否则 "192.168.0.1" 会被当成合法 /32。
        if "/" not in rule.pattern:
            raise RuleValidationError(
                "cidr 不是有效网段（形如 192.168.0.0/16）：" + rule.pattern
            )
        try:
            ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError as exc:
            raise RuleValidationError(
                "cidr 不是有效网段（形如 192.168.0.0/16）：" + rule.pattern
            ) from exc
        return
    raise RuleValidationError("kind 无效：" + str(rule.kind))


def validate_task_intercept_rule_req(rule: TaskInterceptRuleReq) -> None:
    """归一化并校验一条任务级规则。"""
    if not rule.action:
        rule.action = "block"
    if rule.action not in ("block", "allow"):
        raise RuleValidationError("action 必须是 block 或 allow")
    inner = AssetInterceptRuleReq(
        enabled=rule.enabled, kind=rule.kind, pattern=rule.pattern, note=rule.note
    )
    validate_asset_intercept_rule_req(inner)
    rule.pattern = inner.pattern   # 已 trim


def build_task_intercept_rules(
    requests: list[TaskInterceptRuleReq] | None,
) -> list[TaskInterceptRuleInput]:
    """校验并转换任务级规则为 db 输入形态。"""
    if not requests:
        return []
    out: list[TaskInterceptRuleInput] = []
    for request in requests:
        copy = TaskInterceptRuleReq(
            enabled=request.enabled,
            action=request.action,
            kind=request.kind,
            pattern=request.pattern,
            note=request.note,
        )
        validate_task_intercept_rule_req(copy)
        out.append(
            TaskInterceptRuleInput(
                enabled=copy.enabled,
                action=copy.action,
                kind=copy.kind,
                pattern=copy.pattern,
                note=copy.note,
            )
        )
    return out


def parse_task_intercept_rules(raw: object) -> list[TaskInterceptRuleReq]:
    """把 JSON 里的 ``intercept_rules`` 数组解析成请求对象列表。"""
    if not isinstance(raw, list):
        return []
    out: list[TaskInterceptRuleReq] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        out.append(
            TaskInterceptRuleReq(
                enabled=bool(item.get("enabled")),
                action=str(item.get("action") or ""),
                kind=str(item.get("kind") or ""),
                pattern=str(item.get("pattern") or ""),
                note=str(item.get("note") or ""),
            )
        )
    return out


__all__ = [
    # 时间
    "rfc3339",
    # 导出 / 报告
    "EXPORT_FORMATS",
    "EXPORT_SCOPES",
    "REPORT_ASSET_TYPES",
    "parse_ids",
    "evidence_store_for",
    "export_findings",
    "build_report",
    "collect_asset_counts",
    # 拦截规则
    "FREE_TEXT_KINDS",
    "STRICT_KINDS",
    "RuleValidationError",
    "AssetInterceptRuleReq",
    "TaskInterceptRuleReq",
    "validate_asset_intercept_rule_req",
    "validate_task_intercept_rule_req",
    "build_task_intercept_rules",
    "parse_task_intercept_rules",
]