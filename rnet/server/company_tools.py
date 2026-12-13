"""公司范围工具：``add_company_scope`` / ``list_companies``。

对应 Go ``agent/tools_insert.go::addCompanyScope`` 与 ``listCompanies``。
公司是资产归属的容器：把域名/IP/CIDR/ICP/关键词写进某公司的范围后，
命中的资产会自动认领到该公司，渗透范围（授权边界）随之确定。

护栏（与 Go 一致）：
- 裸 TLD 按关键词处理（与 Go ParseAutoScopeLine 一致）
- IPv4 前缀必须 /16–/32，IPv6 必须 /32–/128
- 非法行跳过并在 ``errors`` 里返回，不阻断其它行
"""

from __future__ import annotations

import json
import re
from typing import Any

from rnet.kernel.tools.custom import CustomTool

ADD_COMPANY_SCOPE_TOOL_NAME = "add_company_scope"
LIST_COMPANIES_TOOL_NAME = "list_companies"

ADD_COMPANY_SCOPE_DESCRIPTION = (
    "把域名/IP/CIDR/ICP备案/企业关键词加入某公司的【资产范围】——域名、网络和ICP会自动认领命中的资产，"
    "关键词只提供给 Agent 作为范围提示。\n"
    "公司名唯一：company 不存在则新建，已存在则复用（只把范围并进去）。\n"
    "scope 一行一条，系统自动识别：根域名 / URL / 单个 IP / CIDR 网段 / ICP备案 / 企业关键词。\n"
    "务必给 reason 说明归属依据（whois/证书/ASN 等）。\n"
    "护栏：拒绝裸 TLD 与过宽网段（IPv4 前缀需为 /16-/32、IPv6 前缀需为 /32-/128），"
    "非法行会被跳过并在 errors 返回。"
)

ADD_COMPANY_SCOPE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "company": {"type": "string", "description": "公司名（不存在则新建、存在则复用；名称唯一）"},
        "scope": {"type": "string", "description": "资产范围，一行一条：域名 / URL / IP / CIDR / ICP备案 / 企业关键词"},
        "reason": {"type": "string", "description": "归属依据（证据/来源），务必填写"},
        "logo": {"type": "string", "description": "公司图标 URL（可选；仅新建公司时生效）"},
    },
    "required": ["company", "scope"],
}

LIST_COMPANIES_DESCRIPTION = (
    "列出已有公司与它们的资产范围（域名/IP/CIDR/ICP/关键词），以及认领到的资产数。"
    "用于判断某个域名属于哪家公司、或交接给主 agent 时说明授权边界。"
)

LIST_COMPANIES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "search": {"type": "string", "description": "按公司名模糊过滤（可选）"},
        "limit": {"type": ["integer", "string"], "description": "最多返回多少家（默认 30）"},
    },
    "required": [],
}


# ---------------------------------------------------------------------------
# 范围行校验（与 Go 的护栏一致）
# ---------------------------------------------------------------------------
_CIDR_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)/(\d{1,3})$")
_BARE_TLD_RE = re.compile(r"^\.?[A-Za-z]{2,63}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_ICP_RE = re.compile(r"^[\u4e00-\u9fa5A-Za-z]{1,10}(ICP|icp)备?\d{4,}$")


def classify_scope_line(line: str) -> tuple[str, str]:
    """识别一行范围的类型；返回 ``(kind, value)``，非法返回 ``("invalid", reason)``。"""
    text = str(line or "").strip()
    if not text:
        return "invalid", "空行"
    # 先按整行判断；只有像 URL/网络形态的才取首段解析，
    # 关键词（含空格的公司名）保留整行。
    parts = text.split()
    head = parts[0] if len(parts) > 1 else text
    if len(parts) > 1 and ("://" in text or "/" in head):
        text = head

    # Go 的 ParseAutoScopeLine 对「不像网络/域名」的文本一律当关键词，
    # 不因为像裸 TLD 就拒收（比如公司关键词 "com" 也允许）。这里对齐。

    match = _CIDR_RE.match(text)
    if match:
        network, prefix = match.group(1), int(match.group(2))
        if ":" in network:
            if prefix < 32:
                return "invalid", "IPv6 网段过宽（需 /32-/128）: " + text
        else:
            if prefix < 16:
                return "invalid", "IPv4 网段过宽（需 /16-/32）: " + text
        return "cidr", text

    if _IPV4_RE.match(text):
        parts = [int(part) for part in text.split(".")]
        if all(0 <= part <= 255 for part in parts):
            return "ip", text
        return "invalid", "IPv4 段越界: " + text

    if text.startswith(("http://", "https://")):
        return "url", text

    if _ICP_RE.match(text):
        return "icp", text

    if _DOMAIN_RE.match(text):
        return "domain", text

    # 剩下的当企业关键词（中文名/拼音/品牌词/裸 TLD 都算）
    return "keyword", text


def _split_lines(raw: str) -> list[str]:
    """按行拆分（Go 也只按换行，不按逗号）。"""
    out = []
    for line in str(raw or "").replace("\r", "").split("\n"):
        text = line.strip()
        if text:
            out.append(text)
    return out


# ---------------------------------------------------------------------------
# 动作
# ---------------------------------------------------------------------------
def add_company_scope(company_store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    company = str((payload or {}).get("company") or "").strip()
    if not company:
        return {"error": "company 不能为空"}
    scope_raw = str((payload or {}).get("scope") or "")
    reason = str((payload or {}).get("reason") or "").strip()
    logo = str((payload or {}).get("logo") or "").strip()

    try:
        company_id, created = company_store.upsert_company(company, logo)
    except Exception as exc:  # noqa: BLE001
        return {"error": "创建/获取公司失败: " + str(exc)[:160]}

    lines = _split_lines(scope_raw)
    if not lines:
        return {"company_id": int(company_id), "created": bool(created), "error": "scope 为空"}

    invalid: list[str] = []
    accepted: list[str] = []
    for line in lines:
        kind, value = classify_scope_line(line)
        if kind == "invalid":
            invalid.append("%s -> %s" % (line, value))
        else:
            accepted.append(line)

    added = skipped = 0
    errors: list[str] = list(invalid)
    if accepted:
        try:
            added, skipped, bad, messages = company_store.add_scope(
                int(company_id), accepted, reason
            )
            errors.extend(messages or [])
            if bad:
                errors.append("无效行 %d 条" % int(bad))
        except Exception as exc:  # noqa: BLE001
            return {
                "company_id": int(company_id),
                "error": "add_scope 失败: " + str(exc)[:160],
                "invalid": invalid,
            }

    try:
        company_store.recompute_attribution()
    except Exception:  # noqa: BLE001
        pass

    out: dict[str, Any] = {
        "company_id": int(company_id),
        "company": company,
        "created": bool(created),
        "added": int(added),
        "skipped": int(skipped),
        "invalid": len(invalid),
    }
    if errors:
        out["errors"] = errors[:20]
    return out


def list_companies(company_store: Any, payload: dict[str, Any]) -> dict[str, Any]:
    query = str((payload or {}).get("search") or (payload or {}).get("query") or "").strip().lower()
    try:
        limit = int((payload or {}).get("limit") or 30)
    except (TypeError, ValueError):
        limit = 30
    try:
        rows = company_store.list_companies() or []
    except Exception as exc:  # noqa: BLE001
        return {"error": "读取公司失败: " + str(exc)[:160]}

    out = []
    for row in rows:
        name = str(getattr(row, "name", "") or "")
        scope_items = getattr(row, "scope", None) or []
        scope_text = []
        for item in scope_items:
            # ScopeRule: raw / domain / net / value / reason
            raw = str(getattr(item, "raw", "") or "")
            value = str(getattr(item, "value", "") or "")
            domain = str(getattr(item, "domain", "") or "")
            net = str(getattr(item, "net", "") or "")
            text = raw or value or domain or net
            if text:
                scope_text.append(text)
        if query and query not in name.lower() and not any(query in s.lower() for s in scope_text):
            continue
        out.append(
            {
                "id": int(getattr(row, "id", 0) or 0),
                "name": name,
                "asset_count": int(getattr(row, "asset_count", 0) or 0),
                "scope": scope_text,
            }
        )
        if len(out) >= limit:
            break
    return {"count": len(out), "companies": out}


# ---------------------------------------------------------------------------
# 工具工厂
# ---------------------------------------------------------------------------
def _company_store_of(server: Any) -> Any:
    db = getattr(server, "db", None)
    if db is None and hasattr(server, "pg"):
        try:
            db = server.pg()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        return None
    try:
        return db.companies()
    except Exception:  # noqa: BLE001
        return None


def add_company_scope_tool(server: Any) -> CustomTool | None:
    store = _company_store_of(server)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(add_company_scope(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=ADD_COMPANY_SCOPE_TOOL_NAME,
        description=ADD_COMPANY_SCOPE_DESCRIPTION,
        input_schema=dict(ADD_COMPANY_SCOPE_SCHEMA),
        fn=run,
    )


def list_companies_tool(server: Any) -> CustomTool | None:
    store = _company_store_of(server)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(list_companies(store, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=LIST_COMPANIES_TOOL_NAME,
        description=LIST_COMPANIES_DESCRIPTION,
        input_schema=dict(LIST_COMPANIES_SCHEMA),
        fn=run,
    )


def company_tools(server: Any) -> list[CustomTool]:
    out: list[CustomTool] = []
    for factory in (add_company_scope_tool, list_companies_tool):
        tool = factory(server)
        if tool is not None:
            out.append(tool)
    return out


__all__ = [
    "ADD_COMPANY_SCOPE_SCHEMA",
    "ADD_COMPANY_SCOPE_TOOL_NAME",
    "LIST_COMPANIES_SCHEMA",
    "LIST_COMPANIES_TOOL_NAME",
    "add_company_scope",
    "add_company_scope_tool",
    "classify_scope_line",
    "company_tools",
    "list_companies",
    "list_companies_tool",
]