"""资产图工具：``insert_assets`` / ``list_untested_assets``。

对应 Go 版 ``agent/tools_insert.go::insertAssets`` 与 ``agent/tools.go`` 的
``list_untested_assets``。这是「双图」之外那张**资产图**的写入入口。

资产类型（``type`` 枚举）::

    root_domain   根域名        domain 必填
    subdomain     子域名        domain 必填，record_type/record_value 可选
    ip            单个 IP        ip 必填（必须是 IP，不能是主机名）
    app           应用           app_name 必填
    service       HTTP 服务      url 必填；或 service_name+port（ip/domain 至少一个）
    endpoint      端点           url + method 必填

返回 ``{"results": [{index, id, type}], "errors": [{index, error}]}`` —
单条失败不影响其它条目，模型能据此改参数重试。
"""

from __future__ import annotations

import json
import logging
from typing import Any

from rnet.kernel.tools.custom import CustomTool

logger = logging.getLogger(__name__)

INSERT_ASSETS_TOOL_NAME = "insert_assets"
LIST_UNTESTED_ASSETS_TOOL_NAME = "list_untested_assets"

ASSET_TYPES = ("root_domain", "ip", "subdomain", "app", "service", "endpoint")


# ---------------------------------------------------------------------------
# schema
# ---------------------------------------------------------------------------
def _port_service_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "port": {"type": ["integer", "string"], "description": "端口号"},
            "service": {"type": "string", "description": "服务名，如 ssh / mysql"},
        },
    }


INSERT_ASSETS_DESCRIPTION = (
    "批量登记新发现的资产，一次可混合多种类型（type 见枚举）。\n"
    "各类型必填字段：root_domain→domain；ip→ip（须为 IPv4/IPv6，非主机名）；"
    "subdomain→domain；app→app_name；service(HTTP)→url；"
    "service(非HTTP)→service_name+port（ip/domain 至少填一个）；endpoint→url+method。"
    "其余字段含义见各自说明。\n"
    "auth/technologies/params 为追加合并(append)，不覆盖原值。\n"
    "返回：{results:[{index,id,type}], errors:[{index,error}]}"
)

INSERT_ASSETS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "assets": {
            "type": "array",
            "description": "资产数组，每个元素对应一条资产记录",
            "items": {
                "type": "object",
                "properties": {
                    "type": {
                        "type": "string",
                        "enum": list(ASSET_TYPES),
                        "description": "资产类型",
                    },
                    "domain": {"type": "string", "description": "根域名或子域名"},
                    "icp": {"type": "string", "description": "ICP 备案号（可选）"},
                    "record_type": {"type": "string", "description": "DNS 记录类型 A/AAAA/CNAME/MX"},
                    "record_value": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "DNS 解析值列表",
                    },
                    "ip": {"type": "string", "description": "IP 地址，必须是 IPv4/IPv6 地址，不能填主机名（主机名请用 type=subdomain 的 domain 字段）；ip 类型必填；service/endpoint 类型可填，用于关联 IP"},
                    "bound_domains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "该 IP 绑定的域名",
                    },
                    "open_ports": {
                        "type": "array",
                        "items": _port_service_schema(),
                        "description": "开放端口列表",
                    },
                    "app_name": {"type": "string", "description": "应用名（app 必填）"},
                    "app_icp": {"type": "string", "description": "应用 ICP 备案（可选）"},
                    "company_id": {
                        "type": "integer",
                        "description": "归属企业 id（app 类型可选；app 无法靠 scope 自动归因，需显式指定。id 由 add_company_scope 返回）",
                    },
                    "bundle_id": {"type": "string"},
                    "category": {"type": "string"},
                    "description": {"type": "string"},
                    "url": {"type": "string", "description": "HTTP 服务 / 端点的 URL"},
                    "technologies": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "技术栈（追加合并）",
                    },
                    "status_code": {"type": ["integer", "string"]},
                    "content_length": {"type": ["integer", "string"]},
                    "page_title": {"type": "string"},
                    "favicon_mmh3": {"type": "string"},
                    "auth": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "认证方式（追加合并）",
                    },
                    "service_name": {"type": "string"},
                    "service_ip": {"type": "string", "description": "HTTP 服务/端点可选：关联 IP"},
                    "port": {"type": ["integer", "string"], "description": "非 HTTP 服务端口"},
                    "proto": {"type": "string", "description": "非 HTTP 服务协议"},
                    "method": {"type": "string", "description": "端点方法 GET/POST"},
                    "params": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "端点参数（追加合并）",
                    },
                },
                "required": ["type"],
            },
        }
    },
    "required": ["assets"],
}

LIST_UNTESTED_ASSETS_DESCRIPTION = (
    "查询【本任务及直接关联任务】范围内、还没被事实锚点覆盖的资产"
    "（关联范围只读，供你自己判断要不要补测，不代替你决策）。\n"
    "可选按资产类型过滤：root_domain/subdomain/service/app/endpoint/ip。\n"
    "分页：page 从 1 起、page_size 默认 10。返回 {assets:[{id,type,label}], "
    "total, page, page_size}。仅任务上下文可用。"
)

LIST_UNTESTED_ASSETS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "type": {
            "type": "string",
            "description": "按资产类型过滤：root_domain/subdomain/service/app/endpoint/ip；留空=全部",
        },
        "page": {"type": ["integer", "string"], "description": "页码，从 1 起（默认 1）"},
        "page_size": {
            "type": ["integer", "string"],
            "description": "每页数量（默认 10）",
        },
    },
    "required": [],
}


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _as_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _int_or_none(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.splitlines() if part.strip()]
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            text = _text(item)
            if text:
                out.append(text)
        return out
    return []


def _dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [dict(item) for item in value if isinstance(item, dict)]


def _store_of(server: Any, task_id: int) -> tuple[Any, Any, int]:
    """返回 ``(db, asset_store, task_id)``。"""
    db = getattr(server, "db", None)
    if db is None and hasattr(server, "pg"):
        try:
            db = server.pg()
        except Exception:  # noqa: BLE001
            db = None
    if db is None:
        return None, None, 0
    try:
        store = db.assets()
    except Exception:  # noqa: BLE001
        return db, None, int(task_id or 0)
    return db, store, int(task_id or 0)


# ---------------------------------------------------------------------------
# 单条写入
# ---------------------------------------------------------------------------
def _mark_task_asset_source(store: Any, task_id: int, asset_id: int) -> None:
    """把 task_asset_links 的来源标成 agent（Go ``SetTaskAssetSource``）。

    DB 触发器先按 ``assets.task_ids`` 建了 ``system`` 行；insert_assets 是显式
    agent 写入，必须覆盖成 ``agent`` + 可读 summary，否则任务资产页会把 Agent
    发现的资产显示成"任务执行期间自动关联"。
    """
    if task_id <= 0 or asset_id <= 0:
        return
    setter = getattr(store, "set_task_asset_source", None)
    if not callable(setter):
        return
    try:
        setter(task_id, asset_id, "agent", "Agent 通过 insert_assets 登记", None)
    except Exception as exc:  # noqa: BLE001 - 来源标注失败不能回滚已落库资产
        logger.debug("[insert_assets] 任务资产来源标注失败: %s", exc)


def _auto_scope(store: Any, task_id: int, item: dict[str, Any], asset_id: int) -> None:
    """把新资产自动纳入任务范围（ARTEX ``AddAutoScope``）。

    不写这一步，`list_untested_assets` 的 target 集永远是空的 —— 资产插进去了，
    但覆盖率分母为 0，等于没登记。
    """
    if asset_id <= 0 or task_id <= 0:
        return
    adder = getattr(store, "add_auto_scope", None)
    if not callable(adder):
        return
    kind = _text(item.get("type")).lower()
    domain = _text(item.get("domain"))
    if not domain:
        domain = _text(item.get("root_domain"))
    if not domain and kind == "service":
        from urllib.parse import urlsplit

        try:
            domain = urlsplit(_text(item.get("url"))).hostname or ""
        except Exception:  # noqa: BLE001
            domain = ""
    ip = _text(item.get("service_ip")) or _text(item.get("ip"))
    try:
        adder(task_id, kind, domain, _text(item.get("url")), ip)
    except Exception as exc:  # noqa: BLE001
        logger.debug("[insert_assets] 自动入范围失败: %s", exc)


def _gate_decision(store: Any, task_id: int, item: dict[str, Any]) -> tuple[bool, str]:
    """写入前的资产拦截判定（ARTEX EvaluateAssetGate）。"""
    try:
        from rnet.db.asset_intercept_match import evaluate_asset_gate
    except Exception:  # noqa: BLE001
        return True, ""
    block_rules: list[Any] = []
    allow_rules: list[Any] = []
    try:
        block_rules = list(store.list_asset_intercept_rules() or [])
    except Exception:  # noqa: BLE001
        block_rules = []
    try:
        task_rules = list(store.list_task_intercept_rules(int(task_id)) or [])
    except Exception:  # noqa: BLE001
        task_rules = []
    for rule in task_rules:
        mode = str(getattr(rule, "mode", "") or getattr(rule, "action", "") or "").lower()
        if mode == "allow":
            allow_rules.append(rule)
        else:
            block_rules.append(rule)
    domains = [
        x for x in (
            _text(item.get("domain")),
            _text(item.get("root_domain")),
        ) if x
    ]
    raw_bound = item.get("bound_domains")
    if isinstance(raw_bound, (list, tuple)):
        domains.extend(_text(x) for x in raw_bound if _text(x))
    if _text(item.get("url")):
        from urllib.parse import urlsplit

        try:
            host = urlsplit(_text(item.get("url"))).hostname or ""
        except Exception:  # noqa: BLE001
            host = ""
        if host:
            domains.append(host)
    ips = [x for x in (_text(item.get("ip")), _text(item.get("service_ip"))) if x]
    urls = [x for x in (_text(item.get("url")),) if x]
    try:
        decision = evaluate_asset_gate(block_rules, allow_rules, domains, ips, urls)
    except Exception:  # noqa: BLE001
        return True, ""
    allowed = bool(getattr(decision, "allowed", True))
    reason = str(getattr(decision, "reason", "") or "")
    return allowed, reason


def _upsert_one(store: Any, task_id: int, item: dict[str, Any]) -> tuple[int, str]:
    """写一条资产；返回 ``(asset_id, error)``。"""
    kind = _text(item.get("type")).lower()
    if kind not in ASSET_TYPES:
        return 0, "type 必须是 " + "/".join(ASSET_TYPES)

    # 写入前先过拦截闸门：命中就根本不该落库
    allowed, reason = _gate_decision(store, task_id, item)
    if not allowed:
        return 0, "已禁止插入：" + (reason or "命中资产拦截规则")

    from rnet.db import assets as A

    try:
        if kind == "root_domain":
            domain = _text(item.get("domain"))
            if not domain:
                return 0, "root_domain 需要 domain"
            return int(
                store.upsert_root_domain(
                    A.UpsertRootDomainReq(
                        domain=domain, icp=_text(item.get("icp")), task_id=task_id
                    )
                )
            ), ""

        if kind == "subdomain":
            domain = _text(item.get("domain"))
            if not domain:
                return 0, "subdomain 需要 domain"
            return int(
                store.upsert_subdomain(
                    A.UpsertSubdomainReq(
                        domain=domain,
                        record_type=_text(item.get("record_type")),
                        record_value=_str_list(item.get("record_value")),
                        icp=_text(item.get("app_icp")) or _text(item.get("icp")),
                        task_id=task_id,
                    )
                )
            ), ""

        if kind == "ip":
            ip = _text(item.get("ip"))
            if not ip:
                return 0, "ip 需要 ip"
            validate = getattr(A, "validate_asset_ip", None)
            if callable(validate):
                # 注意：validate_asset_ip 成功返回 None，非法时**抛异常**，
                # 不是返回 (ok, msg) 元组。
                try:
                    validate(ip)
                except Exception as exc:  # noqa: BLE001
                    return 0, str(exc)[:200]
            ports = []
            for raw in item.get("open_ports") or []:
                if not isinstance(raw, dict):
                    continue
                port = _as_int(raw.get("port"))
                if port > 0:
                    ports.append(A.PortService(port=port, service=_text(raw.get("service"))))
            return int(
                store.upsert_ip(
                    A.UpsertIPReq(
                        ip=ip,
                        bound_domains=_str_list(item.get("bound_domains")),
                        open_ports=ports,
                        task_id=task_id,
                    )
                )
            ), ""

        if kind == "app":
            name = _text(item.get("app_name")) or _text(item.get("name"))
            if not name:
                return 0, "app 需要 app_name"
            return int(
                store.upsert_app(
                    A.UpsertAppReq(
                        name=name,
                        bundle_id=_text(item.get("bundle_id")),
                        category=_text(item.get("category")),
                        description=_text(item.get("description")),
                        icp=_text(item.get("app_icp")) or _text(item.get("icp")),
                        company_id=_int_or_none(item.get("company_id")),
                        task_id=task_id,
                    )
                )
            ), ""

        if kind == "service":
            url = _text(item.get("url"))
            if url:
                # Go: ServiceIP 优先，缺省回落到 ip（schema 同时接受两个字段）
                service_ip = _text(item.get("service_ip")) or _text(item.get("ip"))
                return int(
                    store.upsert_http_service(
                        A.UpsertHTTPServiceReq(
                            url=url,
                            technologies=_str_list(item.get("technologies")),
                            status_code=_int_or_none(item.get("status_code")),
                            content_length=_int_or_none(item.get("content_length")),
                            page_title=_text(item.get("page_title")),
                            favicon_mmh3=_text(item.get("favicon_mmh3")),
                            auth=_dict_list(item.get("auth")),
                            ip=service_ip,
                            task_id=task_id,
                        )
                    )
                ), ""
            # 非 HTTP：domain 可空（Go 允许 ip+port+service_name），service_name 是独立字段
            port = _as_int(item.get("port"))
            domain = _text(item.get("domain"))
            ip = _text(item.get("ip"))
            service_name = _text(item.get("service_name")) or _text(item.get("proto"))
            if port <= 0:
                return 0, "service(非HTTP) 需要 port"
            if not domain and not ip:
                return 0, "service(非HTTP) 需要 ip 或 domain 至少填一个"
            if not service_name:
                return 0, "service(非HTTP) 需要 service_name"
            return int(
                store.upsert_other_service(
                    A.UpsertOtherServiceReq(
                        domain=domain,
                        ip=ip,
                        port=port,
                        service_name=service_name,
                        auth=_dict_list(item.get("auth")),
                        task_id=task_id,
                    )
                )
            ), ""

        url = _text(item.get("url"))
        method = _text(item.get("method")) or "GET"
        if not url:
            return 0, "endpoint 需要 url"
        return int(
            store.upsert_endpoint(
                A.UpsertEndpointReq(
                    url=url,
                    method=method,
                    params=_dict_list(item.get("params")),
                    ip=_text(item.get("service_ip")) or _text(item.get("ip")),
                    task_id=task_id,
                )
            )
        ), ""
    except Exception as exc:  # noqa: BLE001
        return 0, "%s: %s" % (type(exc).__name__, str(exc)[:160])


def insert_assets(store: Any, task_id: int, payload: dict[str, Any]) -> dict[str, Any]:
    """批量插入资产，返回 ``{"results": [...], "errors": [...]}``。"""
    items = payload.get("assets")
    if not isinstance(items, list):
        return {"results": [], "errors": [{"index": 0, "error": "assets 必须是数组"}]}

    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    touched: list[int] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append({"index": index, "error": "元素必须是对象"})
            continue
        asset_id, error = _upsert_one(store, task_id, item)
        if error:
            errors.append({"index": index, "error": error, "type": _text(item.get("type"))})
            continue
        results.append({"index": index, "id": asset_id, "type": _text(item.get("type"))})
        if asset_id > 0:
            touched.append(asset_id)
            _mark_task_asset_source(store, task_id, asset_id)
            _auto_scope(store, task_id, item, asset_id)

    out: dict[str, Any] = {"results": results, "errors": errors}
    # 被闸门挡下的条目单独回给模型，别让它反复重试
    blocked = [e for e in errors if str(e.get("error", "")).startswith("已禁止插入")]
    if blocked:
        out["intercepted"] = blocked
    return out


# ---------------------------------------------------------------------------
# 工具工厂
# ---------------------------------------------------------------------------
def insert_assets_tool(server: Any, task_id: int) -> CustomTool | None:
    _db, store, tid = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        return json.dumps(insert_assets(store, tid, payload or {}), ensure_ascii=False)

    return CustomTool(
        name=INSERT_ASSETS_TOOL_NAME,
        description=INSERT_ASSETS_DESCRIPTION,
        input_schema=dict(INSERT_ASSETS_SCHEMA),
        fn=run,
    )


def list_untested_assets_tool(server: Any, task_id: int) -> CustomTool | None:
    db, store, tid = _store_of(server, task_id)
    if store is None:
        return None

    def run(payload: dict[str, Any], _workdir: str = "") -> str:
        data = payload or {}
        if tid <= 0:
            return "error: list_untested_assets 需要任务上下文"
        typ = _text(data.get("type"))
        page = _as_int(data.get("page"), 1)
        if page <= 0:
            page = 1
        page_size = _as_int(data.get("page_size"), 10)
        if page_size <= 0:
            page_size = 10
        offset = (page - 1) * page_size
        rows: list[Any] = []
        total = 0
        try:
            getter = getattr(store, "list_untested_assets_with_sources", None)
            if callable(getter):
                got = getter(tid, typ, page_size, offset)
            else:
                # 旧实现兜底：没有 sources 版本时至少按本任务查（不静默返回空）
                exp_id = 0
                task = db.get_task(tid) if db is not None else None
                if task is not None:
                    exp_id = _as_int(getattr(task, "exploration_id", 0))
                got = store.list_untested_assets(tid, exp_id, typ, page_size, offset)
            if isinstance(got, tuple) and len(got) == 2:
                rows, total = got[0], got[1]
            else:
                rows = list(got or [])
                total = len(rows)
        except Exception as exc:  # noqa: BLE001
            return "error: " + str(exc)[:200]
        out = {
            "assets": [
                {
                    "id": int(getattr(row, "id", 0) or 0),
                    "type": str(getattr(row, "type", "") or ""),
                    "label": str(getattr(row, "label", "") or ""),
                }
                for row in rows
            ],
            "total": int(total),
            "page": page,
            "page_size": page_size,
        }
        return json.dumps(out, ensure_ascii=False)

    return CustomTool(
        name=LIST_UNTESTED_ASSETS_TOOL_NAME,
        description=LIST_UNTESTED_ASSETS_DESCRIPTION,
        input_schema=dict(LIST_UNTESTED_ASSETS_SCHEMA),
        fn=run,
    )


def asset_tools(server: Any, task_id: int) -> list[CustomTool]:
    out: list[CustomTool] = []
    for factory in (insert_assets_tool, list_untested_assets_tool):
        tool = factory(server, task_id)
        if tool is not None:
            out.append(tool)
    return out


__all__ = [
    "ASSET_TYPES",
    "INSERT_ASSETS_SCHEMA",
    "INSERT_ASSETS_TOOL_NAME",
    "LIST_UNTESTED_ASSETS_SCHEMA",
    "LIST_UNTESTED_ASSETS_TOOL_NAME",
    "asset_tools",
    "insert_assets",
    "insert_assets_tool",
    "list_untested_assets_tool",
]