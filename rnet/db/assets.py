"""资产图:统一资产表(ASSET 行、类型、纯函数)。

``AssetStore`` 的写方法全部走 ``with_company_scope_mutation``:把"解析公司归属"与
"消费该结果的资产写入"放进同一个事务,避免两者之间归属被改。嵌套的资产副作用
通过带 tx 的 scoped store 复用同一事务。``companies.go`` 翻译前 company 为 None,
纯函数与后续的读取方法不受影响。
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .companies import (
    CompanyStore,
    ScopeInput,
    company_n_key,
    lock_company_scope_mutation,
)
from .companies import resolve_company_with_icp as company_resolve_with_icp
from .db import DB, DbError
from .nkey import domain_key, root_domain
from .nkey import default_port


class AssetIPInvalid(ValueError):
    """资产 ip 字段不是地址。``ErrAssetIPInvalid``。

    insert_assets 与资产 API 都按条目索引逐条报错,所以一个坏条目
    不会连累同批其它条目。
    """


# ===================================================================== 类型
@dataclass(slots=True)
class Asset:
    """assets 表的一行。字段与 JSON tag 一一。"""

    id: int
    type: str
    company_id: int | None = None
    task_ids: list[int] = field(default_factory=list)
    domain: str = ""
    root_domain: str = ""
    ip: str = ""
    c_segment: str = ""
    port: int | None = None
    icp: str = ""
    # ip 字段
    bound_domains: list[str] = field(default_factory=list)
    open_ports: list[dict[str, Any]] = field(default_factory=list)
    # subdomain 字段
    record_type: str = ""
    record_value: list[str] = field(default_factory=list)
    # app 字段
    bundle_id: str = ""
    app_name: str = ""
    category: str = ""
    app_description: str = ""
    app_icp: str = ""
    # service 字段
    url: str = ""
    service_type: str = ""
    service_name: str = ""
    favicon_mmh3: str = ""
    status_code: int | None = None
    content_length: int | None = None
    page_title: str = ""
    technologies: list[str] = field(default_factory=list)
    auth: list[dict[str, Any]] = field(default_factory=list)
    # endpoint 字段
    method: str = ""
    params: list[dict[str, Any]] = field(default_factory=list)
    # meta
    extra: dict[str, Any] = field(default_factory=dict)
    last_seen: str = ""
    task_source: str = ""
    task_source_summary: str = ""
    task_source_node_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """按 Go 的 json tag + omitempty 序列化(API 契约)。"""
        out: dict[str, Any] = {"id": self.id, "type": self.type, "task_ids": self.task_ids}
        if self.company_id is not None:
            out["company_id"] = self.company_id
        for key, value in (
            ("domain", self.domain),
            ("root_domain", self.root_domain),
            ("ip", self.ip),
            ("c_segment", self.c_segment),
            ("icp", self.icp),
            ("record_type", self.record_type),
            ("bundle_id", self.bundle_id),
            ("app_name", self.app_name),
            ("category", self.category),
            ("app_description", self.app_description),
            ("app_icp", self.app_icp),
            ("url", self.url),
            ("service_type", self.service_type),
            ("service_name", self.service_name),
            ("favicon_mmh3", self.favicon_mmh3),
            ("page_title", self.page_title),
            ("method", self.method),
            ("task_source", self.task_source),
            ("task_source_summary", self.task_source_summary),
        ):
            if value:
                out[key] = value
        if self.port is not None:
            out["port"] = self.port
        if self.status_code is not None:
            out["status_code"] = self.status_code
        if self.content_length is not None:
            out["content_length"] = self.content_length
        for key, items in (
            ("bound_domains", self.bound_domains),
            ("open_ports", self.open_ports),
            ("record_value", self.record_value),
            ("technologies", self.technologies),
            ("auth", self.auth),
            ("params", self.params),
        ):
            if items:
                out[key] = items
        if self.extra:
            out["extra"] = self.extra
        if self.last_seen:
            out["last_seen"] = self.last_seen
        if self.task_source_node_id is not None:
            out["task_source_node_id"] = self.task_source_node_id
        return out


@dataclass(slots=True)
class AuthItem:
    """auth 数组的一项。"""

    type: str = ""
    username: str = ""
    password: str = ""
    token: str = ""
    description: str = ""


@dataclass(slots=True)
class ParamItem:
    """params 数组的一项。"""

    location: str = ""
    name: str = ""
    value: str = ""
    type: str = ""


@dataclass(slots=True)
class PortService:
    """open_ports 的一项:{"port":22,"service":"ssh"}。"""

    port: int
    service: str = ""


class AssetStore:
    """操作 assets 表。

    ``company`` 在 ``companies.go`` 翻译前可以是 None;``tx`` 非空表示
    当前在一次"公司归属解析 + 资产写入"的事务里。
    """

    def __init__(self, db: DB, company: Any = None, tx: Any = None) -> None:
        self.db = db
        self.company = company
        self.tx = tx

    def companies(self) -> Any:
        """返回关联的公司 store。"""
        return self.company


def _assets(self: DB) -> AssetStore:
    """返回资产 store。

    Go 在构造时就绑定 ``d.Companies()``;Python 侧延迟到调用时取,
    这样 companies.go 尚未翻译时其余方法仍可用。
    """
    get_companies = getattr(self, "companies", None)
    company = get_companies() if callable(get_companies) else None
    return AssetStore(self, company)


@dataclass(slots=True)
class UpsertRootDomainReq:
    """UpsertRootDomain 的入参。"""

    domain: str
    icp: str = ""
    task_id: int = 0


# ===================================================================== 纯函数
def calc_c_segment(ip_str: str) -> str:
    """算 IPv4 的 /24 或 IPv6 的 /48 网段。

    注意 IPv4 分支用的是**原始字符串的前三段**(不做规范化),与 Go 一致。
    """
    if not ip_str:
        return ""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""
    if ip.version == 4:
        parts = ip_str.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return ""
    try:
        return str(ipaddress.ip_network(f"{ip_str}/48", strict=False))
    except ValueError:
        return ""


def normalize_url(raw: str) -> str:
    """小写 scheme/host,并去掉裸根的尾斜杠。"""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    result = urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment)
    )
    if result.endswith("/") and parts.path == "/" and not parts.query:
        result = result[:-1]
    return result


def parse_url(raw: str) -> tuple[str, int, str]:
    """从 URL 提取 domain / port / service_name。"""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "", 0, ""
    scheme = (parts.scheme or "").lower()
    domain = (parts.hostname or "").lower()
    port = default_port(scheme, str(parts.port) if parts.port is not None else "")
    if scheme == "https":
        service = "HTTPS"
    elif scheme == "http":
        service = "HTTP"
    else:
        service = scheme.upper()
    return domain, port, service


def marshal_jsonb_array(items: list[dict[str, Any]]) -> str:
    """把 map 列表编成 PostgreSQL ``jsonb[]`` 数组字面量。

    每个元素必须是双引号字符串,内部的 ``\\`` 与 ``"`` 都要转义。
    Go 的 ``json.Marshal`` 对 map 按键排序,所以这里 ``sort_keys=True``。
    """
    if not items:
        return "{}"
    parts: list[str] = []
    for item in items:
        encoded = json.dumps(item, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        escaped = encoded.replace("\\", "\\\\").replace('"', '\\"')
        parts.append('"' + escaped + '"')
    return "{" + ",".join(parts) + "}"


def marshal_string_array(items: list[str]) -> str:
    """把字符串列表编成 PG text[] 字面量。"""
    if not items:
        return "{}"
    escaped = ['"' + s.replace('"', '\\"') + '"' for s in items]
    return "{" + ",".join(escaped) + "}"


def marshal_port_services(ps: list[PortService]) -> str:
    """把端口列表编成 jsonb[]。"""
    return marshal_jsonb_array([{"port": p.port, "service": p.service} for p in ps])


def nullable_int(v: int) -> int | None:
    """0 → NULL。``nullableInt``。"""
    return None if v == 0 else v


def validate_asset_ip(value: str) -> None:
    """保证主机名不会混进 ``assets.ip``。

    网络归属会把该列 cast 成 inet(schema.sql 的 try_inet),主机名存进去会对
    所有 IP/CIDR 范围规则**静默不可见**。错误消息给出修法而不只是指出问题,
    这样 agent 下一轮就能改对。空值合法(service/endpoint 的 ip 可选)。
    """
    if value == "":
        return
    try:
        ipaddress.ip_address(value)
        return
    except ValueError:
        raise AssetIPInvalid(
            f"invalid asset ip: ip 必须是 IPv4/IPv6 地址，收到 {value!r}。"
            f"若这是主机名，请改用 type=subdomain 并填 domain 字段；"
            f"若确实要登记地址，请先解析出 A/AAAA 记录，再用解析出的地址填 ip"
        ) from None


DB.assets = _assets  # type: ignore[attr-defined]
# ================================================================
# 本段：UpsertRootDomain / UpsertIP / Append* / UpsertSubdomain(带副作用)。


@dataclass(slots=True)
class UpsertIPReq:
    """UpsertIP 的入参。"""

    ip: str
    bound_domains: list[str] = field(default_factory=list)
    open_ports: list[PortService] = field(default_factory=list)
    task_id: int = 0


@dataclass(slots=True)
class UpsertSubdomainReq:
    """UpsertSubdomain 的入参。"""

    domain: str
    record_type: str = ""
    record_value: list[str] = field(default_factory=list)
    icp: str = ""
    task_id: int = 0


def with_company_scope_mutation(self: AssetStore, fn: Any) -> Any:
    """把"解析公司归属 + 消费结果的资产写入"包进一个事务。

    嵌套的资产副作用会拿到带 tx 的 scoped store,复用同一事务。
    """
    if self.tx is not None:
        return fn(self)
    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        scoped = AssetStore(self.db, self.company, conn)
        return fn(scoped)


def resolve_company_with_icp(self: AssetStore, root_domain: str, ip_str: str, icp: str) -> int | None:
    """在事务内或独立解析公司归属。"""
    if self.tx is not None:
        return company_resolve_with_icp(self.tx, root_domain, ip_str, icp)
    if self.company is not None:
        return self.company.resolve_company_with_icp(root_domain, ip_str, icp)
    raise DbError("company store 未装配")


def _task_ids_array(task_id: int) -> str:
    """把单个 task id 编成 PG bigint[] 字面量。task_id<=0 时是空数组。"""
    return f"{{{task_id}}}" if task_id > 0 else "{}"


def _upsert_root_domain(self: AssetStore, req: UpsertRootDomainReq) -> int:
    """幂等插入/合并一个根域资产。

    显式归属不可被 scope 覆盖:company_id / company_source 的 CASE 就是这条规则。
    """
    domain = domain_key(req.domain)
    if not domain:
        raise DbError("domain is required")
    if self.tx is None:
        return with_company_scope_mutation(
            self, lambda scoped: _upsert_root_domain(scoped, req)
        )
    company_id = resolve_company_with_icp(self, domain, "", req.icp)
    row = self.tx.execute(
        """
INSERT INTO assets(type, domain, root_domain, icp, company_id, company_source, task_ids)
VALUES ('root_domain', %s, %s, %s, %s, 'scope', %s::bigint[])
ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
    icp        = COALESCE(EXCLUDED.icp, assets.icp),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    extra      = assets.extra || EXCLUDED.extra,
    last_seen  = now()
RETURNING id""",
        # Go 里 domain 复用了 $1 两次(root_domain 列也用它),psycopg 必须传两次
        (domain, domain, req.icp or None, company_id, _task_ids_array(req.task_id)),
    ).fetchone()
    if row is None:
        raise DbError("upsert root domain: RETURNING 没有返回 id")
    return int(row[0])


def _upsert_ip(self: AssetStore, req: UpsertIPReq) -> int:
    """幂等插入/合并一个 IP 资产。

    open_ports 用 DISTINCT ON (port) 合并,同端口优先保留带 service 的那条。
    """
    if not req.ip:
        raise DbError("ip is required")
    validate_asset_ip(req.ip)
    if self.tx is None:
        return with_company_scope_mutation(self, lambda scoped: _upsert_ip(scoped, req))

    cseg = calc_c_segment(req.ip)
    company_id = resolve_company_with_icp(self, "", req.ip, "")
    bound_domains = marshal_string_array(req.bound_domains)
    open_ports_json = marshal_port_services(req.open_ports)
    row = self.tx.execute(
        """
INSERT INTO assets(type, ip, c_segment, bound_domains, open_ports, company_id, company_source, task_ids)
VALUES ('ip', %s, %s::cidr, %s::text[], %s::jsonb[], %s, 'scope', %s::bigint[])
ON CONFLICT (ip) WHERE type = 'ip' DO UPDATE SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))),
    open_ports    = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(assets.open_ports || EXCLUDED.open_ports) AS elem
            ORDER BY (elem->>'port')::int,
                     CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    c_segment  = COALESCE(assets.c_segment, EXCLUDED.c_segment),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen  = now()
RETURNING id""",
        (
            req.ip,
            cseg or None,
            bound_domains,
            open_ports_json,
            company_id,
            _task_ids_array(req.task_id),
        ),
    ).fetchone()
    if row is None:
        raise DbError("upsert ip: RETURNING 没有返回 id")
    return int(row[0])


def _append_ip_port(self: AssetStore, ip_str: str, port: int, service_name: str = "") -> None:
    """给已有 IP 资产的 open_ports 追加一条。"""
    if not ip_str or port == 0:
        return
    entry = json.dumps({"port": port, "service": service_name}, ensure_ascii=False, separators=(",", ":"))
    self.db.exec(
        """
UPDATE assets SET
    open_ports = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(open_ports || ARRAY[%s::jsonb]) AS elem
            ORDER BY (elem->>'port')::int,
                     CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    last_seen = now()
WHERE type = 'ip' AND ip = %s""",
        (entry, ip_str),
    )


def _append_ip_bound_domain(self: AssetStore, ip_str: str, domain: str) -> None:
    """给已有 IP 资产的 bound_domains 追加一条。"""
    if not ip_str or not domain:
        return
    self.db.exec(
        """
UPDATE assets SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[%s::text]))),
    last_seen = now()
WHERE type = 'ip' AND ip = %s""",
        (domain, ip_str),
    )


def _upsert_subdomain(self: AssetStore, req: UpsertSubdomainReq) -> int:
    """幂等插入/合并一个子域资产,并触发两个副作用。

    副作用 1:确保根域存在(复用同一事务)。
    副作用 2:A/AAAA 记录的每个 IP 都 upsert 一次并回绑域名。
    记录值元素本身可能还是逗号分隔(历史数据),所以两层循环。
    """
    domain = domain_key(req.domain)
    if not domain:
        raise DbError("domain is required")
    if self.tx is None:
        return with_company_scope_mutation(
            self, lambda scoped: _upsert_subdomain(scoped, req)
        )

    root, _is_apex = root_domain(domain)
    if not root:
        root = domain

    # 先按根域、再按资产自身的归一化 ICP 解析归属
    company_id = resolve_company_with_icp(self, root, "", req.icp)

    # 副作用 1:根域必须存在
    try:
        _upsert_root_domain(self, UpsertRootDomainReq(domain=root, task_id=req.task_id))
    except Exception:  # noqa: BLE001 —— Go 侧忽略该 err(`_, _ =`)
        pass

    # 副作用 2:A/AAAA → upsert 每个 IP 并回绑域名
    ip_str = ""     # 第一个有效 IP,用于子域行自身
    if req.record_type in ("A", "AAAA"):
        for record in req.record_value:
            for part in record.split(","):
                candidate = part.strip()
                if not candidate:
                    continue
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if not ip_str:
                    ip_str = candidate
                try:
                    _upsert_ip(
                        self,
                        UpsertIPReq(
                            ip=candidate, bound_domains=[domain], task_id=req.task_id
                        ),
                    )
                except Exception:  # noqa: BLE001 —— Go 侧忽略该 err
                    pass

    cseg = calc_c_segment(ip_str)
    if company_id is None and ip_str:
        try:
            company_id = resolve_company_with_icp(self, "", ip_str, "")
        except Exception:  # noqa: BLE001 —— Go 侧忽略该 err
            company_id = None

    row = self.tx.execute(
        """
INSERT INTO assets(type, domain, root_domain, record_type, record_value, ip, c_segment, icp, company_id, company_source, task_ids)
VALUES ('subdomain', %s, %s, %s, %s::text[], %s, %s::cidr, %s, %s, 'scope', %s::bigint[])
ON CONFLICT (domain, COALESCE(record_type,'')) WHERE type = 'subdomain' DO UPDATE SET
    ip           = COALESCE(EXCLUDED.ip, assets.ip),
    c_segment    = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    icp          = COALESCE(EXCLUDED.icp, assets.icp),
    company_id   = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids     = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    record_value = (SELECT ARRAY(SELECT DISTINCT unnest(assets.record_value || EXCLUDED.record_value))),
    extra        = assets.extra || EXCLUDED.extra,
    last_seen    = now()
RETURNING id""",
        (
            domain,
            root,
            req.record_type or None,
            marshal_string_array(req.record_value),
            ip_str or None,
            cseg or None,
            req.icp or None,
            company_id,
            _task_ids_array(req.task_id),
        ),
    ).fetchone()
    if row is None:
        raise DbError("upsert subdomain: RETURNING 没有返回 id")
    return int(row[0])


AssetStore.with_company_scope_mutation = with_company_scope_mutation  # type: ignore[attr-defined]
AssetStore.resolve_company_with_icp = resolve_company_with_icp  # type: ignore[attr-defined]
AssetStore.upsert_root_domain = _upsert_root_domain  # type: ignore[attr-defined]
AssetStore.upsert_ip = _upsert_ip  # type: ignore[attr-defined]
AssetStore.append_ip_port = _append_ip_port  # type: ignore[attr-defined]
AssetStore.append_ip_bound_domain = _append_ip_bound_domain  # type: ignore[attr-defined]
AssetStore.upsert_subdomain = _upsert_subdomain  # type: ignore[attr-defined]
# ================================================================ 936-946
# 本段：UpsertApp / UpsertHTTPService / linkHostAssets。


@dataclass(slots=True)
class UpsertAppReq:
    """UpsertApp 的入参。

    ``company_id`` 非 None 表示显式指定归属;None 时按 ICP 精确自动归属。
    """

    name: str
    bundle_id: str = ""
    category: str = ""
    description: str = ""
    icp: str = ""
    company_id: int | None = None
    task_id: int = 0


@dataclass(slots=True)
class UpsertHTTPServiceReq:
    """UpsertHTTPService 的入参。"""

    url: str
    technologies: list[str] = field(default_factory=list)
    status_code: int | None = None
    content_length: int | None = None
    page_title: str = ""
    favicon_mmh3: str = ""
    auth: list[dict[str, Any]] = field(default_factory=list)
    ip: str = ""           # 可选,来自异步 DNS
    task_id: int = 0


def _upsert_app(self: AssetStore, req: UpsertAppReq) -> int:
    """幂等插入/合并一个 app 资产。

    与其它 upsert 的差异:这里允许**显式**指定归属(company_id 非 None),
    所以 company 的 CASE 多了一条 ``EXCLUDED.company_source = 'explicit'`` 分支。
    有 bundle_id 走 bundle 唯一索引,没有则走 app_name 唯一索引。
    """
    if not req.name:
        raise DbError("app name is required")
    if self.tx is None:
        return with_company_scope_mutation(self, lambda scoped: _upsert_app(scoped, req))

    company_id_val: int | None
    company_source = "scope"
    if req.company_id is not None:
        company_id_val = req.company_id
        company_source = "explicit"
    else:
        company_id_val = resolve_company_with_icp(self, "", "", req.icp)

    task_ids = _task_ids_array(req.task_id)
    bundle_val = req.bundle_id or None
    cat_val = req.category or None
    desc_val = req.description or None
    icp_val = req.icp or None

    if req.bundle_id:
        row = self.tx.execute(
            """
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', %s, %s, %s, %s, %s, %s, %s, %s::bigint[])
ON CONFLICT (bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL DO UPDATE SET
    app_name        = COALESCE(EXCLUDED.app_name, assets.app_name),
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    company_id      = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source  = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id""",
            (
                bundle_val,
                req.name,
                cat_val,
                desc_val,
                icp_val,
                company_id_val,
                company_source,
                task_ids,
            ),
        ).fetchone()
    else:
        row = self.tx.execute(
            """
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', NULL, %s, %s, %s, %s, %s, %s, %s::bigint[])
ON CONFLICT (app_name) WHERE type = 'app' AND bundle_id IS NULL DO UPDATE SET
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    company_id      = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source  = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id""",
            (req.name, cat_val, desc_val, icp_val, company_id_val, company_source, task_ids),
        ).fetchone()
    if row is None:
        raise DbError("upsert app: RETURNING 没有返回 id")
    return int(row[0])


def link_host_assets(self: AssetStore, domain: str, root_domain_value: str, task_id: int) -> None:
    """确保 service/endpoint 的主机也登记成自己的 root_domain / subdomain。

    真实子域(非 apex、非 IP)才建 subdomain。
    全部 best-effort:错误被忽略,不影响调用方。
    """
    if root_domain_value:
        try:
            _upsert_root_domain(
                self, UpsertRootDomainReq(domain=root_domain_value, task_id=task_id)
            )
        except Exception:  # noqa: BLE001 —— Go 侧 `_, _ =`
            pass
    if domain and domain != root_domain_value:
        try:
            ipaddress.ip_address(domain)
            return   # 是 IP,不建 subdomain
        except ValueError:
            pass
        try:
            _upsert_subdomain(self, UpsertSubdomainReq(domain=domain, task_id=task_id))
        except Exception:  # noqa: BLE001
            pass


def _upsert_http_service(self: AssetStore, req: UpsertHTTPServiceReq) -> int:
    """插入/合并一个 HTTP service 资产。

    域名/端口/服务名/根域都从 URL 自动提取;写完之后还要把主机本身登记成
    root_domain / subdomain,有 IP 时再 upsert 一条 IP 资产(带端口)。
    """
    if not req.url:
        raise DbError("url is required")
    validate_asset_ip(req.ip)
    if self.tx is None:
        return with_company_scope_mutation(
            self, lambda scoped: _upsert_http_service(scoped, req)
        )

    norm_url = normalize_url(req.url)
    domain, port, service_name = parse_url(norm_url)
    root, _is_apex = root_domain(domain)
    if not root:
        root = domain

    cseg = calc_c_segment(req.ip)
    company_id = resolve_company_with_icp(self, root, req.ip, "")
    task_ids = _task_ids_array(req.task_id)

    row = self.tx.execute(
        """
INSERT INTO assets(
    type, url, service_type, service_name, domain, ip, port, root_domain,
    c_segment, favicon_mmh3, technologies, status_code, content_length, page_title,
    auth, company_id, company_source, task_ids
)
VALUES (
    'service', %s, 'http', %s, %s, %s, %s, %s,
    %s::cidr, %s, %s::text[], %s, %s, %s,
    %s::jsonb[], %s, 'scope', %s::bigint[]
)
ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http' DO UPDATE SET
    status_code    = COALESCE(EXCLUDED.status_code,    assets.status_code),
    content_length = COALESCE(EXCLUDED.content_length, assets.content_length),
    page_title     = COALESCE(EXCLUDED.page_title,     assets.page_title),
    favicon_mmh3   = COALESCE(EXCLUDED.favicon_mmh3,   assets.favicon_mmh3),
    ip             = COALESCE(EXCLUDED.ip,             assets.ip),
    c_segment      = COALESCE(EXCLUDED.c_segment,      assets.c_segment),
    technologies   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.technologies || EXCLUDED.technologies))),
    auth           = (
        SELECT ARRAY(
            SELECT DISTINCT ON (elem::text) elem
            FROM unnest(assets.auth || EXCLUDED.auth) AS elem
        )
    ),
    task_ids       = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id     = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen      = now()
RETURNING id""",
        (
            norm_url,
            service_name,
            domain or None,
            req.ip or None,
            nullable_int(port),
            root,
            cseg or None,
            req.favicon_mmh3 or None,
            marshal_string_array(req.technologies),
            req.status_code,
            req.content_length,
            req.page_title or None,
            marshal_jsonb_array(req.auth),
            company_id,
            task_ids,
        ),
    ).fetchone()
    if row is None:
        raise DbError("upsert http service: RETURNING 没有返回 id")
    service_id = int(row[0])

    # 副作用:把主机本身也登记成资产
    link_host_assets(self, domain, root, req.task_id)
    if req.ip:
        bound = [domain] if domain else []
        ports = [PortService(port=port, service=service_name)] if port > 0 else []
        try:
            _upsert_ip(
                self,
                UpsertIPReq(ip=req.ip, bound_domains=bound, open_ports=ports, task_id=req.task_id),
            )
        except Exception:  # noqa: BLE001 —— Go 侧 `_, _ =`
            pass
    return service_id


AssetStore.upsert_app = _upsert_app  # type: ignore[attr-defined]
AssetStore.upsert_http_service = _upsert_http_service  # type: ignore[attr-defined]
AssetStore.link_host_assets = link_host_assets  # type: ignore[attr-defined]
# ================================================================
# 本段:UpsertOtherService / UpsertEndpoint。


@dataclass(slots=True)
class UpsertOtherServiceReq:
    """UpsertOtherService 的入参。domain 与 ip 至少给一个。"""

    domain: str = ""
    ip: str = ""
    port: int = 0
    service_name: str = ""
    auth: list[dict[str, Any]] = field(default_factory=list)
    task_id: int = 0


@dataclass(slots=True)
class UpsertEndpointReq:
    """UpsertEndpoint 的入参。"""

    url: str
    method: str
    params: list[dict[str, Any]] = field(default_factory=list)
    ip: str = ""
    task_id: int = 0


def _upsert_other_service(self: AssetStore, req: UpsertOtherServiceReq) -> int:
    """插入/合并一个非 HTTP 服务资产。

    ``service_name`` 先 trim + 小写 —— 否则 (domain, ip, port, service_name) 这个
    去重键会把 "SSH" 和 "ssh" 拆成两行。
    """
    if not req.domain and not req.ip:
        raise DbError("domain or ip is required")
    validate_asset_ip(req.ip)
    if req.port == 0:
        raise DbError("port is required")
    if not req.service_name:
        raise DbError("service_name is required")
    if self.tx is None:
        return with_company_scope_mutation(
            self, lambda scoped: _upsert_other_service(scoped, req)
        )

    service_name = req.service_name.strip().lower()
    domain = domain_key(req.domain)
    root = ""
    if domain:
        root, _is_apex = root_domain(domain)
        if not root:
            root = domain

    cseg = calc_c_segment(req.ip)
    company_id = resolve_company_with_icp(self, root, req.ip, "")
    task_ids = _task_ids_array(req.task_id)

    row = self.tx.execute(
        """
INSERT INTO assets(
    type, service_type, service_name, domain, ip, port, root_domain,
    c_segment, auth, company_id, company_source, task_ids
)
VALUES ('service', 'other', %s, %s, %s, %s, %s, %s::cidr, %s::jsonb[], %s, 'scope', %s::bigint[])
ON CONFLICT (COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other' DO UPDATE SET
    domain     = COALESCE(EXCLUDED.domain,     assets.domain),
    ip         = COALESCE(EXCLUDED.ip,         assets.ip),
    c_segment  = COALESCE(EXCLUDED.c_segment,  assets.c_segment),
    auth       = (
        SELECT ARRAY(
            SELECT DISTINCT ON (elem::text) elem
            FROM unnest(assets.auth || EXCLUDED.auth) AS elem
        )
    ),
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen  = now()
RETURNING id""",
        (
            service_name,
            domain or None,
            req.ip or None,
            req.port,
            root or None,
            cseg or None,
            marshal_jsonb_array(req.auth),
            company_id,
            task_ids,
        ),
    ).fetchone()
    if row is None:
        raise DbError("upsert other service: RETURNING 没有返回 id")
    service_id = int(row[0])

    # 副作用:有 IP 且端口有效时,登记 IP 资产并记上该端口
    if req.ip and req.port > 0:
        try:
            _upsert_ip(
                self,
                UpsertIPReq(
                    ip=req.ip,
                    bound_domains=[domain] if domain else [],
                    open_ports=[PortService(port=req.port, service=service_name)],
                    task_id=req.task_id,
                ),
            )
        except Exception:  # noqa: BLE001 —— Go 侧 `_, _ =`
            pass
    link_host_assets(self, domain, root, req.task_id)
    return service_id


def _upsert_endpoint(self: AssetStore, req: UpsertEndpointReq) -> int:
    """插入/合并一个 endpoint 资产。

    method 大写;params 合并用 DISTINCT ON (location, name) 且同键取 ``elem::text DESC``
    —— 即同样参数名保留"字典序更大"的那条(与 Go 一致)。
    """
    if not req.url:
        raise DbError("url is required")
    if not req.method:
        raise DbError("method is required")
    validate_asset_ip(req.ip)
    if self.tx is None:
        return with_company_scope_mutation(
            self, lambda scoped: _upsert_endpoint(scoped, req)
        )

    method = req.method.upper()
    norm_url = normalize_url(req.url)
    domain, port, _service_name = parse_url(norm_url)
    root, _is_apex = root_domain(domain)
    if not root:
        root = domain

    cseg = calc_c_segment(req.ip)
    company_id = resolve_company_with_icp(self, root, req.ip, "")
    task_ids = _task_ids_array(req.task_id)

    row = self.tx.execute(
        """
INSERT INTO assets(
    type, url, method, domain, ip, port, root_domain,
    params, company_id, company_source, task_ids, c_segment
)
VALUES ('endpoint', %s, %s, %s, %s, %s, %s, %s::jsonb[], %s, 'scope', %s::bigint[], %s::cidr)
ON CONFLICT (url, method) WHERE type = 'endpoint' DO UPDATE SET
    params     = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'location'), (elem->>'name')) elem
            FROM unnest(assets.params || EXCLUDED.params) AS elem
            ORDER BY (elem->>'location'), (elem->>'name'), elem::text DESC
        )
    ),
    ip         = COALESCE(EXCLUDED.ip,        assets.ip),
    c_segment  = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen  = now()
RETURNING id""",
        (
            norm_url,
            method,
            domain or None,
            req.ip or None,
            nullable_int(port),
            root or None,
            marshal_jsonb_array(req.params),
            company_id,
            task_ids,
            cseg or None,
        ),
    ).fetchone()
    if row is None:
        raise DbError("upsert endpoint: RETURNING 没有返回 id")
    endpoint_id = int(row[0])

    # 副作用:主机登记为 root_domain + subdomain(+IP)
    link_host_assets(self, domain, root, req.task_id)
    if req.ip:
        try:
            _upsert_ip(self, UpsertIPReq(ip=req.ip, task_id=req.task_id))
        except Exception:  # noqa: BLE001
            pass
    return endpoint_id


AssetStore.upsert_other_service = _upsert_other_service  # type: ignore[attr-defined]
AssetStore.upsert_endpoint = _upsert_endpoint  # type: ignore[attr-defined]
# ================================================================
# 本段:查询、删除、扫描。


#: 覆盖全部类型列的宽 SELECT。
ASSET_SELECT_COLS = """SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets"""


def _json_or(value: Any, default: Any) -> Any:
    """把 array_to_json 的文本(或已是对象的 jsonb)解成 Python 值。"""
    if value is None:
        return default
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str):
        if not value:
            return default
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value


def scan_assets(rows: list[tuple[Any, ...]]) -> list[Asset]:
    """扫描宽 SELECT 的 32 列。"""
    out: list[Asset] = []
    for row in rows:
        out.append(
            Asset(
                id=int(row[0]),
                type=str(row[1]),
                company_id=None if row[2] is None else int(row[2]),
                task_ids=_json_or(row[3], []),
                domain=str(row[4] or ""),
                root_domain=str(row[5] or ""),
                ip=str(row[6] or ""),
                c_segment=str(row[7] or ""),
                port=None if row[8] is None else int(row[8]),
                icp=str(row[9] or ""),
                bound_domains=_json_or(row[10], []),
                open_ports=_json_or(row[11], []),
                record_type=str(row[12] or ""),
                record_value=_json_or(row[13], []),
                bundle_id=str(row[14] or ""),
                app_name=str(row[15] or ""),
                category=str(row[16] or ""),
                app_description=str(row[17] or ""),
                app_icp=str(row[18] or ""),
                url=str(row[19] or ""),
                service_type=str(row[20] or ""),
                service_name=str(row[21] or ""),
                favicon_mmh3=str(row[22] or ""),
                status_code=None if row[23] is None else int(row[23]),
                content_length=None if row[24] is None else int(row[24]),
                page_title=str(row[25] or ""),
                technologies=_json_or(row[26], []),
                auth=_json_or(row[27], []),
                method=str(row[28] or ""),
                params=_json_or(row[29], []),
                extra=_json_or(row[30], {}),
                last_seen=str(row[31] or ""),
            )
        )
    return out


def scan_type_counts(rows: list[tuple[Any, ...]]) -> dict[str, int]:
    """扫描 (type, count) 结果。"""
    return {str(r[0]): int(r[1]) for r in rows}


def page_clause(args: list[Any], limit: int, offset: int) -> str:
    """按需追加 ORDER BY / LIMIT / OFFSET。

    Go 用 ``$N`` 编号;psycopg 按位置,所以直接追加参数并拼 ``%s``。
    """
    clause = " ORDER BY last_seen DESC, id DESC"
    if limit > 0:
        args.append(limit)
        clause += " LIMIT %s"
    if offset > 0:
        args.append(offset)
        clause += " OFFSET %s"
    return clause


def _query_by_type(self: AssetStore, typ: str, limit: int = 0, offset: int = 0) -> list[Asset]:
    """按类型取资产,最新在前。"""
    size = limit if limit > 0 else 50
    start = offset if offset >= 0 else 0
    rows = self.db.fetch_all(
        ASSET_SELECT_COLS + " WHERE type = %s ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s",
        (typ, size, start),
    )
    return scan_assets(rows)


def _count_by_type(self: AssetStore, typ: str) -> int:
    """某类型的资产总数。"""
    value = self.db.fetch_val("SELECT count(*) FROM assets WHERE type = %s", (typ,))
    return int(value or 0)


def _query_by_company(
    self: AssetStore, company_id: int, typ: str = "", limit: int = 0, offset: int = 0
) -> list[Asset]:
    """某公司的资产,可选类型过滤。"""
    sql = ASSET_SELECT_COLS + " WHERE company_id = %s"
    args: list[Any] = [company_id]
    if typ:
        args.append(typ)
        sql += " AND type = %s"
    sql += page_clause(args, limit, offset)
    return scan_assets(self.db.fetch_all(sql, tuple(args)))


def _count_by_company(self: AssetStore, company_id: int, typ: str = "") -> int:
    """某公司(可选类型)的资产数。"""
    sql = "SELECT count(*) FROM assets WHERE company_id = %s"
    args: list[Any] = [company_id]
    if typ:
        args.append(typ)
        sql += " AND type = %s"
    value = self.db.fetch_val(sql, tuple(args))
    return int(value or 0)


def _query_by_task(
    self: AssetStore, task_id: int, typ: str = "", limit: int = 0, offset: int = 0
) -> list[Asset]:
    """某任务关联的资产。

    末尾会调用 ``hydrate_task_asset_sources``(在 task_assets_context.go 里),
    该文件尚未翻译,所以这里在缺失时跳过硬水化而不是报错。
    """
    sql = ASSET_SELECT_COLS + " WHERE %s = ANY(task_ids)"
    args: list[Any] = [task_id]
    if typ:
        args.append(typ)
        sql += " AND type = %s"
    sql += page_clause(args, limit, offset)
    assets = scan_assets(self.db.fetch_all(sql, tuple(args)))
    hydrate = getattr(self, "hydrate_task_asset_sources", None)
    if callable(hydrate):
        hydrate(task_id, assets)
    return assets


def _count_by_task(self: AssetStore, task_id: int, typ: str = "") -> int:
    """某任务(可选类型)的资产数。"""
    sql = "SELECT count(*) FROM assets WHERE %s = ANY(task_ids)"
    args: list[Any] = [task_id]
    if typ:
        args.append(typ)
        sql += " AND type = %s"
    value = self.db.fetch_val(sql, tuple(args))
    return int(value or 0)


def _counts_by_type_for_task(self: AssetStore, task_id: int) -> dict[str, int]:
    """某任务按类型计数。"""
    rows = self.db.fetch_all(
        "SELECT type, COUNT(*) FROM assets WHERE %s = ANY(task_ids) GROUP BY type", (task_id,)
    )
    return scan_type_counts(rows)


def _delete_by_task_id(self: AssetStore, task_id: int) -> int:
    """删掉只属于该任务的资产,并把该任务从共享资产里摘掉。"""
    deleted = self.db.exec(
        "DELETE FROM assets WHERE task_ids = ARRAY[%s]::bigint[]", (task_id,)
    )
    self.db.exec(
        "UPDATE assets SET task_ids = array_remove(task_ids, %s) WHERE %s = ANY(task_ids)",
        (task_id, task_id),
    )
    return deleted


def _hosts_by_task(self: AssetStore, task_id: int) -> list[str]:
    """任务资产涉及的 HTTP 主机全集(去重、排序)。"""
    rows = self.db.fetch_all(
        "SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'') "
        "FROM assets WHERE %s = ANY(task_ids)",
        (task_id,),
    )
    hosts: set[str] = set()
    for domain, ip, raw_url in rows:
        for value in (domain, ip):
            host = str(value or "").strip().lower()
            if host:
                hosts.add(host)
        if raw_url:
            try:
                parsed = urlsplit(str(raw_url))
            except ValueError:
                continue
            host = (parsed.hostname or "").strip().lower()
            if host:
                hosts.add(host)
    return sorted(hosts)


def _query_fetch_all(q: Any, sql: str, params: Any = None) -> list[Any]:
    """在 DB 或事务连接上取多行。

    Go 的 ``rowsQuerier`` 用 ``Query`` 统一了 ``*DB`` 与 ``*sql.Tx``;psycopg 里
    ``DB`` 有 fetch_all 而连接只有 ``execute()`` 返回 cursor,所以做最小适配。
    """
    fn = getattr(q, "fetch_all", None)
    if callable(fn):
        return fn(sql, params)
    return q.execute(sql, params).fetchall()


def hosts_for_task_deletion(q: Any, task_id: int, exploration_id: int) -> list[str]:
    """任务删除时的流量主机候选:属于该任务、且没有被其它活任务引用。

    当前任务候选同时看 ``task_ids`` 归属与
    exploration 锚点(旧式种子资产是 anchor-only)。保护是**主机级**的:
    只要另一个活任务引用了该主机的任一资产,该主机的全局流量就保留。
    """
    rows = _query_fetch_all(
        q,
        """
WITH current_assets AS (
  SELECT id FROM assets WHERE %s = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=%s
),
other_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>%s AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) OR EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>%s AND t.deleted_at IS NULL
  )
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), true
FROM assets a JOIN current_assets c ON c.id=a.id
UNION ALL
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), false
FROM assets a JOIN other_assets o ON o.id=a.id""",
        (task_id, exploration_id, task_id, task_id),
    )
    candidates: set[str] = set()
    protected: set[str] = set()
    for domain, ip, raw_url, candidate in rows:
        target = candidates if candidate else protected
        for value in (domain, ip):
            host = str(value or "").strip().lower()
            if host:
                target.add(host)
        if raw_url:
            try:
                parsed = urlsplit(str(raw_url))
            except ValueError:
                continue
            host = (parsed.hostname or "").strip().lower()
            if host:
                target.add(host)
    return sorted(h for h in candidates if h not in protected)


def _hosts_for_task_deletion(self: AssetStore, task_id: int, exploration_id: int) -> list[str]:
    """只读版的主机候选查询。"""
    return hosts_for_task_deletion(self.db, task_id, exploration_id)


def _get_by_ids(self: AssetStore, ids: list[int]) -> list[Asset]:
    """按 id 批量取资产(按 last_seen 降序)。"""
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    sql = ASSET_SELECT_COLS + f" WHERE id IN ({marks}) ORDER BY last_seen DESC"
    return scan_assets(self.db.fetch_all(sql, tuple(ids)))


def _delete_by_company_id(self: AssetStore, company_id: int) -> int:
    """硬删某公司的全部资产。"""
    return self.db.exec("DELETE FROM assets WHERE company_id = %s", (company_id,))


def _delete_by_host(self: AssetStore, host: str) -> dict[str, int]:
    """按主机精确删资产,返回按类型分组的删除数。

    host 用 DomainKey 归一(小写/trim/去尾点),所以是精确匹配而非模糊匹配。
    删根域会连它的子域及服务/端点一起删(它们的 root_domain 就是该主机)。
    """
    h = domain_key(host)
    if not h:
        raise DbError("host is required")
    rows = self.db.fetch_all(
        "DELETE FROM assets WHERE domain = %s OR root_domain = %s OR ip = %s RETURNING type",
        (h, h, h),
    )
    counts: dict[str, int] = {}
    for row in rows:
        counts[str(row[0])] = counts.get(str(row[0]), 0) + 1
    return counts


def _delete_by_ids(self: AssetStore, ids: list[int]) -> int:
    """按 id 硬删资产,返回删除行数。"""
    if not ids:
        return 0
    marks = ",".join(["%s"] * len(ids))
    return self.db.exec(f"DELETE FROM assets WHERE id IN ({marks})", tuple(ids))


def _counts_by_type(self: AssetStore) -> dict[str, int]:
    """按类型统计资产数。"""
    rows = self.db.fetch_all("SELECT type, COUNT(*) FROM assets GROUP BY type")
    return scan_type_counts(rows)


AssetStore.query_by_type = _query_by_type  # type: ignore[attr-defined]
AssetStore.count_by_type = _count_by_type  # type: ignore[attr-defined]
AssetStore.query_by_company = _query_by_company  # type: ignore[attr-defined]
AssetStore.count_by_company = _count_by_company  # type: ignore[attr-defined]
AssetStore.query_by_task = _query_by_task  # type: ignore[attr-defined]
AssetStore.count_by_task = _count_by_task  # type: ignore[attr-defined]
AssetStore.counts_by_type_for_task = _counts_by_type_for_task  # type: ignore[attr-defined]
AssetStore.delete_by_task_id = _delete_by_task_id  # type: ignore[attr-defined]
AssetStore.hosts_by_task = _hosts_by_task  # type: ignore[attr-defined]
AssetStore.hosts_for_task_deletion = _hosts_for_task_deletion  # type: ignore[attr-defined]
AssetStore.get_by_ids = _get_by_ids  # type: ignore[attr-defined]
AssetStore.delete_by_company_id = _delete_by_company_id  # type: ignore[attr-defined]
AssetStore.delete_by_host = _delete_by_host  # type: ignore[attr-defined]
AssetStore.delete_by_ids = _delete_by_ids  # type: ignore[attr-defined]
AssetStore.counts_by_type = _counts_by_type  # type: ignore[attr-defined]