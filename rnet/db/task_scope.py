"""任务范围与覆盖图。

它们是 ``finding_assets.go`` 的依赖;``BuildCoverageGraph`` / ``ListUntestedAssets``
/ scope CTE 等查询部分待后续批次。

节点 key 是跨接口的稳定标识:资产行是 ``a:<id>``、企业是 ``c:<id>``、
没有资产行的根域名是合成节点 ``r:<domain>``。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class CoverageGraphNode:
    """覆盖图节点。"""

    key: str = ""
    kind: str = ""          # company|root_domain|subdomain|ip|service|app|endpoint
    label: str = ""
    tested: bool = False
    in_scope: bool = False
    asset_id: int = 0       # 企业 / 合成根节点为 0
    company_id: int = 0
    domain: str = ""
    root_domain: str = ""
    ip: str = ""
    url: str = ""
    port: int = 0
    service_type: str = ""
    app_name: str = ""
    page_title: str = ""
    status_code: int = 0


@dataclass(slots=True)
class CoverageGraphEdge:
    """子→父的包含关系。"""

    src: str = ""
    dst: str = ""


@dataclass(slots=True)
class CoverageGraphData:
    """一个任务的整张覆盖图。"""

    nodes: list[CoverageGraphNode]
    edges: list[CoverageGraphEdge]


def asset_key(asset_id: int) -> str:
    """资产节点 key。"""
    return f"a:{int(asset_id)}"


def company_key(company_id: int) -> str:
    """企业节点 key。"""
    return f"c:{int(company_id)}"


def host_port_of(n: CoverageGraphNode) -> tuple[str, int]:
    """service/endpoint 挂在哪个 (host, port) 下。

    优先 domain,其次 URL 里的 host,最后 ip;端口只在 domain 能给出时沿用节点端口。
    """
    from .assets import normalize_url, parse_url

    host = n.domain
    port = n.port
    if not host and n.url:
        parsed_host, parsed_port, _service = parse_url(normalize_url(n.url))
        host = parsed_host
        if port == 0:
            port = parsed_port
    if not host:
        host = n.ip
    return host, port


def coverage_node_label(n: CoverageGraphNode) -> str:
    """覆盖图节点的展示标签。"""
    if n.kind in ("endpoint", "service"):
        if n.url:
            return n.url
    elif n.kind == "app":
        if n.app_name:
            return n.app_name
    for value in (n.url, n.domain, n.ip, n.app_name, n.root_domain):
        if value:
            return value
    return n.key
# ================================================================
# 本段:任务范围行(自动/代理/手工)、覆盖度分母。

import ipaddress
from urllib.parse import urlsplit

from .assets import AssetStore, parse_url, normalize_url
from .company_scope import parse_scope_input
from .company_scope import ScopeInput
from .db import DbError
from .nkey import domain_key, root_domain as registrable_domain


@dataclass(slots=True)
class TaskScope:
    """任务测试范围的一行。

    既是覆盖度的分母,也是"这个任务被授权测什么"的边界。来源两种:
    ``source='auto'``(insertAssets 按条目保守登记)与 ``source='agent'``(工具调用)。
    """

    id: int = 0
    task_id: int = 0
    kind: str = ""      # company|root_domain|subdomain|ip|cidr|icp|keyword
    company_id: int | None = None
    company_name: str = ""   # kind=company 时解析出来,省一次查询
    domain: str = ""
    net: str = ""
    value: str = ""
    source: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "task_id": self.task_id,
            "kind": self.kind,
            "source": self.source,
        }
        if self.company_id is not None:
            out["company_id"] = self.company_id
        for key, value in (
            ("company_name", self.company_name),
            ("domain", self.domain),
            ("net", self.net),
            ("value", self.value),
            ("reason", self.reason),
        ):
            if value:
                out[key] = value
        return out


def strip_host_port(value: str) -> str:
    """去掉 host:port / ip:port / [ipv6]:port 的端口部分。

    范围是按主机/网段算的,所以目标 "192.0.2.10:3000" 里的端口直接丢掉,
    不参与键。裸主机、裸 IP(含冒号的 IPv6)、非 host:port 形式原样返回。
    """
    v = value.strip()
    try:
        parsed = urlsplit("//" + v)
        port = parsed.port
    except ValueError:
        return v
    if port is None or not parsed.hostname:
        return v
    return parsed.hostname


def _normalize_ip(ip: "ipaddress.IPv4Address | ipaddress.IPv6Address"):  # noqa: ANN202
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def ip_to_host_cidr(ip: str) -> str:
    """把裸 IP 变成单主机 CIDR(/32 或 /128);非法返回空串。"""
    try:
        parsed = _normalize_ip(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return ""
    return f"{parsed}/32" if parsed.version == 4 else f"{parsed}/128"


def _upsert_task_scope_result(self: AssetStore, ts: TaskScope) -> bool:
    """幂等插入一行范围(重复静默忽略)。"""
    if ts.task_id <= 0 or not ts.kind:
        return False
    src = ts.source or "auto"
    query = """
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES (%s,%s,%s,%s,%s::cidr,%s,%s,NULLIF(%s,''))
ON CONFLICT DO NOTHING"""
    params = (
        ts.task_id,
        ts.kind,
        ts.company_id if ts.company_id and ts.company_id > 0 else None,
        ts.domain or None,
        ts.net or None,
        ts.value or None,
        src,
        ts.reason,
    )
    if self.tx is not None:
        return self.tx.execute(query, params).rowcount > 0
    return self.db.exec(query, params) > 0


def _upsert_task_scope(self: AssetStore, ts: TaskScope) -> None:
    """插入一行范围,忽略"是否已存在"。"""
    _upsert_task_scope_result(self, ts)


def _add_auto_scope(
    self: AssetStore, task_id: int, asset_type: str, domain: str, raw_url: str, ip: str
) -> None:
    """登记"一个显式插入的资产"所隐含的保守范围(source='auto')。

    只能在 insertAssets 的顶层循环调用 —— **绝不能**从 linkHostAssets 这类
    db 层副作用里调,否则派生资产会把范围盲目扩大。

    规则:范围粒度跟随资产自身类型。
    """
    if task_id <= 0:
        return
    if asset_type == "root_domain":
        d = domain_key(domain)
        if d:
            return _upsert_task_scope(self, TaskScope(task_id=task_id, kind="root_domain", domain=d))
    elif asset_type == "subdomain":
        d = domain_key(domain)
        if d:
            return _upsert_task_scope(self, TaskScope(task_id=task_id, kind="subdomain", domain=d))
    elif asset_type in ("service", "endpoint"):
        host = domain
        if not host and raw_url:
            host = parse_url(normalize_url(raw_url))[0]
        host = domain_key(host)
        if host and ip_to_host_cidr(host) == "":
            return _upsert_task_scope(self, TaskScope(task_id=task_id, kind="subdomain", domain=host))
        # IP 字面量宿主或没有宿主 → 有 ip 就退化成 ip 范围
        cidr = ip_to_host_cidr(ip)
        if cidr:
            return _upsert_task_scope(self, TaskScope(task_id=task_id, kind="ip", net=cidr))
    elif asset_type == "ip":
        cidr = ip_to_host_cidr(ip)
        if cidr:
            return _upsert_task_scope(self, TaskScope(task_id=task_id, kind="ip", net=cidr))
    return None


_SUPPORTED_SCOPE_KINDS = ("company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword")


def _add_agent_scope(
    self: AssetStore, task_id: int, kind: str, value: str, reason: str = "", source: str = ""
) -> TaskScope:
    """解析 (kind,value) 并登记为任务范围。

    source:LLM 工具调用是 "agent",UI 是 "manual"。
    """
    src = source or "agent"
    ts = TaskScope(task_id=task_id, kind=kind, source=src, reason=reason)
    if task_id <= 0:
        raise DbError("需要 task_id")
    value = value.strip()
    if not value:
        raise DbError("value 不能为空")

    if kind == "company":
        if self.company is None:
            raise DbError("company store 未启用")
        company = None
        if value.lstrip("+-").isdigit():
            company = self.company.get_company(int(value))
        else:
            company = self.company.get_company_by_name(value)
        if company is None:
            raise DbError(
                f"company 不存在: {value}(先用 list_companies 确认,或建好企业)"
            )
        ts.company_id = company.id
    elif kind == "root_domain":
        d = domain_key(strip_host_port(value))
        root = registrable_domain(d)[0] or d
        if not root:
            raise DbError(f"无效根域: {value}")
        ts.domain = root
    elif kind == "subdomain":
        d = domain_key(strip_host_port(value))
        if not d:
            raise DbError(f"无效子域: {value}")
        ts.domain = d
    elif kind in ("ip", "cidr"):
        v = value
        if "/" not in v:
            v = ip_to_host_cidr(strip_host_port(v))
            ts.kind = "ip"
        else:
            ts.kind = "cidr"
        if not v:
            raise DbError(f"无效 ip/cidr: {value}")
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError as exc:
            raise DbError(f"无效 ip/cidr: {value}") from exc
        ts.net = v
    elif kind in ("icp", "keyword"):
        parsed = parse_scope_input(ScopeInput(value=value, kind=kind))
        ts.value = parsed.value
    else:
        raise DbError(
            f"不支持的 kind: {kind}(company/root_domain/subdomain/ip/cidr/icp/keyword)"
        )

    _upsert_task_scope(self, ts)
    return ts


def _delete_task_scope(self: AssetStore, task_id: int, scope_id: int) -> bool:
    """按 id 删一行范围(限定在该任务内)。"""
    return self.db.exec("DELETE FROM task_scope WHERE id=%s AND task_id=%s", (scope_id, task_id)) > 0


def _list_task_scope(self: AssetStore, task_id: int) -> list[TaskScope]:
    """列出任务的全部范围行。"""
    rows = self.db.fetch_all(
        """
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=%s ORDER BY ts.id""",
        (task_id,),
    )
    out: list[TaskScope] = []
    for row in rows:
        company_id = int(row[2] or 0)
        out.append(
            TaskScope(
                id=int(row[0]),
                task_id=task_id,
                kind=str(row[1] or ""),
                company_id=company_id if company_id > 0 else None,
                company_name=str(row[3] or ""),
                domain=str(row[4] or ""),
                net=str(row[5] or ""),
                value=str(row[6] or ""),
                source=str(row[7] or ""),
                reason=str(row[8] or ""),
            )
        )
    return out


@dataclass(slots=True)
class CoverageAsset:
    """范围内的一条资产(未测积压样本用)。"""

    id: int = 0
    type: str = ""
    label: str = ""


@dataclass(slots=True)
class CoverageByType:
    """按资产类型的覆盖:范围内总数 vs 已测。"""

    type: str = ""
    total: int = 0
    tested: int = 0


@dataclass(slots=True)
class Coverage:
    """任务的粗略资产测试覆盖。

    **是给 agent 的参考数字,不是精确指标**。分母 = 命中任一 task_scope 行的资产;
    已测 = 其中至少被一个 fact 节点锚定的。
    """

    enabled: bool = False
    scope_rows: int = 0
    denominator: int = 0
    tested: int = 0
    pct: float | None = None
    by_type: list[CoverageByType] = field(default_factory=list)


def _coverage_enabled(self: AssetStore, task_id: int) -> bool:
    """任务是否开启资产覆盖度。

    缺行/查询失败 → True(fail open 到默认值),让未知/旧任务保持历史行为。
    """
    if task_id <= 0:
        return True
    value = self.db.fetch_val(
        "SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=%s", (task_id,)
    )
    return True if value is None else bool(value)


#: task_scope → assets 的匹配谓词,被计数/分类型/未测查询共用。
COV_TARGET_CTE = """
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = %s AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = %s AND en.kind = 'fact'
)"""


def _task_coverage(self: AssetStore, task_id: int, exp_id: int) -> Coverage:
    """计算任务的粗略分类型覆盖。

    task_id 索引 task_scope + assets;exp_id 索引 fact 锚点。
    """
    cov = Coverage(by_type=[])
    cov.scope_rows = int(
        self.db.fetch_val("SELECT count(*) FROM task_scope WHERE task_id=%s", (task_id,)) or 0
    )
    rows = self.db.fetch_all(
        "WITH " + COV_TARGET_CTE + """
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type""",
        (task_id, exp_id),
    )
    for row in rows:
        by_type = CoverageByType(type=str(row[0]), total=int(row[1] or 0), tested=int(row[2] or 0))
        cov.by_type.append(by_type)
        cov.denominator += by_type.total
        cov.tested += by_type.tested
    if cov.denominator > 0:
        cov.pct = cov.tested / cov.denominator
    return cov


AssetStore.upsert_task_scope_result = _upsert_task_scope_result  # type: ignore[attr-defined]
AssetStore.upsert_task_scope = _upsert_task_scope  # type: ignore[attr-defined]
AssetStore.add_auto_scope = _add_auto_scope  # type: ignore[attr-defined]
AssetStore.add_agent_scope = _add_agent_scope  # type: ignore[attr-defined]
AssetStore.delete_task_scope = _delete_task_scope  # type: ignore[attr-defined]
AssetStore.list_task_scope = _list_task_scope  # type: ignore[attr-defined]
AssetStore.coverage_enabled = _coverage_enabled  # type: ignore[attr-defined]
AssetStore.task_coverage = _task_coverage  # type: ignore[attr-defined]
# ================================================================+
# 本段:直接来源任务 CTE、覆盖图装配、未测资产分页。

#: 当前任务 + 它的直接来源任务(刻意非递归)。
DIRECT_TASK_CONTEXT_CTE = """
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=%s AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=%s
)"""

#: 覆盖图用的 CTE:任务+来源的范围资产,并集上它们的锚点资产。
CONTEXT_COVERAGE_CTE = DIRECT_TASK_CONTEXT_CTE + """,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
	UNION
	SELECT a.id, a.type,
	       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
	FROM assets a
	JOIN exploration_anchors ea ON ea.asset_id=a.id
	JOIN exploration_nodes en ON en.id=ea.node_id
	JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)"""


def _build_coverage_graph(self: AssetStore, task_id: int, _exp_id: int = 0) -> CoverageGraphData:
    """装配一个任务的完整覆盖图。

    包含:范围内资产 + 为了连线而补的合成根域/企业节点(全部 ``in_scope=False``,
    前端渲染成灰色)。``tested`` 反映当前任务或直接来源任务的 fact 锚点。

    参数 ``exp_id`` 为 API 兼容保留(Go 版也未使用),任务注册表才是权威。
    """
    graph = CoverageGraphData(nodes=[], edges=[])
    if task_id <= 0:
        return graph

    rows = self.db.fetch_all(
        "WITH " + CONTEXT_COVERAGE_CTE + """
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id""",
        (task_id, task_id),
    )

    by_key: dict[str, int] = {}       # key -> index in graph.nodes
    root_by_domain: dict[str, str] = {}
    sub_by_domain: dict[str, str] = {}
    ip_by_addr: dict[str, str] = {}
    svc_by_host_port: dict[str, str] = {}
    svc_by_host: dict[str, str] = {}
    company_ids: set[int] = set()

    def add(node: CoverageGraphNode) -> CoverageGraphNode:
        existing = by_key.get(node.key)
        if existing is not None:
            return graph.nodes[existing]
        graph.nodes.append(node)
        by_key[node.key] = len(graph.nodes) - 1
        return node

    for row in rows:
        node = CoverageGraphNode(
            asset_id=int(row[0]),
            kind=str(row[1] or ""),
            company_id=int(row[2] or 0),
            domain=str(row[3] or ""),
            root_domain=str(row[4] or ""),
            ip=str(row[5] or ""),
            url=str(row[6] or ""),
            port=int(row[7] or 0),
            service_type=str(row[8] or ""),
            app_name=str(row[9] or ""),
            page_title=str(row[10] or ""),
            status_code=int(row[11] or 0),
            tested=bool(row[12]),
        )
        node.key = asset_key(node.asset_id)
        node.in_scope = True
        node.label = coverage_node_label(node)
        stored = add(node)
        if node.kind == "root_domain":
            if node.domain:
                root_by_domain[node.domain] = stored.key
        elif node.kind == "subdomain":
            if node.domain:
                sub_by_domain[node.domain] = stored.key
        elif node.kind == "ip":
            if node.ip:
                ip_by_addr[node.ip] = stored.key
        elif node.kind == "service":
            host, port = host_port_of(stored)
            if host:
                svc_by_host[host] = stored.key
                svc_by_host_port[f"{host}|{port}"] = stored.key
        if node.company_id > 0:
            company_ids.add(node.company_id)

    # 连接用的根域:子域的根域若不在范围内,先拉真实资产行(抽屉能显示详情),
    # 否则合成 "r:<domain>" 占位。两者都是灰的。
    missing_roots: set[str] = set()
    for node in graph.nodes:
        if node.kind == "subdomain" and node.root_domain and node.root_domain not in root_by_domain:
            missing_roots.add(node.root_domain)
    for root in sorted(missing_roots):
        row = self.db.fetch_one(
            "SELECT id, COALESCE(company_id,0) FROM assets\n"
            "WHERE type='root_domain' AND domain=%s LIMIT 1",
            (root,),
        )
        if row is not None and int(row[0]) > 0:
            node = CoverageGraphNode(
                key=asset_key(int(row[0])),
                kind="root_domain",
                asset_id=int(row[0]),
                company_id=int(row[1] or 0),
                domain=root,
                label=root,
            )
            if node.company_id > 0:
                company_ids.add(node.company_id)
        else:
            node = CoverageGraphNode(key="r:" + root, kind="root_domain", domain=root, label=root)
        add(node)
        root_by_domain[root] = node.key

    # 每个被引用到的企业 id 都要有节点(永远是灰色上下文)
    for company_id in sorted(company_ids):
        key = company_key(company_id)
        if key in by_key:
            continue
        row = self.db.fetch_one("SELECT name FROM companies WHERE id=%s", (company_id,))
        if row is None:
            continue
        add(
            CoverageGraphNode(
                key=key, kind="company", company_id=company_id, label=str(row[0] or ""), asset_id=0
            )
        )

    def link(child_key: str, parent_key: str) -> None:
        if not parent_key or parent_key == child_key:
            return
        if parent_key not in by_key:
            return
        graph.edges.append(CoverageGraphEdge(src=child_key, dst=parent_key))

    def first_of(*keys: str) -> str:
        for key in keys:
            if key and key in by_key:
                return key
        return ""

    for index in range(len(graph.nodes)):
        node = graph.nodes[index]
        if node.kind == "subdomain":
            link(node.key, root_by_domain.get(node.root_domain, ""))
        elif node.kind in ("root_domain", "app", "ip"):
            if node.company_id > 0:
                link(node.key, company_key(node.company_id))
        elif node.kind == "service":
            link(
                node.key,
                first_of(
                    sub_by_domain.get(node.domain, ""),
                    ip_by_addr.get(node.ip, ""),
                    root_by_domain.get(node.root_domain, ""),
                ),
            )
        elif node.kind == "endpoint":
            host, port = host_port_of(node)
            link(
                node.key,
                first_of(
                    svc_by_host_port.get(f"{host}|{port}", ""),
                    svc_by_host.get(host, ""),
                    sub_by_domain.get(host, ""),
                    sub_by_domain.get(node.domain, ""),
                    ip_by_addr.get(host, ""),
                    ip_by_addr.get(node.ip, ""),
                    root_by_domain.get(node.root_domain, ""),
                ),
            )
    return graph


def _list_untested_assets(
    self: AssetStore, task_id: int, exp_id: int, typ: str = "", limit: int = 0, offset: int = 0
) -> tuple[list[CoverageAsset], int]:
    """任务范围内尚未被测试的资产(分页)。

    limit<=0 → 10;"范围内"用 COV_TARGET_CTE,"已测"用 tested 集合。
    """
    size = limit if limit > 0 else 10
    start = offset if offset >= 0 else 0
    type_filter = ""
    args: list[Any] = [task_id, exp_id]
    if typ:
        type_filter = " AND t.type = %s"
        args.append(typ)

    total = int(
        self.db.fetch_val(
            "WITH " + COV_TARGET_CTE + """
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)"""
            + type_filter,
            tuple(args),
        )
        or 0
    )
    rows = self.db.fetch_all(
        "WITH " + COV_TARGET_CTE + """
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)"""
        + type_filter
        + """
ORDER BY t.id LIMIT %s OFFSET %s""",
        tuple([*args, size, start]),
    )
    return (
        [CoverageAsset(id=int(r[0]), type=str(r[1] or ""), label=str(r[2] or "")) for r in rows],
        total,
    )


AssetStore.build_coverage_graph = _build_coverage_graph  # type: ignore[attr-defined]
AssetStore.list_untested_assets = _list_untested_assets  # type: ignore[attr-defined]