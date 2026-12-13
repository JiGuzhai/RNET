"""发现 × 资产:资产树与"按资产"筛选。

类型、扫描、计数、缺失祖先计算、applyAssetScope、assetIDContainments。
树装配(``buildFindingAssetTree`` 及其 load/assemble/attach/sort/truncate)待下一批。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .db import DB, DbError
from .findings import FindingFilter
from .task_scope import CoverageGraphNode, asset_key, coverage_node_label, host_port_of

#: 「未关联资产」的节点 key,也是列表接口的筛选哨兵。
FINDING_UNASSIGNED_ASSET = "__none__"

#: 返回给前端的节点上限;超出时自底向上丢整层,计数已累加到父节点。
FINDING_ASSET_TREE_MAX_NODES = 3000


@dataclass(slots=True)
class FindingAssetNode:
    """资产树节点。Key 与覆盖图同构。

    ``self`` 是直接挂在该资产上的发现数;``total`` 含全部子孙且按 finding 去重
    (一个发现挂多个资产时,只在共同祖先上计一次)。
    """

    key: str = ""
    parent: str = ""
    kind: str = ""      # company|root_domain|subdomain|ip|service|app|endpoint|none
    label: str = ""
    asset_id: int = 0
    company_id: int = 0
    self_count: int = 0
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    last_found_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "kind": self.kind,
            "label": self.label,
            "self": self.self_count,
            "total": self.total,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
        }
        if self.parent:
            out["parent"] = self.parent
        if self.asset_id:
            out["asset_id"] = self.asset_id
        if self.company_id:
            out["company_id"] = self.company_id
        if self.last_found_at is not None:
            out["last_found_at"] = self.last_found_at.isoformat()
        return out


@dataclass(slots=True)
class FindingAssetTree:
    """整棵树的一次性快照。"""

    nodes: list[FindingAssetNode] = field(default_factory=list)
    finding_total: int = 0
    truncated: bool = False
    dropped_kinds: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AssetRow:
    """构树需要的资产字段子集。"""

    id: int = 0
    kind: str = ""
    company_id: int = 0
    domain: str = ""
    root_domain: str = ""
    ip: str = ""
    url: str = ""
    port: int = 0
    service_type: str = ""
    app_name: str = ""

    def coverage_node(self) -> CoverageGraphNode:
        """转成覆盖图节点。"""
        return CoverageGraphNode(
            kind=self.kind,
            domain=self.domain,
            root_domain=self.root_domain,
            ip=self.ip,
            url=self.url,
            port=self.port,
            service_type=self.service_type,
            app_name=self.app_name,
        )

    def label(self) -> str:
        """节点标签。没有 URL 的服务要补端口。

        否则它的标签会和宿主 IP/域名那行一模一样,树上父子两行看起来完全重复。
        """
        if self.kind == "service" and not self.url:
            host, port = self.host_port()
            if host and port > 0:
                return f"{host}:{port}"
        node = self.coverage_node()
        node.key = asset_key(self.id)
        return coverage_node_label(node)

    def host_port(self) -> tuple[str, int]:
        """与覆盖图一致:(host, port)。"""
        return host_port_of(self.coverage_node())


#: 构树用的资产列(10 列)。
FINDING_ASSET_SELECT_COLS = """a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,'')"""


def scan_asset_rows(rows: list[tuple[Any, ...]]) -> list[AssetRow]:
    """扫描 ``FINDING_ASSET_SELECT_COLS`` 的 10 列。"""
    return [
        AssetRow(
            id=int(r[0]),
            kind=str(r[1] or ""),
            company_id=int(r[2] or 0),
            domain=str(r[3] or ""),
            root_domain=str(r[4] or ""),
            ip=str(r[5] or ""),
            url=str(r[6] or ""),
            port=int(r[7] or 0),
            service_type=str(r[8] or ""),
            app_name=str(r[9] or ""),
        )
        for r in rows
    ]


@dataclass(slots=True)
class FindingAssetHit:
    """一条发现在构树阶段需要的最小信息。"""

    severity: str = ""
    ts: datetime | None = None
    asset_ids: list[int] = field(default_factory=list)


def count_finding(node: FindingAssetNode | None, hit: FindingAssetHit) -> None:
    """把一条发现累加到节点:总数 / 严重度分桶 / 最近发现时间。"""
    if node is None:
        return
    node.total += 1
    if hit.severity == "critical":
        node.critical += 1
    elif hit.severity == "high":
        node.high += 1
    elif hit.severity == "medium":
        node.medium += 1
    elif hit.severity == "low":
        node.low += 1
    if hit.ts is not None:
        if node.last_found_at is None or hit.ts > node.last_found_at:
            node.last_found_at = hit.ts


@dataclass(slots=True)
class MissingHosts:
    """一轮补齐里要去库里找的宿主标识。"""

    services: list[str] = field(default_factory=list)   # endpoint 的宿主(找 service 行)
    domains: list[str] = field(default_factory=list)    # service/endpoint 的宿主域名
    ips: list[str] = field(default_factory=list)        # service/endpoint 的宿主 IP
    roots: list[str] = field(default_factory=list)      # 子域名的根域名

    def empty(self) -> bool:
        return not (self.services or self.domains or self.ips or self.roots)


def keys_of(m: dict[str, bool]) -> list[str]:
    """把 set 风格的 map 转成列表(空时返回空)。"""
    return list(m.keys())


def is_ip_literal(host: str) -> bool:
    """粗判 host 是不是 IP 字面量。

    IPv6 只要含冒号就算;IPv4 要求恰好 4 段且每段都是整数。
    """
    if ":" in host:
        return True
    if not host:
        return False
    for part in host.split("."):
        if not part:
            return False
        try:
            int(part)
        except ValueError:
            return False
    return host.count(".") == 3


def missing_parents(by_id: dict[int, AssetRow]) -> MissingHosts:
    """汇总还没被加载的宿主。"""
    have_service: dict[str, bool] = {}
    have_domain: dict[str, bool] = {}
    have_ip: dict[str, bool] = {}
    have_root: dict[str, bool] = {}
    for a in by_id.values():
        if a.kind == "service":
            host, _port = a.host_port()
            if host:
                have_service[host] = True
        elif a.kind == "subdomain":
            have_domain[a.domain] = True
        elif a.kind == "ip":
            have_ip[a.ip] = True
        elif a.kind == "root_domain":
            have_root[a.domain] = True

    want_service: dict[str, bool] = {}
    want_domain: dict[str, bool] = {}
    want_ip: dict[str, bool] = {}
    want_root: dict[str, bool] = {}
    for a in by_id.values():
        if a.kind in ("service", "endpoint"):
            host, _port = a.host_port()
            # endpoint 先找同宿主的 service;端口对不上的 service 会以 Total=0 被过滤掉
            if a.kind == "endpoint" and host and not have_service.get(host):
                want_service[host] = True
            if host and not have_domain.get(host) and not have_ip.get(host) and not have_root.get(host):
                if is_ip_literal(host):
                    want_ip[host] = True
                else:
                    want_domain[host] = True
            if a.ip and not have_ip.get(a.ip):
                want_ip[a.ip] = True
        elif a.kind == "subdomain":
            if a.root_domain and not have_root.get(a.root_domain):
                want_root[a.root_domain] = True
    return MissingHosts(
        services=keys_of(want_service),
        domains=keys_of(want_domain),
        ips=keys_of(want_ip),
        roots=keys_of(want_root),
    )


def apply_asset_scope(self: DB, f: FindingFilter) -> FindingFilter:
    """把 AssetScope(节点 key)解析成可用于 SQL 的资产 id 集合。

    选中一个节点等于选中它的整棵子树,所以要先建树再收集子孙。建树用
    ``max_nodes=0``(不截断),否则被丢掉的 endpoint 会让子树 id 集合不全。
    """
    scope = f.asset_scope.strip()
    f.asset_ids, f.asset_none, f.asset_miss = [], False, False
    if not scope:
        return f
    if scope == FINDING_UNASSIGNED_ASSET:
        f.asset_none = True
        return f

    build = getattr(self, "_build_finding_asset_tree", None)
    if not callable(build):
        raise DbError("_build_finding_asset_tree 尚未装配")
    tree = build(f, 0)

    children: dict[str, list[FindingAssetNode]] = {}
    by_key: dict[str, FindingAssetNode] = {}
    for node in tree.nodes:
        by_key[node.key] = node
        children.setdefault(node.parent, []).append(node)

    if scope not in by_key:
        # 选中的节点在当前筛选下已不存在 → 结果为空,而不是退化成不过滤
        f.asset_miss = True
        return f

    seen = {scope: True}
    queue = [scope]
    while queue:
        key = queue.pop(0)
        if by_key[key].asset_id > 0:
            f.asset_ids.append(by_key[key].asset_id)
        for child in children.get(key, []):
            if seen.get(child.key):
                continue
            seen[child.key] = True
            queue.append(child.key)
    if not f.asset_ids:
        f.asset_miss = True
    return f


DB.apply_asset_scope = apply_asset_scope  # type: ignore[attr-defined]
# ================================================================ 247-286, 388-616
# 本段:资产树装配(加载祖先 → 组装父子 → 挂企业 → 计数 → 排序 → 截断)。


def build_finding_asset_tree(self: DB, f: FindingFilter) -> FindingAssetTree:
    """按当前筛选构建资产树(带上限)。

    ``AssetScope`` 自身不参与建树,否则树会随选中节点塌缩成一条链。
    """
    return _build_finding_asset_tree(self, f, FINDING_ASSET_TREE_MAX_NODES)


def _build_finding_asset_tree(
    self: DB, f: FindingFilter, max_nodes: int
) -> FindingAssetTree:
    """带节点上限的内部实现。

    ``max_nodes <= 0`` 表示不截断 —— 解析 AssetScope 必须用这个模式。
    """
    f.asset_scope = ""
    f.asset_ids, f.asset_none, f.asset_miss = [], False, False
    where_sql, args = f.where()

    rows = self.fetch_all(
        """SELECT COALESCE(f.severity,''), f.created_at,
       COALESCE(f.asset_ids::text,'[]')
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id"""
        + where_sql,
        tuple(args),
    )
    hits: list[FindingAssetHit] = []
    wanted_ids: dict[int, bool] = {}
    for row in rows:
        raw = row[2]
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(raw) if raw else []
        except ValueError:
            parsed = []
        hit = FindingAssetHit(
            severity=str(row[0] or ""),
            ts=row[1],
            asset_ids=[int(i) for i in parsed if int(i) > 0],
        )
        for asset_id in hit.asset_ids:
            wanted_ids[asset_id] = True
        hits.append(hit)

    tree = FindingAssetTree(nodes=[], finding_total=len(hits))
    by_id = _load_finding_asset_rows(self, wanted_ids)
    nodes, parent_of = _assemble_finding_asset_nodes(by_id)
    _attach_company_nodes(self, nodes, parent_of)

    # 计数:一条发现沿它每个资产的祖先链向上,去重后的 key 集合逐个 +1,
    # 所以父节点不会因一条发现挂了多个子资产而重复计数。
    unassigned = FindingAssetNode(
        key=FINDING_UNASSIGNED_ASSET, kind="none", label="未关联资产"
    )
    for hit in hits:
        touched: dict[str, bool] = {}
        direct: list[FindingAssetNode] = []
        for asset_id in hit.asset_ids:
            node = nodes.get(asset_key(asset_id))
            if node is None:
                continue
            direct.append(node)
            key = node.key
            while key:
                touched[key] = True
                key = parent_of.get(key, "")
        if not direct:
            count_finding(unassigned, hit)
            unassigned.self_count += 1
            continue
        for node in direct:
            node.self_count += 1
        for key in touched:
            count_finding(nodes.get(key), hit)

    for node in nodes.values():
        if node.total > 0:
            tree.nodes.append(node)
    if unassigned.total > 0:
        tree.nodes.append(unassigned)
    sort_finding_asset_nodes(tree.nodes)
    truncate_finding_asset_tree(tree, max_nodes)
    return tree


def _load_finding_asset_rows(self: DB, ids: dict[int, bool]) -> dict[int, AssetRow]:
    """读取命中的资产行,并逐轮补齐祖先。

    每轮找出还缺父节点的宿主标识,批量补一层;层数固定
    (endpoint→service→subdomain/ip→root_domain),4 轮足够收敛。
    """
    by_id: dict[int, AssetRow] = {}
    if not ids:
        return by_id
    rows = self.fetch_all(
        "SELECT " + FINDING_ASSET_SELECT_COLS + " FROM assets a WHERE a.id = ANY(%s::bigint[])",
        (list(ids.keys()),),
    )
    for asset in scan_asset_rows(rows):
        by_id[asset.id] = asset

    for _round in range(4):
        want = missing_parents(by_id)
        if want.empty():
            break
        added = _load_assets_by_host(self, want, by_id)
        if added == 0:
            break
    return by_id


def _load_assets_by_host(
    self: DB, want: MissingHosts, by_id: dict[int, AssetRow]
) -> int:
    """按宿主标识批量补资产行,返回本轮新增行数。"""
    added = 0

    def load(sql: str, args: tuple[Any, ...]) -> None:
        nonlocal added
        for asset in scan_asset_rows(self.fetch_all(sql, args)):
            if asset.id in by_id:
                continue
            by_id[asset.id] = asset
            added += 1

    if want.services:
        load(
            "SELECT " + FINDING_ASSET_SELECT_COLS
            + " FROM assets a\nWHERE a.type='service' AND (a.domain = ANY(%s::text[]) OR a.ip = ANY(%s::text[]))",
            (want.services, want.services),
        )
    if want.domains:
        load(
            "SELECT " + FINDING_ASSET_SELECT_COLS
            + " FROM assets a\nWHERE a.type='subdomain' AND a.domain = ANY(%s::text[])",
            (want.domains,),
        )
    if want.ips:
        load(
            "SELECT " + FINDING_ASSET_SELECT_COLS
            + " FROM assets a\nWHERE a.type='ip' AND a.ip = ANY(%s::text[])",
            (want.ips,),
        )
    if want.roots:
        load(
            "SELECT " + FINDING_ASSET_SELECT_COLS
            + " FROM assets a\nWHERE a.type='root_domain' AND a.domain = ANY(%s::text[])",
            (want.roots,),
        )
    return added


def _assemble_finding_asset_nodes(
    by_id: dict[int, AssetRow],
) -> tuple[dict[str, FindingAssetNode], dict[str, str]]:
    """把资产行变成节点并连上父子关系。

    父节点缺位时(库里根本没有那条根域名资产)合成 ``r:<domain>`` 占位节点,
    与覆盖图的处理一致。
    """
    nodes: dict[str, FindingAssetNode] = {}
    parent_of: dict[str, str] = {}
    root_by_domain: dict[str, str] = {}
    sub_by_domain: dict[str, str] = {}
    ip_by_addr: dict[str, str] = {}
    svc_by_host: dict[str, str] = {}
    svc_by_host_port: dict[str, str] = {}

    for asset in by_id.values():
        key = asset_key(asset.id)
        nodes[key] = FindingAssetNode(
            key=key,
            kind=asset.kind,
            label=asset.label(),
            asset_id=asset.id,
            company_id=asset.company_id,
        )
        if asset.kind == "root_domain":
            if asset.domain:
                root_by_domain[asset.domain] = key
        elif asset.kind == "subdomain":
            if asset.domain:
                sub_by_domain[asset.domain] = key
        elif asset.kind == "ip":
            if asset.ip:
                ip_by_addr[asset.ip] = key
        elif asset.kind == "service":
            host, port = asset.host_port()
            if host:
                svc_by_host[host] = key
                svc_by_host_port[f"{host}|{port}"] = key

    # 子域名的根域在库里没有资产行时,合成占位根,免得子域名散成顶层
    for asset in by_id.values():
        if asset.kind != "subdomain" or not asset.root_domain:
            continue
        if asset.root_domain in root_by_domain:
            continue
        key = "r:" + asset.root_domain
        nodes[key] = FindingAssetNode(key=key, kind="root_domain", label=asset.root_domain)
        root_by_domain[asset.root_domain] = key

    def first_of(*keys: str) -> str:
        for candidate in keys:
            if candidate and candidate in nodes:
                return candidate
        return ""

    for asset in by_id.values():
        key = asset_key(asset.id)
        parent = ""
        if asset.kind == "subdomain":
            parent = first_of(root_by_domain.get(asset.root_domain, ""))
        elif asset.kind == "service":
            host, _port = asset.host_port()
            parent = first_of(
                sub_by_domain.get(asset.domain, ""),
                sub_by_domain.get(host, ""),
                ip_by_addr.get(asset.ip, ""),
                ip_by_addr.get(host, ""),
                root_by_domain.get(asset.root_domain, ""),
                root_by_domain.get(host, ""),
            )
        elif asset.kind == "endpoint":
            host, port = asset.host_port()
            parent = first_of(
                svc_by_host_port.get(f"{host}|{port}", ""),
                svc_by_host.get(host, ""),
                sub_by_domain.get(host, ""),
                sub_by_domain.get(asset.domain, ""),
                ip_by_addr.get(host, ""),
                ip_by_addr.get(asset.ip, ""),
                root_by_domain.get(asset.root_domain, ""),
                root_by_domain.get(host, ""),
            )
        if parent and parent != key:
            parent_of[key] = parent
            nodes[key].parent = parent
    return nodes, parent_of


def _attach_company_nodes(
    self: DB, nodes: dict[str, FindingAssetNode], parent_of: dict[str, str]
) -> None:
    """给顶层资产补企业父节点。

    只有资产确实归属了企业才会出现企业层;没归属的资产仍然自己就是顶层。
    """
    from .task_scope import company_key

    want: dict[int, bool] = {}
    for node in nodes.values():
        if node.parent or node.company_id <= 0:
            continue
        if node.kind in ("root_domain", "ip", "app"):
            want[node.company_id] = True
    if not want:
        return

    rows = self.fetch_all(
        "SELECT id, COALESCE(name,'') FROM companies WHERE id = ANY(%s::bigint[])",
        (list(want.keys()),),
    )
    names: dict[int, str] = {int(r[0]): str(r[1] or "") for r in rows}
    for company_id, name in names.items():
        key = company_key(company_id)
        if key in nodes:
            continue
        nodes[key] = FindingAssetNode(
            key=key,
            kind="company",
            label=name or f"企业 #{company_id}",
            company_id=company_id,
        )
    for node in nodes.values():
        if node.parent or node.company_id <= 0 or node.kind == "company":
            continue
        if node.kind not in ("root_domain", "ip", "app"):
            continue
        key = company_key(node.company_id)
        if key not in nodes:
            continue
        node.parent = key
        parent_of[node.key] = key


def sort_finding_asset_nodes(nodes: list[FindingAssetNode]) -> None:
    """排序:发现多的在前,同数按标签;「未关联资产」恒在最后。"""
    nodes.sort(key=lambda n: (n.kind == "none", -n.total, n.label))


def truncate_finding_asset_tree(tree: FindingAssetTree, max_nodes: int) -> None:
    """节点过多时整层丢弃(先 endpoint 再 service)。

    计数已累加到父节点,丢的只是可展开的细节层级。
    """
    if max_nodes <= 0 or len(tree.nodes) <= max_nodes:
        return
    for kind in ("endpoint", "service"):
        tree.nodes = [n for n in tree.nodes if n.kind != kind]
        tree.truncated = True
        tree.dropped_kinds.append(kind)
        if len(tree.nodes) <= max_nodes:
            return


DB.build_finding_asset_tree = build_finding_asset_tree  # type: ignore[attr-defined]
DB._build_finding_asset_tree = _build_finding_asset_tree  # type: ignore[attr-defined]