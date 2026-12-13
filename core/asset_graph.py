"""资产图：把 ``assets`` 表渲染成树 / Graphviz。

资产图与探索图是两张图：
- 探索图（``exploration_nodes``）：目标 → 意图 → 事实，回答"为什么打"；
- 资产图（``assets``）：公司 → 域 → 子域 → IP → 服务 → 端点，回答"打了什么"。

层级靠字段推导，不靠额外表：
    companies → root_domain → subdomain(record_value→ip) → ip → service(url) → endpoint
"""

from __future__ import annotations

import json
from typing import Any

ASSET_KIND_ORDER = ("root_domain", "subdomain", "app", "ip", "service", "endpoint")

KIND_LABEL = {
    "root_domain": "根域",
    "subdomain": "子域",
    "app": "应用",
    "ip": "IP",
    "service": "服务",
    "endpoint": "端点",
}


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def load_assets(db: Any, task_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
    """读资产表；``task_id`` 给定时只取被该任务涉及过的（``task_ids`` 包含它）。"""
    if db is None:
        return []
    sql = (
        "SELECT id, type, company_id, domain, root_domain, ip, port, icp, "
        "record_value, bound_domains, url, service_type, service_name, page_title, status_code, "
        "technologies, task_ids, created_at, last_seen "
        "FROM assets"
    )
    params: tuple = ()
    if task_id:
        # 注意：task_ids 是 bigint[]，不是 jsonb；用 ANY() 判断成员关系。
        sql += " WHERE %s = ANY(task_ids)"
        params = (int(task_id),)
    sql += " ORDER BY id LIMIT %s"
    params = params + (int(limit),)
    try:
        rows = db.fetch_all(sql, params) or []
    except Exception:  # noqa: BLE001
        return []
    out = []
    for row in rows:
        out.append(
            {
                "id": int(row[0] or 0),
                "type": str(row[1] or ""),
                "company_id": int(row[2] or 0),
                "domain": str(row[3] or ""),
                "root_domain": str(row[4] or ""),
                "ip": str(row[5] or ""),
                "port": int(row[6] or 0),
                "icp": str(row[7] or ""),
                "record_value": _json_list(row[8]),
                "bound_domains": _json_list(row[9]),
                "url": str(row[10] or ""),
                "service_type": str(row[11] or ""),
                "service_name": str(row[12] or ""),
                "page_title": str(row[13] or ""),
                "status_code": row[14],
                "technologies": _json_list(row[15]),
                "task_ids": _json_list(row[16]),
                "created_at": str(row[17] or ""),
                "last_seen": str(row[18] or ""),
            }
        )
    return out


def load_companies(db: Any) -> list[dict[str, Any]]:
    if db is None:
        return []
    try:
        rows = db.fetch_all("SELECT id, name, logo FROM companies ORDER BY id") or []
    except Exception:  # noqa: BLE001
        return []
    out = []
    for row in rows:
        out.append({"id": int(row[0] or 0), "name": str(row[1] or ""), "logo": str(row[2] or "")})
    return out


def label_of(asset: dict[str, Any]) -> str:
    """一行可读标签。"""
    kind = asset["type"]
    if kind == "root_domain":
        return asset["domain"]
    if kind == "subdomain":
        return asset["domain"]
    if kind == "ip":
        return asset["ip"] + ("" if not asset["port"] else ":" + str(asset["port"]))
    if kind == "service":
        return asset["url"] or (asset["service_name"] + ":" + str(asset["port"]))
    if kind == "endpoint":
        return asset["url"]
    if kind == "app":
        return asset["service_name"] or asset["url"]
    return asset["domain"] or asset["url"] or asset["ip"] or ("#" + str(asset["id"]))


def children_of(assets: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """按 根域 → 子域 → 服务/端点 建父子关系。"""
    children: dict[str, list[dict[str, Any]]] = {}
    for asset in assets:
        kind = asset["type"]
        if kind == "subdomain":
            parent = asset["root_domain"] or ""
            children.setdefault(parent, []).append(asset)
        elif kind == "service":
            parent = asset["root_domain"] or asset["domain"] or ""
            children.setdefault(parent, []).append(asset)
        elif kind == "endpoint":
            parent = asset["root_domain"] or asset["domain"] or ""
            children.setdefault(parent, []).append(asset)
        elif kind == "ip":
            for bound in _json_list(asset.get("bound_domains")):
                children.setdefault(str(bound), []).append(asset)
    return children


def render_tree(db: Any, task_id: int = 0, limit: int = 200) -> str:
    assets = load_assets(db, task_id, limit)
    if not assets:
        return "no assets"
    companies = {c["id"]: c["name"] for c in load_companies(db)}
    by_kind: dict[str, int] = {}
    for asset in assets:
        by_kind[asset["type"]] = by_kind.get(asset["type"], 0) + 1

    head = "assets: " + "  ".join(
        "%s=%d" % (kind, by_kind[kind]) for kind in ASSET_KIND_ORDER if by_kind.get(kind)
    )
    lines = [head, ""]

    roots = [a for a in assets if a["type"] == "root_domain"]
    # 绑定了域名的 IP 已经挂在域名下面，不再重复列
    unrelated = [
        a for a in assets
        if a["type"] == "ip" and not _json_list(a.get("bound_domains"))
    ]
    children = children_of(assets)

    def show_node(asset: dict[str, Any], prefix: str, last: bool) -> None:
        mark = "`- " if last else "|- "
        company = companies.get(asset["company_id"], "")
        suffix = ("  [" + company + "]") if company else ""
        lines.append(
            "%s%s#%d %-9s %s%s"
            % (prefix, mark, asset["id"], asset["type"], label_of(asset), suffix)
        )
        kids = children.get(label_of(asset), [])
        for index, kid in enumerate(kids):
            show_node(kid, prefix + ("   " if last else "|  "), index == len(kids) - 1)

    for index, root in enumerate(roots):
        show_node(root, "", index == len(roots) - 1 and not unrelated)

    if unrelated:
        lines.append("")
        lines.append("未挂到域名的 IP:")
        for asset in unrelated[:20]:
            lines.append("  #%d %s" % (asset["id"], label_of(asset)))

    orphans = [
        a for a in assets
        if a["type"] in ("app", "service", "endpoint")
        and not (a["root_domain"] or a["domain"])
    ]
    if orphans:
        lines.append("")
        lines.append("孤立资产:")
        for asset in orphans[:20]:
            lines.append("  #%d %-9s %s" % (asset["id"], asset["type"], label_of(asset)))
    return "\n".join(lines)


def render_summary(db: Any, task_id: int = 0, limit: int = 1000) -> str:
    """资产清单摘要：按类型计数 + 按公司计数 + 有 URL 的比例。"""
    assets = load_assets(db, task_id, limit)
    if not assets:
        return "no assets"
    by_kind: dict[str, int] = {}
    by_company: dict[int, int] = {}
    with_url = 0
    with_ip = 0
    for asset in assets:
        by_kind[asset["type"]] = by_kind.get(asset["type"], 0) + 1
        if asset["company_id"]:
            by_company[asset["company_id"]] = by_company.get(asset["company_id"], 0) + 1
        if asset["url"]:
            with_url += 1
        if asset["ip"]:
            with_ip += 1

    names = {c["id"]: c["name"] for c in load_companies(db)}
    lines = [
        "assets %d   url %d   ip %d" % (len(assets), with_url, with_ip),
        "",
        "by type",
    ]
    for kind in ASSET_KIND_ORDER:
        if by_kind.get(kind):
            lines.append("  %-12s %d" % (kind, by_kind[kind]))
    lines.append("")
    lines.append("by company")
    if by_company:
        for company_id, count in sorted(by_company.items(), key=lambda kv: -kv[1]):
            lines.append("  %-20s %d" % (names.get(company_id, "#%d" % company_id), count))
    else:
        lines.append("  -")
    return "\n".join(lines)


def render_dot(db: Any, task_id: int = 0, limit: int = 200) -> str:
    assets = load_assets(db, task_id, limit)
    companies = load_companies(db)
    lines = ["digraph assets {", "  rankdir=LR;", '  node [shape=box, fontname="monospace"];']
    colors = {
        "root_domain": "blue",
        "subdomain": "green",
        "ip": "black",
        "service": "darkgreen",
        "endpoint": "purple",
        "app": "orange",
    }
    for company in companies:
        lines.append('  c%d [label="%s", shape=folder];' % (company["id"], company["name"].replace('"', "'")))
    for asset in assets:
        label = "%s\\n%s" % (asset["type"], label_of(asset)[:40].replace('"', "'"))
        lines.append(
            '  a%d [label="%s", color=%s];'
            % (asset["id"], label.replace("\\n", "\\\\n"), colors.get(asset["type"], "gray"))
        )
        if asset["company_id"]:
            lines.append("  c%d -> a%d [style=dotted];" % (asset["company_id"], asset["id"]))
    children = children_of(assets)
    label_to_id = {label_of(a): a["id"] for a in assets}
    for parent_label, kids in children.items():
        parent_id = label_to_id.get(parent_label, 0)
        if not parent_id:
            continue
        for kid in kids:
            lines.append("  a%d -> a%d;" % (parent_id, kid["id"]))
    lines.append("}")
    return "\n".join(lines)


__all__ = [
    "ASSET_KIND_ORDER",
    "KIND_LABEL",
    "children_of",
    "label_of",
    "load_assets",
    "load_companies",
    "render_dot",
    "render_tree",
]