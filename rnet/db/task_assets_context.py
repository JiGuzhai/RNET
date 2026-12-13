"""任务资产上下文:当前任务 + 直接来源任务的资产/范围/覆盖。

为什么 CTE 定义在 ``task_scope.py``:覆盖图先翻译,两个 CTE 是它的 SQL 基础。
本文件 re-export 以保持文件边界可对照;不要在两处各存一份。
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .assets import AssetStore
from .task_scope import (
    CONTEXT_COVERAGE_CTE,
    DIRECT_TASK_CONTEXT_CTE,
    Coverage,
    CoverageAsset,
    CoverageByType,
    TaskScope,
)

#: 选择"属于当前任务及其直接来源任务声明范围"的资产(成员判定,不是字面相等)。
#: 与 CONTEXT_COVERAGE_CTE 不同:它不带锚点并集、也不带 tested 集合,
#: 纯粹是"在声明范围内",与是否已经碰过无关。$1 是 task id。
SCOPE_TARGET_CTE = """
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=%s AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=%s
),
target AS (
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)"""


def _list_task_scope_with_sources(self: AssetStore, task_id: int) -> list[TaskScope]:
    """当前任务的范围在前,直接来源任务的范围在后(保留 provenance)。"""
    rows = self.db.fetch_all(
        "WITH " + DIRECT_TASK_CONTEXT_CTE + """
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=%s THEN 0 ELSE 1 END, ts.id""",
        (task_id, task_id, task_id),
    )
    out: list[TaskScope] = []
    for row in rows:
        company_id = int(row[3] or 0)
        out.append(
            TaskScope(
                id=int(row[0]),
                task_id=int(row[1]),
                kind=str(row[2] or ""),
                company_id=company_id if company_id > 0 else None,
                company_name=str(row[4] or ""),
                domain=str(row[5] or ""),
                net=str(row[6] or ""),
                value=str(row[7] or ""),
                source=str(row[8] or ""),
                reason=str(row[9] or ""),
            )
        )
    return out


def _task_coverage_with_sources(self: AssetStore, task_id: int) -> Coverage:
    """在"当前任务 ∪ 直接来源任务"上算一个覆盖视图。

    来源任务的范围与锚点会扩大分母;来源任务的 fact 锚点也算已测。不复制任何行。
    """
    cov = Coverage(by_type=[])
    cov.scope_rows = int(
        self.db.fetch_val(
            "WITH " + DIRECT_TASK_CONTEXT_CTE + """
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id""",
            (task_id, task_id),
        )
        or 0
    )
    rows = self.db.fetch_all(
        "WITH " + CONTEXT_COVERAGE_CTE + """
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type""",
        (task_id, task_id),
    )
    for row in rows:
        by_type = CoverageByType(type=str(row[0]), total=int(row[1] or 0), tested=int(row[2] or 0))
        cov.by_type.append(by_type)
        cov.denominator += by_type.total
        cov.tested += by_type.tested
    if cov.denominator > 0:
        cov.pct = cov.tested / cov.denominator
    return cov


def _list_untested_assets_with_sources(
    self: AssetStore, task_id: int, typ: str = "", limit: int = 0, offset: int = 0
) -> tuple[list[CoverageAsset], int]:
    """继承任务的未测积压查询(来源 fact 锚点会把资产移出积压)。"""
    size = limit if limit > 0 else 10
    start = offset if offset >= 0 else 0
    type_filter = ""
    # CONTEXT_COVERAGE_CTE 里 task_id 出现两次：context_tasks 的本任务 + 来源任务
    args: list[Any] = [task_id, task_id]
    if typ:
        type_filter = " AND target.type = %s"
        args.append(typ)

    total = int(
        self.db.fetch_val(
            "WITH " + CONTEXT_COVERAGE_CTE + """
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)"""
            + type_filter,
            # 只传 CTE 需要的参数（type_filter 的 %s 在最后，需要一起传）
            tuple(args),
        )
        or 0
    )
    rows = self.db.fetch_all(
        "WITH " + CONTEXT_COVERAGE_CTE + """
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)"""
        + type_filter
        + """
ORDER BY target.id LIMIT %s OFFSET %s""",
        tuple([*args, size, start]),
    )
    return (
        [CoverageAsset(id=int(r[0]), type=str(r[1] or ""), label=str(r[2] or "")) for r in rows],
        total,
    )


def _hosts_by_task_with_sources(self: AssetStore, task_id: int) -> list[str]:
    """从"挂靠 / 锚定 / 在范围内"的资产解析 HTTP 主机候选。

    流量仍是全局的、不复制。这是**读**辅助,**不能**用于破坏性任务清理 ——
    ``HostsByTask`` 特意保留了更窄的"任务自有"语义。
    """
    rows = self.db.fetch_all(
        "WITH " + DIRECT_TASK_CONTEXT_CTE + """,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain'   AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id""",
        (task_id, task_id),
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


AssetStore.list_task_scope_with_sources = _list_task_scope_with_sources  # type: ignore[attr-defined]
AssetStore.task_coverage_with_sources = _task_coverage_with_sources  # type: ignore[attr-defined]
AssetStore.list_untested_assets_with_sources = _list_untested_assets_with_sources  # type: ignore[attr-defined]
AssetStore.hosts_by_task_with_sources = _hosts_by_task_with_sources  # type: ignore[attr-defined]