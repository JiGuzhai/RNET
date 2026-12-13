"""独立漏洞表(findings)。

> 早期分批翻译时这里写的是 "PARTIAL — 当前覆盖 1-278 行"。**那段注释已过期** ——
> 后续批次已经补完,文件现在 917 行、覆盖类型 / 状态机 / AddFinding / 扫描 /
> 列表 / 列更新全部。

这几个常量不是"随便列的字符串":``findings.status`` / ``severity`` 两列在 schema 里
**没有 CHECK 约束**,合法性完全靠这两处白名单 + 服务端校验兜住。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .assets import marshal_string_array
from .db import DB, DbError
from ..server.event_bus import publish_activity_safe


@dataclass(slots=True)
class DBFinding:
    """standalone findings 表的一行(````)。

    任务被删除后仍然存在(task_id / node_id 变为 NULL),除非调用方显式清理。
    """

    id: int = 0
    task_id: int | None = None
    node_id: int | None = None
    vulnclass: str = ""
    name: str = ""          # 可读标题;为空时前端回退展示 vulnclass
    severity: str = ""
    summary: str = ""
    evidence: str = ""
    worker: str = ""
    asset_ids: list[int] = field(default_factory=list)
    status: str = ""
    report: str = ""        # 详细报告(Markdown);只有 get_finding 填充
    created_at: datetime | None = None
    task_description: str = ""   # 通过 LEFT JOIN tasks 填充
    evidence_version: int = 0
    report_evidence_version: int = 0
    traffic_count: int = 0
    traffic_bindings: list[Any] = field(default_factory=list)   # 仅导出时填充

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "vulnclass": self.vulnclass,
            "name": self.name,
            "severity": self.severity,
            "summary": self.summary,
            "evidence": self.evidence,
            "worker": self.worker,
            "asset_ids": self.asset_ids,
            "status": self.status,
            "task_description": self.task_description,
            "evidence_version": self.evidence_version,
            "report_evidence_version": self.report_evidence_version,
            "traffic_count": self.traffic_count,
        }
        if self.task_id is not None:
            out["task_id"] = self.task_id
        if self.node_id is not None:
            out["node_id"] = self.node_id
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.report:
            out["report"] = self.report
        return out


# ---------------------------------------------------------------- 处置状态
#: findings.status 的白名单。
FINDING_PENDING = "pending"                  # 待处理
FINDING_IN_PROGRESS = "in_progress"          # 处理中
FINDING_CONFIRMED = "confirmed"              # 已确认(真实漏洞,未修复)
FINDING_RESOLVED = "resolved"                # 已处理
FINDING_FIXED = "fixed"                      # 已修复
FINDING_FALSE_POSITIVE = "false_positive"    # 误报
FINDING_IGNORED = "ignored"                  # 忽略
FINDING_DUPLICATE = "duplicate"              # 重复
FINDING_RISK_ACCEPTED = "risk_accepted"      # 风险接受

FINDING_STATUSES: frozenset[str] = frozenset(
    {
        FINDING_PENDING,
        FINDING_IN_PROGRESS,
        FINDING_CONFIRMED,
        FINDING_RESOLVED,
        FINDING_FIXED,
        FINDING_FALSE_POSITIVE,
        FINDING_IGNORED,
        FINDING_DUPLICATE,
        FINDING_RISK_ACCEPTED,
    }
)


def valid_finding_status(s: str) -> bool:
    """是否是已知处置状态(````)。"""
    return s in FINDING_STATUSES


# ---------------------------------------------------------------- 严重度
#: findings.severity 的白名单。
SEVERITY_CRITICAL = "critical"   # 严重
SEVERITY_HIGH = "high"           # 高
SEVERITY_MEDIUM = "medium"       # 中
SEVERITY_LOW = "low"             # 低

SEVERITIES: frozenset[str] = frozenset(
    {SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW}
)


def valid_severity(s: str) -> bool:
    """是否是已知严重度(````)。"""
    return s in SEVERITIES


# ---------------------------------------------------------------- 写入
def _add_finding(
    self: DB,
    task_id: int = 0,
    node_id: int = 0,
    vulnclass: str = "",
    name: str = "",
    severity: str = "",
    summary: str = "",
    evidence: str = "",
    worker: str = "",
    asset_ids: list[int] | None = None,
) -> int:
    """插入一条独立漏洞,返回新 id。对应 ````。

    task_id / node_id 传 0 表示存 NULL;name 可为空(前端回退展示 vulnclass)。
    """
    aids = list(asset_ids or [])
    aids_json = json.dumps(aids, ensure_ascii=False, separators=(",", ":"))
    row = self.fetch_one(
        """INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		 VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb) RETURNING id""",
        (
            task_id if task_id > 0 else None,
            node_id if node_id > 0 else None,
            vulnclass,
            name,
            severity,
            summary,
            evidence,
            worker,
            aids_json,
        ),
    )
    if row is None:
        raise DbError("add finding: RETURNING 没有返回 id")
    return int(row[0])


# ---------------------------------------------------------------- 读取
#: 所有漏洞列表查询共用的列集(````)。
FINDING_SELECT_COLS = """f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
	       f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
  (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id)"""


def scan_findings(rows: list[tuple[Any, ...]]) -> list[DBFinding]:
    """把 ``FINDING_SELECT_COLS`` 选出的行扫成 DBFinding。对应 ````。"""
    out: list[DBFinding] = []
    for row in rows:
        asset_ids: list[int] = []
        raw = row[9]
        if raw:
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8", "replace")
            if isinstance(raw, str):
                try:
                    asset_ids = json.loads(raw)
                except ValueError:
                    asset_ids = []
            elif isinstance(raw, list):
                asset_ids = list(raw)
        out.append(
            DBFinding(
                id=int(row[0]),
                task_id=None if row[1] is None else int(row[1]),
                node_id=None if row[2] is None else int(row[2]),
                vulnclass=str(row[3] or ""),
                name=str(row[4] or ""),
                severity=str(row[5] or ""),
                summary=str(row[6] or ""),
                evidence=str(row[7] or ""),
                worker=str(row[8] or ""),
                asset_ids=asset_ids,
                status=str(row[10] or ""),
                created_at=row[11],
                task_description=str(row[12] or ""),
                evidence_version=int(row[13] or 0),
                report_evidence_version=int(row[14] or 0),
                traffic_count=int(row[15] or 0),
            )
        )
    return out


def _list_findings(self: DB, limit: int = 0) -> list[DBFinding]:
    """列出全部漏洞(最新在前,LEFT JOIN 任务描述)。对应 ````。"""
    size = limit if limit > 0 else 500
    rows = self.fetch_all(
        "SELECT " + FINDING_SELECT_COLS
        + """
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC
		LIMIT %s""",
        (size,),
    )
    return scan_findings(rows)


# ---------------------------------------------------------------- 过滤
#: 「未关联任务」哨兵:包括从未挂任务的,以及任务删除后保留下来的
#: (findings 的外键是 ON DELETE SET NULL)。
FINDING_UNASSIGNED_TASK = "__unassigned__"

@dataclass(slots=True)
class FindingFilter:
    """分页漏洞查询的过滤条件(````)。

    空串字段表示"该列不过滤"。``sort`` 为 "severity" 时按严重度降序再按时间;
    否则按时间倒序。
    """

    severity: str = ""
    status: str = ""
    vulnclass: str = ""
    task_id: str = ""
    query: str = ""
    sort: str = ""          # "severity" | "time"
    asset_scope: str = ""   # 资产树节点 key;空 = 不按资产筛选

    # 以下三个由 apply_asset_scope 从 asset_scope 解析,调用方不用设置
    asset_ids: list[int] = field(default_factory=list)
    asset_none: bool = False
    asset_miss: bool = False


def _escape_like(value: str) -> str:
    """转义 ILIKE 通配符,让用户输入按字面匹配。NewReplacer。"""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def asset_id_containments(ids: list[int]) -> list[str]:
    """把资产 id 变成 jsonb 包含判断的右操作数。"""
    return [f"[{int(i)}]" for i in ids]


def where(self: FindingFilter) -> tuple[str, list[Any]]:
    """构造 WHERE 子句与位置参数(分页查询与计数共用)。对应 ````。

    所有值都参数化;query 还转义了 ILIKE 通配符,用户输入永远按字面匹配。
    """
    conds: list[str] = []
    args: list[Any] = []

    for column, value in (
        ("severity", self.severity),
        ("status", self.status),
        ("vulnclass", self.vulnclass),
    ):
        if value == "":
            continue
        args.append(value)
        conds.append(f"f.{column} = %s")

    # task_id 是 bigint 列,按整数比较;空/非法值忽略
    if self.task_id == FINDING_UNASSIGNED_TASK:
        conds.append("(f.task_id IS NULL OR t.id IS NULL)")
    elif _INT_RE.match(self.task_id) and int(self.task_id) > 0:
        args.append(int(self.task_id))
        conds.append("f.task_id = %s")

    # 资产筛选:asset_ids 是 jsonb 数组,@> ANY(...) 能走 idx_findings_asset_ids
    if self.asset_miss:
        conds.append("FALSE")
    elif self.asset_none:
        # 「未关联资产」= asset_ids 为空,或里面的 id 一个都不在 assets 表里(资产已删)
        conds.append(
            """(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)"""
        )
    elif self.asset_ids:
        args.append(marshal_string_array(asset_id_containments(self.asset_ids)))
        conds.append("f.asset_ids @> ANY(%s::jsonb[])")

    query = self.query.strip()
    if query:
        args.append("%" + _escape_like(query) + "%")
        conds.append(
            """(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\\' OR
			f.vulnclass ILIKE %s ESCAPE '\\' OR
			f.summary ILIKE %s ESCAPE '\\' OR
			f.evidence ILIKE %s ESCAPE '\\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\\'
		)"""
        )
        # 同一个 pattern 用于五个分支
        args.extend([args[-1]] * 4)

    if not conds:
        return "", args
    return " WHERE " + " AND ".join(conds), args


DB.add_finding = _add_finding  # type: ignore[attr-defined]
DB.list_findings = _list_findings  # type: ignore[attr-defined]
FindingFilter.where = where  # type: ignore[attr-defined]
# ================================================================ 468-535
# 本段:分页查询、任务分组、导出、全局统计。


def _list_findings_page(
    self: DB, f: FindingFilter, page: int = 1, page_size: int = 0
) -> tuple[list[DBFinding], int]:
    """分页漏洞列表,返回 (本页, 匹配总数)。

    page 是 1 基;总数用于前端分页器。超过总数时直接返回空页,不做数据查询
    (避免 (page-1)*pageSize 溢出)。
    """
    current = max(1, page)
    size = page_size if page_size > 0 else 20
    f = self.apply_asset_scope(f)  # type: ignore[attr-defined]
    where_sql, args = f.where()

    count_row = self.fetch_one(
        "SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id" + where_sql,
        tuple(args),
    )
    total = int(count_row[0] or 0) if count_row else 0
    if total == 0 or current > (total - 1) // size + 1:
        return [], total

    order = "f.created_at DESC, f.id DESC"
    if f.sort == "severity":
        order = (
            "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, "
            "f.created_at DESC, f.id DESC"
        )
    page_args = [*args, size, (current - 1) * size]
    rows = self.fetch_all(
        "SELECT " + FINDING_SELECT_COLS
        + """
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id"""
        + where_sql
        + f"""
		ORDER BY {order}
		LIMIT %s OFFSET %s""",
        tuple(page_args),
    )
    return scan_findings(rows), total


@dataclass(slots=True)
class FindingGroup:
    """全局发现视图里的任务级分桶。

    ``task_id is None`` 同时涵盖"从未挂过任务"和"任务删除后保留"两类。
    """

    task_id: int | None = None
    task_name: str = ""
    task_description: str = ""
    task_status: str = ""
    count: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    last_found_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "task_id": self.task_id,
            "task_name": self.task_name,
            "task_description": self.task_description,
            "task_status": self.task_status,
            "count": self.count,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
        }
        if self.last_found_at is not None:
            out["last_found_at"] = self.last_found_at.isoformat()
        return out


def _list_finding_groups(
    self: DB, f: FindingFilter, page: int = 1, page_size: int = 0
) -> tuple[list[FindingGroup], int, int]:
    """按任务分组的发现(同 ListFindingsPage 的过滤)。

    返回 (分组页, 分组总数, 发现总数) —— 两个总数独立,客户端翻分组时不会丢
    精确的导出/勾选计数。
    """
    current = max(1, page)
    size = page_size if page_size > 0 else 10
    f = self.apply_asset_scope(f)  # type: ignore[attr-defined]
    where_sql, args = f.where()
    grouped = (
        " FROM findings f LEFT JOIN tasks t ON f.task_id=t.id" + where_sql
        + " GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued"
    )

    count_row = self.fetch_one(
        "SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM ("
        "SELECT COUNT(*) AS finding_count" + grouped + ") grouped_findings",
        tuple(args),
    )
    group_total = int(count_row[0] or 0) if count_row else 0
    finding_total = int(count_row[1] or 0) if count_row else 0
    if group_total == 0 or current > (group_total - 1) // size + 1:
        return [], group_total, finding_total

    order = "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
    if f.sort == "severity":
        order = (
            "MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, "
            "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
        )
    page_args = [*args, size, (current - 1) * size]
    rows = self.fetch_all(
        """SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)"""
        + grouped
        + f"""
		ORDER BY {order} LIMIT %s OFFSET %s""",
        tuple(page_args),
    )
    groups: list[FindingGroup] = []
    for row in rows:
        groups.append(
            FindingGroup(
                task_id=None if row[0] is None else int(row[0]),
                task_name=str(row[1] or ""),
                task_description=str(row[2] or ""),
                task_status=str(row[3] or ""),
                count=int(row[4] or 0),
                critical=int(row[5] or 0),
                high=int(row[6] or 0),
                medium=int(row[7] or 0),
                low=int(row[8] or 0),
                last_found_at=row[9],
            )
        )
    return groups, group_total, finding_total


_EXPORT_ORDER = (
    "ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
    "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC"
)


def _list_findings_for_export(
    self: DB, f: FindingFilter, ids: list[int] | None = None
) -> list[DBFinding]:
    """导出用:带完整 report、不分页、按严重度降序。

    ids 非空时按这批 id 精确导出(忽略 filter);否则按 filter 导出当前筛选/全部。
    """
    cols = FINDING_SELECT_COLS + ", COALESCE(f.report, '')"
    if ids:
        marks = ",".join(["%s"] * len(ids))
        rows = self.fetch_all(
            "SELECT " + cols
            + """
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN ("""
            + marks
            + ") "
            + _EXPORT_ORDER,
            tuple(ids),
        )
    else:
        scoped = self.apply_asset_scope(f)  # type: ignore[attr-defined]
        where_sql, args = scoped.where()
        rows = self.fetch_all(
            "SELECT " + cols
            + """
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id"""
            + where_sql
            + " "
            + _EXPORT_ORDER,
            tuple(args),
        )
    out: list[DBFinding] = []
    for row in rows:
        out.extend(scan_findings([row[:16]]))
        # 第 17 列是 report
        out[-1].report = str(row[16] or "")
    # 导出要带流量证据：DBFinding.traffic_bindings 注释写着「仅导出时填充」，
    # 但以前从来没人填 —— 于是 md/csv/zip/json 四种格式全都拿不到流量。
    getter = getattr(self, "get_finding_traffic", None)
    if callable(getter):
        for item in out:
            try:
                traffic = getter(int(item.id))
            except Exception:  # noqa: BLE001
                continue
            bindings = list(getattr(traffic, "bindings", None) or [])
            if bindings:
                item.traffic_bindings = bindings
    return out


@dataclass(slots=True)
class FindingTaskOption:
    """发现页「按任务」下拉的一项。"""

    id: int = 0
    name: str = ""
    description: str = ""
    count: int = 0


@dataclass(slots=True)
class FindingStats:
    """整表聚合,给发现页的统计卡与类别筛选用。"""

    total: int = 0
    pending: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    vulnclasses: list[str] = field(default_factory=list)
    tasks: list[FindingTaskOption] = field(default_factory=list)


def _finding_stats(self: DB) -> FindingStats:
    """整表统计(含归档任务的冷数据)。

    归档聚合由 ``archivedTaskAggregates``(task_archives_aggregate_stats.go)提供;
    该文件尚未翻译时只统计热库,并在结果里**不做任何伪补**。
    """
    stats = FindingStats(vulnclasses=[], tasks=[])
    row = self.fetch_one(
        """SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'),
		COUNT(*) FILTER (WHERE severity = 'critical'),
		COUNT(*) FILTER (WHERE severity = 'high'),
		COUNT(*) FILTER (WHERE severity = 'medium'),
		COUNT(*) FILTER (WHERE severity = 'low')
		FROM findings"""
    )
    if row is not None:
        stats.total = int(row[0] or 0)
        stats.pending = int(row[1] or 0)
        stats.critical = int(row[2] or 0)
        stats.high = int(row[3] or 0)
        stats.medium = int(row[4] or 0)
        stats.low = int(row[5] or 0)

    vc_rows = self.fetch_all(
        "SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass"
    )
    classes = {str(r[0]) for r in vc_rows if r[0]}

    task_rows = self.fetch_all(
        """SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC"""
    )
    for row in task_rows:
        stats.tasks.append(
            FindingTaskOption(
                id=int(row[0]),
                name=str(row[1] or ""),
                description=str(row[2] or ""),
                count=int(row[3] or 0),
            )
        )

    archived_fn = getattr(self, "archived_task_aggregates", None)
    if callable(archived_fn):
        for aggregate in archived_fn():
            cold = aggregate.finding_stats
            # cold 可能是对象，也可能是 dict（归档聚合用的是 JSON 形态）。
            # 之前一律按对象访问，遇到 dict 就 500 —— 整个 /findings/stats 挂掉，
            # 连带 dashboard 的漏洞卡片永远是空的。
            if isinstance(cold, dict):
                stats.total += int(cold.get("total", 0) or 0)
                stats.pending += int(cold.get("pending", 0) or 0)
                stats.critical += int(cold.get("critical", 0) or 0)
                stats.high += int(cold.get("high", 0) or 0)
                stats.medium += int(cold.get("medium", 0) or 0)
                stats.low += int(cold.get("low", 0) or 0)
                for vulnclass in cold.get("vulnclasses") or []:
                    if vulnclass:
                        classes.add(str(vulnclass))
            else:
                stats.total += cold.total
                stats.pending += cold.pending
                stats.critical += cold.critical
                stats.high += cold.high
                stats.medium += cold.medium
                stats.low += cold.low
                for vulnclass in cold.vulnclasses:
                    if vulnclass:
                        classes.add(vulnclass)
    stats.vulnclasses = sorted(classes)
    return stats


DB.list_findings_page = _list_findings_page  # type: ignore[attr-defined]
DB.list_finding_groups = _list_finding_groups  # type: ignore[attr-defined]
DB.list_findings_for_export = _list_findings_for_export  # type: ignore[attr-defined]
DB.finding_stats = _finding_stats  # type: ignore[attr-defined]
# ================================================================ 630-794
# 本段:跟进意图、单条读取、删除、处置状态写入、节点侧元数据。


class FindingOriginUnavailable(DbError):
    """保留下来的发现已没有活的所属任务与发现节点。"""


_MAX_NODE_COLS = """INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES (%s,%s,NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),NULLIF(%s,''),%s,NULLIF(%s,''),NULLIF(%s,''),%s::jsonb,%s,%s,%s,%s)
RETURNING id, created_at"""


def _add_finding_follow_up_intent(
    self: Any,
    finding_id: int,
    finding_node_id: int,
    description: str,
    audit: Any,
) -> tuple[int, Any]:
    """从一条活的发现节点原子地创建一个 priority-10 的人工意图。

    同一个事务里:复制发现的资产锚点、写 finding --derived_from--> intent 血缘边、
    持久化审计 activity。返回的 activity 已是提交后的行,可直接广播,不需要再调
    append_activity。
    """
    from .exploration import dump_jsonb, utf8_clean

    with self.db.transaction() as conn:
        row = conn.execute(
            """SELECT n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=%s AND f.node_id=%s AND t.exploration_id=%s AND n.kind='finding'
		FOR SHARE OF f, t, n""",
            (finding_id, finding_node_id, self.exp_id),
        ).fetchone()
        if row is None:
            raise FindingOriginUnavailable("finding origin is no longer available")
        live_node_id = int(row[0])

        anchors = [
            int(r[0])
            for r in conn.execute(
                "SELECT asset_id FROM exploration_anchors WHERE node_id=%s ORDER BY asset_id",
                (live_node_id,),
            ).fetchall()
        ]

        payload: dict[str, Any] = {
            "summary": description,
            "source_finding_id": finding_id,
            "source_finding_node_id": live_node_id,
        }
        if anchors:
            payload["asset_ids"] = anchors
        row = conn.execute(
            """INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES (%s,'intent',%s::jsonb,10,'open','human') RETURNING id""",
            (self.exp_id, dump_jsonb(payload)),
        ).fetchone()
        if row is None:
            raise DbError("follow-up intent: RETURNING 没有返回 id")
        intent_id = int(row[0])

        conn.execute(
            """INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT %s, asset_id FROM exploration_anchors WHERE node_id=%s
		ON CONFLICT DO NOTHING""",
            (intent_id, live_node_id),
        )
        conn.execute(
            """INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES (%s,%s,%s,%s)""",
            (self.exp_id, live_node_id, "derived_from", intent_id),
        )

        audit.node_id = intent_id
        summary = (audit.summary or "").strip()
        audit.summary = f"{summary} #{intent_id}" if summary else ""
        metadata = dump_jsonb(audit.metadata) if audit.metadata else "{}"
        row = conn.execute(
            _MAX_NODE_COLS,
            (
                self.exp_id,
                intent_id,
                utf8_clean(audit.worker or ""),
                utf8_clean(audit.kind or ""),
                utf8_clean(audit.tool or ""),
                utf8_clean(audit.tool_use_id or ""),
                audit.is_error,
                utf8_clean(audit.summary or ""),
                utf8_clean(audit.detail or ""),
                metadata,
                audit.input_tokens,
                audit.output_tokens,
                audit.cache_read_tokens,
                audit.cache_write_tokens,
            ),
        ).fetchone()
        if row is None:
            raise DbError("follow-up activity: RETURNING 没有返回行")
        audit.id = int(row[0])
        audit.created_at = row[1]
    # 事务已提交 —— 提交后再广播(对应 Go 的提交后 broadcast),回滚不会产生幽灵事件。
    publish_activity_safe(audit)
    return intent_id, audit


def _get_finding(self: DB, finding_id: int) -> DBFinding | None:
    """单条发现(带 task_description 与完整 report)。"""
    row = self.fetch_one(
        "SELECT " + FINDING_SELECT_COLS + ", COALESCE(f.report, '')\n"
        "\t\tFROM findings f\n"
        "\t\tLEFT JOIN tasks t ON f.task_id = t.id\n"
        "\t\tWHERE f.id = %s",
        (finding_id,),
    )
    if row is None:
        return None
    finding = scan_findings([row[:16]])[0]
    finding.report = str(row[16] or "")
    return finding


def _delete_finding(self: DB, finding_id: int) -> int:
    """彻底删除一条发现:独立 findings 行 + 来源探索节点。

    删节点会级联边与锚点、并把引用它的 activity.node_id 置空。返回影响行数
    (0 = 没有该 id)。证据锁(``lock_finding_evidence_tx``)在 finding_traffic.go
    翻译后自动接入;未接入时退化为普通事务。
    """
    with self.transaction() as conn:
        # 证据锁:与证据写入/归档排队串行
        from .finding_traffic import FindingNotFound, lock_finding_evidence_tx

        try:
            lock_finding_evidence_tx(conn, finding_id, None)
        except FindingNotFound:
            return 0
        row = conn.execute(
            "DELETE FROM findings WHERE id=%s RETURNING node_id", (finding_id,)
        ).fetchone()
        if row is None:
            return 0
        if row[0] is not None:
            conn.execute(
                "DELETE FROM exploration_nodes WHERE id=%s AND kind='finding'", (row[0],)
            )
        return 1


def _delete_findings_by_task(self: DB, task_id: int) -> int:
    """删掉某任务的全部 findings 行。"""
    return self.exec("DELETE FROM findings WHERE task_id=%s", (task_id,))


def _set_finding_status(self: DB, finding_id: int, status: str) -> int:
    """更新一条发现的处置状态。

    这是**底层 setter**:只改状态、不登记推送事件。生产代码改状态应走
    ``set_finding_status_with_notify``(notification 相关模块),否则「状态变更推送」
    会静默失效。
    """
    return self.exec("UPDATE findings SET status=%s WHERE id=%s", (status, finding_id))


def _set_finding_report_by_node_id(self: DB, node_id: int, report: str) -> int:
    """按 node_id 写 Markdown 报告。

    委托给 ``set_finding_report_version_by_node_id``(finding_traffic.go)。
    """
    fn = getattr(self, "set_finding_report_version_by_node_id", None)
    if not callable(fn):
        raise DbError("set_finding_report_version_by_node_id 尚未翻译(finding_traffic.go)")
    return fn(node_id, report, None)


def _set_finding_col(self: DB, finding_id: int, col: str, json_key: str, val: str) -> int:
    """更新独立 finding 行的一个文本列,并镜像到探索节点 payload。

    ``col`` 与 ``json_key`` **必须是可信常量**(会被拼进 SQL),绝不可传用户输入。
    节点同步是 best-effort(Go 侧 `_, _ =`)。
    """
    row = self.fetch_one(
        f"UPDATE findings SET {col}=%s WHERE id=%s RETURNING node_id", (val, finding_id)
    )
    if row is None:
        return 0
    node_id = row[0]
    if node_id is not None:
        try:
            self.exec(
                "UPDATE exploration_nodes\n"
                f"\t\t\tSET payload = jsonb_set(payload, '{{{json_key}}}', to_jsonb(%s::text))\n"
                "\t\t\tWHERE id = %s",
                (val, node_id),
            )
        except Exception:  # noqa: BLE001 —— best-effort
            pass
    return 1


def _set_finding_severity(self: DB, finding_id: int, severity: str) -> int:
    """更新严重度(+节点同步)。"""
    return _set_finding_col(self, finding_id, "severity", "severity", severity)


def _set_finding_name(self: DB, finding_id: int, name: str) -> int:
    """更新漏洞名称(+节点同步)。空名允许,前端回退展示类别。"""
    return _set_finding_col(self, finding_id, "name", "name", name)


def _set_finding_vulnclass(self: DB, finding_id: int, vulnclass: str) -> int:
    """更新漏洞类别(+节点同步)。"""
    return _set_finding_col(self, finding_id, "vulnclass", "vulnclass", vulnclass)


@dataclass(slots=True)
class FindingMeta:
    """独立行数据(处置状态 + 锚定资产),供按任务视图嫁接。"""

    traffic_count: int = 0
    id: int = 0
    status: str = ""
    asset_ids: list[int] = field(default_factory=list)


def _finding_meta_by_node_id(self: DB, task_id: int) -> dict[int, FindingMeta]:
    """任务内的 finding 节点 id → 独立行元数据。"""
    out: dict[int, FindingMeta] = {}
    if task_id <= 0:
        return out
    rows = self.fetch_all(
        """SELECT node_id, id, COALESCE(status,'pending'), asset_ids,
       (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)
		FROM findings
		WHERE task_id=%s AND node_id IS NOT NULL""",
        (task_id,),
    )
    for row in rows:
        raw = row[3]
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        try:
            asset_ids = json.loads(raw) if raw else []
        except (ValueError, TypeError):
            asset_ids = []
        out[int(row[0])] = FindingMeta(
            id=int(row[1]),
            status=str(row[2] or ""),
            asset_ids=[int(i) for i in asset_ids],
            traffic_count=int(row[4] or 0),
        )
    return out


from .exploration import ExplorationStore, _INT_RE

ExplorationStore.add_finding_follow_up_intent = _add_finding_follow_up_intent  # type: ignore[attr-defined]
DB.get_finding = _get_finding  # type: ignore[attr-defined]
DB.delete_finding = _delete_finding  # type: ignore[attr-defined]
DB.delete_findings_by_task = _delete_findings_by_task  # type: ignore[attr-defined]
DB.set_finding_status = _set_finding_status  # type: ignore[attr-defined]
DB.set_finding_report_by_node_id = _set_finding_report_by_node_id  # type: ignore[attr-defined]
DB.set_finding_col = _set_finding_col  # type: ignore[attr-defined]
DB.set_finding_severity = _set_finding_severity  # type: ignore[attr-defined]
DB.set_finding_name = _set_finding_name  # type: ignore[attr-defined]
DB.set_finding_vulnclass = _set_finding_vulnclass  # type: ignore[attr-defined]
DB.finding_meta_by_node_id = _finding_meta_by_node_id  # type: ignore[attr-defined]
