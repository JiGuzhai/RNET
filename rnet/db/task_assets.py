"""任务与资产的关联:来源标注、范围登记、挂靠/摘除、意图资产。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from .assets import (
    AssetStore,
    UpsertIPReq,
    UpsertRootDomainReq,
)
from .companies import lock_company_scope_mutation
from .company_scope import ParsedScope, ScopeInput, parse_scope_input
from .db import DbError
from .task_scope import TaskScope

#: 单次请求最多挂靠多少个资产。
MAX_TASK_ASSET_MUTATION_COUNT = 100
MAX_TASK_ASSET_SUMMARY_RUNES = 500
DEFAULT_TASK_ASSET_SOURCE = "system"
MANUAL_TASK_SCOPE_SUMMARY = "用户在测试资产页手工新增"


class TaskAssetInvalid(DbError):
    """任务—资产关联参数非法。"""


class TaskAssetTaskNotFound(DbError):
    """任务不存在。"""


class TaskAssetAssetNotFound(DbError):
    """资产不存在。"""


@dataclass(slots=True)
class TaskAssetMutation:
    """一次挂靠请求的摘要。"""

    requested: int = 0
    attached: int = 0   # 新建立的关联
    existing: int = 0   # 本来就已经在该任务上


@dataclass(slots=True)
class TaskAssetScopeMutation:
    """一次自由格式范围登记的摘要。"""

    requested: int = 0
    assets_linked: int = 0
    assets_existing: int = 0
    scopes_added: int = 0
    scopes_existing: int = 0


@dataclass(slots=True)
class IntentAsset:
    """显式锚定到某个 worker 意图的资产。"""

    intent_id: int = 0
    asset_id: int = 0
    type: str = ""
    label: str = ""
    source: str = ""
    source_summary: str = ""
    source_node_id: int | None = None
    source_task_id: int = 0
    inherited: bool = False


def normalize_task_asset_ids(ids: list[int]) -> list[int]:
    """校验并去重资产 id。"""
    if not ids:
        raise TaskAssetInvalid("invalid task asset association: asset_ids is required")
    seen: set[int] = set()
    normalized: list[int] = []
    for asset_id in ids:
        if asset_id <= 0:
            raise TaskAssetInvalid(
                "invalid task asset association: asset id must be positive"
            )
        if asset_id in seen:
            continue
        seen.add(asset_id)
        normalized.append(asset_id)
        if len(normalized) > MAX_TASK_ASSET_MUTATION_COUNT:
            raise TaskAssetInvalid(
                f"invalid task asset association: at most {MAX_TASK_ASSET_MUTATION_COUNT} assets per request"
            )
    return normalized


def normalize_task_asset_source(source: str, summary: str) -> tuple[str, str]:
    """规范化来源与摘要。"""
    normalized_source = (source or "").strip().lower() or DEFAULT_TASK_ASSET_SOURCE
    normalized_summary = (summary or "").strip()
    if len(normalized_summary) > MAX_TASK_ASSET_SUMMARY_RUNES:
        raise TaskAssetInvalid(
            "invalid task asset association: "
            f"source summary exceeds {MAX_TASK_ASSET_SUMMARY_RUNES} characters"
        )
    return normalized_source, normalized_summary


def _set_task_asset_source(
    self: AssetStore,
    task_id: int,
    asset_id: int,
    source: str,
    summary: str,
    source_node_id: int | None = None,
) -> None:
    """改进一条已存在关联的来源标注。

    **绝不创建或删除资产**,只更新来源。
    """
    if task_id <= 0 or asset_id <= 0:
        raise TaskAssetInvalid(
            "invalid task asset association: task and asset ids must be positive"
        )
    source, summary = normalize_task_asset_source(source, summary)
    query = """
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
SELECT task.id, asset.id, %s, %s, %s
FROM tasks task
JOIN assets asset ON asset.id=%s AND task.id=ANY(asset.task_ids)
WHERE task.id=%s AND task.deleted_at IS NULL
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id)"""
    params = (source, summary, source_node_id, asset_id, task_id)
    if self.tx is not None:
        affected = self.tx.execute(query, params).rowcount
    else:
        affected = self.db.exec(query, params)
    if affected == 0:
        raise TaskAssetInvalid(
            "invalid task asset association: task or asset association does not exist"
        )


def _validate_input_bounds(inputs: list[ScopeInput]) -> None:
    """范围输入的条数/长度上限。未翻译时跳过(只保留已实现的部分)。"""
    from . import company_scope as module

    fn = getattr(module, "validate_company_scope_input_bounds", None)
    if callable(fn):
        fn(inputs)


def _validate_parsed_bounds(parsed: list[ParsedScope]) -> None:
    from . import company_scope as module

    fn = getattr(module, "validate_parsed_scope_bounds", None)
    if callable(fn):
        fn(parsed)


def _register_task_asset_scopes(
    self: AssetStore, task_id: int, inputs: list[ScopeInput]
) -> TaskAssetScopeMutation:
    """登记一组结构化范围(与企业的资产范围规则相同)。

    整个请求原子:输入非法或任何存储失败,全局资产与任务范围都保持不变。
    """
    mutation = TaskAssetScopeMutation(requested=len(inputs))
    if task_id <= 0:
        raise TaskAssetInvalid("invalid task asset association: task id must be positive")
    if not inputs:
        raise TaskAssetInvalid("invalid task asset association: scope is required")
    try:
        _validate_input_bounds(inputs)
    except Exception as exc:  # noqa: BLE001
        raise TaskAssetInvalid(f"invalid task asset association: {exc}") from exc

    parsed: list[ParsedScope] = []
    for index, item in enumerate(inputs):
        try:
            parsed.append(parse_scope_input(item))
        except Exception as exc:  # noqa: BLE001
            raise TaskAssetInvalid(
                f"invalid task asset association: 第 {index + 1} 条范围无效: {exc}"
            ) from exc
    try:
        _validate_parsed_bounds(parsed)
    except Exception as exc:  # noqa: BLE001
        raise TaskAssetInvalid(f"invalid task asset association: {exc}") from exc

    with self.db.transaction() as conn:
        lock_company_scope_mutation(conn)
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=%s AND deleted_at IS NULL)", (task_id,)
        ).fetchone()
        if row is None or not row[0]:
            raise TaskAssetTaskNotFound("task not found")

        scoped = AssetStore(self.db, company=self.company)
        scoped.tx = conn

        for rule in parsed:
            task_scope = TaskScope(task_id=task_id, source="manual", reason=MANUAL_TASK_SCOPE_SUMMARY)
            asset_id = 0
            kind = getattr(rule, "kind", "")
            if kind == "domain":
                task_scope.kind = "root_domain"
                task_scope.domain = getattr(rule, "domain", "")
                row = conn.execute(
                    "SELECT id, %s=ANY(task_ids) FROM assets WHERE type='root_domain' AND domain=%s",
                    (task_id, task_scope.domain),
                ).fetchone()
                already_linked = bool(row[1]) if row else False
                asset_id = scoped.upsert_root_domain(
                    UpsertRootDomainReq(domain=task_scope.domain, task_id=task_id)
                )
                if already_linked:
                    mutation.assets_existing += 1
                else:
                    mutation.assets_linked += 1
            elif kind == "ip":
                task_scope.kind = "ip"
                task_scope.net = getattr(rule, "net", "")
                try:
                    network = ipaddress.ip_network(task_scope.net, strict=False)
                except ValueError as exc:
                    raise TaskAssetInvalid(
                        f"invalid task asset association: 无效 IP: {getattr(rule, 'raw', '')}"
                    ) from exc
                ip_value = str(network.network_address)
                row = conn.execute(
                    "SELECT id, %s=ANY(task_ids) FROM assets WHERE type='ip' AND ip=%s",
                    (task_id, ip_value),
                ).fetchone()
                already_linked = bool(row[1]) if row else False
                asset_id = scoped.upsert_ip(UpsertIPReq(ip=ip_value, task_id=task_id))
                if already_linked:
                    mutation.assets_existing += 1
                else:
                    mutation.assets_linked += 1
            elif kind == "cidr":
                task_scope.kind = "cidr"
                task_scope.net = getattr(rule, "net", "")
            elif kind in ("icp", "keyword"):
                task_scope.kind = kind
                task_scope.value = getattr(rule, "value", "")
            else:
                raise TaskAssetInvalid(
                    f"invalid task asset association: unsupported scope kind {kind!r}"
                )

            if asset_id > 0:
                _set_task_asset_source(
                    scoped, task_id, asset_id, "manual", MANUAL_TASK_SCOPE_SUMMARY, None
                )
            inserted = scoped.upsert_task_scope_result(task_scope)
            if inserted:
                mutation.scopes_added += 1
            else:
                mutation.scopes_existing += 1
    return mutation


def _attach_assets_to_task(
    self: AssetStore, task_id: int, asset_ids: list[int], source_summary: str
) -> TaskAssetMutation:
    """把已有全局资产挂到一个存活任务上。

    **顺序很重要**:UPDATE 会触发 ``trg_assets_task_links``,先用通用
    ``source='system'`` 建出链接行;随后的 INSERT 必须在其后,操作者写的
    ``'manual'`` 才能胜出。两条语句对调会让每次手工挂靠被悄悄降级成 'system'。
    """
    mutation = TaskAssetMutation()
    normalized = normalize_task_asset_ids(asset_ids)
    _source, source_summary = normalize_task_asset_source("manual", source_summary)
    if not source_summary:
        raise TaskAssetInvalid("invalid task asset association: source_summary is required")
    mutation.requested = len(normalized)

    with self.db.transaction() as conn:
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=%s AND deleted_at IS NULL)", (task_id,)
        ).fetchone()
        if row is None or not row[0]:
            raise TaskAssetTaskNotFound("task not found")

        row = conn.execute(
            """
SELECT count(*), count(*) FILTER (WHERE %s=ANY(task_ids))
FROM assets WHERE id=ANY(%s::bigint[])""",
            (task_id, normalized),
        ).fetchone()
        found = int(row[0] or 0) if row else 0
        existing = int(row[1] or 0) if row else 0
        if found != len(normalized):
            raise TaskAssetAssetNotFound("asset not found")

        conn.execute(
            """
UPDATE assets
SET task_ids=CASE WHEN %s=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,%s) END
WHERE id=ANY(%s::bigint[])""",
            (task_id, task_id, normalized),
        )
        conn.execute(
            """
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT %s, id, 'manual', %s FROM assets WHERE id=ANY(%s::bigint[])
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL""",
            (task_id, source_summary, normalized),
        )
        mutation.existing = existing
        mutation.attached = len(normalized) - existing
    return mutation


def _detach_asset_from_task(self: AssetStore, task_id: int, asset_id: int) -> bool:
    """只移除任务关联;全局资产与探索锚点保留。"""
    if task_id <= 0 or asset_id <= 0:
        raise TaskAssetInvalid(
            "invalid task asset association: task and asset ids must be positive"
        )
    row = self.db.fetch_one(
        """
UPDATE assets SET task_ids=array_remove(task_ids,%s)
WHERE id=%s AND %s=ANY(task_ids)
RETURNING id""",
        (task_id, asset_id, task_id),
    )
    if row is None:
        return False
    return int(row[0]) == asset_id


def _hydrate_task_asset_sources(self: AssetStore, task_id: int, assets: list[Any]) -> None:
    """给资产行补上该任务的来源元数据。"""
    if not assets:
        return
    ids = [asset.id for asset in assets]
    by_id = {asset.id: asset for asset in assets}
    rows = self.db.fetch_all(
        """
SELECT asset_id, source, source_summary, source_node_id
FROM task_asset_links
WHERE task_id=%s AND asset_id=ANY(%s::bigint[])""",
        (task_id, ids),
    )
    for row in rows:
        asset = by_id.get(int(row[0]))
        if asset is None:
            continue
        asset.task_source = str(row[1] or "")
        asset.task_source_summary = str(row[2] or "")
        if row[3] is not None:
            asset.task_source_node_id = int(row[3])


def _intent_assets(self: AssetStore, task_id: int) -> list[IntentAsset]:
    """本任务的 worker 目标 + 直接来源任务的不可变目标。

    继承来的**非终态**意图保持隐藏,与既有的 source-aware 会话契约一致。
    """
    rows = self.db.fetch_all(
        """
WITH context AS (
    SELECT task.id AS task_id, task.exploration_id, false AS inherited
    FROM tasks task
    WHERE task.id=%s AND task.deleted_at IS NULL
    UNION ALL
    SELECT source.id, source.exploration_id, true
    FROM task_relations relation
    JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
    WHERE relation.task_id=%s
)
SELECT intent.id, asset.id, asset.type,
       CASE asset.type
         WHEN 'root_domain' THEN COALESCE(asset.domain,'')
         WHEN 'subdomain' THEN COALESCE(asset.domain,'')
         WHEN 'ip' THEN COALESCE(asset.ip,'')
         WHEN 'app' THEN COALESCE(asset.app_name,'')
		 WHEN 'service' THEN COALESCE(NULLIF(asset.url,''), NULLIF(concat_ws(':', COALESCE(NULLIF(asset.domain,''), NULLIF(asset.ip,'')), asset.port::text),''), NULLIF(asset.service_name,''), '#' || asset.id::text)
         WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url,''), '#' || asset.id::text)
         ELSE '#' || asset.id::text
       END,
       COALESCE(link.source,'anchor'),
       COALESCE(NULLIF(link.source_summary,''), '意图在黑板中锚定该资产'),
       link.source_node_id, context.task_id, context.inherited
FROM context
JOIN exploration_nodes intent ON intent.exploration_id=context.exploration_id AND intent.kind='intent'
JOIN exploration_anchors anchor ON anchor.node_id=intent.id
JOIN assets asset ON asset.id=anchor.asset_id
LEFT JOIN task_asset_links link ON link.task_id=context.task_id AND link.asset_id=asset.id
WHERE NOT context.inherited OR intent.state IN ('done','blocked','exhausted','stopped')
ORDER BY context.inherited, intent.id DESC, asset.id""",
        (task_id, task_id),
    )
    return [
        IntentAsset(
            intent_id=int(r[0]),
            asset_id=int(r[1]),
            type=str(r[2] or ""),
            label=str(r[3] or ""),
            source=str(r[4] or ""),
            source_summary=str(r[5] or ""),
            source_node_id=None if r[6] is None else int(r[6]),
            source_task_id=int(r[7]),
            inherited=bool(r[8]),
        )
        for r in rows
    ]


AssetStore.set_task_asset_source = _set_task_asset_source  # type: ignore[attr-defined]
AssetStore.register_task_asset_scopes = _register_task_asset_scopes  # type: ignore[attr-defined]
AssetStore.attach_assets_to_task = _attach_assets_to_task  # type: ignore[attr-defined]
AssetStore.detach_asset_from_task = _detach_asset_from_task  # type: ignore[attr-defined]
AssetStore.hydrate_task_asset_sources = _hydrate_task_asset_sources  # type: ignore[attr-defined]
AssetStore.intent_assets = _intent_assets  # type: ignore[attr-defined]