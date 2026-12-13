"""聊天 @ 引用的候选项搜索。

分页用**上一结果的稳定排序键**(keyset)而不是 offset,所以加载后续页不会反复
跳过前面所有结果。
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

from .db import DB, DbError

#: 可引用的类型集合。
CHAT_MENTION_KINDS = frozenset(
    {"finding", "company", "asset", "endpoint", "ip", "app", "root_domain", "subdomain", "service"}
)


class InvalidChatMentionCursor(DbError):
    """分页位置无效,请重新搜索。"""


@dataclass(slots=True)
class ChatMention:
    """一条轻量搜索结果;详情在发送时再读。"""

    kind: str = ""
    id: int = 0
    label: str = ""
    description: str = ""


@dataclass(slots=True)
class ChatMentionPage:
    """一页结果。"""

    items: list[ChatMention] = field(default_factory=list)
    next_cursor: str = ""


@dataclass(slots=True)
class ChatMentionCursor:
    """keyset 分页游标的解码形态。"""

    id: int = 0
    kind: str = ""
    exact: bool = False
    scope: str = ""
    query: str = ""


def valid_chat_mention_kind(kind: str) -> bool:
    """类型白名单。"""
    return kind in CHAT_MENTION_KINDS


def _escape_like(query: str) -> str:
    """转义 ILIKE 通配符,让用户输入按字面匹配。"""
    return query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_MENTION_SQL = """
SELECT kind, id, left(label, 160), left(description, 240) FROM (
 (SELECT 'finding' AS kind, id, COALESCE(NULLIF(name,''), vulnclass) AS label,
         concat_ws(' · ', severity, status, left(summary, 160)) AS description
  FROM findings WHERE (%s='' OR %s='finding') AND
    (%s='' OR id::text=%s OR concat_ws(' ',name,vulnclass,summary) ILIKE %s)
    AND (%s::bigint=0 OR (id::text=%s)<%s OR ((id::text=%s)=%s AND (id<%s OR (id=%s AND 'finding'>%s))))
  ORDER BY (id::text=%s) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT 'company', id, name, nkey FROM companies
  WHERE (%s='' OR %s='company') AND (%s='' OR id::text=%s OR name ILIKE %s OR nkey ILIKE %s)
    AND (%s::bigint=0 OR (id::text=%s)<%s OR ((id::text=%s)=%s AND (id<%s OR (id=%s AND 'company'>%s))))
  ORDER BY (id::text=%s) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT type, id,
   CASE WHEN type='endpoint' THEN concat_ws(' ',NULLIF(method,''),url)
        ELSE COALESCE(NULLIF(app_name,''),NULLIF(url,''),NULLIF(domain,''),NULLIF(ip,''),NULLIF(bundle_id,''),'资产 #'||id::text) END,
   concat_ws(' · ',type,NULLIF(page_title,''),NULLIF(service_name,''),NULLIF(bundle_id,''),NULLIF(ip,''),port::text)
  FROM assets WHERE (%s='' OR %s='asset' OR type=%s) AND
    (%s='' OR id::text=%s OR concat_ws(' ',domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method) ILIKE %s)
    AND (%s::bigint=0 OR (id::text=%s)<%s OR ((id::text=%s)=%s AND (id<%s OR (id=%s AND type>%s))))
  ORDER BY (id::text=%s) DESC, id DESC LIMIT 21)
) matches ORDER BY (id::text=%s) DESC, id DESC, kind LIMIT 21"""


def _mention_params(kind: str, query: str, pattern: str, after: ChatMentionCursor) -> tuple[Any, ...]:
    """把 6 个逻辑参数按 SQL 里每个 %s 的出现顺序展开。"""
    return (
        # finding 块
        kind, kind,
        query, query, pattern,
        after.id, query, after.exact, query, after.exact, after.id, after.id, after.kind, query,
        # company 块
        kind, kind, query, query, pattern, pattern,
        after.id, query, after.exact, query, after.exact, after.id, after.id, after.kind, query,
        # asset 块
        kind, kind, kind,
        query, query, pattern,
        after.id, query, after.exact, query, after.exact, after.id, after.id, after.kind, query,
        # 外层 ORDER BY (id::text=%s)
        query,
    )


def _search_chat_mentions(self: DB, kind: str, query: str) -> list[ChatMention]:
    """搜索共享目录的候选项(单页)。"""
    return _search_chat_mentions_page(self, kind, query, "").items


def _search_chat_mentions_page(
    self: DB, kind: str, query: str, cursor: str = ""
) -> ChatMentionPage:
    """keyset 分页搜索。"""
    page = ChatMentionPage(items=[])
    if kind and not valid_chat_mention_kind(kind):
        raise DbError("不支持的引用类型")

    after = ChatMentionCursor()
    if cursor:
        if len(cursor) > 2048:
            raise InvalidChatMentionCursor("分页位置无效，请重新搜索")
        try:
            blob = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
            data = json.loads(blob)
        except (ValueError, TypeError) as exc:
            raise InvalidChatMentionCursor("分页位置无效，请重新搜索") from exc
        if (
            not isinstance(data, dict)
            or int(data.get("id") or 0) <= 0
            or not valid_chat_mention_kind(str(data.get("kind") or ""))
            or str(data.get("scope") or "") != kind
            or str(data.get("query") or "") != query
        ):
            raise InvalidChatMentionCursor("分页位置无效，请重新搜索")
        after = ChatMentionCursor(
            id=int(data.get("id") or 0),
            kind=str(data.get("kind") or ""),
            exact=bool(data.get("exact")),
            scope=str(data.get("scope") or ""),
            query=str(data.get("query") or ""),
        )

    pattern = "%" + _escape_like(query) + "%"
    rows = self.fetch_all(_MENTION_SQL, _mention_params(kind, query, pattern, after))
    items = [
        ChatMention(
            kind=str(row[0] or ""),
            id=int(row[1]),
            label=str(row[2] or ""),
            description=str(row[3] or ""),
        )
        for row in rows
    ]
    if len(items) > 20:
        items = items[:20]
        last = items[19]
        blob = json.dumps(
            {
                "id": last.id,
                "kind": last.kind,
                "exact": str(last.id) == query,
                "scope": kind,
                "query": query,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        page.next_cursor = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    page.items = items
    return page


DB.search_chat_mentions = _search_chat_mentions  # type: ignore[attr-defined]
DB.search_chat_mentions_page = _search_chat_mentions_page  # type: ignore[attr-defined]