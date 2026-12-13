"""投递任务的领取与状态流转。

领取用**租约**而非长事务:把行置为 sending 并把 next_attempt_at 推到未来作为
租约到期时间,提交事务后再做网络投递——投递期间不持数据库锁(网络请求可能
耗时数秒,占着行锁会拖垮同库其它写)。

代价是进程崩溃时行会停在 sending,但这是**可自愈**的:租约到期后下一轮领取会
把同一行重新捞起来。重试计数在领取时就 +1,所以崩溃不会造成无限重试。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, DbError
from .notification import (
    NOTIFY_MODE_REALTIME,
    NOTIFY_STATE_FAILED,
    NOTIFY_STATE_PENDING,
    NOTIFY_STATE_SENDING,
    NOTIFY_STATE_SENT,
    NOTIFY_STATE_SKIPPED,
    NotificationChannel,
    scan_notification_channel,
)

#: 一条投递的最大尝试次数(含首次)。定义在这里而非投递引擎里:它是状态机自身的
#: 策略,引擎只是执行者。
MAX_NOTIFY_ATTEMPTS = 3

#: 单个汇总批次一次最多合并多少条投递。
#: 存在的理由是资源:一个汇总周期内可能扫出几万个漏洞,不设上界的话领取会把全部
#: 行读进内存、渲染成一条超长消息,然后被渠道长度上限截掉大半——既浪费内存,
#: 又**静默丢失**被截掉的那些漏洞。设上界后超出部分留在库里成为下一批。
#: 取 500 的依据:渲染成消息后在企微 4096 字节上限内还"有内容可读"的量级。
MAX_DIGEST_BATCH_SIZE = 500


@dataclass(slots=True)
class NotificationDelivery:
    """一条投递任务,含渲染所需的渠道配置与事件快照。"""

    id: int = 0
    event_id: int = 0
    channel_id: int = 0
    state: str = ""
    attempts: int = 0
    next_attempt_at: datetime | None = None
    last_error: str = ""
    batch_id: int | None = None
    created_at: datetime | None = None
    sent_at: datetime | None = None
    snapshot: str = ""          # JSON 文本
    channel: NotificationChannel | None = None
    finding_id: int = 0
    event_kind: str = ""
    channel_name: str = ""
    channel_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "event_id": self.event_id,
            "channel_id": self.channel_id,
            "state": self.state,
            "attempts": self.attempts,
            "last_error": self.last_error,
            "finding_id": str(self.finding_id),
            "event_kind": self.event_kind,
            "channel_name": self.channel_name,
            "channel_kind": self.channel_kind,
        }
        if self.next_attempt_at is not None:
            out["next_attempt_at"] = self.next_attempt_at.isoformat()
        if self.batch_id is not None:
            out["batch_id"] = self.batch_id
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.sent_at is not None:
            out["sent_at"] = self.sent_at.isoformat()
        if self.snapshot:
            try:
                out["snapshot"] = json.loads(self.snapshot)
            except ValueError:
                pass
        return out


NOTIFICATION_DELIVERY_COLS = (
    "d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at,\n"
    "       d.last_error, d.batch_id, d.created_at, d.sent_at"
)


def _joined_delivery_query() -> str:
    """投递行的统一读取形状:投递 + 事件快照 + 渠道配置。

    渲染一条消息三者缺一不可,分开查会写出三次往返。
    """
    return (
        "SELECT " + NOTIFICATION_DELIVERY_COLS + """,
       e.snapshot, e.kind, e.finding_id,
       c.id, c.name, c.kind, c.enabled, c.config, c.mode, c.filter, c.rate_per_min
FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
JOIN notification_channels c ON c.id = d.channel_id"""
    )


def _scan_delivery(row: tuple[Any, ...]) -> NotificationDelivery:
    """扫描 JOINED_DELIVERY_QUERY 的 20 列。"""
    snapshot = row[10]
    if isinstance(snapshot, (bytes, bytearray)):
        snapshot = snapshot.decode("utf-8", "replace")
    # JOINED 查询列序:0-9 投递,10 snapshot,11 kind,12 finding_id,
    # 13-20 渠道(id,name,kind,enabled,config,mode,filter,rate_per_min)
    config = row[17]
    filter_raw = row[19]
    if isinstance(config, (bytes, bytearray)):
        config = config.decode("utf-8", "replace")
    if isinstance(filter_raw, (bytes, bytearray)):
        filter_raw = filter_raw.decode("utf-8", "replace")
    channel = NotificationChannel(
        id=int(row[13]),
        name=str(row[14] or ""),
        kind=str(row[15] or ""),
        enabled=bool(row[16]),
        config=config if isinstance(config, str) else json.dumps(config or {}),
        mode=str(row[18] or ""),
        filter=filter_raw if isinstance(filter_raw, str) else json.dumps(filter_raw or {}),
        rate_per_min=int(row[20] or 0),
    )
    return NotificationDelivery(
        id=int(row[0]),
        event_id=int(row[1]),
        channel_id=int(row[2]),
        state=str(row[3] or ""),
        attempts=int(row[4] or 0),
        next_attempt_at=row[5],
        last_error=str(row[6] or ""),
        batch_id=None if row[7] is None else int(row[7]),
        created_at=row[8],
        sent_at=row[9],
        snapshot=snapshot if isinstance(snapshot, str) else json.dumps(snapshot or {}),
        event_kind=str(row[11] or ""),
        finding_id=int(row[12] or 0),
        channel_name=str(row[14] or ""),
        channel_kind=str(row[15] or ""),
        channel=channel,
    )


def _placeholders(count: int) -> str:
    """生成 count 个 %s 并用逗号连接(对应 placeholders 的 IN (...) 用法)。"""
    return ",".join(["%s"] * count)


def _claim_realtime_deliveries(
    self: DB, channel_id: int, limit: int, lease_seconds: float
) -> list[NotificationDelivery]:
    """领取某渠道一批到期的实时投递。

    **刻意按单个渠道领取**而不是"全局领一批再挑着发":限流闸在投递引擎里按渠道
    维护,只有先知道这个渠道这一轮还能发几条、再去领同样多的行,限流才不会消耗
    重试次数。若反过来先领后弃,被限流挡下的行已经被计过一次 attempts,
    3 次预算会被纯粜等待耗光。

    条件含"租约已过期的 sending"——那是崩溃自愈的落点。lease 必须显著大于单次
    投递的最坏耗时(渠道 HTTP 客户端超时 15 秒),否则同一行会被两个 dispatcher
    同时投递。同时挡掉已停用渠道。
    """
    if limit <= 0:
        return []
    return _claim_deliveries(
        self,
        lease_seconds,
        """SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = %s AND dd.state IN (%s,%s) AND dd.next_attempt_at <= now()
  AND c.enabled AND c.mode = %s
ORDER BY dd.next_attempt_at, dd.id
FOR UPDATE OF dd SKIP LOCKED
LIMIT %s""",
        (channel_id, NOTIFY_STATE_PENDING, NOTIFY_STATE_SENDING, NOTIFY_MODE_REALTIME, limit),
        None,
    )


def _digest_batch_due(self: DB, channel_id: int, min_age_seconds: float) -> bool:
    """该渠道是否已攒够一个到期批次。

    判定依据是**最老投递的年龄**而非墙上时钟:刚建好的渠道不会因为对齐到整点就
    立刻吐出一条只有一条的"汇总",积压很久的批次也不会再白等一轮。
    """
    row = self.fetch_one(
        """SELECT EXISTS (
  SELECT 1 FROM notification_deliveries d
  JOIN notification_channels c ON c.id = d.channel_id
  WHERE d.channel_id = %s AND d.state IN (%s,%s) AND c.enabled
  GROUP BY d.channel_id
  HAVING min(d.created_at) <= now() - make_interval(secs => %s)
)""",
        (channel_id, NOTIFY_STATE_PENDING, NOTIFY_STATE_SENDING, int(min_age_seconds)),
    )
    return bool(row[0]) if row else False


def _claim_digest_batch(
    self: DB, channel_id: int, limit: int, lease_seconds: float
) -> list[NotificationDelivery]:
    """领取某渠道当前到期的待发投递作为汇总批次。

    同批次共享 ``batch_id``,用集合里的最小 id 作批次号。重试时用 COALESCE 保留
    原批次号。按 id 升序取前 N 条:最早产生的先发,积压时不会饥饿。

    ``limit`` 是**内存上界**,这里再夹一道到 MAX_DIGEST_BATCH_SIZE。刻意不接受
    "限流额度"充当批次大小:限流的单位是消息条数(一个批次只发一条消息、
    消耗一个令牌),与"一批装几条漏洞"是两个量纲。曾把每轮请求预算当批次大小,
    结果 rate=20/min 的渠道每批只装 1 条,digest 退化成带汇总文案的实时推送。
    """
    if limit <= 0:
        return []
    size = min(limit, MAX_DIGEST_BATCH_SIZE)

    def post_claim(conn: Any, ids: list[int]) -> None:
        batch_id = min(ids)
        marks = _placeholders(len(ids))
        conn.execute(
            "UPDATE notification_deliveries SET batch_id = COALESCE(batch_id, %s)\n"
            "WHERE id IN (" + marks + ")",
            tuple([batch_id, *ids]),
        )

    return _claim_deliveries(
        self,
        lease_seconds,
        """SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = %s AND dd.state IN (%s,%s) AND dd.next_attempt_at <= now() AND c.enabled
ORDER BY dd.id
FOR UPDATE OF dd SKIP LOCKED
LIMIT %s""",
        (channel_id, NOTIFY_STATE_PENDING, NOTIFY_STATE_SENDING, size),
        post_claim,
    )


def _claim_deliveries(
    self: DB,
    lease_seconds: float,
    select_sql: str,
    select_args: tuple[Any, ...],
    post_claim: Any = None,
) -> list[NotificationDelivery]:
    """执行"选取 + 置 sending 延长租约 + 读取完整行",全在一个事务里。

    ``post_claim`` 是可选的附加步骤(汇总批次用它写 batch_id)。
    """
    with self.transaction() as conn:
        ids = [int(r[0]) for r in conn.execute(select_sql, select_args).fetchall()]
        if not ids:
            return []
        # 置 sending 并把 next_attempt_at 推到未来:这个未来时刻即租约到期时间,
        # "租约未到期"与"未到重试时间"因此共用同一个条件表达,不需要新增列。
        marks = _placeholders(len(ids))
        conn.execute(
            "UPDATE notification_deliveries\n"
            "SET state=%s, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => %s)\n"
            "WHERE id IN (" + marks + ")",
            tuple([NOTIFY_STATE_SENDING, lease_seconds, *ids]),
        )
        if post_claim is not None:
            post_claim(conn, ids)
        rows = conn.execute(
            _joined_delivery_query() + " WHERE d.id IN (" + marks + ") ORDER BY d.id",
            tuple(ids),
        ).fetchall()
        return [_scan_delivery(row) for row in rows]


def _mark_deliveries_sent(self: DB, ids: list[int]) -> None:
    """把一批投递标记为已送达。"""
    if not ids:
        return
    self.exec(
        "UPDATE notification_deliveries\n"
        "SET state=%s, sent_at=now(), last_error='' WHERE id IN (" + _placeholders(len(ids)) + ")",
        tuple([NOTIFY_STATE_SENT, *ids]),
    )


def _reschedule_deliveries(self: DB, ids: list[int], delay_seconds: float, error: str) -> None:
    """退回 pending 并推后重试时间。

    退回 pending 而不是引入新的中间状态,是为了让"还剩几次机会"只由
    MAX_NOTIFY_ATTEMPTS 一处表达,避免状态机分支随重试策略膨胀。
    """
    if not ids:
        return
    self.exec(
        "UPDATE notification_deliveries\n"
        "SET state=%s, next_attempt_at=now()+make_interval(secs => %s), last_error=%s\n"
        "WHERE id IN (" + _placeholders(len(ids)) + ")",
        tuple([NOTIFY_STATE_PENDING, delay_seconds, truncate_notify_error(error), *ids]),
    )


def _defer_deliveries(self: DB, ids: list[int], reason: str) -> None:
    """退回 pending、立即可再领,并**撤销领取时计的那次尝试**。

    用途只有一个:汇总消息按渠道长度上限分段发送时,没装进本条的条目要留到下一批。
    那不是失败,不该消耗重试预算——领取时 attempts 已乐观 +1,这里必须减回去。
    否则 500 条积压按每段 20 条切成 25 段,尾部条目在第 3 段就被判 failed,
    而它们从未出过任何错。

    GREATEST(...,0) 兜住"手工重发清零后又走到这里"的情况,不让计数变负。
    """
    if not ids:
        return
    self.exec(
        "UPDATE notification_deliveries\n"
        "SET state=%s, attempts=GREATEST(attempts-1, 0), next_attempt_at=now(), last_error=%s\n"
        "WHERE id IN (" + _placeholders(len(ids)) + ")",
        tuple([NOTIFY_STATE_PENDING, truncate_notify_error(reason), *ids]),
    )


def _fail_deliveries(self: DB, ids: list[int], error: str) -> None:
    """标记为最终失败,等人工在投递历史里重发。"""
    if not ids:
        return
    self.exec(
        "UPDATE notification_deliveries SET state=%s, last_error=%s WHERE id IN ("
        + _placeholders(len(ids))
        + ")",
        tuple([NOTIFY_STATE_FAILED, truncate_notify_error(error), *ids]),
    )


def _retry_notification_delivery(self: DB, delivery_id: int) -> None:
    """手动重发:重置 pending、清零计数、立即到期。

    清计数是刻意的——人工点"重发"意味着前几次失败的原因已被处理,再拿旧计数
    限制它没有道理。
    """
    affected = self.exec(
        "UPDATE notification_deliveries\n"
        "SET state=%s, attempts=0, next_attempt_at=now(), last_error=''\n"
        "WHERE id=%s AND state IN (%s,%s)",
        (NOTIFY_STATE_PENDING, delivery_id, NOTIFY_STATE_FAILED, NOTIFY_STATE_SKIPPED),
    )
    if affected == 0:
        raise DbError(f"投递 {delivery_id} 不存在或当前状态不允许重发")


@dataclass(slots=True)
class NotificationDeliveryFilter:
    """投递历史的查询条件。"""

    channel_id: int = 0
    state: str = ""
    event_kind: str = ""

    def where(self) -> tuple[str, list[Any]]:
        """构造 WHERE(与计数/列表共用)。"""
        conds: list[str] = []
        args: list[Any] = []
        if self.channel_id > 0:
            args.append(self.channel_id)
            conds.append("d.channel_id=%s")
        if self.state:
            args.append(self.state)
            conds.append("d.state=%s")
        if self.event_kind:
            args.append(self.event_kind)
            conds.append("e.kind=%s")
        if not conds:
            return "", []
        return " WHERE " + " AND ".join(conds), args


def _list_notification_deliveries(
    self: DB, f: NotificationDeliveryFilter, page: int = 0, page_size: int = 0
) -> tuple[list[NotificationDelivery], int]:
    """分页返回投递历史,新的在前。"""
    current = page if page >= 1 else 1
    size = page_size if 0 < page_size <= 200 else 50
    where, args = f.where()

    row = self.fetch_one(
        "SELECT count(*) FROM notification_deliveries d\n"
        "JOIN notification_events e ON e.id = d.event_id" + where,
        tuple(args),
    )
    total = int(row[0] or 0) if row else 0

    rows = self.fetch_all(
        _joined_delivery_query()
        + where
        + " ORDER BY d.id DESC LIMIT %s OFFSET %s",
        tuple([*args, size, (current - 1) * size]),
    )
    return [_scan_delivery(r) for r in rows], total


def truncate_notify_error(message: str) -> str:
    """把错误信息截到列可接受长度(500 字节,按字符边界回退)。

    渠道返回的响应体可能很长(通用 Webhook 打到自建服务时尤甚),不截断会让
    历史列表的载荷膨胀。按字符边界回退避免留下半个 UTF-8 字符。
    """
    limit = 500
    raw = message.encode("utf-8", "surrogatepass")
    if len(raw) <= limit:
        return message
    cut = limit
    while cut > 0 and not _is_utf8_start(raw[cut]):
        cut -= 1
    return raw[:cut].decode("utf-8", "replace") + "…"


def _is_utf8_start(byte: int) -> bool:
    """该字节是否是 UTF-8 字符的首字节。"""
    return byte & 0xC0 != 0x80


DB.claim_realtime_deliveries = _claim_realtime_deliveries  # type: ignore[attr-defined]
DB.digest_batch_due = _digest_batch_due  # type: ignore[attr-defined]
DB.claim_digest_batch = _claim_digest_batch  # type: ignore[attr-defined]
DB.mark_deliveries_sent = _mark_deliveries_sent  # type: ignore[attr-defined]
DB.reschedule_deliveries = _reschedule_deliveries  # type: ignore[attr-defined]
DB.defer_deliveries = _defer_deliveries  # type: ignore[attr-defined]
DB.fail_deliveries = _fail_deliveries  # type: ignore[attr-defined]
DB.retry_notification_delivery = _retry_notification_delivery  # type: ignore[attr-defined]
DB.list_notification_deliveries = _list_notification_deliveries  # type: ignore[attr-defined]