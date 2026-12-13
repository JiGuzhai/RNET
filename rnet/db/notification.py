"""IM 推送:渠道配置与事件层。

**两条不变量**(文件头注释原文),改这个文件必须保持:

1. 写漏洞的事务(``record_finding_tx``)只做一次**盲插**,不读任何通知表、不跑
   过滤。任何在这里引入的读操作都可能因为用户配错的过滤条件而污染甚至中止
   漏洞写入事务。
2. 过滤匹配永不报错:配置畸形一律按「命中」处理。宁可多推,不可漏推。
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .db import DB, DbError

_log = logging.getLogger(__name__)


class NotificationChannelNotFound(DbError):
    """通知渠道不存在。"""


#: 投递状态。
NOTIFY_STATE_PENDING = "pending"   # 待发
NOTIFY_STATE_SENDING = "sending"   # 已被某个 dispatcher 领取,租约未到期
NOTIFY_STATE_SENT = "sent"         # 已送达
NOTIFY_STATE_FAILED = "failed"     # 重试耗尽或永久失败,可手动重发
NOTIFY_STATE_SKIPPED = "skipped"   # 渠道已停用,不再发送

#: 推送模式。
NOTIFY_MODE_REALTIME = "realtime"
NOTIFY_MODE_DIGEST = "digest"


def valid_notify_mode(mode: str) -> bool:
    """推送模式白名单。

    与 ``findings.status`` 同理:不用 DB CHECK,便于后续扩展。
    """
    return mode in (NOTIFY_MODE_REALTIME, NOTIFY_MODE_DIGEST)


@dataclass(slots=True)
class NotificationChannel:
    """一个渠道实例配置。

    ``config`` 与 ``filter`` 保持原始 JSON:解析交给 notify 层,db 层不理解字段含义。

    ``enabled`` 用 ``bool | None`` 区分"没传这个字段"与"显式传 False"——
    前端开关控件只提交被改动的字段。
    """

    id: int = 0
    name: str = ""
    kind: str = ""
    mode: str = ""
    config: str = "{}"          # JSON 文本
    filter: str = "{}"          # JSON 文本
    enabled: bool | None = None
    rate_per_min: int = 0
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def is_enabled(self) -> bool:
        """是否启用;``enabled is None``(未加载)按启用处理。"""
        return self.enabled is None or self.enabled

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "mode": self.mode,
            "config": json.loads(self.config) if self.config else {},
            "filter": json.loads(self.filter) if self.filter else {},
            "rate_per_min": self.rate_per_min,
        }
        if self.enabled is not None:
            out["enabled"] = self.enabled
        if self.created_at is not None:
            out["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at.isoformat()
        return out


@dataclass(slots=True)
class NotificationEvent:
    """一条事件事实。"""

    id: int = 0
    kind: str = ""
    finding_id: int = 0
    snapshot: str = "{}"     # JSON 文本
    created_at: datetime | None = None


#: 渠道列(10 列)。
NOTIFICATION_CHANNEL_COLS = (
    "id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at"
)


def scan_notification_channel(row: tuple[Any, ...]) -> NotificationChannel:
    """扫描渠道行。"""
    config = row[4]
    filter_raw = row[6]
    if isinstance(config, (bytes, bytearray)):
        config = config.decode("utf-8", "replace")
    if isinstance(filter_raw, (bytes, bytearray)):
        filter_raw = filter_raw.decode("utf-8", "replace")
    return NotificationChannel(
        id=int(row[0]),
        name=str(row[1] or ""),
        kind=str(row[2] or ""),
        enabled=bool(row[3]),
        config=config if isinstance(config, str) else json.dumps(config or {}),
        mode=str(row[5] or ""),
        filter=filter_raw if isinstance(filter_raw, str) else json.dumps(filter_raw or {}),
        rate_per_min=int(row[7] or 0),
        created_at=row[8],
        updated_at=row[9],
    )


def _list_notification_channels(self: DB) -> list[NotificationChannel]:
    """全部渠道,启用的在前、同级按 id。

    排序放在 SQL 里,让 UI 与 dispatcher 看到同一个稳定顺序。
    """
    rows = self.fetch_all(
        "SELECT " + NOTIFICATION_CHANNEL_COLS + " FROM notification_channels\n"
        "ORDER BY enabled DESC, id"
    )
    return [scan_notification_channel(row) for row in rows]


def _notification_channel_by_id(self: DB, channel_id: int) -> NotificationChannel:
    """取单个渠道。"""
    row = self.fetch_one(
        "SELECT " + NOTIFICATION_CHANNEL_COLS + " FROM notification_channels WHERE id=%s",
        (channel_id,),
    )
    if row is None:
        raise NotificationChannelNotFound("通知渠道不存在")
    return scan_notification_channel(row)


def _save_notification_channel(self: DB, channel: NotificationChannel) -> int:
    """新建或更新一个渠道。

    **不对 rate_per_min=0 做任何加工**:0 是合法配置,含义是"不限流"。
    曾写成 ``if <= 0 then 默认值``,结果把"显式设 0"也吞掉了——文档/UI/takeTokens
    都把 0 解释为不限流,唯独这里悄悄改成 20 或 100,操作者以为放开了实际被卡着。
    "未指定"与"显式 0"只有调用方知道,默认值由 server 层在字段缺省时填。
    """
    mode = channel.mode or NOTIFY_MODE_REALTIME
    if channel.rate_per_min < 0:
        raise DbError("限流值不能为负")
    config = channel.config or "{}"
    filter_raw = channel.filter or "{}"
    enabled = channel.is_enabled()

    if channel.id == 0:
        row = self.fetch_one(
            """INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (channel.name, channel.kind, enabled, config, mode, filter_raw, channel.rate_per_min),
        )
        if row is None:
            raise DbError("save notification channel: RETURNING 没有返回 id")
        return int(row[0])

    affected = self.exec(
        """UPDATE notification_channels
SET name=%s, kind=%s, enabled=%s, config=%s, mode=%s, filter=%s, rate_per_min=%s
WHERE id=%s""",
        (
            channel.name,
            channel.kind,
            enabled,
            config,
            mode,
            filter_raw,
            channel.rate_per_min,
            channel.id,
        ),
    )
    if affected == 0:
        raise NotificationChannelNotFound("通知渠道不存在")
    return channel.id


def _set_notification_channel_enabled(self: DB, channel_id: int, enabled: bool) -> None:
    """切换启停。

    停用时把尚未发出的投递一并标 skipped:否则重新启用后会突然收到一批
    "停用期间积压"的旧漏洞,时效已失且容易被误判成新增。
    """
    with self.transaction() as conn:
        cursor = conn.execute(
            "UPDATE notification_channels SET enabled=%s WHERE id=%s", (enabled, channel_id)
        )
        if cursor.rowcount == 0:
            raise NotificationChannelNotFound("通知渠道不存在")
        if not enabled:
            conn.execute(
                """UPDATE notification_deliveries SET state=%s, last_error=%s
WHERE channel_id=%s AND state IN (%s,%s)""",
                (
                    NOTIFY_STATE_SKIPPED,
                    "渠道已停用",
                    channel_id,
                    NOTIFY_STATE_PENDING,
                    NOTIFY_STATE_SENDING,
                ),
            )


def _delete_notification_channel(self: DB, channel_id: int) -> None:
    """删除渠道;投递历史随外键级联删除。"""
    if self.exec("DELETE FROM notification_channels WHERE id=%s", (channel_id,)) == 0:
        raise NotificationChannelNotFound("通知渠道不存在")


def record_notification_event_tx(
    conn: Any, kind: str, finding_id: int, snapshot: Any
) -> bool:
    """在调用方事务里**尽力**写入一条推送事件。

    这是漏洞写入路径上**唯一**的通知相关改动:一次 INSERT,不读表、不认识渠道、
    不跑过滤。

    为什么用 SAVEPOINT:PG 里事务内任一语句报错会让整个事务进入 aborted,
    此后所有语句(含 COMMIT)一律失败。"忽略这条 INSERT 的错误、让调用方继续提交"
    在 PG 里做不到——除非用保存点把错误隔离在这一条语句上。

    为什么整笔回滚是错的:推送是便利功能,漏洞记录才是产品本身。通知表的问题
    (旧库未迁移、磁盘瞬时故障)不该让高危漏洞存不进库。所以隔离错误、记日志、
    返回 False,让漏洞写入照常提交——代价是丢掉这一条推送。返回 bool 而非
    error 是刻意的:调用方不该把它当作会影响写入成败的错误。
    """
    try:
        raw = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        _log.warning("[notify] 序列化推送事件失败 finding=%s: %s", finding_id, exc)
        return False
    try:
        conn.execute("SAVEPOINT notify_event")
    except Exception as exc:  # noqa: BLE001
        _log.warning("[notify] 建立保存点失败 finding=%s: %s", finding_id, exc)
        return False
    try:
        conn.execute(
            "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES(%s,%s,%s)",
            (kind, finding_id, raw),
        )
    except Exception as exc:  # noqa: BLE001
        _log.warning("[notify] 写入推送事件失败 finding=%s(漏洞记录不受影响): %s", finding_id, exc)
        # 回滚到保存点,把事务从 aborted 状态里救回来
        try:
            conn.execute("ROLLBACK TO SAVEPOINT notify_event")
        except Exception as rb_exc:  # noqa: BLE001
            _log.warning("[notify] 回滚到保存点失败 finding=%s: %s", finding_id, rb_exc)
        return False
    try:
        # 释放保存点,避免长事务里积攒无用的保存点
        conn.execute("RELEASE SAVEPOINT notify_event")
    except Exception:  # noqa: BLE001 —— 释放失败不影响事件已写入的事实
        pass
    return True


def _add_notification_event(self: DB, kind: str, finding_id: int, snapshot: Any) -> int:
    """独立事务版本(供不在既有事务里的调用点,如"发送测试消息")。"""
    try:
        raw = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise DbError(f"序列化通知事件快照失败: {exc}") from exc
    row = self.fetch_one(
        """INSERT INTO notification_events(kind,finding_id,snapshot) VALUES(%s,%s,%s) RETURNING id""",
        (kind, finding_id, raw),
    )
    if row is None:
        raise DbError("add notification event: RETURNING 没有返回 id")
    return int(row[0])


DB.list_notification_channels = _list_notification_channels  # type: ignore[attr-defined]
DB.notification_channel_by_id = _notification_channel_by_id  # type: ignore[attr-defined]
DB.save_notification_channel = _save_notification_channel  # type: ignore[attr-defined]
DB.set_notification_channel_enabled = _set_notification_channel_enabled  # type: ignore[attr-defined]
DB.delete_notification_channel = _delete_notification_channel  # type: ignore[attr-defined]
DB.add_notification_event = _add_notification_event  # type: ignore[attr-defined]
# ================================================================
# 本段:fan-out、资产展示名、状态变更联动、统计快照。

from .finding_traffic import _with_evidence_tx


def _match_filter(channel_filter: Any, snapshot: dict[str, Any]) -> bool:
    """渠道过滤匹配。对应 ``notify.Match(notify.ParseFilter(...), snap)``。

    ``notify`` 包尚未翻译,这里按该文件头的第二条不变量退化为**永远命中**:
    「过滤匹配永不报错:配置畸形一律按『命中』处理。宁可多推,不可漏推。」

    接入真实现后本函数应直接委托给它;在此之前宁可多推一条,也不漏推。
    """
    return True


def _list_enabled_notification_channels_tx(conn: Any) -> list[NotificationChannel]:
    """事务内取启用中的渠道。

    数量很少,不分页也不加缓存——缓存会引入"改了配置何时生效"的时序问题。
    """
    rows = conn.execute(
        """SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id"""
    ).fetchall()
    out: list[NotificationChannel] = []
    for row in rows:
        config = row[3]
        filter_raw = row[5]
        if isinstance(config, (bytes, bytearray)):
            config = config.decode("utf-8", "replace")
        if isinstance(filter_raw, (bytes, bytearray)):
            filter_raw = filter_raw.decode("utf-8", "replace")
        out.append(
            NotificationChannel(
                id=int(row[0]),
                name=str(row[1] or ""),
                kind=str(row[2] or ""),
                enabled=True,
                config=config if isinstance(config, str) else json.dumps(config or {}),
                mode=str(row[4] or ""),
                filter=filter_raw if isinstance(filter_raw, str) else json.dumps(filter_raw or {}),
                rate_per_min=int(row[6] or 0),
            )
        )
    return out


def _fan_out_pending_events(self: DB, limit: int = 0) -> tuple[int, int]:
    """把未分派的漏洞事件按当前启用渠道展开成投递任务。

    返回 (本轮事件数, 新建投递数)。整轮在一个事务里,事件用
    ``FOR UPDATE SKIP LOCKED`` 领取,多进程同时跑也各自领到不同的行。

    过滤匹配**刻意放在应用侧而非 SQL**:渠道过滤条件是一组可选字段的 JSONB,
    用 SQL 表达六种组合会让查询难维护;而渠道数量是"人手配的几条",全量加载后
    在内存里逐条比对更快也更好测。

    未命中任何渠道的事件**同样**标记 fanned_out ——否则它会永远留在待分派集合里,
    每个 tick 被重扫一遍。
    """
    size = 200 if limit <= 0 else limit
    with self.transaction() as conn:
        channels = _list_enabled_notification_channels_tx(conn)
        rows = conn.execute(
            """SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT %s""",
            (size,),
        ).fetchall()

        events: list[NotificationEvent] = []
        parsed_snaps: list[dict[str, Any]] = []
        for row in rows:
            raw = row[3]
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8", "replace")
            event = NotificationEvent(
                id=int(row[0]),
                kind=str(row[1] or ""),
                finding_id=int(row[2] or 0),
                snapshot=raw if isinstance(raw, str) else json.dumps(raw or {}),
            )
            # 快照是我们自己写的,理论上必定可解析;解析失败不阻断投递流程,
            # 但这条事件会因字段全空而被所有带过滤条件的渠道跳过。
            try:
                snap = json.loads(event.snapshot) if event.snapshot else {}
            except ValueError:
                snap = {}
            if not isinstance(snap, dict):
                snap = {}
            # kind 以行内值为准:快照里那份是渲染用的副本,可能被旧版本写过
            snap["kind"] = event.kind
            events.append(event)
            parsed_snaps.append(snap)

        if not events:
            return 0, 0

        to_insert: list[tuple[int, int]] = []
        for index, snap in enumerate(parsed_snaps):
            for channel in channels:
                if not _match_filter(channel.filter, snap):
                    continue
                to_insert.append((events[index].id, channel.id))

        if to_insert:
            values = ",".join(["(%s,%s)"] * len(to_insert))
            args: list[Any] = []
            for event_id, channel_id in to_insert:
                args.extend([event_id, channel_id])
            conn.execute(
                "INSERT INTO notification_deliveries(event_id,channel_id) VALUES " + values,
                tuple(args),
            )

        # 标记本轮事件已分派(未命中任何渠道的也一起标记)
        ids = [event.id for event in events]
        marks = ",".join(["%s"] * len(ids))
        conn.execute(
            "UPDATE notification_events SET fanned_out=true WHERE id IN (" + marks + ")",
            tuple(ids),
        )
        return len(events), len(to_insert)


def _notification_asset_names(self: DB, ids: list[int]) -> list[str]:
    """把资产 id 解析成简短展示名。

    返回顺序与入参一致、长度可能小于入参(不存在的 id 跳过)。保持入参顺序是为了
    让同一条漏洞的消息在多次投递里资产顺序稳定——否则重试后看到次序变了,
    会被误读成"资产变了"。
    """
    if not ids:
        return []
    marks = ",".join(["%s"] * len(ids))
    rows = self.fetch_all(
        "SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN ("
        + marks
        + ")",
        tuple(ids),
    )
    labels: dict[int, str] = {}
    for row in rows:
        labels[int(row[0])] = asset_display_name(
            str(row[1] or ""),
            str(row[2] or ""),
            str(row[3] or ""),
            str(row[4] or ""),
            str(row[5] or ""),
            str(row[6] or ""),
        )
    out: list[str] = []
    seen: set[int] = set()
    for asset_id in ids:
        if asset_id in seen:
            continue
        seen.add(asset_id)
        label = labels.get(asset_id)
        if label:
            out.append(label)
    return out


def asset_display_name(
    typ: str, domain: str, ip: str, url: str, app_name: str, bundle_id: str
) -> str:
    """按资产类型挑最具辨识度的标识。

    兜底返回**空串**,由调用方决定怎么呈现"名字取不到的资产"——本函数不臆造
    占位符,否则「资产#42」这种噪音会混进推送消息,读者还以为是真实域名。
    """
    def pick(*values: str) -> str:
        for value in values:
            if value.strip():
                return value
        return ""

    if typ in ("root_domain", "subdomain"):
        return domain
    if typ == "ip":
        return ip
    if typ == "app":
        return pick(app_name, bundle_id)
    if typ in ("service", "endpoint"):
        return pick(url, domain, ip)
    return pick(domain, ip, url, app_name)


def set_finding_status_tx(
    conn: Any, finding_id: int, status: str
) -> tuple[str, bool, bool, bool]:
    """在调用方事务内更新状态并登记状态变更事件。

    返回 (from, found, changed, notified)。

    抽成事务级函数是为了让所有改状态的路径共用同一套语义——此前只有
    ``patchFinding`` 走带通知的版本,而**复测结论为"已修复"时**是直接写库的,
    于是配了 ``on_status_change`` 的渠道对这类流转完全收不到推送。
    """
    row = conn.execute(
        "SELECT vulnclass, name, severity, summary, task_id, asset_ids, status "
        "FROM findings WHERE id=%s FOR UPDATE",
        (finding_id,),
    ).fetchone()
    if row is None:
        return "", False, False, False
    vulnclass = str(row[0] or "")
    name = str(row[1] or "")
    severity = str(row[2] or "")
    summary = str(row[3] or "")
    task_id = None if row[4] is None else int(row[4])
    asset_ids_raw = row[5]
    from_status = str(row[6] or "")
    if from_status == status:
        # 状态没有真的变化就不登记事件:重复提交、幂等重放都不该产生推送噪音
        return from_status, True, False, False
    conn.execute("UPDATE findings SET status=%s WHERE id=%s", (status, finding_id))

    # psycopg 读 jsonb 会直接给出 list（也可能给 dict）；只有老数据/字符串
    # 才需要 json.loads。之前只处理 bytes/str，对 list 调 json.loads 会抛
    # TypeError 把整个「fixed 收尾」事务回滚，复测卡在 running。
    if isinstance(asset_ids_raw, (bytes, bytearray)):
        asset_ids_raw = asset_ids_raw.decode("utf-8", "replace")
    if isinstance(asset_ids_raw, (list, tuple)):
        assets = list(asset_ids_raw)
    elif isinstance(asset_ids_raw, dict):
        raw_list = asset_ids_raw.get("asset_ids") or asset_ids_raw.get("ids") or []
        assets = list(raw_list) if isinstance(raw_list, (list, tuple)) else []
    elif isinstance(asset_ids_raw, str):
        try:
            parsed = json.loads(asset_ids_raw) if asset_ids_raw else []
        except (TypeError, ValueError):
            parsed = []
        assets = list(parsed) if isinstance(parsed, (list, tuple)) else []
    else:
        assets = []
    clean_assets: list[int] = []
    for item in assets:
        try:
            clean_assets.append(int(item))
        except (TypeError, ValueError):
            continue

    notified = record_notification_event_tx(
        conn,
        "finding_status_changed",
        finding_id,
        {
            "kind": "finding_status_changed",
            "finding_id": finding_id,
            "task_id": task_id or 0,
            "vulnclass": vulnclass,
            "name": name,
            "severity": severity,
            "summary": summary,
            "asset_ids": clean_assets,
            "from_status": from_status,
            "to_status": status,
        },
    )
    return from_status, True, True, notified


def _set_finding_status_with_notify(
    self: DB, finding_id: int, status: str
) -> tuple[str, bool, bool]:
    """更新漏洞处置状态并登记状态变更推送。

    返回 (from, found, notified)。三条刻意行为:
      - 状态未实际变化时不登记事件;
      - 漏洞不存在时 found=False 且不做任何写入(调用方翻译成 404);
      - 事件登记失败**不影响**状态更新,notified=False 时状态已经改成功。
    """
    state: dict[str, Any] = {"from": "", "found": False, "notified": False}

    def run(conn: Any) -> None:
        from_status, found, _changed, notified = set_finding_status_tx(conn, finding_id, status)
        state["from"] = from_status
        state["found"] = found
        state["notified"] = notified

    _with_evidence_tx(self, run)
    return state["from"], state["found"], state["notified"]


@dataclass(slots=True)
class NotificationStats:
    """通知页顶部的概览计数。"""

    channels: int = 0
    channels_on: int = 0
    pending: int = 0
    failed: int = 0
    sent_today: int = 0
    backlog_age_ms: int = 0     # 最老的待发投递距今毫秒数


def _notification_stats_snapshot(self: DB) -> NotificationStats:
    """汇总通知系统健康度。

    ``backlog_age_ms`` 是"推送是不是卡住了"最直接的指标——比 pending 计数有用得多,
    因为"积压 3 条"和"积压 3 条"的差别可以是从 3 秒到 3 小时。
    """
    row = self.fetch_one(
        """SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN (%s,%s)),
    (SELECT count(*) FROM notification_deliveries WHERE state=%s),
    (SELECT count(*) FROM notification_deliveries WHERE state=%s AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=%s), 0)::bigint""",
        (
            NOTIFY_STATE_PENDING,
            NOTIFY_STATE_SENDING,
            NOTIFY_STATE_FAILED,
            NOTIFY_STATE_SENT,
            NOTIFY_STATE_PENDING,
        ),
    )
    if row is None:
        raise DbError("notification stats: 聚合查询没有返回行")
    return NotificationStats(
        channels=int(row[0] or 0),
        channels_on=int(row[1] or 0),
        pending=int(row[2] or 0),
        failed=int(row[3] or 0),
        sent_today=int(row[4] or 0),
        backlog_age_ms=int(row[5] or 0),
    )


DB.fan_out_pending_events = _fan_out_pending_events  # type: ignore[attr-defined]
DB.notification_asset_names = _notification_asset_names  # type: ignore[attr-defined]
DB.set_finding_status_with_notify = _set_finding_status_with_notify  # type: ignore[attr-defined]
DB.notification_stats_snapshot = _notification_stats_snapshot  # type: ignore[attr-defined]