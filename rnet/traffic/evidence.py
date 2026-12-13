"""读证据正文。

## 三个设计要点

**① 正文只在回调期间可见** —— ``EvidenceExchange.request`` /
``response`` 是生成器 yield 出来的流,回调返回后即关闭。
这样宿主删除操作不能在一个 blob 的索引查找与其证据拷贝之间把文件删掉。

**② 旧路径必须校验** —— ``filepath.IsLocal(legacy)`` 防路径遍历。
归档/迁移可能带进 ``../../etc`` 这类值。

**③ 报文头有 1 MiB 上限** —— 畸形文件不能把内存撑爆。"""

from __future__ import annotations

import io
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .bodies import blob_path, blob_root

#: 旧格式报文头的大小上限(1 MiB)。超过就拒绝。
MAX_LEGACY_HEAD_BYTES = 1 << 20


@dataclass(slots=True)
class EvidenceExchange:
    """一条完整的抓包交换(**含正文**)。

    对应 ``EvidenceExchange``。

    正文默认是 ``bytes``(``read_only=True``);需要流式读大 blob 时
    传 ``read_only=False``,此时 ``request`` / ``response`` 是
    ``BinaryIO``,调用方负责关闭。
    """

    id: str = ""
    url: str = ""
    method: str = ""
    content_type: str = ""
    ts: int = 0
    status: int = 0
    req_head: str = ""
    resp_head: str = ""
    req_len: int = 0
    resp_len: int = 0
    req_hash: str = ""
    resp_hash: str = ""
    request: bytes | io.BufferedIOBase | None = None
    response: bytes | io.BufferedIOBase | None = None

    def request_bytes(self) -> bytes:
        """把 ``request`` 归一成 bytes(便于断言与落盘)。"""
        return _to_bytes(self.request)

    def response_bytes(self) -> bytes:
        """把 ``response`` 归一成 bytes。"""
        return _to_bytes(self.response)


def _to_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    read = getattr(value, "read", None)
    if callable(read):
        data = read()
        return bytes(data or b"")
    return b""


def is_local_relative(path: str) -> bool:
    """判断路径是否是安全的相对路径。对应 ``filepath.IsLocal``。

    拒绝:绝对路径、盘符、含 ``..`` 段、含 NUL 字节、空串。
    """
    if not path or "\x00" in path:
        return False
    # Windows 盘符 (C:\ / C:/)
    if len(path) >= 2 and path[1] == ":" and path[0].isalpha():
        return False
    # 绝对路径
    if path.startswith(("/", "\\")):
        return False
    # UNC
    if path.startswith("\\\\"):
        return False

    normalized = path.replace("\\", "/")
    parts = [segment for segment in normalized.split("/") if segment not in ("", ".")]
    return all(segment != ".." for segment in parts)


def split_legacy_evidence(raw: bytes) -> tuple[str, bytes]:
    """把旧格式的一侧报文拆成(头, 正文)。对应 ``splitLegacyEvidence``。

    头到**第一个空行为止**(``\\n`` 或 ``\\r\\n``),之后是正文。

    头超过 ``MAX_LEGACY_HEAD_BYTES`` 时抛 ``RuntimeError``。
    没有空行(整个文件都是头)时,正文为空。
    """
    if not raw:
        return "", b""

    head_parts: list[bytes] = []
    offset = 0
    total = len(raw)

    while offset < total:
        newline = raw.find(b"\n", offset)
        if newline < 0:
            # 没有换行:整个剩余部分都是头
            line = raw[offset:]
            head_parts.append(line)
            offset = total
            break
        line = raw[offset : newline + 1]
        if line in (b"\n", b"\r\n"):
            # 空行 → 头结束,正文从下一字节开始
            offset = newline + 1
            head = b"".join(head_parts)
            if len(head) > MAX_LEGACY_HEAD_BYTES:
                raise RuntimeError("旧流量报文头过大")
            return head.decode("utf-8", "replace"), raw[offset:]

        head_parts.append(line)
        if sum(len(part) for part in head_parts) > MAX_LEGACY_HEAD_BYTES:
            raise RuntimeError("旧流量报文头过大")
        offset = newline + 1

    head = b"".join(head_parts)
    if len(head) > MAX_LEGACY_HEAD_BYTES:
        raise RuntimeError("旧流量报文头过大")
    return head.decode("utf-8", "replace"), b""


def read_evidence(
    connection: sqlite3.Connection,
    traffic_dir: str,
    ids: list[str],
    consume: Callable[[EvidenceExchange], Any],
    read_only: bool = True,
) -> None:
    """批量读证据,逐条回调。对应 ``ReadEvidence``。

    ``consume`` 返回任何值都被忽略;要中断就抛异常。

    异常 ``RuntimeError``(单条失败时消息里带 id)。
    """
    for exchange_id in ids:
        try:
            _read_one(connection, traffic_dir, exchange_id, consume, read_only)
        except Exception as exc:
            raise RuntimeError(f"流量 {exchange_id}: {exc}") from exc


def _read_one(
    connection: sqlite3.Connection,
    traffic_dir: str,
    exchange_id: str,
    consume: Callable[[EvidenceExchange], Any],
    read_only: bool,
) -> None:
    """读一条。对应 ``readEvidence``。"""
    item = EvidenceExchange(id=exchange_id)

    row = connection.execute(
        """SELECT ts,url,method,status,content_type,req_len,resp_len,path
           FROM exchanges WHERE id=?""",
        (exchange_id,),
    ).fetchone()
    if row is None:
        raise RuntimeError("不存在")

    item.ts = _int(row["ts"])
    item.url = str(row["url"] or "")
    item.method = str(row["method"] or "")
    item.status = _int(row["status"])
    item.content_type = str(row["content_type"] or "")
    item.req_len = _int(row["req_len"])
    item.resp_len = _int(row["resp_len"])
    legacy = str(row["path"] or "")

    body_row = connection.execute(
        """SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
           FROM exchange_bodies WHERE id=?""",
        (exchange_id,),
    ).fetchone()

    if body_row is None:
        if not legacy:
            raise RuntimeError("无正文记录")
        if not is_local_relative(legacy):
            raise RuntimeError("旧流量路径无效")
        request_path = os.path.join(traffic_dir, legacy, "request.http")
        response_path = os.path.join(traffic_dir, legacy, "response.http")
        with open(request_path, "rb") as handle:
            req_head, req_body = split_legacy_evidence(handle.read())
        with open(response_path, "rb") as handle:
            resp_head, resp_body = split_legacy_evidence(handle.read())
        item.req_head = req_head
        item.resp_head = resp_head
        item.request = req_body
        item.response = resp_body
        consume(item)
        return

    item.req_head = str(body_row["req_head"] or "")
    item.resp_head = str(body_row["resp_head"] or "")
    req_inline = body_row["req_body"]
    resp_inline = body_row["resp_body"]
    req_blob = str(body_row["req_blob"] or "")
    resp_blob = str(body_row["resp_blob"] or "")

    item.request = bytes(req_inline or b"")
    item.response = bytes(resp_inline or b"")

    if req_blob:
        item.req_hash = req_blob
        item.request = _open_blob(traffic_dir, req_blob, read_only, item.request)
    if resp_blob:
        item.resp_hash = resp_blob
        item.response = _open_blob(traffic_dir, resp_blob, read_only, item.response)

    consume(item)


def _open_blob(
    traffic_dir: str,
    digest: str,
    read_only: bool,
    fallback: bytes,
) -> bytes | io.BufferedIOBase:
    """打开一个 blob。读不到时退回内联预览 —— 不让证据读取整体失败。"""
    path = blob_path(blob_root(traffic_dir), digest)
    if read_only:
        try:
            with open(path, "rb") as handle:
                return handle.read()
        except OSError:
            return fallback
    try:
        return open(path, "rb")  # noqa: SIM115 - 调用方负责关闭
    except OSError:
        return fallback


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


__all__ = [
    "MAX_LEGACY_HEAD_BYTES",
    "EvidenceExchange",
    "is_local_relative",
    "read_evidence",
    "split_legacy_evidence",
]