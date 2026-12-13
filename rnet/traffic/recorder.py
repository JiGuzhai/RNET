"""把一次抓包交换写进索引与正文表。

## 写入顺序(有讲究)

1. 先做 spill(blob 落盘是文件系统 IO,不能待在 SQLite 写锁里)
2. 再开事务写 exchanges / exchange_bodies / blob_refs / ex_fts

任何一步失败都回滚,并记日志 —— **不抛异常**。抓包失败不该让被测请求失败,
这是 Go 的原始语义(``record`` 没有返回值,全是 ``log.Printf`` + ``return``)。"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .bodies import blob_root, null_if_empty, request_header_lines, spill

log = logging.getLogger(__name__)


@dataclass(slots=True)
class Request:
    """一次请求。字段对齐 ``mproxy.Request``。"""

    method: str = "GET"
    url: str = ""
    proto: str = "HTTP/1.1"
    header: dict[str, list[str]] = field(default_factory=dict)
    body: bytes = b""
    #: 原始正文长度(未截断前)。0 表示未知,录制时按 Content-Length/实际长度推导。
    total_length: int = 0

    def header_get(self, name: str) -> str:
        """取第一个同名头的值(大小写不敏感)。"""
        target = name.lower()
        for key, values in self.header.items():
            if key.lower() == target and values:
                return values[0]
        return ""


@dataclass(slots=True)
class Response:
    """一次响应。字段对齐 ``mproxy.Response``。"""

    status_code: int = 200
    header: dict[str, list[str]] = field(default_factory=dict)
    body: bytes = b""
    #: 原始正文长度(未截断前)。0 表示未知,录制时按 Content-Length/实际长度推导。
    total_length: int = 0

    def header_get(self, name: str) -> str:
        """取第一个同名头的值。"""
        target = name.lower()
        for key, values in self.header.items():
            if key.lower() == target and values:
                return values[0]
        return ""


@dataclass(slots=True)
class Flow:
    """一次完整的请求/响应交换。字段对齐 ``mproxy.Flow``。"""

    request: Request = field(default_factory=Request)
    response: Response = field(default_factory=Response)
    #: 录制时实际连接的目标协议。当前 Python 代理只与目标协商 h1。
    target_proto: str = "HTTP/1.1"


def host_of(url: str) -> str:
    """从 URL 取主机名。对应 ``f.Request.URL.Hostname()``。"""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def request_uri(url: str) -> str:
    """取请求行里的 path?query。对应 ``f.Request.URL.RequestURI()``。"""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "/"
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return target


def _declared_length(value: Any) -> int:
    """把 Content-Length / total_length 统一成非负整数；非法值按 0(未知)。"""
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return number if number > 0 else 0


class Recorder:
    """把 ``Flow`` 写进 SQLite。

    与 ``Traffic`` 的对应关系:ARTEX 里 ``record`` 是 ``*Traffic`` 的方法,
    依赖 ``t.dir``(blob 根)、``t.db``、``t.seq``(序号)、``t.wmu``(写锁)、
    ``t.fts``。这里把这些全放进构造参数,便于独立测试与注入。
    """

    def __init__(
        self,
        connection: sqlite3.Connection,
        traffic_dir: str,
        fts_enabled: bool = False,
    ) -> None:
        self.connection = connection
        self.traffic_dir = traffic_dir
        self.fts_enabled = fts_enabled
        #: 序号,用于让同一秒内的 id 不冲突。
        self._seq = 0
        #: 写锁。ARTEX 用它在 ``record`` 与 ``DeleteHost`` 之间互斥 ——
        #: blob 写入与索引写入必须在同一个临界区里,否则 GC 会删掉
        #: 刚被引用上的 blob。
        self.lock = threading.Lock()

    def next_id(self, now: float | None = None) -> str:
        """生成交换 id:``<unix>-<序号04d>``。对应 ``fmt.Sprintf("%d-%04d", ...)``。"""
        timestamp = int(now if now is not None else time.time())
        with self.lock:
            self._seq += 1
            seq = self._seq
        return f"{timestamp}-{seq % 10000:04d}"

    def record(
        self,
        flow: Flow,
        template_path: Any = None,
        now: float | None = None,
    ) -> str | None:
        """记录一次交换。对应 ``record``。

        返回写入的 id;失败返回 ``None``(只记日志,不抛)。

        ``template_path`` 是 ``db/nkey.py`` 的 ``template_path``;
        不传时用 ``url`` 的 path,不做模板化。
        """
        request = flow.request
        response = flow.response

        host = host_of(request.url)
        method = request.method
        if template_path is not None:
            try:
                tmpl = template_path(urlsplit(request.url).path or "/")
            except Exception:  # noqa: BLE001
                tmpl = urlsplit(request.url).path or "/"
        else:
            tmpl = urlsplit(request.url).path or "/"

        exchange_id = self.next_id(now)
        timestamp = int(now if now is not None else time.time())

        content_type = response.header_get("Content-Type")
        url = request.url
        req_total = _declared_length(request.total_length) or _declared_length(
            request.header_get("Content-Length")
        ) or len(request.body)
        resp_total = _declared_length(response.total_length) or _declared_length(
            response.header_get("Content-Length")
        ) or len(response.body)
        req_truncated = 1 if req_total > len(request.body) else 0
        resp_truncated = 1 if resp_total > len(response.body) else 0
        client_proto = str(request.proto or "HTTP/1.1")
        target_proto = str(getattr(flow, "target_proto", "") or "HTTP/1.1")
        req_head = (
            f"{method} {request_uri(url)} {request.proto}\n"
            f"{request_header_lines(request.header, host=host)}"
        )
        resp_head = f"HTTP {response.status_code}\n" + _header_lines(response.header)

        with self.lock:
            # 正文先 spill:blob 写入是文件系统活儿,不能待在 SQLite 写锁里
            req_body = spill(
                request.body,
                request.header_get("Content-Type"),
                blob_root(self.traffic_dir),
            )
            resp_body = spill(response.body, content_type, blob_root(self.traffic_dir))

            try:
                cursor = self.connection.cursor()
                try:
                    cursor.execute("BEGIN")
                    cursor.execute(
                        """INSERT OR REPLACE INTO exchanges
                           (id,ts,host,method,url_template,url,status,content_type,
                            req_len,resp_len,path)
                           VALUES(?,?,?,?,?,?,?,?,?,?,'')""",
                        (
                            exchange_id,
                            timestamp,
                            host,
                            method,
                            tmpl,
                            url,
                            response.status_code,
                            content_type,
                            len(request.body),
                            len(response.body),
                        ),
                    )
                    rowid = cursor.lastrowid

                    cursor.execute(
                        """INSERT OR REPLACE INTO exchange_bodies
                           (id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
                           VALUES(?,?,?,?,?,?,?)""",
                        (
                            exchange_id,
                            req_head,
                            req_body.inline,
                            null_if_empty(req_body.hash),
                            resp_head,
                            resp_body.inline,
                            null_if_empty(resp_body.hash),
                        ),
                    )

                    cursor.execute(
                        """INSERT OR REPLACE INTO exchange_meta
                           (id,req_truncated,resp_truncated,req_total_len,resp_total_len,
                            client_proto,target_proto)
                           VALUES(?,?,?,?,?,?,?)""",
                        (
                            exchange_id,
                            req_truncated,
                            resp_truncated,
                            req_total,
                            resp_total,
                            client_proto,
                            target_proto,
                        ),
                    )

                    for digest in (req_body.hash, resp_body.hash):
                        if not digest:
                            continue
                        cursor.execute(
                            "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                            (digest, exchange_id),
                        )

                    if self.fts_enabled and rowid is not None:
                        # 索引从**内存**喂,所以溢出到 blob 的正文依然可全文搜索
                        content = "\n".join(
                            [url, req_head, req_body.index, resp_head, resp_body.index]
                        )
                        cursor.execute(
                            "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                            (int(rowid), content),
                        )

                    cursor.execute("COMMIT")
                except sqlite3.Error:
                    try:
                        cursor.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                finally:
                    cursor.close()
            except sqlite3.Error as exc:
                log.warning("[traffic] 记录 %s 失败：%s", url, exc)
                return None

        return exchange_id


def _header_lines(headers: dict[str, list[str]]) -> str:
    from .bodies import header_lines

    return header_lines(headers)


__all__ = [
    "Flow",
    "Recorder",
    "Request",
    "Response",
    "host_of",
    "request_uri",
]