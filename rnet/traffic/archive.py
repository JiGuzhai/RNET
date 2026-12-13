"""抓包归档的导出与导入。

## 导入的三条规则

**① 只导入缺失的 ID** —— ``INSERT OR IGNORE``,热数据永远是赢家。

**② 重复导入是安全的** —— 外部失败后重试不会污染数据。

**③ blob 必须校验 sha256** —— 归档可能被截断或篡改。
而且哈希要先用正则校验(``^[0-9a-f]{64}$``),否则 ``hash[:2]``
会让非法输入拼出任意路径。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable

from .bodies import blob_path, blob_root, null_if_empty

#: 归档版本。不匹配直接拒绝。
ARCHIVE_VERSION = 1

#: 清单文件名。
MANIFEST_NAME = "traffic.json"

#: blob 哈希必须是 64 位小写十六进制。
#:
#: 这条校验不只是"格式检查" —— ``blob_path`` 会用 ``hash[:2]`` 拼路径,
#: 不带校验的话一个恶意归档能构造出 ``../../etc`` 之类的路径。
BLOB_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(slots=True)
class ArchiveExchange:
    """一条归档的交换记录。

    ``req_body`` / ``resp_body`` 是内联正文(小正文);``req_blob`` /
    ``resp_blob`` 是溢出到 blob 的哈希。两者互斥。
    """

    id: str = ""
    ts: int = 0
    host: str = ""
    method: str = ""
    url_template: str = ""
    url: str = ""
    status: int = 0
    content_type: str = ""
    req_len: int = 0
    resp_len: int = 0
    req_head: str = ""
    req_body: bytes | None = None
    req_blob: str = ""
    resp_head: str = ""
    resp_body: bytes | None = None
    resp_blob: str = ""

    def to_dict(self) -> dict[str, Any]:
        """转成 JSON 友好的 dict(``omitempty`` 语义)。"""
        out: dict[str, Any] = {
            "id": self.id,
            "ts": self.ts,
            "host": self.host,
            "method": self.method,
            "url_template": self.url_template,
            "url": self.url,
            "status": self.status,
            "content_type": self.content_type,
            "req_len": self.req_len,
            "resp_len": self.resp_len,
            "req_head": self.req_head,
        }
        if self.req_body:
            out["req_body"] = _encode_body(self.req_body)
        if self.req_blob:
            out["req_blob"] = self.req_blob
        out["resp_head"] = self.resp_head
        if self.resp_body:
            out["resp_body"] = _encode_body(self.resp_body)
        if self.resp_blob:
            out["resp_blob"] = self.resp_blob
        return out

    @classmethod
    def from_dict(cls, data: Any) -> "ArchiveExchange":
        if not isinstance(data, dict):
            return cls()
        return cls(
            id=str(data.get("id") or ""),
            ts=_int(data.get("ts")),
            host=str(data.get("host") or ""),
            method=str(data.get("method") or ""),
            url_template=str(data.get("url_template") or ""),
            url=str(data.get("url") or ""),
            status=_int(data.get("status")),
            content_type=str(data.get("content_type") or ""),
            req_len=_int(data.get("req_len")),
            resp_len=_int(data.get("resp_len")),
            req_head=str(data.get("req_head") or ""),
            req_body=_decode_body(data.get("req_body")),
            req_blob=str(data.get("req_blob") or ""),
            resp_head=str(data.get("resp_head") or ""),
            resp_body=_decode_body(data.get("resp_body")),
            resp_blob=str(data.get("resp_blob") or ""),
        )


@dataclass(slots=True)
class ArchiveSnapshot:
    """一份归档清单。"""

    version: int = ARCHIVE_VERSION
    exchanges: list[ArchiveExchange] = field(default_factory=list)
    blobs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "exchanges": [item.to_dict() for item in self.exchanges],
            "blobs": list(self.blobs),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "ArchiveSnapshot":
        if not isinstance(data, dict):
            return cls()
        raw_exchanges = data.get("exchanges")
        raw_blobs = data.get("blobs")
        return cls(
            version=_int(data.get("version")),
            exchanges=[
                ArchiveExchange.from_dict(item)
                for item in (raw_exchanges if isinstance(raw_exchanges, list) else [])
            ],
            blobs=[str(blob) for blob in (raw_blobs if isinstance(raw_blobs, list) else [])],
        )


def unique_archive_hosts(hosts: Iterable[str]) -> list[str]:
    """去重 + 小写 + 排序 + 去空。对应 ``uniqueArchiveHosts``。

    排序是为了让 SQL 的 ``IN (...)`` 参数顺序稳定 —— 便于缓存与测试。
    """
    seen: set[str] = set()
    out: list[str] = []
    for host in hosts:
        normalized = (host or "").strip().lower()
        if not normalized:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        out.append(normalized)
    out.sort()
    return out


def export_hosts(
    connection: sqlite3.Connection,
    traffic_dir: str,
    hosts: Iterable[str],
    destination: str,
) -> int:
    """把指定主机的全部交换导出到 ``destination``。对应 ``ExportHosts``。

    返回导出的交换条数。

    调用方负责加写锁(Go 里是 ``t.wmu``),保证正文与索引行来自同一时间点。

    异常 ``OSError`` / ``sqlite3.Error``。
    """
    unique = unique_archive_hosts(hosts)
    if not unique:
        return 0

    blobs_dir = os.path.join(destination, "blobs")
    os.makedirs(blobs_dir, mode=0o700, exist_ok=True)

    placeholders = ",".join("?" for _ in unique)
    rows = connection.execute(
        f"""SELECT id,ts,host,method,url_template,url,status,content_type,
                   req_len,resp_len,path
            FROM exchanges WHERE host IN ({placeholders})
            ORDER BY ts,id""",
        unique,
    ).fetchall()

    snapshot = ArchiveSnapshot(version=ARCHIVE_VERSION)
    seen_blobs: set[str] = set()

    for row in rows:
        item = ArchiveExchange(
            id=str(row["id"] or ""),
            ts=_int(row["ts"]),
            host=str(row["host"] or ""),
            method=str(row["method"] or ""),
            url_template=str(row["url_template"] or ""),
            url=str(row["url"] or ""),
            status=_int(row["status"]),
            content_type=str(row["content_type"] or ""),
            req_len=_int(row["req_len"]),
            resp_len=_int(row["resp_len"]),
        )
        legacy_path = str(row["path"] or "")

        body_row = connection.execute(
            """SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
               FROM exchange_bodies WHERE id=?""",
            (item.id,),
        ).fetchone()

        if body_row is None:
            # 老格式:头和正文在 request.http / response.http 两个文件里
            if legacy_path.strip():
                item.req_head = _read_text_or_empty(
                    os.path.join(traffic_dir, legacy_path, "request.http")
                )
                item.resp_head = _read_text_or_empty(
                    os.path.join(traffic_dir, legacy_path, "response.http")
                )
        else:
            item.req_head = str(body_row["req_head"] or "")
            item.resp_head = str(body_row["resp_head"] or "")
            item.req_body = _as_bytes(body_row["req_body"])
            item.resp_body = _as_bytes(body_row["resp_body"])
            item.req_blob = str(body_row["req_blob"] or "")
            item.resp_blob = str(body_row["resp_blob"] or "")

        for digest in (item.req_blob, item.resp_blob):
            if digest:
                seen_blobs.add(digest)
        snapshot.exchanges.append(item)

    for digest in sorted(seen_blobs):
        source = blob_path(blob_root(traffic_dir), digest)
        with open(source, "rb") as handle:
            data = handle.read()
        with open(os.path.join(blobs_dir, f"{digest}.bin"), "wb") as handle:
            handle.write(data)
        snapshot.blobs.append(digest)

    snapshot.blobs.sort()
    manifest = os.path.join(destination, MANIFEST_NAME)
    with open(manifest, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(snapshot.to_dict(), ensure_ascii=False, indent=2))
    return len(snapshot.exchanges)


def import_archive(
    connection: sqlite3.Connection,
    traffic_dir: str,
    source: str,
    fts_enabled: bool = False,
) -> int:
    """从 ``source`` 导入归档里**缺失的**交换。对应 ``ImportArchive``。

    返回真正导入的条数(已存在的跳过)。

    异常 ``OSError`` / ``sqlite3.Error`` / ``RuntimeError``。
    """
    manifest = os.path.join(source, MANIFEST_NAME)
    if not os.path.exists(manifest):
        return 0
    with open(manifest, encoding="utf-8") as handle:
        payload = json.loads(handle.read())

    snapshot = ArchiveSnapshot.from_dict(payload)
    if snapshot.version != ARCHIVE_VERSION:
        raise RuntimeError(f"unsupported traffic archive version {snapshot.version}")

    # 先把 blob 全搬过去(并校验)。**在开事务之前**:
    # 大文件 IO 不该占着写锁,而且校验失败要能在写库前就中止。
    for digest in snapshot.blobs:
        if not BLOB_HASH_RE.match(digest):
            raise RuntimeError(f"invalid archived traffic blob {digest!r}")
        blob_source = os.path.join(source, "blobs", f"{digest}.bin")
        with open(blob_source, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise RuntimeError(f"traffic blob checksum mismatch: {digest}")
        destination = blob_path(blob_root(traffic_dir), digest)
        if not os.path.exists(destination):
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with open(destination, "wb") as handle:
                handle.write(data)

    imported = 0
    try:
        connection.execute("BEGIN")
        for item in snapshot.exchanges:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO exchanges
                   (id,ts,host,method,url_template,url,status,content_type,
                    req_len,resp_len,path)
                   VALUES(?,?,?,?,?,?,?,?,?,?,'')""",
                (
                    item.id,
                    item.ts,
                    item.host,
                    item.method,
                    item.url_template,
                    item.url,
                    item.status,
                    item.content_type,
                    item.req_len,
                    item.resp_len,
                ),
            )
            if cursor.rowcount == 0:
                continue   # 已存在,热数据赢

            connection.execute(
                """INSERT INTO exchange_bodies
                   (id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
                   VALUES(?,?,?,?,?,?,?)""",
                (
                    item.id,
                    item.req_head,
                    item.req_body,
                    null_if_empty(item.req_blob),
                    item.resp_head,
                    item.resp_body,
                    null_if_empty(item.resp_blob),
                ),
            )
            for digest in (item.req_blob, item.resp_blob):
                if digest:
                    connection.execute(
                        "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                        (digest, item.id),
                    )

            if fts_enabled:
                row = connection.execute(
                    "SELECT rowid FROM exchanges WHERE id=?", (item.id,)
                ).fetchone()
                if row is not None:
                    content = "\n".join(
                        [
                            item.url,
                            item.req_head,
                            _latin1(item.req_body),
                            item.resp_head,
                            _latin1(item.resp_body),
                        ]
                    )
                    connection.execute(
                        "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                        (int(row["rowid"]), content),
                    )
            imported += 1
        connection.commit()
    except Exception:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        raise
    return imported


# ---------------------------------------------------------------- helpers


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _as_bytes(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    return None


def _encode_body(data: bytes | None) -> str:
    """JSON 里的二进制:Go 的 ``[]byte`` 会被 base64 编码。"""
    import base64

    return base64.b64encode(bytes(data or b"")).decode("ascii")


def _decode_body(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        import base64

        try:
            return base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            return value.encode("utf-8", "replace")
    return None


def _latin1(data: bytes | None) -> str:
    """把二进制转成可入 FTS 的字符串(不抛异常)。"""
    return (bytes(data or b"")).decode("utf-8", "replace")


def _read_text_or_empty(path: str) -> str:
    """读文本文件;不存在返回空串,其它 IO 错误上抛。"""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


__all__ = [
    "ARCHIVE_VERSION",
    "BLOB_HASH_RE",
    "MANIFEST_NAME",
    "ArchiveExchange",
    "ArchiveSnapshot",
    "export_hosts",
    "import_archive",
    "unique_archive_hosts",
]