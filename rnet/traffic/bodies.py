"""正文分类与内联/溢出决策。

## 四个设计要点

**① 大正文溢出到内容寻址存储,但保留可读预览** —— 读者不下载 blob
也能看出它是什么(JSON 形状、SQL dump 头、ZIP magic)。

**② 索引与存储位置无关** —— 文本正文无论落在 SQLite 列还是 blob,
都完整交给全文索引(上限 ``MAX_INDEX_BODY``);二进制永不入索引。

**③ 二进制判定有 NUL 兜底** —— content-type 可能缺失或标错,
而真实文本不带 NUL 字节。所以头部 512 字节里有 NUL 就判二进制。

**④ 预览截断不切半个字** —— ``truncate_utf8`` 会回退到 rune 边界,
否则中文预览末尾会出现替换字符。"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

#: 内联存储与溢出到 blob 的分界(256 KiB)。
MAX_INLINE_BODY = 256 * 1024

#: 溢出后仍保留在 SQLite 里的预览长度(8 KiB)。
BLOB_PREVIEW = 8 * 1024

#: 单条正文进入全文索引的上限(4 MiB)。超过这个长度的文本会被截断索引。
MAX_INDEX_BODY = 4 * 1024 * 1024

#: trigram 分词器能匹配的最短词。更短的查询回退到元数据 LIKE。
MIN_TRIGRAM = 3

#: 二进制判定用的 content-type 前缀。
#:
#: 不在表里的类型按文本处理(再加 NUL 字节兜底)—— 这样
#: ``application/sql`` 或裸 ``text/*`` 这类少见但可搜索的类型
#: 不会被静默地从索引里丢掉。
BINARY_TYPES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar",
    "application/pdf",
    "application/x-msdownload",
    "application/vnd.android.package-archive",
    "application/java-archive",
    "application/wasm",
    "application/x-shockwave-flash",
)

#: 文件名清洗后的最大长度。
_MAX_SANITIZE_LEN = 120

#: NUL 兜底检查的头部长度。
_NUL_CHECK_BYTES = 512

#: 文件名里需要替换掉的字符。
_FILENAME_REPLACEMENTS = str.maketrans(
    {
        "/": "_",
        "\\": "_",
        ":": "_",
        "?": "_",
        "*": "_",
        '"': "_",
        "<": "_",
        ">": "_",
        "|": "_",
    }
)


@dataclass(slots=True)
class StoredBody:
    """一个正文在内联/溢出决策之后的结果。

    - ``inline``:写进 SQLite 列的内容(整体,或溢出后的预览)
    - ``hash``:溢出时 blob 的 sha256(hex);未溢出为空
    - ``index``:交给全文索引的文本(二进制为空)
    """

    inline: bytes = b""
    hash: str = ""
    index: str = ""

    @property
    def spilled(self) -> bool:
        """是否溢出到 blob 存储。"""
        return bool(self.hash)


def clip_bytes(data: bytes | bytearray, limit: int) -> bytes:
    """截断到最多 ``limit`` 字节。对应 ``clipBytes``。"""
    if limit < 0:
        return b""
    if len(data) <= limit:
        return bytes(data)
    return bytes(data[:limit])


def truncate_utf8(data: bytes | bytearray, limit: int) -> str:
    """截断到最多 ``limit`` 字节,但不切断多字节 rune。对应 ``truncateUTF8``。

    一个 rune 最多 4 字节,所以回退 3 字节一定能找到边界
    (输入本身是非法 UTF-8 时保留原切口)。
    """
    if limit < 0:
        return ""
    raw = bytes(data)
    if len(raw) <= limit:
        return _decode_lenient(raw)
    raw = raw[:limit]
    # 回退到合法的 rune 边界:最多回退 3 字节
    for _ in range(3):
        if not raw:
            break
        try:
            raw.decode("utf-8")
            break
        except UnicodeDecodeError:
            raw = raw[:-1]
    return _decode_lenient(raw)


def _decode_lenient(raw: bytes) -> str:
    """按 UTF-8 解码,非法字节替换而不是抛异常。"""
    return raw.decode("utf-8", "replace")


def is_binary_body(content_type: str, body: bytes) -> bool:
    """判断正文是否应当按二进制处理。对应 ``isBinaryBody``。

    两步:

    1. content-type 前缀命中 ``BINARY_TYPES``
    2. **NUL 兜底** —— 头部 512 字节里有 NUL 就判二进制

    第 2 步是必需的:content-type 可能缺失或标错,而真实文本不带 NUL 字节。
    """
    content_type = (content_type or "").strip().lower()
    # 去掉 ; charset=... 这类参数
    semicolon = content_type.find(";")
    if semicolon >= 0:
        content_type = content_type[:semicolon].strip()

    for prefix in BINARY_TYPES:
        if content_type.startswith(prefix):
            return True

    return b"\x00" in clip_bytes(body, _NUL_CHECK_BYTES)


def binary_tag(content_type: str, body: bytes) -> str:
    """一行描述溢出的二进制正文,含开头 magic 字节。对应 ``binaryTag``。

    带上 magic 是为了让读者不下载 blob 也能认出格式
    (``504b0304`` 是 ZIP,``1f8b`` 是 gzip)。
    """
    content_type = (content_type or "").strip() or "application/octet-stream"
    magic = clip_bytes(body, 4).hex()
    return f"[binary {content_type}, {len(body)} bytes, magic={magic}]"


def null_if_empty(value: str) -> Any:
    """空串返回 None(SQL 里存 NULL)。对应 ``nullIfEmpty``。"""
    return None if value == "" else value


def header_lines(headers: Mapping[str, Sequence[str]] | None) -> str:
    """把头部映射格式化成 ``Key: Value\\n`` 多行。对应 ``headerLines``。

    同一名字的多个值各占一行(Go 的 ``map[string][]string`` 语义)。
    """
    if not headers:
        return ""
    parts: list[str] = []
    for key, values in headers.items():
        if isinstance(values, str):
            values = [values]
        for value in values:
            parts.append(f"{key}: {value}\n")
    return "".join(parts)


def request_header_lines(
    headers: Mapping[str, Sequence[str]] | None,
    host: str = "",
    raw_host: str = "",
) -> str:
    """格式化成请求头多行,并把 Host 放回首行。对应 ``requestHeaderLines``。

    Go 的 ``net/http`` 把 Host 存在 ``Request.Host`` 而不是 ``Header`` 里,
    所以直接 dump ``Header`` 会丢掉它。这里显式补回来,
    让原始抓包完整且可直接重放。

    注意:Go 会先 ``headers.Del("Host")`` 再补,这里同样忽略入参里的 Host。"""
    filtered: dict[str, list[str]] = {}
    for key, values in (headers or {}).items():
        if key.lower() == "host":
            continue
        if isinstance(values, str):
            filtered[key] = [values]
        else:
            filtered[key] = list(values)

    chosen = (raw_host or "").strip() or (host or "").strip()
    parts: list[str] = []
    if chosen:
        parts.append(f"Host: {chosen}\n")
    parts.append(header_lines(filtered))
    return "".join(parts)


def sanitize(name: str) -> str:
    """把任意字符串清洗成安全的文件名片段。对应 ``sanitize``。

    - 替换 ``/ \\ : ? * " < > |`` 为下划线
    - 空或只有一个下划线 → ``"root"``
    - 超过 120 字符截断
    """
    out = (name or "").translate(_FILENAME_REPLACEMENTS)
    if out == "" or out == "_":
        return "root"
    if len(out) > _MAX_SANITIZE_LEN:
        out = out[:_MAX_SANITIZE_LEN]
    return out


def blob_root(traffic_dir: str) -> str:
    """blob 存储的根目录(``<traffic_dir>/_blobs``)。

    Go 的相关代码里,``t.dir`` 是流量根目录,而 blob 实际落在
    ``t.dir/_blobs/sha256/<xx>/<hash>.bin``。``blob_path`` 接收的是
    **这个根目录**(即已含 ``_blobs``),不是流量根目录 —— 两者混用会
    把 blob 写到 ``<traffic_dir>/sha256/...``,与 GC 的扫描路径对不上。
    """
    return os.path.join(traffic_dir, "_blobs")


def blob_path(blob_dir: str, digest: str) -> str:
    """算出 blob 的落盘路径。对应 Go 里 ``blobPath`` 的当前布局。

    ``blob_dir`` 必须是 :func:`blob_root` 的返回值(含 ``_blobs``)。

    一级分桶(256 个桶)足够让任何单个目录保持小规模 ——
    存储里只会有超过 ``MAX_INLINE_BODY`` 的正文,且按哈希去重。
    """
    return os.path.join(blob_dir, "sha256", digest[:2], f"{digest}.bin")


def spill(
    body: bytes,
    content_type: str = "",
    blob_dir: str = "",
) -> StoredBody:
    """决定一个正文放哪里。对应 ``spill``。

    - 小正文(≤ ``MAX_INLINE_BODY``)留在 SQLite 列里
    - 大正文写到内容寻址存储,SQLite 里只留可读预览
    - **无论落在哪里**,文本正文都完整交给全文索引(上限 ``MAX_INDEX_BODY``)

    落盘失败时退化为"内联预览 + 不记 hash"——与 Go 的降级路径一致:
    宁可丢掉 blob 也不能让录制中断。"""
    if not body:
        return StoredBody()

    text = not is_binary_body(content_type, body)

    def _index_text() -> str:
        if not text:
            return ""
        return truncate_utf8(clip_bytes(body, MAX_INDEX_BODY), MAX_INDEX_BODY)

    if len(body) <= MAX_INLINE_BODY:
        return StoredBody(inline=bytes(body), index=_index_text())

    digest = hashlib.sha256(body).hexdigest()

    if not blob_dir:
        # 只做决策:调用方自己决定要不要落盘
        preview = (
            truncate_utf8(body, BLOB_PREVIEW) if text else binary_tag(content_type, body)
        )
        return StoredBody(
            inline=preview.encode("utf-8", "replace"), hash=digest, index=_index_text()
        )

    target = blob_path(blob_dir, digest)
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
    except OSError:
        return StoredBody(inline=clip_bytes(body, BLOB_PREVIEW), index=_index_text())

    if not os.path.exists(target):
        try:
            with open(target, "wb") as handle:
                handle.write(body)
        except OSError:
            return StoredBody(inline=clip_bytes(body, BLOB_PREVIEW), index=_index_text())

    preview_bytes = (
        truncate_utf8(body, BLOB_PREVIEW).encode("utf-8", "replace")
        if text
        else binary_tag(content_type, body).encode("utf-8", "replace")
    )
    return StoredBody(inline=preview_bytes, hash=digest, index=_index_text())


__all__ = [
    "BINARY_TYPES",
    "BLOB_PREVIEW",
    "MAX_INDEX_BODY",
    "MAX_INLINE_BODY",
    "MIN_TRIGRAM",
    "StoredBody",
    "binary_tag",
    "blob_path",
    "blob_root",
    "blob_size",
    "open_blob",
    "read_blob_range",
    "clip_bytes",
    "header_lines",
    "is_binary_body",
    "null_if_empty",
    "request_header_lines",
    "sanitize",
    "spill",
    "truncate_utf8",
]

def blob_size(blob_dir: str, digest: str) -> int:
    """返回 blob 的字节数。对应 ``Traffic.Blob`` 里的 size 部分。

    blob 不存在时抛 ``FileNotFoundError``。
    """
    path = blob_path(blob_dir, digest)
    return os.path.getsize(path)


def open_blob(blob_dir: str, digest: str) -> tuple[Any, int]:
    """打开 blob,返回 ``(文件对象, 大小)``。对应 ``Traffic.Blob``。

    调用方负责关闭文件对象。

    异常 ``FileNotFoundError``。
    """
    path = blob_path(blob_dir, digest)
    handle = open(path, "rb")  # noqa: SIM115 - 调用方负责关闭
    return handle, os.path.getsize(path)


def read_blob_range(
    blob_dir: str, digest: str, offset: int, length: int
) -> tuple[bytes, int]:
    """读 blob 的一段。对应 ``Traffic.BlobRange``。

    返回 ``(数据, 总长度)``。

    ``offset`` 为负按 0 处理;``length`` 为负表示读到末尾。
    ``offset`` 超过文件大小时返回空数据(不抛)。

    异常 ``FileNotFoundError``。
    """
    path = blob_path(blob_dir, digest)
    total = os.path.getsize(path)
    start = max(0, offset)
    if start >= total:
        return b"", total
    with open(path, "rb") as handle:
        handle.seek(start)
        if length < 0:
            data = handle.read()
        else:
            data = handle.read(length)
    return data, total

