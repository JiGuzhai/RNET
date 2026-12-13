"""traffic 工具层:``traffic_search`` / ``traffic_get`` / ``traffic_blob``。

对应 ARTEX ``traffic/traffic.go`` 的 ``Tools()`` 与 ``SeedToolMetas()``。这三个
工具让 worker / reporter 直接查已抓到的真实流量,避免重复 curl;也是
``report_finding`` 的 ``traffic_refs`` / ``get_finding_traffic`` 证据链的入口。

Python 的 MITM 代理尚未翻译,运行时可用的流量存储有两种来源:

- ``server.traffic``(与 ``traffic_api`` 相同的约定:
  ``connection`` / ``traffic_dir`` / ``fts_enabled``);
- 回落到 ``<data_dir>/traffic/_index/index.sqlite``(Go 的落盘位置),
  只在文件已存在时打开,不会凭空建库。

没有可用存储时工具工厂返回空列表 —— 模型不该看到调用必然失败的 ``traffic_*``。
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from ..kernel.tools.custom import CustomTool
from ..kernel.types import ToolResult
from ..traffic.bodies import (
    blob_root,
    clip_bytes,
    is_binary_body,
    read_blob_range,
    truncate_utf8,
)
from ..traffic.query import (
    TOOL_SEARCH_DEFAULT_LIMIT,
    TOOL_SEARCH_MAX_LIMIT,
    get,
    get_meta,
    tool_query,
)
from ..traffic.store import has_fts, open_index
from ..traffic.toolmeta import (
    TrafficBlobDescription,
    TrafficGetDescription,
    TrafficSearchDescription,
)

log = logging.getLogger(__name__)

#: ``traffic_blob`` 单次最多读取的字节数(对应 Go ``maxBlobRead``)。
MAX_BLOB_READ = 8192
#: ``traffic_get`` 里请求/响应各自的截断字节数(对应 Go ``clip(req, 2500)``)。
REQUEST_CLIP_BYTES = 2500
#: ``traffic_get`` 里响应的截断字节数。
RESPONSE_CLIP_BYTES = 4000


class _TrafficContext:
    """一次工具调用用到的流量存储。``owned`` 表示连接由本模块打开、需关闭。"""

    def __init__(
        self,
        connection: Any,
        traffic_dir: str,
        fts_enabled: bool,
        owned: bool,
    ) -> None:
        self.connection = connection
        self.traffic_dir = traffic_dir
        self.fts_enabled = fts_enabled
        self.owned = owned


def _json_ok(payload: Any) -> ToolResult:
    try:
        return ToolResult.ok(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        )
    except Exception as exc:  # noqa: BLE001
        return ToolResult.fail(f"序列化结果失败: {exc}")


def _int_param(payload: dict[str, Any], key: str, default: int = 0) -> int:
    raw = payload.get(key)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _str_param(payload: dict[str, Any], key: str, default: str = "") -> str:
    raw = payload.get(key)
    return default if raw is None else str(raw)


def _data_dir(server: Any) -> str:
    """取数据根目录:Server.work_dir / Engine.data_dir / 环境变量 / cwd。"""
    return (
        str(getattr(server, "work_dir", "") or "")
        or str(getattr(server, "data_dir", "") or "")
        or os.environ.get("RNET_DATA_DIR", "")
        or os.path.join(os.getcwd(), "data")
    )


def _fallback_traffic_dir(server: Any) -> str:
    return os.path.join(_data_dir(server), "traffic")


def _fallback_index_path(server: Any) -> str:
    return os.path.join(_fallback_traffic_dir(server), "_index", "index.sqlite")


def _existing_store(server: Any) -> Any:
    store = getattr(server, "traffic", None)
    if store is not None and getattr(store, "connection", None) is not None:
        return store
    return None


def _open_context(server: Any) -> _TrafficContext | None:
    store = _existing_store(server)
    if store is not None:
        return _TrafficContext(
            store.connection,
            str(getattr(store, "traffic_dir", "") or ""),
            bool(getattr(store, "fts_enabled", False)),
            owned=False,
        )
    index_path = _fallback_index_path(server)
    if not os.path.isfile(index_path):
        return None
    try:
        connection = open_index(index_path)
    except Exception as exc:  # noqa: BLE001
        log.warning("[traffic] 打开流量索引失败: %s", exc)
        return None
    return _TrafficContext(
        connection,
        _fallback_traffic_dir(server),
        has_fts(connection),
        owned=True,
    )


def _close_context(context: _TrafficContext) -> None:
    if not context.owned:
        return
    close = getattr(context.connection, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001
            pass


def _clip_go(text: str, limit: int) -> str:
    """按**字节**截断(对应 Go ``clip``)。"""
    raw = text.encode("utf-8", "replace")
    if len(raw) <= limit:
        return text
    return (
        raw[:limit].decode("utf-8", "replace")
        + f"\n... [截断，共 {len(raw)} 字节；完整在流量文件树] ..."
    )

def _meta_header(meta: Any) -> str:
    """``traffic_get`` 的可发现头部：截断、原始长度、blob hash、协议。

    必须在正文 clip **之前**拼进结果，否则 8KB 内联预览之后的
    ``@blob sha256:`` 会被 4000B 截断吃掉，模型永远拿不到 hash。
    """
    if meta is None:
        return ""
    truncated = bool(getattr(meta, "req_truncated", False) or getattr(meta, "resp_truncated", False))
    lines = [
        "=== TRAFFIC META ===",
        f"id={getattr(meta, 'id', '')}",
        f"truncated={'true' if truncated else 'false'}",
        f"req_truncated={'true' if getattr(meta, 'req_truncated', False) else 'false'} "
        f"resp_truncated={'true' if getattr(meta, 'resp_truncated', False) else 'false'}",
        f"req_len={getattr(meta, 'req_len', 0)} resp_len={getattr(meta, 'resp_len', 0)}",
        f"req_total_len={getattr(meta, 'req_total_len', 0)} "
        f"resp_total_len={getattr(meta, 'resp_total_len', 0)}",
    ]
    req_blob = str(getattr(meta, "req_blob", "") or "")
    resp_blob = str(getattr(meta, "resp_blob", "") or "")
    if req_blob or resp_blob:
        lines.append("=== BLOBS ===")
        if req_blob:
            req_len = getattr(meta, "req_len", 0)
            line = f"request: @blob sha256:{req_blob} (len={req_len}"
            if getattr(meta, "req_truncated", False):
                line += f", original_len={getattr(meta, 'req_total_len', 0)}"
            lines.append(line + ")")
        if resp_blob:
            resp_len = getattr(meta, "resp_len", 0)
            line = f"response: @blob sha256:{resp_blob} (len={resp_len}"
            if getattr(meta, "resp_truncated", False):
                line += f", original_len={getattr(meta, 'resp_total_len', 0)}"
            lines.append(line + ")")
    client_proto = str(getattr(meta, "client_proto", "") or "HTTP/1.1")
    target_proto = str(getattr(meta, "target_proto", "") or "HTTP/1.1")
    lines.extend(
        [
            "=== PROTOCOL ===",
            f"client={client_proto} target={target_proto}",
            "target_h2_supported=false",
            "note=目标侧仅 h1（本代理当前只做 h2 客户端→h1 目标转换；"
            "不支持 h2 目标/多路复用/server push）",
        ]
    )
    return "\n".join(lines) + "\n\n"


def traffic_tools(server: Any, task_id: Any) -> list[CustomTool]:
    """构造 3 个 traffic 工具(只读)。无流量存储时返回空列表。"""
    if _existing_store(server) is None and not os.path.isfile(
        _fallback_index_path(server)
    ):
        return []

    # ------------------------------------------------------------- traffic_search
    def _traffic_search(payload: dict[str, Any], workdir: str) -> ToolResult:
        host = _str_param(payload, "host", "").strip()
        if not host:
            return ToolResult.fail(
                "host 为必填参数：请指定裸主机、主机:端口或完整 URL，避免全库扫描。"
            )
        contains = _str_param(payload, "contains", "")
        body_contains = _str_param(payload, "body_contains", "")
        limit = _int_param(payload, "limit", TOOL_SEARCH_DEFAULT_LIMIT)
        page = _int_param(payload, "page", 0)
        context = _open_context(server)
        if context is None:
            return ToolResult.fail("抓包未启用（没有可用的流量存储）")
        try:
            rows = tool_query(
                context.connection,
                host,
                contains,
                body_contains,
                page,
                limit,
                context.fts_enabled,
            )
        except (ValueError, RuntimeError) as exc:
            return ToolResult.fail(str(exc))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"查询流量失败: {exc}")
        finally:
            _close_context(context)
        if not rows:
            return ToolResult.ok("无匹配流量。")
        lite = [
            {
                "id": row.id,
                "method": row.method,
                "url": row.url,
                "status": row.status,
                "resp_len": row.resp_len,
            }
            for row in rows
        ]
        return _json_ok(lite)

    # ---------------------------------------------------------------- traffic_get
    def _traffic_get(payload: dict[str, Any], workdir: str) -> ToolResult:
        exchange_id = _str_param(payload, "id", "").strip()
        if not exchange_id:
            return ToolResult.fail("id 必填")
        context = _open_context(server)
        if context is None:
            return ToolResult.fail("抓包未启用（没有可用的流量存储）")
        try:
            request_text, response_text = get(
                context.connection, context.traffic_dir, exchange_id
            )
            meta = get_meta(context.connection, exchange_id)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        finally:
            _close_context(context)
        text = (
            _meta_header(meta)
            + "=== REQUEST ===\n"
            + _clip_go(request_text, REQUEST_CLIP_BYTES)
            + "\n\n=== RESPONSE ===\n"
            + _clip_go(response_text, RESPONSE_CLIP_BYTES)
        )
        return ToolResult.ok(text)

    # --------------------------------------------------------------- traffic_blob
    def _traffic_blob(payload: dict[str, Any], workdir: str) -> ToolResult:
        digest = _str_param(payload, "hash", "").strip()
        if not digest:
            return ToolResult.fail("hash 必填")
        offset = _int_param(payload, "offset", 0)
        length = _int_param(payload, "length", 0)
        if length <= 0 or length > MAX_BLOB_READ:
            length = MAX_BLOB_READ
        context = _open_context(server)
        if context is None:
            return ToolResult.fail("抓包未启用（没有可用的流量存储）")
        try:
            data, total = read_blob_range(
                blob_root(context.traffic_dir), digest, offset, length
            )
        except FileNotFoundError:
            return ToolResult.fail(f"blob {digest} 不存在")
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(str(exc))
        finally:
            _close_context(context)
        if offset < 0:
            offset = 0
        if not data:
            return ToolResult.ok(
                f"偏移 {offset} 已超出内容长度（总长 {total} 字节）。"
            )
        head = f"[offset={offset} 本次={len(data)} 总长={total}]\n"
        if is_binary_body("", data):
            return ToolResult.ok(
                head
                + "二进制内容，以十六进制展示前 512 字节：\n"
                + clip_bytes(data, 512).hex()
            )
        return ToolResult.ok(head + truncate_utf8(data, len(data)))

    return [
        CustomTool(
            name="traffic_search",
            description=TrafficSearchDescription,
            input_schema={
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "description": "按主机过滤（必填；如 '203.0.113.10'、'203.0.113.10:8082' 或 'http://203.0.113.10:8082/path'）",
                    },
                    "contains": {
                        "type": "string",
                        "description": "URL 子串过滤（可选，如 'api' / 'login'）",
                    },
                    "body_contains": {
                        "type": "string",
                        "description": "正文全文搜索（可选，至少 3 个字符），匹配请求/响应的头与正文，如 'password' / 'root:x:0' / '内网测试'",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "每页条数，默认 3，最大 10",
                    },
                    "page": {
                        "type": "integer",
                        "description": "页码，从 0 开始，默认 0（按 ts 倒序分页）",
                    },
                },
                "required": ["host"],
            },
            fn=_traffic_search,
        ),
        CustomTool(
            name="traffic_get",
            description=TrafficGetDescription,
            input_schema={
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "traffic_search 返回的 id",
                    }
                },
                "required": ["id"],
            },
            fn=_traffic_get,
        ),
        CustomTool(
            name="traffic_blob",
            description=TrafficBlobDescription,
            input_schema={
                "type": "object",
                "properties": {
                    "hash": {
                        "type": "string",
                        "description": "traffic_get 中 @blob sha256: 后面的 64 位十六进制值",
                    },
                    "offset": {
                        "type": "integer",
                        "description": "起始字节偏移，默认 0",
                    },
                    "length": {
                        "type": "integer",
                        "description": "本次读取字节数，默认且最大 8192",
                    },
                },
                "required": ["hash"],
            },
            fn=_traffic_blob,
        ),
    ]


__all__ = [
    "MAX_BLOB_READ",
    "REQUEST_CLIP_BYTES",
    "RESPONSE_CLIP_BYTES",
    "traffic_tools",
]