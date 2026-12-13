"""MITM 录包代理(对应 ARTEX 里 go-mitmproxy 的角色)。

## 为什么用 threading 而不是 asyncio

MITM 的核心动作是**在已建立的 TCP 连接中途升级 TLS**:收到 ``CONNECT host:443``
→ 回 ``200 Connection Established`` → 对**同一个 socket** 做
``ssl.wrap_socket(server_side=True)``。阻塞 socket + 线程下这是一行;asyncio 要
``loop.start_tls`` 换 transport、自己维护 reader/writer 缓冲,并且必须保证
「读 CONNECT 头」时不能预读走 ClientHello —— 否则握手永远挂住。目标侧同样要
「先明文(可选走上游)再 TLS」。所以每个客户端连接一个 daemon 线程,单连接异常
天然隔离,本地渗透代理的并发量也完全不需要事件循环。

## 处理流程

- **plain HTTP**:客户端发 ``GET http://host:port/path HTTP/1.1``(绝对 URI)。
  解析目标 -> 直连(或上游代理)-> 转发(保守地每请求一条上游连接)-> 收响应 ->
  ``Recorder.record(Flow)`` -> 回客户端;按 ``Connection`` 决定 keep-alive。
- **HTTPS(CONNECT)**:解析 ``host:port`` -> 回 200 -> 用 ``ca.cert_for_host(host)``
  起 TLS server -> 客户端握手 -> 解密后的明文请求(origin-form)按 https 转发到真
  目标(真 TLS client,校验关闭)-> 收响应 -> 录包 -> 加密回客户端。
- **WebSocket/101 Upgrade**:握手请求/响应原样转发并录一条 101,之后双向透传原始
  字节(不解析、不再逐帧录包)。
- **Expect: 100-continue**:代理自己先回 100,把请求体收完再转发,避免死等。

## 录包

``store`` 可以是 ``Recorder`` 本身,也可以是带 ``record(flow)`` / 带 ``.recorder``
的服务对象(``TrafficService``)。代理只构造 ``Flow`` 并调用,不碰 SQLite;正文
溢写/二进制判定/索引写入全部由 ``Recorder`` + ``bodies.spill`` 负责。
录包失败只记日志,绝不影响转发。

## 已知不支持

- **HTTP/2**:面向客户端协商 ``h2`` 并做 **h2 客户端 <-> h1 目标**的转换
  (每个 stream 单独转发/录包);不做 h2c(明文 h2)、不做 h2 目标侧、不转发
  server push/扩展 CONNECT。客户端不支持 h2 时自动降级 HTTP/1.1。
- **WebSocket 帧级录包**:101 之后原始字节照常透传,同时旁路解析 RFC 6455 帧;
  每条完整 text/binary/close 消息录成一条 ``method='WS'`` 的交换
  (方向/opcode/分片数放 ``X-WS-*`` 头,正文放对应侧 body)。ping/pong 不录。
- **压缩体解压**:``Content-Encoding: gzip/br`` 原样转发与记录,不自动解压。
- **CONNECT 到非 HTTP 协议**(裸 TCP 隧道):按字节透传可以工作,但无法逐请求
  录包(没有 HTTP 语义)。
- **上游代理**:``upstream`` 参数是可选钩子(见 ``_open_upstream``);接口不完整
  或上游不可用时降级直连/502,不录代理自身失败。
"""

from __future__ import annotations

import logging
import select
import socket
import ssl
import threading
from typing import Any
from urllib.parse import urlsplit

from .recorder import Flow, Request, Response

try:  # h2 由 requirements.txt 声明;缺失时只提供 HTTP/1.1(优雅降级)
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import (
        ConnectionTerminated,
        DataReceived,
        RequestReceived,
        StreamEnded,
        StreamReset,
        TrailersReceived,
        WindowUpdated,
    )
except ImportError:  # pragma: no cover - 裁剪环境:ALPN 只留 http/1.1
    H2Connection = None  # type: ignore[assignment]
    H2Configuration = None  # type: ignore[assignment]
    ConnectionTerminated = DataReceived = RequestReceived = StreamEnded = None  # type: ignore[assignment]
    StreamReset = TrailersReceived = WindowUpdated = None  # type: ignore[assignment]

try:  # upstream.py 由上游代理任务交付;缺失时代理仍可直连(测试/裁剪环境)
    from .upstream import (
        PassthroughHosts,
        UpstreamProxy,
        UpstreamProxyError,
        maybe_passthrough,
        proxy_caused_error,
    )
except ImportError:  # pragma: no cover - 防御:缺 upstream 时退化为直连

    class UpstreamProxyError(RuntimeError):  # type: ignore[no-redef]
        """上游代理失败(降级实现:仅用于直连模式)。"""

    PassthroughHosts = None  # type: ignore[assignment]
    UpstreamProxy = None  # type: ignore[assignment]

    def host_only(hostport: str) -> str:  # type: ignore[misc]
        return str(hostport or "").strip()

    def maybe_passthrough(_hosts: Any, _host: str, _err: Any) -> bool:  # type: ignore[misc]
        return False

    def proxy_caused_error(_err: Any) -> bool:  # type: ignore[misc]
        return False


log = logging.getLogger(__name__)

#: 默认监听地址(与 ARTEX 一致)。
DEFAULT_ADDR = "127.0.0.1:8788"

#: 连接目标 / 上游的超时(秒)。
CONNECT_TIMEOUT = 10.0
#: 单连接读写的空闲超时(秒)。
IO_TIMEOUT = 60.0
#: accept 轮询间隔 —— 让 stop() 能在亚秒级退出。
ACCEPT_TIMEOUT = 0.2
#: 请求/响应头最大字节数。
MAX_HEAD_BYTES = 64 * 1024
#: 单次交换正文的内存上限(超过即放弃该连接,避免被大文件拖垮)。
MAX_BODY_BYTES = 64 * 1024 * 1024
#: 录包时正文最多保留多少字节(转发的仍是完整正文)。
MAX_RECORD_BODY = 32 * 1024 * 1024
#: 面向客户端的 TLS ALPN:优先 h2,客户端不支持时降级 HTTP/1.1。
ALPN_SERVER_PROTOCOLS = ["h2", "http/1.1"]
#: 面向目标站点的 TLS ALPN:h2->h1 转换的简单版本,只与目标说 h1。
ALPN_CLIENT_PROTOCOLS = ["http/1.1"]

#: 转发到目标时要摘掉的逐跳/代理专用请求头。
_DROP_REQUEST_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "connection",
        "keep-alive",
        "expect",
    }
)
#: 回给客户端时要摘掉的逐跳响应头(正文已缓冲,重算 Content-Length)。
_DROP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "transfer-encoding",
    }
)


class _BodyTooLarge(RuntimeError):
    """正文超过内存上限。"""


def _split_addr(addr: str) -> tuple[str, int]:
    """``host:port`` -> ``(host, port)``;``:port`` 的主机按 127.0.0.1。"""
    raw = str(addr or "").strip()
    if not raw:
        raw = DEFAULT_ADDR
    host, sep, port_text = raw.rpartition(":")
    if not sep:
        return raw, 0
    host = host.strip() or "127.0.0.1"
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError(f"非法监听地址: {addr!r}") from exc
    if not 0 <= port <= 65535:
        raise ValueError(f"非法端口: {addr!r}")
    return host, port


def _split_hostport(raw: str, default_port: int = 443) -> tuple[str, int]:
    """``host[:port]`` / ``[v6]:port`` -> ``(host, port)``。失败抛 ValueError。"""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("缺少目标地址")
    try:
        parts = urlsplit("//" + text)
        host = parts.hostname or ""
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"非法目标地址: {raw!r}") from exc
    if not host:
        raise ValueError(f"非法目标地址: {raw!r}")
    return host, int(port or default_port)


def _parse_head(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    """把原始头部字节解析成 (首行, [(name, value), ...])。"""
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    first = lines[0] if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in " \t" and headers:  # obs-fold:并回上一条
            name, value = headers[-1]
            headers[-1] = (name, (value + " " + line.strip()).strip())
            continue
        name, sep, value = line.partition(":")
        if not sep:
            continue
        headers.append((name.strip(), value.strip()))
    return first, headers


def _header_first(headers: list[tuple[str, str]], name: str, default: str = "") -> str:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return default


def _header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    target = name.lower()
    return [value for key, value in headers if key.lower() == target]


def _header_map(headers: list[tuple[str, str]]) -> dict[str, list[str]]:
    """供 ``Recorder`` 使用的 ``dict[str, list[str]]``(同名头合并,保留首见大小写)。"""
    out: dict[str, list[str]] = {}
    for key, value in headers:
        out.setdefault(key, []).append(value)
    return out


def _connection_tokens(headers: list[tuple[str, str]]) -> set[str]:
    raw = ",".join(_header_values(headers, "Connection"))
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _request_keep_alive(version: str, headers: list[tuple[str, str]]) -> bool:
    """客户端是否希望复用连接。HTTP/1.1 默认复用,HTTP/1.0 默认不复用。"""
    tokens = _connection_tokens(headers)
    if "close" in tokens:
        return False
    if version == "HTTP/1.0":
        return "keep-alive" in tokens
    return True


def _body_framing(headers: list[tuple[str, str]]) -> tuple[str, int]:
    """``(kind, length)``;kind ∈ {"chunked","length","none"}。"""
    transfer = ",".join(_header_values(headers, "Transfer-Encoding")).lower()
    if "chunked" in transfer:
        return "chunked", 0
    raw = _header_first(headers, "Content-Length")
    if raw.strip().isdigit():
        return "length", int(raw.strip())
    return "none", 0


def _status_has_no_body(status: int) -> bool:
    return 100 <= status < 200 or status in (204, 304)

class _SocketReader:
    """带内部缓冲的 socket 读端(避免 makefile 预读影响 TLS 升级)。"""

    __slots__ = ("_sock", "_buf")

    def __init__(self, sock: Any) -> None:
        self._sock = sock
        self._buf = bytearray()

    def read_head(self) -> bytes | None:
        return self.read_until(b"\r\n\r\n")

    def read_until(self, delimiter: bytes, limit: int = MAX_HEAD_BYTES) -> bytes | None:
        while True:
            index = self._buf.find(delimiter)
            if index >= 0:
                end = index + len(delimiter)
                data = bytes(self._buf[:end])
                del self._buf[:end]
                return data
            if len(self._buf) > limit:
                raise ValueError("头部超过上限")
            chunk = self._sock.recv(65536)
            if not chunk:
                if not self._buf:
                    return None
                raise ConnectionError("连接在头部结束前断开")
            self._buf += chunk

    def read_exact(self, size: int, limit: int = MAX_BODY_BYTES) -> bytes:
        if size < 0:
            raise ValueError("负数长度")
        if size > limit:
            raise _BodyTooLarge(f"正文 {size} 字节超过上限 {limit}")
        while len(self._buf) < size:
            chunk = self._sock.recv(min(65536, size - len(self._buf)))
            if not chunk:
                raise ConnectionError("连接在正文结束前断开")
            self._buf += chunk
        data = bytes(self._buf[:size])
        del self._buf[:size]
        return data

    def readline(self, limit: int = MAX_HEAD_BYTES) -> bytes:
        while True:
            index = self._buf.find(b"\n")
            if index >= 0:
                end = index + 1
                data = bytes(self._buf[:end])
                del self._buf[:end]
                return data
            if len(self._buf) > limit:
                raise ValueError("行超过上限")
            chunk = self._sock.recv(65536)
            if not chunk:
                if not self._buf:
                    return b""
                data = bytes(self._buf)
                self._buf.clear()
                return data
            self._buf += chunk

    def read_until_close(self, limit: int = MAX_BODY_BYTES) -> bytes:
        parts = [bytes(self._buf)]
        self._buf.clear()
        total = len(parts[0])
        while True:
            chunk = self._sock.recv(65536)
            if not chunk:
                break
            parts.append(chunk)
            total += len(chunk)
            if total > limit:
                raise _BodyTooLarge(f"正文超过上限 {limit}")
        return b"".join(parts)

    def buffered(self) -> int:
        return len(self._buf)


def _read_chunked(reader: _SocketReader) -> tuple[bytes, bytes, int]:
    """读 chunked 正文,返回 (原始字节, 解码后字节, 原始解码后总长度)。"""
    raw_parts: list[bytes] = []
    decoded_parts: list[bytes] = []
    decoded_size = 0
    total_size = 0
    while True:
        line = reader.readline()
        if not line:
            raise ConnectionError("chunked 正文提前结束")
        raw_parts.append(line)
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError as exc:
            raise ValueError(f"非法 chunk 长度: {size_text!r}") from exc
        if size == 0:
            while True:  # trailer 段,读到空行为止
                trailer = reader.readline()
                if not trailer:
                    break
                raw_parts.append(trailer)
                if trailer in (b"\r\n", b"\n"):
                    break
            break
        payload = reader.read_exact(size + 2)  # 正文 + CRLF
        raw_parts.append(payload)
        body = payload[:size]
        total_size += len(body)
        if decoded_size < MAX_RECORD_BODY:
            keep = body[: MAX_RECORD_BODY - decoded_size]
            decoded_parts.append(keep)
            decoded_size += len(keep)
    return b"".join(raw_parts), b"".join(decoded_parts), total_size


def _read_body(
    reader: _SocketReader,
    headers: list[tuple[str, str]],
    *,
    request: bool,
    status: int = 0,
    method: str = "",
) -> tuple[bytes, bytes, int]:
    """读一次交换的正文,返回 (转发用原始字节, 录包用解码字节, 原始总长度)。"""
    if request:
        if method.upper() == "HEAD":
            return b"", b"", 0
    elif _status_has_no_body(status) or method.upper() == "HEAD":
        return b"", b"", 0
    kind, length = _body_framing(headers)
    if kind == "chunked":
        return _read_chunked(reader)
    if kind == "length":
        data = reader.read_exact(length)
        return data, data[:MAX_RECORD_BODY], length
    if request:
        return b"", b"", 0
    data = reader.read_until_close()  # 响应无 CL/chunked:读到关闭
    return data, data[:MAX_RECORD_BODY], len(data)


#: 单条 WebSocket 消息的解析上限(超过就停止帧解析,原始透传照常)。
MAX_WS_MESSAGE = 16 * 1024 * 1024

_WS_OPCODES = {
    0x0: "continuation",
    0x1: "text",
    0x2: "binary",
    0x8: "close",
    0x9: "ping",
    0xA: "pong",
}


class _WSFrameParser:
    """RFC 6455 帧解析器(只观察字节流,不改写/不重组发给对端的数据)。

    - 支持 7 / 16 / 64 位 payload length 与 mask(解掩码后交给录包);
    - 分片消息(continuation)累积到 FIN=1 才产出一条完整消息;
    - control frame(close/ping/pong)不参与分片,原样产出;
    - 任何畸形/超限帧抛 ``ValueError``,调用方只停该类方向的解析,透传继续。
    """

    __slots__ = ("_buf", "_frag_opcode", "_frag_payload", "_frag_frames", "_max")

    def __init__(self, *, max_message: int = MAX_WS_MESSAGE) -> None:
        self._buf = bytearray()
        self._frag_opcode: int | None = None
        self._frag_payload = bytearray()
        self._frag_frames = 0
        self._max = max_message

    def feed(self, data: bytes) -> list[tuple[str, bytes, int]]:
        """喂入原始字节,返回本次能完成的 ``[(opcode, payload, frames)]``。"""
        self._buf += data
        out: list[tuple[str, bytes, int]] = []
        while True:
            frame = self._parse_one()
            if frame is None:
                break
            fin, opcode, payload = frame
            name = _WS_OPCODES.get(opcode)
            if name is None:
                raise ValueError(f"未知 WebSocket opcode: {opcode}")
            if opcode >= 0x8:  # control frame:不分片、≤125 字节
                if not fin:
                    raise ValueError("WebSocket control frame 不允许分片")
                if len(payload) > 125:
                    raise ValueError("WebSocket control frame 超过 125 字节")
                out.append((name, payload, 1))
                continue
            if opcode in (0x1, 0x2):
                if self._frag_opcode is not None:
                    raise ValueError("上一条分片消息未结束就出现新的数据帧")
                if fin:
                    out.append((name, payload, 1))
                else:
                    self._frag_opcode = opcode
                    self._frag_payload = bytearray(payload)
                    self._frag_frames = 1
                continue
            # continuation(0x0)
            if self._frag_opcode is None:
                raise ValueError("没有起始数据帧的 continuation")
            self._frag_payload += payload
            self._frag_frames += 1
            if len(self._frag_payload) > self._max:
                raise ValueError("WebSocket 消息超过解析上限")
            if fin:
                out.append(
                    (_WS_OPCODES[self._frag_opcode], bytes(self._frag_payload), self._frag_frames)
                )
                self._frag_opcode = None
                self._frag_payload = bytearray()
                self._frag_frames = 0
        return out

    def _parse_one(self) -> tuple[bool, int, bytes] | None:
        buf = self._buf
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        offset = 2
        if length == 126:
            if len(buf) < offset + 2:
                return None
            length = int.from_bytes(buf[offset:offset + 2], "big")
            offset += 2
        elif length == 127:
            if len(buf) < offset + 8:
                return None
            length = int.from_bytes(buf[offset:offset + 8], "big")
            if length & (1 << 63):
                raise ValueError("WebSocket payload length 最高位非法")
            offset += 8
        if length > self._max:
            raise ValueError("WebSocket 帧超过解析上限")
        mask = b""
        if masked:
            if len(buf) < offset + 4:
                return None
            mask = bytes(buf[offset:offset + 4])
            offset += 4
        if len(buf) < offset + length:
            return None
        payload = bytes(buf[offset:offset + length])
        del buf[:offset + length]
        if masked:
            payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        return fin, opcode, payload


def _ws_close_text(payload: bytes) -> bytes:
    """把 close frame 的 code+reason 变成可读文本(保持 bytes 供录包)。"""
    if len(payload) < 2:
        return payload or b"(close)"
    code = int.from_bytes(payload[:2], "big")
    reason = payload[2:].decode("utf-8", "replace")
    text = f"close {code}" + (f": {reason}" if reason else "")
    return text.encode("utf-8", "replace")


class RecordingProxy:
    """MITM 录包代理。``start()`` 非阻塞,``stop()`` 幂等。"""

    def __init__(
        self,
        addr: str,
        store: Any,
        ca: Any,
        *,
        upstream: Any = None,
        passthrough: Any = None,
    ) -> None:
        self._listen_addr = str(addr or DEFAULT_ADDR)
        self._host, self._port = _split_addr(self._listen_addr)
        self._store = store
        self._ca = ca
        self._upstream = self._coerce_upstream(upstream)
        if passthrough is not None:
            self._passthrough = passthrough
        else:
            self._passthrough = PassthroughHosts() if PassthroughHosts else None

        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._connections: set[Any] = set()
        self._threads: set[threading.Thread] = set()
        self._ssl_contexts: dict[str, ssl.SSLContext] = {}
        self._bound_addr = self._listen_addr

    # ------------------------------------------------------------ 生命周期
    @property
    def addr(self) -> str:
        """实际监听地址(``port=0`` 时是真实端口)。"""
        return self._bound_addr

    def start(self) -> None:
        """绑定并开始 accept(非阻塞)。"""
        if self._listener is not None:
            raise RuntimeError("proxy already started")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self._host, self._port))
            listener.listen(64)
            listener.settimeout(ACCEPT_TIMEOUT)
        except OSError:
            listener.close()
            raise
        actual_host, actual_port = listener.getsockname()[:2]
        self._listener = listener
        self._bound_addr = f"{actual_host}:{actual_port}"
        self._stop.clear()
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="traffic-proxy-accept", daemon=True
        )
        self._accept_thread.start()
        log.info("[traffic] MITM 代理已监听 %s", self._bound_addr)

    def stop(self) -> None:
        """停止 accept、关闭所有活动连接并等待线程退出(可重复调用)。"""
        self._stop.set()
        with self._lock:
            listener = self._listener
            self._listener = None
            connections = list(self._connections)
            threads = list(self._threads)
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for sock in connections:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for thread in threads:
            thread.join(timeout=1.0)
        log.info("[traffic] MITM 代理已停止 %s", self._bound_addr)

    @property
    def passthrough_hosts(self) -> Any:
        """被标记为透传的 host 集合(调试/测试可读)。"""
        return self._passthrough

    @property
    def upstream(self) -> Any:
        return self._upstream

    @staticmethod
    def _coerce_upstream(upstream: Any) -> Any:
        if upstream is None or not isinstance(upstream, str):
            return upstream
        text = upstream.strip()
        if not text:
            return None
        if UpstreamProxy is None:
            raise ValueError("traffic/upstream.py 不可用,无法配置上游代理")
        return UpstreamProxy(text)

    def set_upstream_proxy(self, raw: str) -> None:
        """运行时切换上游代理(空串 = 直连)。非法 URL 抛 ValueError。"""
        text = str(raw or "").strip()
        self._upstream = self._coerce_upstream(text) if text else None

    def set_upstream(self, upstream: Any) -> None:
        """直接注入上游代理对象(``UpstreamProxy`` 或测试替身)。"""
        self._upstream = self._coerce_upstream(upstream)

    def __enter__(self) -> "RecordingProxy":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()

    # ------------------------------------------------------------ accept 循环
    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            listener = self._listener
            if listener is None:
                break
            try:
                client, _peer = listener.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                log.warning("[traffic] accept 失败: %s", exc)
                continue
            client.settimeout(IO_TIMEOUT)
            with self._lock:
                self._connections.add(client)
            thread = threading.Thread(
                target=self._client_entry,
                args=(client,),
                name="traffic-proxy-conn",
                daemon=True,
            )
            with self._lock:
                self._threads.add(thread)
            thread.start()

    def _client_entry(self, sock: Any) -> None:
        try:
            self._handle_client(sock)
        except (OSError, ssl.SSLError, ConnectionError, ValueError, _BodyTooLarge) as exc:
            # 客户端提前断开 / 目标超时 / TLS 失败:只影响这一条连接
            log.debug("[traffic] 连接结束(%s): %s", type(exc).__name__, exc)
        except Exception as exc:  # noqa: BLE001 - 兜底,绝不让单连接拖垮代理
            log.warning("[traffic] 连接处理异常: %s", exc, exc_info=True)
        finally:
            with self._lock:
                self._connections.discard(sock)
            try:
                sock.close()
            except OSError:
                pass
            with self._lock:
                self._threads.discard(threading.current_thread())

    # ------------------------------------------------------------ 客户端握手
    def _handle_client(self, sock: Any) -> None:
        reader = _SocketReader(sock)
        raw_head = reader.read_head()
        if raw_head is None:
            return
        first, headers = _parse_head(raw_head)
        parts = first.split(" ", 2)
        if len(parts) < 2:
            self._send_error(sock, 400, "Bad Request")
            return
        method = parts[0].upper()
        target = parts[1]
        version = parts[2] if len(parts) > 2 else "HTTP/1.1"
        if method == "CONNECT":
            self._handle_connect(sock, reader, target)
            return
        self._serve_plain(sock, reader, method, target, headers, version)

    def _serve_plain(
        self,
        sock: Any,
        reader: _SocketReader,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        version: str,
    ) -> None:
        while True:
            if not target.lower().startswith("http://"):
                self._send_error(
                    sock, 400, "普通代理端口只接受绝对 URI 请求(或以 CONNECT 建隧道)"
                )
                return
            try:
                keep_alive = self._forward_one(
                    sock,
                    reader,
                    method=method,
                    target=target,
                    headers=headers,
                    version=version,
                    scheme="http",
                    tunnel=None,
                )
            except (OSError, ssl.SSLError, ConnectionError, ValueError, _BodyTooLarge) as exc:
                log.debug("[traffic] 转发失败: %s", exc)
                self._send_error(sock, 502, "Bad Gateway")
                return
            if not keep_alive:
                return
            raw_head = reader.read_head()
            if raw_head is None:
                return
            first, headers = _parse_head(raw_head)
            parts = first.split(" ", 2)
            if len(parts) < 2:
                self._send_error(sock, 400, "Bad Request")
                return
            method = parts[0].upper()
            target = parts[1]
            version = parts[2] if len(parts) > 2 else "HTTP/1.1"
            if method == "CONNECT":
                self._handle_connect(sock, reader, target)
                return

    # ------------------------------------------------------------ CONNECT
    def _handle_connect(self, sock: Any, reader: _SocketReader, target: str) -> None:
        try:
            host, port = _split_hostport(target, 443)
        except ValueError as exc:
            self._send_error(sock, 400, str(exc))
            return
        if reader.buffered():
            # 合规客户端收到 200 才会发 ClientHello;预读数据会让 TLS 升级丢字节
            log.warning("[traffic] CONNECT 头后出现预读数据,关闭连接")
            return
        if self._ca is None:
            self._send_error(sock, 501, "MITM CA 不可用")
            return
        if self._is_passthrough(host):
            # 该 host 之前已被判定 MITM 会出错:透明透传,不记录但请求照常
            self._raw_tunnel(sock, host, port)
            return
        try:
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            return
        try:
            context = self._server_ssl_context(host)
            tls = context.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            # 客户端不信任我们的 CA / TLS 协议问题 = 代理层问题 -> 以后透传
            self._mark_passthrough(host, exc)
            log.debug("[traffic] 与客户端 TLS 握手失败(%s): %s", host, exc)
            return
        with self._lock:
            self._connections.discard(sock)
            self._connections.add(tls)
        try:
            if H2Connection is not None and tls.selected_alpn_protocol() == "h2":
                self._serve_h2_tunnel(tls, host, port)
            else:
                self._serve_tunnel(tls, host, port)
        finally:
            with self._lock:
                self._connections.discard(tls)
            try:
                tls.close()
            except OSError:
                pass

    def _serve_tunnel(self, tls: Any, host: str, port: int) -> None:
        reader = _SocketReader(tls)
        while True:
            raw_head = reader.read_head()
            if raw_head is None:
                return
            first, headers = _parse_head(raw_head)
            parts = first.split(" ", 2)
            if len(parts) < 2:
                self._send_error(tls, 400, "Bad Request")
                return
            method = parts[0].upper()
            target = parts[1]
            version = parts[2] if len(parts) > 2 else "HTTP/1.1"
            try:
                keep_alive = self._forward_one(
                    tls,
                    reader,
                    method=method,
                    target=target,
                    headers=headers,
                    version=version,
                    scheme="https",
                    tunnel=(host, port),
                )
            except (OSError, ssl.SSLError, ConnectionError, ValueError, _BodyTooLarge) as exc:
                log.debug("[traffic] 隧道转发失败(%s): %s", host, exc)
                self._send_error(tls, 502, "Bad Gateway")
                return
            if not keep_alive:
                return
    # ------------------------------------------------------------ 单请求转发
    def _forward_one(
        self,
        sock: Any,
        reader: _SocketReader,
        *,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        version: str,
        scheme: str,
        tunnel: tuple[str, int] | None,
    ) -> bool:
        """转发一次请求并录包。返回客户端连接是否还能复用。"""
        host, port, path, url = self._resolve_target(method, target, scheme, tunnel)
        if not host:
            self._send_error(sock, 400, "无法解析目标")
            return False

        # Expect: 100-continue —— 代理自己先回 100,把正文收完再转发
        if _header_first(headers, "Expect"):
            try:
                sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            except OSError:
                return False
        raw_body, decoded_body, request_total = _read_body(
            reader, headers, request=True, method=method
        )

        upstream_sock = None
        status_code = 0
        close_upstream = True
        try:
            try:
                upstream_sock, absolute_form = self._open_upstream(host, port, scheme)
                request_target = url if absolute_form else path
                # 明文 HTTP 走上游时补 Proxy-Authorization(HTTPS/SOCKS5 由 open_tunnel 自带)。
                # 这个头只发给上游代理,不落库、不转发给目标。
                if absolute_form:
                    _auth_fn = getattr(self._upstream, "authorization_header", None)
                    _auth = _auth_fn() if callable(_auth_fn) else None
                    if _auth:
                        headers = [
                            h for h in headers if h[0].lower() != "proxy-authorization"
                        ] + [_auth]
                forward_head = self._build_request_head(
                    method, request_target, headers, host=host, port=port, scheme=scheme
                )
                upstream_sock.sendall(forward_head)
                if raw_body:
                    upstream_sock.sendall(raw_body)
                response = _SocketReader(upstream_sock)
                (
                    status_line,
                    status_code,
                    response_headers,
                    raw_response_body,
                    decoded_response_body,
                    response_total,
                ) = self._read_final_response(response, method)
                close_upstream = status_code != 101
            except UpstreamProxyError as exc:
                # 代理层问题:不录包(录了会让 Agent 误判"目标打不动"),标记透传
                self._mark_passthrough(host, exc)
                log.warning("[traffic] 上游代理失败(%s): %s", host, exc)
                self._send_error(sock, 502, f"上游代理失败: {exc}")
                return False
            except (OSError, ssl.SSLError) as exc:
                # 目标侧问题(拒绝/超时/重置/TLS):真实结果,录成不可达交换
                if not self._is_passthrough(host):
                    error_body = f"目标连接失败：{exc}\n".encode("utf-8", "replace")
                    self._record(
                        method,
                        url,
                        headers,
                        decoded_body,
                        502,
                        [("Content-Type", "text/plain; charset=utf-8")],
                        error_body,
                        request_total=request_total,
                        response_total=len(error_body),
                    )
                log.debug("[traffic] 目标不可达(%s): %s", host, exc)
                self._send_error(sock, 502, f"目标连接失败: {exc}")
                return False
            except (ValueError, _BodyTooLarge) as exc:
                # 解析/资源上限:不是目标的行为,不录包,也不标透传
                log.debug("[traffic] 无法处理该交换(%s): %s", host, exc)
                self._send_error(sock, 502, f"代理无法处理该响应: {exc}")
                return False
        finally:
            if upstream_sock is not None and close_upstream:
                try:
                    upstream_sock.close()
                except OSError:
                    pass

        # 101 Switching Protocols:握手后双向透传原始字节
        if status_code == 101:
            head = (
                status_line.encode("iso-8859-1", "replace") + b"\r\n"
                + b"".join(
                    f"{name}: {value}\r\n".encode("iso-8859-1", "replace")
                    for name, value in response_headers
                )
                + b"\r\n"
            )
            try:
                sock.sendall(head)
            except OSError:
                return False
            if not self._is_passthrough(host):
                self._record(
                    method,
                    url,
                    headers,
                    decoded_body,
                    status_code,
                    response_headers,
                    b"",
                    request_total=request_total,
                    response_total=0,
                )
            is_ws = any(
                name.lower() == "upgrade" and "websocket" in value.lower()
                for name, value in headers
            ) or any(
                name.lower() == "upgrade" and "websocket" in value.lower()
                for name, value in response_headers
            )
            if is_ws:
                parts = urlsplit(url)
                ws_scheme = "wss" if scheme == "https" else "ws"
                ws_path = parts.path or "/"
                if parts.query:
                    ws_path = ws_path + "?" + parts.query
                ws_url = f"{ws_scheme}://{parts.netloc}{ws_path}"
                self._pipe_websocket(
                    sock,
                    upstream_sock,
                    url=ws_url,
                    request_headers=headers,
                    response_headers=response_headers,
                )
            else:
                self._pipe(sock, upstream_sock)
            return False

        keep_alive = _request_keep_alive(version, headers)
        if "close" in _connection_tokens(response_headers):
            keep_alive = False

        try:
            # 转发与录包取不同版本：chunked 必须发**解码后**正文（去掉分帧），
            # 但 Content-Length / 读到关闭的响应要发**原始完整**正文；否则
            # 超过 MAX_RECORD_BODY 的大响应会被录包上限连带截断。
            framing, _framing_len = _body_framing(response_headers)
            forward_body = (
                decoded_response_body if framing == "chunked" else raw_response_body
            )
            self._send_response(
                sock,
                status_line,
                response_headers,
                forward_body,
                keep_alive=keep_alive,
                head_only=method.upper() == "HEAD",
            )
        except OSError:
            return False

        if not self._is_passthrough(host):
            self._record(
                method,
                url,
                headers,
                decoded_body,
                status_code,
                response_headers,
                decoded_response_body,
                request_total=request_total,
                response_total=response_total,
            )
        return keep_alive

    def _resolve_target(
        self,
        method: str,
        target: str,
        scheme: str,
        tunnel: tuple[str, int] | None,
    ) -> tuple[str, int, str, str]:
        if scheme == "http":
            parts = urlsplit(target)
            host = parts.hostname or ""
            port = int(parts.port or 80)
            path = parts.path or "/"
            if parts.query:
                path = path + "?" + parts.query
            netloc = parts.netloc or host
            return host, port, path, f"http://{netloc}{path}"
        assert tunnel is not None
        host, port = tunnel
        if target.lower().startswith("http://") or target.lower().startswith("https://"):
            parts = urlsplit(target)
            path = parts.path or "/"
            if parts.query:
                path = path + "?" + parts.query
        else:
            path = target or "/"
        netloc = host if port == 443 else f"{host}:{port}"
        return host, port, path, f"https://{netloc}{path}"

    def _build_request_head(
        self,
        method: str,
        request_target: str,
        headers: list[tuple[str, str]],
        *,
        host: str,
        port: int,
        scheme: str,
    ) -> bytes:
        lines = [f"{method} {request_target} HTTP/1.1"]
        has_host = False
        for name, value in headers:
            lowered = name.lower()
            if lowered in _DROP_REQUEST_HEADERS:
                continue
            if lowered == "host":
                has_host = True
            lines.append(f"{name}: {value}")
        if not has_host:
            default_port = 443 if scheme == "https" else 80
            netloc = host if port == default_port else f"{host}:{port}"
            lines.append(f"Host: {netloc}")
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "replace")

    def _read_final_response(
        self, reader: _SocketReader, method: str
    ) -> tuple[str, int, list[tuple[str, str]], bytes, bytes, int]:
        while True:
            raw_head = reader.read_head()
            if raw_head is None:
                raise ConnectionError("目标没有返回响应")
            status_line, headers = _parse_head(raw_head)
            parts = status_line.split(" ", 2)
            try:
                status = int(parts[1])
            except (IndexError, ValueError) as exc:
                raise ValueError(f"非法状态行: {status_line!r}") from exc
            body, decoded, total = _read_body(
                reader, headers, request=False, status=status, method=method
            )
            if 100 <= status < 200 and status != 101:
                continue  # 中间响应不录、不转发(Expect 已由代理处理)
            return status_line, status, headers, body, decoded, total

    def _send_response(
        self,
        sock: Any,
        status_line: str,
        headers: list[tuple[str, str]],
        raw_body: bytes,
        *,
        keep_alive: bool,
        head_only: bool,
    ) -> None:
        lines = [status_line]
        original_length = _header_first(headers, "Content-Length")
        for name, value in headers:
            if name.lower() in _DROP_RESPONSE_HEADERS:
                continue
            if name.lower() == "content-length":
                continue
            lines.append(f"{name}: {value}")
        if head_only:
            if original_length:
                lines.append(f"Content-Length: {original_length}")
        else:
            lines.append(f"Content-Length: {len(raw_body)}")
        lines.append("Connection: keep-alive" if keep_alive else "Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "replace")
        sock.sendall(head)
        if not head_only and raw_body:
            sock.sendall(raw_body)

    def _send_error(self, sock: Any, status: int, message: str) -> None:
        body = (message + "\n").encode("utf-8", "replace")
        reason = {400: "Bad Request", 501: "Not Implemented", 502: "Bad Gateway"}.get(
            status, "Error"
        )
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("iso-8859-1")
        try:
            sock.sendall(head + body)
        except OSError:
            pass

    # ------------------------------------------------------------ 目标连接
    def _open_upstream(self, host: str, port: int, scheme: str) -> tuple[Any, bool]:
        """返回 (到目标的 socket, 是否使用绝对 URI 请求行)。

        上游接口(``traffic/upstream.py``):

        - ``enabled`` / ``should_bypass(host, port)``:是否绕过上游直连;
        - 明文 HTTP:``connect_target`` 返回上游地址,连上后用 absolute-form;
        - HTTPS:``open_tunnel`` 建好 CONNECT 隧道(其内部也负责 bypass)。
        """
        upstream = self._upstream
        if (
            upstream is not None
            and not self._is_passthrough(host)
            and self._upstream_enabled(upstream)
        ):
            if scheme == "http":
                if not self._upstream_bypass(upstream, host, port):
                    try:
                        dial = upstream.connect_target(host, port)
                    except (AttributeError, NotImplementedError):
                        dial = None
                    if isinstance(dial, tuple) and len(dial) == 2:
                        try:
                            raw = socket.create_connection(
                                (str(dial[0]), int(dial[1])), timeout=CONNECT_TIMEOUT
                            )
                        except OSError as exc:
                            raise UpstreamProxyError(
                                f"连接上游代理 {dial[0]}:{dial[1]} 失败: {exc}",
                                phase="dial",
                            ) from exc
                        raw.settimeout(IO_TIMEOUT)
                        return raw, True
            else:
                open_tunnel = getattr(upstream, "open_tunnel", None)
                if callable(open_tunnel):
                    tunnel = open_tunnel(host, port)
                    if tunnel is not None:
                        try:
                            tunnel.settimeout(IO_TIMEOUT)
                        except AttributeError:
                            pass
                        return self._wrap_client_tls(tunnel, host), False
        raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        raw.settimeout(IO_TIMEOUT)
        if scheme == "https":
            return self._wrap_client_tls(raw, host), False
        return raw, False

    # ------------------------------------------------------------ passthrough
    def _mark_passthrough(self, host: str, err: Any) -> None:
        """代理层错误 -> 把 host 标记为透传(对应 Go ``maybePassthrough``)。"""
        if self._passthrough is None:
            return
        try:
            maybe_passthrough(self._passthrough, host, err)
        except Exception:  # noqa: BLE001 - 标记失败不能影响转发
            log.debug("[traffic] 标记透传失败", exc_info=True)

    def _is_passthrough(self, host: str) -> bool:
        if self._passthrough is None:
            return False
        try:
            return bool(self._passthrough.contains(host))
        except Exception:  # noqa: BLE001
            return False

    def _raw_tunnel(self, sock: Any, host: str, port: int) -> None:
        """CONNECT 直通:不 MITM、不录包,200 后双向透传原始字节。"""
        try:
            target = self._open_raw_tunnel(host, port)
        except UpstreamProxyError as exc:
            self._mark_passthrough(host, exc)
            self._send_error(sock, 502, f"上游代理失败: {exc}")
            return
        except OSError as exc:
            self._send_error(sock, 502, f"目标连接失败: {exc}")
            return
        try:
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            try:
                target.close()
            except OSError:
                pass
            return
        self._pipe(sock, target)

    def _open_raw_tunnel(self, host: str, port: int) -> Any:
        """为透传建立到目标的裸连接(有上游时先走上游 CONNECT)。"""
        upstream = self._upstream
        if upstream is not None and self._upstream_enabled(upstream):
            open_tunnel = getattr(upstream, "open_tunnel", None)
            if callable(open_tunnel):
                raw = open_tunnel(host, port)
                if raw is not None:
                    try:
                        raw.settimeout(IO_TIMEOUT)
                    except AttributeError:
                        pass
                    return raw
        raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        raw.settimeout(IO_TIMEOUT)
        return raw

    @staticmethod
    def _upstream_enabled(upstream: Any) -> bool:
        try:
            enabled = getattr(upstream, "enabled", False)
            return bool(enabled() if callable(enabled) else enabled)
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _upstream_bypass(upstream: Any, host: str, port: int) -> bool:
        try:
            check = getattr(upstream, "should_bypass", None)
            return bool(check(host, port)) if callable(check) else False
        except Exception:  # noqa: BLE001
            return False

    def _wrap_client_tls(self, raw: Any, host: str) -> ssl.SSLSocket:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.set_alpn_protocols(ALPN_CLIENT_PROTOCOLS)
        except NotImplementedError:
            pass
        return context.wrap_socket(raw, server_hostname=host)

    def _server_ssl_context(self, host: str) -> ssl.SSLContext:
        with self._lock:
            cached = self._ssl_contexts.get(host)
            if cached is not None:
                return cached
        cert_path, key_path = self._ca.cert_for_host(host)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        # h2 库缺失时不要对客户端谎称支持 h2(否则会协商出一个打不开的协议)
        protocols = ALPN_SERVER_PROTOCOLS if H2Connection is not None else ["http/1.1"]
        try:
            context.set_alpn_protocols(protocols)
        except NotImplementedError:
            pass
        with self._lock:
            self._ssl_contexts[host] = context
        return context

    # ------------------------------------------------------------ 透传 101
    def _pipe(self, client: Any, server: Any) -> None:
        sockets = [client, server]
        try:
            while True:
                try:
                    readable, _, _ = select.select(sockets, [], [], IO_TIMEOUT)
                except (OSError, ValueError):
                    return
                if not readable:
                    return
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return
                    try:
                        (server if sock is client else client).sendall(data)
                    except OSError:
                        return
        finally:
            for sock in sockets:
                try:
                    sock.close()
                except OSError:
                    pass

    # ------------------------------------------------------------ HTTP/2
    def _h2_flush(self, tls: Any, conn: Any) -> None:
        data = conn.data_to_send()
        if data:
            tls.sendall(data)

    @staticmethod
    def _h2_mark_ready(state: dict[str, Any], stream_id: int, ready: list[int]) -> None:
        if not state.get("ended"):
            state["ended"] = True
            ready.append(stream_id)

    def _h2_collect(
        self,
        conn: Any,
        events: list[Any],
        streams: dict[int, dict[str, Any]],
        ready: list[int],
    ) -> bool:
        """把一批 h2 事件并入各 stream 的状态;返回连接是否仍存活。"""
        for event in events:
            if isinstance(event, ConnectionTerminated):
                return False
            if isinstance(event, RequestReceived):
                state: dict[str, Any] = {
                    "method": "GET",
                    "path": "/",
                    "authority": "",
                    "headers": [],
                    "body": bytearray(),
                    "ended": False,
                }
                for raw_name, raw_value in event.headers:
                    name = raw_name.decode("iso-8859-1") if isinstance(raw_name, bytes) else str(raw_name)
                    value = raw_value.decode("iso-8859-1") if isinstance(raw_value, bytes) else str(raw_value)
                    state["headers"].append((name, value))
                    lower = name.lower()
                    if lower == ":method":
                        state["method"] = value.upper()
                    elif lower == ":path":
                        state["path"] = value or "/"
                    elif lower == ":authority":
                        state["authority"] = value
                streams[event.stream_id] = state
                if getattr(event, "stream_ended", False):
                    self._h2_mark_ready(state, event.stream_id, ready)
                continue
            if isinstance(event, DataReceived):
                try:
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                except Exception:  # noqa: BLE001 - 已关闭的 stream 忽略
                    pass
                state = streams.get(event.stream_id)
                if state is not None:
                    state["body"].extend(event.data)
                    if len(state["body"]) > MAX_BODY_BYTES:
                        raise _BodyTooLarge(f"h2 请求正文超过上限 {MAX_BODY_BYTES}")
                    if getattr(event, "stream_ended", False):
                        self._h2_mark_ready(state, event.stream_id, ready)
                continue
            if isinstance(event, TrailersReceived):
                state = streams.get(event.stream_id)
                if state is not None:
                    self._h2_mark_ready(state, event.stream_id, ready)
                continue
            if isinstance(event, StreamEnded):
                state = streams.get(event.stream_id)
                if state is not None:
                    self._h2_mark_ready(state, event.stream_id, ready)
                continue
            if isinstance(event, StreamReset):
                streams.pop(event.stream_id, None)
                continue
            if isinstance(event, WindowUpdated):
                continue
            # 其它事件(PriorityUpdated/PingReceived 等)由 h2 库自身处理
        return True

    def _serve_h2_tunnel(self, tls: Any, host: str, port: int) -> None:
        """HTTP/2 客户端 <-> HTTP/1.1 目标(代理做协议转换)。

        每个 stream 单独转发并录一条包;多路复用的 stream 先排队再顺序转发。
        任何帧/流异常只关闭当前客户端连接,不影响代理其它连接。
        """
        if H2Connection is None:
            log.warning("[traffic] h2 库不可用,关闭 h2 连接")
            return
        conn = H2Connection(
            config=H2Configuration(client_side=False, header_encoding="utf-8")
        )
        conn.initiate_connection()
        self._h2_flush(tls, conn)
        streams: dict[int, dict[str, Any]] = {}
        ready: list[int] = []
        while True:
            try:
                data = tls.recv(65536)
            except (OSError, ssl.SSLError) as exc:
                log.debug("[traffic] h2 连接读取失败(%s): %s", host, exc)
                return
            if not data:
                return
            try:
                alive = self._h2_collect(conn, conn.receive_data(data), streams, ready)
            except (ValueError, RuntimeError) as exc:
                log.debug("[traffic] h2 帧/流错误(%s): %s", host, exc)
                return
            if not alive:
                return
            self._h2_flush(tls, conn)
            while ready:
                stream_id = ready.pop(0)
                state = streams.pop(stream_id, None)
                if state is None:
                    continue
                try:
                    self._h2_forward_stream(
                        tls, conn, host, port, stream_id, state, streams, ready
                    )
                except (
                    OSError,
                    ssl.SSLError,
                    ConnectionError,
                    ValueError,
                    _BodyTooLarge,
                ) as exc:
                    log.debug("[traffic] h2 stream %s 失败(%s): %s", stream_id, host, exc)
                    try:
                        self._h2_send_simple(tls, conn, stream_id, 502, "代理转发失败")
                    except Exception:  # noqa: BLE001
                        return

    def _h2_forward_stream(
        self,
        tls: Any,
        conn: Any,
        host: str,
        port: int,
        stream_id: int,
        state: dict[str, Any],
        streams: dict[int, dict[str, Any]],
        ready: list[int],
    ) -> None:
        method = str(state.get("method") or "GET")
        path = str(state.get("path") or "/")
        authority = str(state.get("authority") or "")
        request_body = bytes(state.get("body") or b"")
        headers = [
            (name, value)
            for name, value in (state.get("headers") or [])
            if not str(name).startswith(":")
        ]
        netloc = authority or (host if port == 443 else f"{host}:{port}")
        url = f"https://{netloc}{path}"
        upstream_sock = None
        try:
            try:
                upstream_sock, _absolute = self._open_upstream(host, port, "https")
                # h2 请求不要求 Content-Length;转成 h1 时必须补上,否则目标会当成空 body
                forward_headers = list(headers)
                if request_body and not any(
                    str(name).lower() == "content-length" for name, _ in forward_headers
                ):
                    forward_headers.append(("Content-Length", str(len(request_body))))
                forward_head = self._build_request_head(
                    method, path, forward_headers, host=host, port=port, scheme="https"
                )
                upstream_sock.sendall(forward_head)
                if request_body:
                    upstream_sock.sendall(request_body)
                reader = _SocketReader(upstream_sock)
                (
                    status_line,
                    status,
                    response_headers,
                    raw_body,
                    decoded_body,
                    response_total,
                ) = self._read_final_response(reader, method)
            except UpstreamProxyError as exc:
                self._mark_passthrough(host, exc)
                self._h2_send_simple(tls, conn, stream_id, 502, f"上游代理失败: {exc}")
                return
            except (OSError, ssl.SSLError) as exc:
                if not self._is_passthrough(host):
                    error_body = f"目标连接失败：{exc}\n".encode("utf-8", "replace")
                    self._record(
                        method,
                        url,
                        headers,
                        request_body,
                        502,
                        [("Content-Type", "text/plain; charset=utf-8")],
                        error_body,
                        request_total=len(request_body),
                        response_total=len(error_body),
                        client_proto="HTTP/2",
                    )
                self._h2_send_simple(tls, conn, stream_id, 502, f"目标连接失败: {exc}")
                return
            except (ValueError, _BodyTooLarge) as exc:
                self._h2_send_simple(tls, conn, stream_id, 502, f"代理无法处理: {exc}")
                return
        finally:
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass

        body = b""
        if method.upper() != "HEAD" and not _status_has_no_body(status):
            body = decoded_body
        out_headers = [
            (name, value)
            for name, value in response_headers
            if name.lower() not in _DROP_RESPONSE_HEADERS and name.lower() != "content-length"
        ]
        # 先录包再回响应:客户端读到响应时记录必然已落库(与 h1 路径/RD 语义一致)
        if not self._is_passthrough(host):
            self._record(
                method,
                url,
                headers,
                request_body,
                status,
                response_headers,
                body,
                request_total=len(request_body),
                response_total=response_total,
                client_proto="HTTP/2",
            )
        self._h2_send_response(
            tls, conn, stream_id, status, out_headers, body, streams, ready
        )

    def _h2_send_response(
        self,
        tls: Any,
        conn: Any,
        stream_id: int,
        status: int,
        headers: list[tuple[str, str]],
        body: bytes,
        streams: dict[int, dict[str, Any]],
        ready: list[int],
    ) -> None:
        h2_headers = [(b":status", str(int(status)).encode("ascii"))]
        for name, value in headers:
            try:
                h2_headers.append(
                    (
                        str(name).lower().encode("ascii"),
                        str(value).encode("iso-8859-1", "replace"),
                    )
                )
            except UnicodeEncodeError:
                continue
        if not body:
            conn.send_headers(stream_id, h2_headers, end_stream=True)
            self._h2_flush(tls, conn)
            return
        conn.send_headers(stream_id, h2_headers, end_stream=False)
        self._h2_flush(tls, conn)
        offset = 0
        while offset < len(body):
            window = conn.local_flow_control_window(stream_id)
            if window <= 0:
                data = tls.recv(65536)
                if not data:
                    raise ConnectionError("h2 客户端在响应发送中关闭")
                if not self._h2_collect(conn, conn.receive_data(data), streams, ready):
                    raise ConnectionError("h2 连接被客户端终止")
                self._h2_flush(tls, conn)
                continue
            chunk = body[offset:offset + min(window, 16384)]
            last = offset + len(chunk) >= len(body)
            conn.send_data(stream_id, chunk, end_stream=last)
            offset += len(chunk)
            self._h2_flush(tls, conn)

    def _h2_send_simple(
        self, tls: Any, conn: Any, stream_id: int, status: int, text: str
    ) -> None:
        payload = str(text).encode("utf-8", "replace")
        headers = [
            (b":status", str(int(status)).encode("ascii")),
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ]
        if not payload:
            conn.send_headers(stream_id, headers, end_stream=True)
        else:
            conn.send_headers(stream_id, headers, end_stream=False)
            conn.send_data(stream_id, payload, end_stream=True)
        self._h2_flush(tls, conn)

    # ------------------------------------------------------------ WebSocket
    def _pipe_websocket(
        self,
        client: Any,
        server: Any,
        *,
        url: str,
        request_headers: list[tuple[str, str]],
        response_headers: list[tuple[str, str]],
    ) -> None:
        """101 之后双向透传,同时按 RFC 6455 解析两个方向的帧并录完整消息。

        握手本身已由 ``_forward_one`` 录成一条 101 交换;这里**不改写**任何字节,
        只旁路解析。某个方向出现畸形帧时只停掉该方向的解析,透传继续。
        """
        del request_headers, response_headers  # 握手已录;保留参数便于以后扩展
        parsers: dict[Any, _WSFrameParser | None] = {
            client: _WSFrameParser(),
            server: _WSFrameParser(),
        }
        sockets = [client, server]
        try:
            while True:
                try:
                    readable, _, _ = select.select(sockets, [], [], IO_TIMEOUT)
                except (OSError, ValueError):
                    return
                if not readable:
                    return
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return
                    other = server if sock is client else client
                    try:
                        other.sendall(data)
                    except OSError:
                        return
                    parser = parsers.get(sock)
                    if parser is None:
                        continue
                    try:
                        messages = parser.feed(data)
                    except ValueError as exc:
                        log.debug("[traffic] WebSocket 帧解析失败(%s),停止该方向解析: %s", url, exc)
                        parsers[sock] = None
                        continue
                    direction = "client-to-server" if sock is client else "server-to-client"
                    for opcode, payload, frames in messages:
                        if opcode in ("ping", "pong"):
                            continue
                        if opcode == "close":
                            payload = _ws_close_text(payload)
                        self._record_ws_message(url, direction, opcode, payload, frames)
        finally:
            for sock in sockets:
                try:
                    sock.close()
                except OSError:
                    pass

    def _record_ws_message(
        self,
        url: str,
        direction: str,
        opcode: str,
        payload: bytes,
        frames: int,
    ) -> None:
        """录一条完整的 WS 消息(独立 exchange,``method='WS'``)。

        现有 schema 没有 ws 表;用 exchanges 承载:
        - client→server:消息正文放 request body;
        - server→client:消息正文放 response body;
        - 方向/opcode/分片数放 ``X-WS-*`` 头,``traffic_get`` 可直接看到。
        """
        if self._store is None:
            return
        try:
            headers = {
                "X-WS-Direction": [direction],
                "X-WS-Opcode": [opcode],
                "X-WS-Frames": [str(int(frames or 1))],
            }
            if direction == "client-to-server":
                flow = Flow(
                    request=Request(
                        method="WS",
                        url=url,
                        proto="HTTP/1.1",
                        header=dict(headers),
                        body=bytes(payload),
                    ),
                    response=Response(
                        status_code=101,
                        header={"X-WS-Opcode": [opcode]},
                        body=b"",
                    ),
                )
            else:
                flow = Flow(
                    request=Request(
                        method="WS",
                        url=url,
                        proto="HTTP/1.1",
                        header={"X-WS-Opcode": [opcode]},
                        body=b"",
                    ),
                    response=Response(
                        status_code=101,
                        header=dict(headers),
                        body=bytes(payload),
                    ),
                )
            recorder = getattr(self._store, "recorder", None)
            if recorder is None:
                recorder = self._store
            record = getattr(recorder, "record", None)
            if callable(record):
                record(flow)
        except Exception as exc:  # noqa: BLE001 - 录包失败不能影响透传
            log.warning("[traffic] WebSocket 消息录包失败 %s: %s", url, exc)

    # ------------------------------------------------------------ 录包
    def _record(
        self,
        method: str,
        url: str,
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        status: int,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        *,
        request_total: int = 0,
        response_total: int = 0,
        client_proto: str = "HTTP/1.1",
        target_proto: str = "HTTP/1.1",
    ) -> None:
        if self._store is None:
            return
        try:
            recorder = getattr(self._store, "recorder", None)
            if recorder is None:
                recorder = self._store
            flow = Flow(
                request=Request(
                    method=method,
                    url=url,
                    proto=client_proto,
                    header=_header_map(request_headers),
                    body=request_body,
                    total_length=request_total or len(request_body),
                ),
                response=Response(
                    status_code=status,
                    header=_header_map(response_headers),
                    body=response_body,
                    total_length=response_total or len(response_body),
                ),
                target_proto=target_proto,
            )
            record = getattr(recorder, "record", None)
            if callable(record):
                record(flow)
                return
            write = getattr(recorder, "write", None)
            if callable(write):
                write(flow)
                return
            log.warning("[traffic] store 没有 record(flow) 方法,跳过录包")
        except Exception as exc:  # noqa: BLE001 - 抓包失败不能影响转发
            log.warning("[traffic] 录包失败 %s: %s", url, exc)


__all__ = ["DEFAULT_ADDR", "RecordingProxy"]