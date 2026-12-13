"""上游出口代理链与 passthrough 判定。

对应 ARTEX ``traffic/traffic.go`` 的 ``SetUpstreamProxy`` / ``ValidateProxyURL`` /
``maybePassthrough`` / ``proxyCausedErr`` 与 ``hostOnly``。

## 为什么需要 passthrough

MITM 代理自己也会出错(HTTP/2 兼容问题、HEAD 带正文、协议解析失败、客户端不信任
我们重签的证书)。这类失败**不是**目标的行为,若把它当成「目标打不动」录进流量库,
Agent 会基于假结果下结论。所以 ``proxy_caused_error`` 为真时,调用方应:

1. 不要记录这条交换(它是代理故障,不是目标响应);
2. 把该 host 标记为透传(``maybe_passthrough``):后续该 host 直连目标、不再 MITM,
   请求照常发出、结果不录 —— 宁可少录,也不能录错。

目标自己不可达(connection refused / timeout / reset)则相反:那是真实结果,要录。

## 上游协议

``http`` / ``https`` / ``socks5``(可带 ``user:pass`` 认证),与 ARTEX 一致。不带
上游时一律直连 —— **不回退** ``HTTP_PROXY``/``HTTPS_PROXY`` 环境变量(ARTEX 的
默认也是直连,环境变量由被测工具自己决定是否使用,代理不替它做选择)。

``https`` 上游用系统 CA 校验;自签上游代理需要把其 CA 加进系统信任链。
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import socket
import ssl
import threading
from typing import Any
from urllib.parse import unquote, urlsplit

log = logging.getLogger(__name__)

#: 三种上游协议(与 ARTEX 一致)。
SUPPORTED_SCHEMES = ("http", "https", "socks5")

#: 未显式写端口时的协议默认端口。
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443, "socks5": 1080}

#: 连接上游/目标的超时(秒)。
CONNECT_TIMEOUT = 15.0

#: 读取 CONNECT 响应头的上限,防止恶意/坏代理把内存撑爆。
MAX_HEADER_BYTES = 64 * 1024

#: 代理自身/协议问题的错误文本(对应 Go ``proxyCausedErr`` 的关键字表)。
_PROXY_ERROR_MARKERS: tuple[str, ...] = (
    "head request",
    "http2",
    "http/2",
    "protocol error",
    "protocol_error",
    "malformed",
    # 上游层失败(Go 的 mitmproxy 会把这些包成 proxyconnect 错误)。
    "proxyconnect",
    "proxy connect",
    "proxy authentication",
    "socks handshake",
    "socks5 handshake",
)

#: 客户端拒绝我们重签证书的典型 TLS 文本 —— 这是代理层问题,不是目标结果。
_CERT_REJECT_MARKERS: tuple[str, ...] = (
    "certificate verify failed",
    "unknown ca",
    "unknown_ca",
    "certificate_unknown",
    "certificate unknown",
    "bad certificate",
    "sslv3 alert bad certificate",
    "tlsv1 alert unknown ca",
)


class UpstreamProxyError(RuntimeError):
    """上游代理自身的失败:连不上、CONNECT 被拒、认证失败、SOCKS5 握手失败。

    ``proxy_caused_error`` 对它一律返回 True;调用方据此跳过录包并把 host 标为
    透传,而不是把它当成目标不可达。
    """

    def __init__(self, message: str, *, phase: str = "") -> None:
        super().__init__(message)
        #: 失败阶段:``dial`` / ``handshake`` / ``auth`` / ``connect``。
        self.phase = phase


def _default_port(scheme: str) -> int:
    return DEFAULT_PORTS.get(str(scheme or "").lower(), 0)


def validate_proxy_url(raw: str) -> Any:
    """校验上游代理 URL,返回 ``urllib.parse.SplitResult``;非法抛 ``ValueError``。

    对应 Go ``ValidateProxyURL``:只接受 http / https / socks5,且必须有主机。
    端口非法(如 ``http://x:abc``)同样抛错。
    """
    text = str(raw or "").strip()
    try:
        parsed = urlsplit(text)
    except ValueError as exc:
        raise ValueError(f'解析代理地址 "{text}": {exc}') from exc
    scheme = str(parsed.scheme or "").lower()
    if not scheme:
        raise ValueError(f'代理 "{text}" 缺少协议(用 http://、https:// 或 socks5://)')
    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(
            f'不支持的代理协议 "{parsed.scheme}"(用 http、https 或 socks5)'
        )
    if not parsed.hostname:
        raise ValueError(f'代理 "{text}" 缺少主机地址')
    try:
        parsed.port  # noqa: B018 - 触发端口格式校验
    except ValueError as exc:
        raise ValueError(f'解析代理地址 "{text}": {exc}') from exc
    return parsed


def host_only(hostport: str) -> str:
    """去掉可选端口,返回主机名。对应 Go ``hostOnly``。

    passthrough 标记用 hostname 做 key;CONNECT 的 host 带端口、请求 URL 的不带,
    两者必须归一到同一个 key(``target.test:443`` / ``target.test`` → ``target.test``)。
    """
    text = str(hostport or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end >= 0 else text
    if text.count(":") == 1:
        name, _, port = text.partition(":")
        if name and port.isdigit():
            return name
    return text


def _ascii_host(host: str) -> str:
    text = str(host or "").strip().strip("[]")
    if not text:
        return ""
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        try:
            return text.encode("idna").decode("ascii")
        except UnicodeError:
            return text


def _authority(host: str, port: int) -> str:
    name = _ascii_host(host)
    return f"[{name}]:{int(port)}" if ":" in name else f"{name}:{int(port)}"


def _is_loopback(host: str) -> bool:
    name = str(host or "").strip().strip("[]").lower()
    if not name:
        return True
    if name in ("localhost", "ip6-localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return name.endswith(".localhost")


def _proxy_authorization(parsed: Any) -> str:
    username = unquote(parsed.username or "") if parsed.username is not None else ""
    password = unquote(parsed.password or "") if parsed.password is not None else ""
    if not username and not password:
        return ""
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


def _recv_exact(sock: Any, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise UpstreamProxyError("上游代理提前断开连接", phase="handshake")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_headers(sock: Any) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > MAX_HEADER_BYTES:
            raise UpstreamProxyError("上游代理响应头过大", phase="connect")
    return data


def _http_connect(sock: Any, parsed: Any, host: str, port: int) -> None:
    target = _authority(host, port)
    lines = [
        f"CONNECT {target} HTTP/1.1",
        f"Host: {target}",
        "Proxy-Connection: keep-alive",
    ]
    auth = _proxy_authorization(parsed)
    if auth:
        lines.append("Proxy-Authorization: " + auth)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    head = _read_headers(sock)
    first_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first_line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise UpstreamProxyError(f"上游代理返回非法 CONNECT 响应: {first_line}", phase="connect")
    status = int(parts[1])
    if not 200 <= status < 300:
        raise UpstreamProxyError(
            f"上游代理 CONNECT {target} 失败: {first_line}", phase="connect"
        )


def _socks5_connect(sock: Any, parsed: Any, host: str, port: int) -> None:
    username = unquote(parsed.username or "") if parsed.username is not None else ""
    password = unquote(parsed.password or "") if parsed.password is not None else ""
    if username or password:
        sock.sendall(b"\x05\x02\x00\x02")   # 支持无认证 + 用户名/密码
    else:
        sock.sendall(b"\x05\x01\x00")
    greeting = _recv_exact(sock, 2)
    if greeting[0] != 5:
        raise UpstreamProxyError("上游不是 SOCKS5 代理", phase="handshake")
    method = greeting[1]
    if method == 2:
        raw_user = username.encode("utf-8")
        raw_pass = password.encode("utf-8")
        if len(raw_user) > 255 or len(raw_pass) > 255:
            raise UpstreamProxyError("SOCKS5 用户名/密码过长", phase="auth")
        sock.sendall(
            b"\x01" + bytes([len(raw_user)]) + raw_user
            + bytes([len(raw_pass)]) + raw_pass
        )
        auth_reply = _recv_exact(sock, 2)
        if auth_reply[1] != 0:
            raise UpstreamProxyError("上游 SOCKS5 认证失败", phase="auth")
    elif method != 0:
        raise UpstreamProxyError(
            f"上游 SOCKS5 代理不接受认证方式: {method}", phase="auth"
        )

    try:
        ip = ipaddress.ip_address(_ascii_host(host))
    except ValueError:
        ip = None
    if ip is None:
        raw_host = _ascii_host(host).encode("ascii", "replace")
        address = b"\x03" + bytes([len(raw_host)]) + raw_host
    elif ip.version == 4:
        address = b"\x01" + ip.packed
    else:
        address = b"\x04" + ip.packed
    sock.sendall(b"\x05\x01\x00" + address + int(port).to_bytes(2, "big"))

    reply = _recv_exact(sock, 4)
    if reply[0] != 5:
        raise UpstreamProxyError("上游 SOCKS5 响应非法", phase="connect")
    if reply[1] != 0:
        raise UpstreamProxyError(
            f"上游 SOCKS5 代理拒绝连接: code={reply[1]}", phase="connect"
        )
    atyp = reply[3]
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 4:
        _recv_exact(sock, 16)
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length)
    else:
        raise UpstreamProxyError(f"上游 SOCKS5 返回非法地址类型: {atyp}", phase="connect")
    _recv_exact(sock, 2)   # 绑定的端口

class UpstreamProxy:
    """一条上游出口代理配置(不可变)。

    ``UpstreamProxy(None)`` / ``UpstreamProxy("  ")`` = 直连(与 ARTEX
    ``SetUpstreamProxy("")`` 清空语义一致)。非法 URL 在构造时抛 ``ValueError``,
    不会留下半生效状态。
    """

    def __init__(self, raw: str | None = None) -> None:
        text = "" if raw is None else str(raw).strip()
        self._parsed: Any = None
        if text:
            self._parsed = validate_proxy_url(text)
        self._raw = self._parsed.geturl() if self._parsed is not None else None

    @property
    def url(self) -> str | None:
        """规范化后的代理 URL;直连时为 None。"""
        return self._raw

    @property
    def enabled(self) -> bool:
        return self._parsed is not None

    @property
    def scheme(self) -> str:
        return str(self._parsed.scheme or "").lower() if self._parsed is not None else ""

    @property
    def host(self) -> str:
        return str(self._parsed.hostname or "") if self._parsed is not None else ""

    @property
    def port(self) -> int:
        if self._parsed is None:
            return 0
        return int(self._parsed.port or _default_port(self._parsed.scheme))

    def authorization_header(self) -> tuple[str, str] | None:
        """返回需要发给上游代理的认证头 ``("Proxy-Authorization", "Basic …")``。

        明文 HTTP 走上游时由调用方在 absolute-form 请求里注入(**只发给上游,
        转发给目标前必须剥掉**);HTTPS/SOCKS5 由 :meth:`open_tunnel` 内部使用,
        不需要调用方再处理。没配认证时返回 None。
        """
        if self._parsed is None:
            return None
        value = _proxy_authorization(self._parsed)
        if not value:
            return None
        return ("Proxy-Authorization", value)

    def should_bypass(self, host: str, port: int = 0) -> bool:
        """是否绕过上游直连。

        两类边界:

        - 目标是本机(``localhost`` / ``127.0.0.0/8`` / ``::1``):本机服务不走
          上游,否则内网出口代理根本连不到本机;
        - 目标就是上游代理自身:避免"让代理去连代理自己"的回环。
        """
        name = host_only(str(host or "")).strip().strip("[]").lower()
        if not name:
            return True
        if _is_loopback(name):
            return True
        if self._parsed is not None:
            upstream = str(self._parsed.hostname or "").strip().strip("[]").lower()
            if name == upstream:
                try:
                    target_port = int(port or 0)
                except (TypeError, ValueError):
                    target_port = 0
                return target_port in (0, self.port)
        return False

    def connect_target(self, host: str, port: int) -> tuple[str, int]:
        """返回 TCP 要连的 ``(host, port)``:走上游时是上游地址,否则是目标地址。"""
        target_port = int(port or 0)
        if not self.enabled or self.should_bypass(host, target_port):
            return (str(host), target_port)
        return (self.host, self.port)

    def open_tunnel(self, host: str, port: int) -> Any:
        """建立到目标的隧道,返回已连通的 socket。

        - 直连:直接连目标;目标连不上原样抛 ``OSError``(这是目标结果,要录);
        - 上游:先连上游(http 明文 / https TLS / socks5),再 CONNECT 目标;
          上游层任何失败都包成 ``UpstreamProxyError``(代理问题,不录)。

        用完后调用方负责 ``close()``。
        """
        target_port = int(port or 0)
        if not self.enabled or self.should_bypass(host, target_port):
            return socket.create_connection((host, target_port), CONNECT_TIMEOUT)

        try:
            connection = socket.create_connection(
                (self.host, self.port), CONNECT_TIMEOUT
            )
        except OSError as exc:
            raise UpstreamProxyError(
                f"连接上游代理 {self.host}:{self.port} 失败: {exc}", phase="dial"
            ) from exc
        try:
            if self.scheme == "https":
                try:
                    context = ssl.create_default_context()
                    connection = context.wrap_socket(
                        connection, server_hostname=self.host
                    )
                except (ssl.SSLError, OSError) as exc:
                    raise UpstreamProxyError(
                        f"与上游代理 {self.host}:{self.port} 的 TLS 握手失败: {exc}",
                        phase="handshake",
                    ) from exc
            if self.scheme == "socks5":
                _socks5_connect(connection, self._parsed, host, target_port)
            else:
                _http_connect(connection, self._parsed, host, target_port)
        except UpstreamProxyError:
            try:
                connection.close()
            except OSError:
                pass
            raise
        except OSError as exc:
            try:
                connection.close()
            except OSError:
                pass
            raise UpstreamProxyError(
                f"上游代理 {self.host}:{self.port} 通信失败: {exc}", phase="handshake"
            ) from exc
        return connection


def proxy_caused_error(err: BaseException | None) -> bool:
    """这个错误是否由**代理/协议层**导致(而不是目标不可达)。

    对应 Go ``proxyCausedErr``,并补齐三类 ARTEX 场景:

    - Go 关键字:HEAD-with-body / HTTP2 / protocol error / malformed;
    - 上游代理层失败:``UpstreamProxyError``(连不上、CONNECT 被拒、认证失败…);
    - 客户端拒绝我们重签证书:``certificate verify failed`` / ``unknown ca`` 等。

    目标自己的失败(``connection refused`` / ``timeout`` / ``reset`` / 普通 TLS
    握手失败)返回 False —— 那是真实结果,必须录。
    """
    if err is None:
        return False
    if isinstance(err, UpstreamProxyError):
        return True
    text = str(err).lower()
    if any(marker in text for marker in _PROXY_ERROR_MARKERS):
        return True
    if any(marker in text for marker in _CERT_REJECT_MARKERS):
        return True
    return False


class PassthroughHosts:
    """被标记为"透明透传"的 host 集合(线程安全)。

    被标记的 host 后续**直连目标、不再 MITM**,请求照常发出、结果不录 —— 这是
    MITM 自身故障时保全 Agent 结论正确的降级路径。
    """

    def __init__(self) -> None:
        self._hosts: set[str] = set()
        self._lock = threading.Lock()

    def flag(self, host: str) -> bool:
        """标记 host;返回是否是**新增**标记(已存在返回 False)。"""
        name = host_only(str(host or "")).strip().lower()
        if not name:
            return False
        with self._lock:
            if name in self._hosts:
                return False
            self._hosts.add(name)
            return True

    def contains(self, host: str) -> bool:
        name = host_only(str(host or "")).strip().lower()
        if not name:
            return False
        with self._lock:
            return name in self._hosts

    def __contains__(self, host: str) -> bool:  # noqa: D105
        return self.contains(host)

    def clear(self) -> None:
        with self._lock:
            self._hosts.clear()

    def hosts(self) -> set[str]:
        with self._lock:
            return set(self._hosts)


def maybe_passthrough(
    hosts: PassthroughHosts | None, host: str, err: BaseException | None
) -> bool:
    """代理层错误时把 host 标记为透传;返回是否本次新标记。对应 ``maybePassthrough``。

    目标不可达错误不会标记(仍走 MITM + 录包),这一点与 ARTEX 完全一致。
    """
    if hosts is None or not proxy_caused_error(err):
        return False
    name = host_only(str(host or ""))
    if not name:
        return False
    added = hosts.flag(name)
    if added:
        log.warning(
            "[traffic] 与 %s 的 MITM 出错，改为透传（该 host 后续直连目标、不再记录，"
            "但请求照常）：%s",
            name,
            err,
        )
    return added


__all__ = [
    "CONNECT_TIMEOUT",
    "DEFAULT_PORTS",
    "MAX_HEADER_BYTES",
    "SUPPORTED_SCHEMES",
    "PassthroughHosts",
    "UpstreamProxy",
    "UpstreamProxyError",
    "host_only",
    "maybe_passthrough",
    "proxy_caused_error",
    "validate_proxy_url",
]