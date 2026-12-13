"""抓包服务门面:store + CA + MITM 代理(对应 ARTEX ``traffic.Traffic``)。

ARTEX 把「SQLite 索引 + 根 CA + go-mitmproxy 实例」放在一个 ``Traffic`` 结构里,
由 ``manager.NewManager(dir, proxyAddr)`` 打开。Python 侧拆成:

- ``traffic/store.py`` / ``query.py`` / ``recorder.py``:存储与查询;
- ``traffic/ca.py``:证书签发(``CertificateAuthority``);
- ``traffic/proxy.py``:代理服务器(``RecordingProxy``);
- ``traffic/upstream.py``:上游出口代理(``UpstreamProxy``);
- **本文件**:把上面几块拼成一个可启动/关闭的门面,并暴露宿主需要的
  ``proxy_addr`` / ``ca_cert_path`` / ``connection`` / ``fits`` 等属性。

服务层用法::

    traffic = TrafficService("<data_dir>/traffic", addr="127.0.0.1:8788")
    traffic.set_enabled_source(lambda: db.get_bool("traffic_capture", False))
    traffic.start()
    server.traffic = traffic

**失败隔离**:``start()`` 永不抛异常。缺依赖(``ca.py``/``proxy.py`` 未就绪)、
端口被占、CA 生成失败都只记 warning,``proxy_addr`` / ``ca_cert_path`` 返回 ``""``,
API 与 worker 都不会因为抓包不可用而崩。

**抓包开关**:默认开启;宿主可用 ``set_enabled_source(getter)`` 挂一个实时读取
``settings.traffic_capture`` 的 getter(对应 Go 的 ``Manager.trafficOn``)。
关闭时 ``proxy_addr``/``ca_cert_path`` 返回 ``""`` —— 引擎据此不注入代理环境、
不注册 ``traffic_*`` 工具、系统提示词不注入段 B。
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Callable

log = logging.getLogger(__name__)

#: 默认抓包代理监听地址(与 ARTEX 的 8788 一致)。
DEFAULT_PROXY_ADDR = "127.0.0.1:8788"

#: 索引/正文/CA 的子目录(与 Go ``traffic.Open`` 一致)。
INDEX_DIRNAME = "_index"
CA_DIRNAME = "_ca"
BLOB_DIRNAME = "_blobs"


class TrafficService:
    """抓包子系统门面。对应 Go 的 ``*traffic.Traffic`` + ``Manager`` 里的接线。"""

    def __init__(self, directory: str, addr: str = DEFAULT_PROXY_ADDR) -> None:
        self.directory = os.path.abspath(str(directory or ""))
        self._addr = str(addr or DEFAULT_PROXY_ADDR)
        #: 抓包开关(默认开;宿主可挂实时 getter 覆盖)。
        self._enabled = True
        self._enabled_source: Callable[[], bool] | None = None
        self._lock = threading.RLock()
        self._started = False
        self._connection: Any = None
        self._recorder: Any = None
        self._fts_enabled = False
        self._ca: Any = None
        self._proxy: Any = None
        self._upstream_raw = ""
        self._upstream: Any = None
        #: 全局出网代理(抓包关时直接给 agent 用;抓包开时作为 MITM 上游)。
        self._global_proxy = ""

    # ------------------------------------------------------------ 抓包开关

    @property
    def capture_enabled(self) -> bool:
        """抓包开关(实时)。对应 Go ``Manager.TrafficEnabled()``。"""
        getter = self._enabled_source
        if callable(getter):
            try:
                self._enabled = bool(getter())
            except Exception as exc:  # noqa: BLE001 - 读开关失败按当前值处理
                log.debug("[traffic] 读取抓包开关失败: %s", exc)
        return bool(self._enabled)

    def set_capture_enabled(self, enabled: bool) -> None:
        """直接设置抓包开关(测试/无 DB 场景)。"""
        self._enabled = bool(enabled)

    def set_enabled_source(self, getter: Callable[[], bool] | None) -> None:
        """挂实时开关 getter(宿主启动时接到 ``db.get_bool("traffic_capture")``)。"""
        self._enabled_source = getter

    @property
    def enabled(self) -> bool:
        """给 ``traffic_api`` 的同名属性(是否启用抓包)。"""
        return self.capture_enabled

    # ------------------------------------------------------------ 契约属性

    @property
    def proxy_addr(self) -> str:
        """agent 该用的出网代理地址。

        **抓包开** → MITM 监听地址;抓包关 / MITM 没起来 → 回落全局出网代理
        (``global_proxy``,可能为空 = 直连)。对应 ARTEX ``Manager.ProxyAddr``::

            if m.traffic != nil && m.TrafficEnabled() { return m.traffic.ProxyAddr() }
            return m.globalProxy
        """
        if self.capture_enabled and self._started:
            proxy = self._proxy
            addr = str(getattr(proxy, "addr", "") or "") if proxy is not None else ""
            if addr:
                return addr
        return self._global_proxy

    @property
    def global_proxy(self) -> str:
        """全局出网代理 URL(空 = 直连)。对应 Go ``Manager.GlobalProxy()``。"""
        return self._global_proxy

    @property
    def ca_cert_path(self) -> str:
        """根 CA PEM 路径;**只在抓包开且 MITM 已启动时非空**(否则 ``""``)。

        这个空值同时是 worker 的「录制关闭」信号(``workerSystem`` 用
        ``caCert != ""`` 决定是否注入段 B);抓包关时即使有全局出网代理,
        CA 也必须为空 —— 普通转发代理不需要信任自定义 CA。
        """
        if not self._started or not self.capture_enabled or self._ca is None:
            return ""
        return str(getattr(self._ca, "cert_path", "") or "")

    # ------------------------------------------------------------ 存储面(给 proxy / API / tools 复用)

    @property
    def connection(self) -> Any:
        return self._connection

    @property
    def traffic_dir(self) -> str:
        return self.directory

    @property
    def fts_enabled(self) -> bool:
        return bool(self._fts_enabled)

    @property
    def recorder(self) -> Any:
        return self._recorder

    @property
    def ca(self) -> Any:
        return self._ca

    @property
    def proxy(self) -> Any:
        return self._proxy

    @property
    def started(self) -> bool:
        return self._started

    def record(self, flow: Any, template_path: Any = None, now: float | None = None) -> str | None:
        """记一条交换(给 ``RecordingProxy`` 的 ``store.record(flow)`` 用)。"""
        recorder = self._recorder
        if recorder is None:
            return None
        try:
            return recorder.record(flow, template_path, now)
        except Exception as exc:  # noqa: BLE001 - 抓包失败不能影响被测请求
            log.warning("[traffic] 记录交换失败: %s", exc)
            return None

    # ------------------------------------------------------------ 生命周期

    def start(self) -> None:
        """打开 store + 建 CA + 起代理。**失败隔离:永不抛异常。**"""
        with self._lock:
            if self._started or self._connection is not None:
                return
            os.makedirs(self.directory, exist_ok=True)
            if not self._open_store():
                return
            if not self._open_ca():
                return
            self._apply_upstream(self._upstream_raw, raise_on_error=False)
            if not self._start_proxy():
                return
            self._started = True
            log.info(
                "[traffic] recording proxy on %s (CA %s)",
                self.proxy_addr,
                self.ca_cert_path,
            )

    def set_global_proxy(self, raw: str) -> None:
        """设置全局出网代理(空 = 直连)。等价于 ``set_upstream_proxy`` 的别名。"""
        self.set_upstream_proxy(raw)

    def close(self) -> None:
        """优雅停止:先停代理,再关 SQLite 连接。可重复调用。"""
        with self._lock:
            proxy = self._proxy
            self._proxy = None
            self._started = False
            if proxy is not None:
                try:
                    proxy.stop()
                except Exception as exc:  # noqa: BLE001
                    log.warning("[traffic] 停止代理失败: %s", exc)
            if self._recorder is not None:
                self._recorder = None
            connection = self._connection
            self._connection = None
            if connection is not None:
                try:
                    connection.close()
                except Exception as exc:  # noqa: BLE001
                    log.warning("[traffic] 关闭流量索引失败: %s", exc)
            self._fts_enabled = False
            self._ca = None
            self._upstream = None

    # ------------------------------------------------------------ 上游代理

    def set_upstream_proxy(self, raw: str) -> None:
        """设置上游出口代理(http/https/socks5;空 = 直连)。对应 ``SetUpstreamProxy``。

        非法 URL 抛 ``ValueError``(宿主启动时 catch 后降级为直连)。
        """
        with self._lock:
            self._apply_upstream(raw, raise_on_error=True)

    def _apply_upstream(self, raw: str, *, raise_on_error: bool) -> None:
        text = str(raw or "").strip()
        upstream: Any = None
        if text:
            try:
                from .upstream import UpstreamProxy

                upstream = UpstreamProxy(text)
            except Exception as exc:  # noqa: BLE001 - 缺依赖/非法 URL
                if raise_on_error:
                    raise
                log.warning("[proxy] 全局代理 %q 无效，已忽略: %s", text, exc)
                text = ""
                upstream = None
        self._upstream_raw = text
        self._upstream = upstream
        self._global_proxy = text
        proxy = self._proxy
        if proxy is None:
            return
        setter = getattr(proxy, "set_upstream_proxy", None)
        if callable(setter):
            try:
                setter(text)
                return
            except Exception as exc:  # noqa: BLE001
                if raise_on_error:
                    raise
                log.warning("[proxy] 设置上游代理失败: %s", exc)
                return
        setter = getattr(proxy, "set_upstream", None)
        if callable(setter):
            try:
                setter(upstream)
                return
            except Exception as exc:  # noqa: BLE001
                if raise_on_error:
                    raise
                log.warning("[proxy] 设置上游代理失败: %s", exc)
                return
        for attr in ("upstream", "_upstream"):
            if hasattr(proxy, attr) or attr == "_upstream":
                try:
                    setattr(proxy, attr, upstream)
                    return
                except Exception:  # noqa: BLE001
                    continue
        log.debug("[proxy] 代理不支持运行时更新上游,已忽略")

    # ------------------------------------------------------------ 内部装配

    def _open_store(self) -> bool:
        try:
            from .store import has_fts, open_index

            index_path = os.path.join(self.directory, INDEX_DIRNAME, "index.sqlite")
            os.makedirs(os.path.dirname(index_path), exist_ok=True)
            connection = open_index(index_path)
            from .recorder import Recorder

            self._connection = connection
            self._fts_enabled = bool(has_fts(connection))
            self._recorder = Recorder(connection, self.directory, self._fts_enabled)
            return True
        except Exception as exc:  # noqa: BLE001 - 抓包不可用不能拖垮服务
            log.warning("[traffic] 打开流量存储失败(抓包停用): %s", exc)
            self._close_store()
            return False

    def _close_store(self) -> None:
        connection = self._connection
        self._connection = None
        self._recorder = None
        self._fts_enabled = False
        if connection is not None:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass

    def _open_ca(self) -> bool:
        try:
            from .ca import CertificateAuthority

            self._ca = CertificateAuthority.load_or_create(
                os.path.join(self.directory, CA_DIRNAME)
            )
            return True
        except Exception as exc:  # noqa: BLE001 - 缺依赖(ca.py 未就绪)或生成失败
            log.warning("[traffic] MITM CA 不可用(代理不启动): %s", exc)
            self._ca = None
            return False

    def _start_proxy(self) -> bool:
        try:
            from .proxy import RecordingProxy

            proxy = RecordingProxy(
                self._addr,
                self,
                self._ca,
                upstream=self._upstream,
            )
            proxy.start()
            self._proxy = proxy
            return True
        except Exception as exc:  # noqa: BLE001 - 端口占用/依赖缺失都降级
            log.warning("[traffic] 启动 MITM 代理失败(抓包停用): %s", exc)
            self._proxy = None
            return False


__all__ = [
    "BLOB_DIRNAME",
    "CA_DIRNAME",
    "DEFAULT_PROXY_ADDR",
    "INDEX_DIRNAME",
    "TrafficService",
]