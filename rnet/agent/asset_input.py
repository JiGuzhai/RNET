"""资产插入的输入归一与标签(对应 ``agent/tools_insert.go`` 的纯逻辑)。

``asset_intercept_candidates`` 提取待插入资产里所有可被拦截规则匹配的标识
(domain / bound_domains / URL 主机名 → domains 或 ips)。**URL 主机名是 IP 时必须进
ips**,否则按 IP 写的拦截规则匹配不到;是域名时进 domains,**分错会漏配规则**。
URL 解析失败静默跳过:少一个候选不影响插入,抛异常会让整个 ``insert_assets`` 挂掉。

``asset_input_label`` 的优先级 ``domain > url > ip > service_ip > "(未知)"``(domain
最具体,ip 可能被多个域名共用),只用于拦截说明消息。``split_lines`` 把多行文本切成
非空行,供"一次贴一堆"的输入使用。"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

#: 未知目标的占位符。
UNKNOWN_TARGET = "(未知)"


@dataclass(slots=True)
class AssetInputItem:
    """一条待插入资产的输入。对应 ``assetInputItem``。

    只保留**拦截候选与标签**需要的字段 —— 完整版还有 ICP / record_type /
    open_ports 等入库字段,那些由 db 层处理。
    """

    #: root_domain | ip | subdomain | app | service | endpoint
    type: str = ""
    domain: str = ""
    url: str = ""
    ip: str = ""
    service_ip: str = ""
    bound_domains: list[str] = field(default_factory=list)


def _add(target: list[str], value: str) -> None:
    """trim 后非空才追加(对应 Go 的 ``add`` 闭包)。"""
    cleaned = (value or "").strip()
    if cleaned:
        target.append(cleaned)


def _is_ip(value: str) -> bool:
    """这个字符串是否是 IP 地址。对应 ``net.ParseIP(h) != nil``。"""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def asset_intercept_candidates(item: Any) -> tuple[list[str], list[str], list[str]]:
    """提取一条资产的所有拦截候选标识。对应 ``assetInterceptCandidates``。

    返回 ``(domains, ips, urls)``,每个列表都已 trim 且去掉空串。

    URL 的主机名会**按类型分流**:是 IP 就进 ``ips``,否则进 ``domains``。
    URL 解析失败时静默跳过 —— 少一个候选不会让插入失败。
    """
    domains: list[str] = []
    ips: list[str] = []
    urls: list[str] = []

    _add(domains, getattr(item, "domain", "") or "")
    for bound in getattr(item, "bound_domains", None) or []:
        _add(domains, bound)

    _add(ips, getattr(item, "ip", "") or "")
    _add(ips, getattr(item, "service_ip", "") or "")
    _add(urls, getattr(item, "url", "") or "")

    raw_url = (getattr(item, "url", "") or "").strip()
    if raw_url:
        try:
            host = urlsplit(raw_url).hostname or ""
        except ValueError:
            host = ""
        if host:
            if _is_ip(host):
                _add(ips, host)
            else:
                _add(domains, host)

    return domains, ips, urls


def asset_input_label(item: Any) -> str:
    """生成一条资产的简短标识。对应 ``assetInputLabel``。

    字段优先级:``domain > url > ip > service_ip > "(未知)"``。
    有 type 时前缀成 ``[root_domain] example.com``。
    """
    asset_type = (getattr(item, "type", "") or "").strip()

    target = ""
    for attribute in ("domain", "url", "ip", "service_ip"):
        candidate = (getattr(item, attribute, "") or "").strip()
        if candidate:
            target = candidate
            break
    if not target:
        target = UNKNOWN_TARGET

    if asset_type:
        return f"[{asset_type}] {target}"
    return target


def split_lines(text: str) -> list[str]:
    """按行切分,trim 后去空行。对应 ``splitLines``。"""
    if not text:
        return []
    return [line.strip() for line in text.split("\n") if line.strip()]


__all__ = [
    "UNKNOWN_TARGET",
    "AssetInputItem",
    "asset_input_label",
    "asset_intercept_candidates",
    "split_lines",
]