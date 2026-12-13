"""企业资产范围的解析与归一化。

守卫(与 Go 注释一致):裸 TLD 与过宽网段一律拒绝,一条范围规则永远不能把整个
互联网吞进来;IP 段必须写成 CIDR。带点的文本不会被当成 ICP —— ICP 归属走精确
相等比较,把掺了域名/版本号的文本存成 ICP 只会得到一条永远匹配不上的死规则。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna

from .nkey import _extract


@dataclass(frozen=True, slots=True)
class ParsedScope:
    """一条解析后的范围规则;kind 决定 Domain / Net / Value 哪个有值。"""

    kind: str = ""       # domain | ip | cidr | icp | keyword
    domain: str = ""     # 归一化后的可注册域(kind=domain)
    net: str = ""        # 归一化 CIDR,单 IP 记为 /32 或 /128(kind=ip|cidr)
    value: str = ""      # 归一化文本(kind=icp|keyword)
    raw: str = ""        # 原始输入


@dataclass(frozen=True, slots=True)
class ScopeInput:
    """API 的结构化入参;kind 为空时走与单一文本框相同的自动分类。"""

    value: str
    kind: str = ""


def normalize_icp(value: str) -> str:
    """去掉所有 Unicode 空白并折叠大小写。

    ICP 匹配刻意不做模糊或标点归一化。
    """
    return "".join(ch for ch in value.strip() if not ch.isspace()).lower()


def normalize_keyword(value: str) -> str:
    """关键词归一化:小写 + 按任意空白切分后单空格连接。"""
    return " ".join(value.lower().split())


def _is_hex(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("a" <= ch <= "f") or ("A" <= ch <= "F")


def looks_like_ip_address(value: str) -> bool:
    """判断是否"看起来像 IP",用于区分"输错的地址"和"普通关键词"。

    逐分支照搬:URL、含空格、IPv6 形态、纯点分数字。
    """
    value = value.strip()
    if "://" in value or any(ch.isspace() for ch in value):
        return False
    if value.count(":") >= 2:
        # 要求看起来像 IPv6 前缀,这样 2001:db8::zz 这类畸形值也能被认出来,
        # 但普通的冒号分隔关键词不会被误判成 IP。
        parts = value.split(":")
        valid_segments = 0
        for part in parts:
            if part == "":
                if valid_segments > 0 or value.startswith("::"):
                    return True
                continue
            if len(part) > 4:
                return False
            if any(not _is_hex(ch) for ch in part):
                return False
            valid_segments += 1
            if valid_segments >= 2:
                return True
        return False
    if "." not in value:
        return False
    return all(ch == "." or ("0" <= ch <= "9") for ch in value)


def parse_scope_input(input: ScopeInput) -> ParsedScope:
    """校验一条**显式指定类型**的规则。"""
    kind = input.kind.strip().lower()
    raw = input.value.strip()
    if kind == "":
        return parse_auto_scope_line(raw)
    if kind in ("domain", "ip", "cidr"):
        rule = parse_scope_line(raw)
        if rule.kind != kind:
            raise ScopeError(f"{raw!r} 不是有效的 {kind} 范围")
        return rule
    if kind == "icp":
        value = normalize_icp(raw)
        if not value:
            raise ScopeError("ICP 不能为空")
        return ParsedScope(kind=kind, value=value, raw=raw)
    if kind == "keyword":
        value = normalize_keyword(raw)
        if not value:
            raise ScopeError("企业关键词不能为空")
        return ParsedScope(kind=kind, value=value, raw=raw)
    raise ScopeError(f"不支持的范围类型: {kind}")


class ScopeError(ValueError):
    """范围解析错误。对应 Go 里各 Parse* 返回的 error。"""


def _is_cidr(text: str) -> bool:
    # Go 的 net.ParseCIDR 要求必须带 "/";Python 的 ip_network("10.1.2.3") 会自动
    # 补 /32,所以这里先挡掉无斜杠的输入,否则单 IP 会被误判成 cidr。
    if "/" not in text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    # Go 的 To4() 会把 IPv4-mapped IPv6 归一成 v4
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_auto_scope_line(line: str) -> ParsedScope:
    """自动分类一行纯文本(无类型)。

    网络/域名形态保持严格,避免畸形网段被静默存成 agent 关键词;
    其余非空文本一律当关键词。
    """
    raw = line.strip()
    if raw == "":
        raise ScopeError("空行")

    if _is_cidr(raw):
        return parse_scope_line(raw)
    if _parse_ip(raw) is not None:
        return parse_scope_line(raw)
    slash = raw.rfind("/")
    if slash > 0:
        address = raw[:slash].strip()
        if _parse_ip(address) is not None or looks_like_ip_address(address):
            raise ScopeError(f"无效 CIDR: {raw}")

    if looks_like_ip_address(raw):
        raise ScopeError(f"无效 IP: {raw}")

    looks_like_domain = "://" in raw or ("." in raw and not any(ch.isspace() for ch in raw))
    if looks_like_domain:
        return parse_scope_line(raw)
    # 备案号本身不含点号(如 京ICP备12345678号-1)。带点文本多半掺了域名或版本号,
    # 存成 ICP 会得到一条永远匹配不上的死规则,所以这类归为关键词。
    lower = raw.lower()
    if not any(ch in raw for ch in ".．。") and ("icp" in lower or "备案" in raw):
        return parse_scope_input(ScopeInput(value=raw, kind="icp"))
    return parse_scope_input(ScopeInput(value=raw, kind="keyword"))


def scope_hostname(raw: str) -> str:
    """把一行范围文本归一成主机名。"""
    candidate = raw.strip()
    if candidate == "":
        raise ScopeError("主机名为空")
    if candidate.startswith("//"):
        candidate = "http:" + candidate
    elif "://" not in candidate:
        candidate = "http://" + candidate

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ScopeError(str(exc)) from exc
    if not parsed.hostname:
        raise ScopeError("缺少主机名")

    host = (parsed.hostname or "").strip().rstrip(".")
    if host == "":
        raise ScopeError("主机名为空")

    ip = _parse_ip(host)
    if ip is not None:
        return str(ip)

    try:
        ascii_host = idna.encode(host).decode("ascii")
    except idna.IDNAError as exc:
        raise ScopeError(str(exc)) from exc

    ascii_host = ascii_host.lower()
    if len(ascii_host) > 253:
        raise ScopeError("域名超过 253 个字符")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ScopeError("域名至少需要两个标签")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise ScopeError("域名标签无效")
        if any(not (("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "-") for ch in label):
            raise ScopeError("域名包含无效字符")
    return ascii_host


def _public_suffix(host: str) -> tuple[str, bool]:
    """返回 (public suffix, 是否 ICANN) —— 对应 Go 的 publicsuffix.PublicSuffix。"""
    parts = _extract(host)
    if not parts.suffix:
        return "", False
    # tldextract 不直接标 ICANN;离线快照里的后缀都来自 PSL,视为 ICANN
    return parts.suffix, True


def parse_scope_line(line: str) -> ParsedScope:
    """分类并校验一行范围(根域 / IP / CIDR)。

    守卫:拒绝裸 TLD 与过宽网段;IP 段必须写成 CIDR。
    """
    raw = line.strip()
    if raw == "":
        raise ScopeError("空行")

    # CIDR 优先:URL 解析会把它的斜杠当成路径分隔符
    net = None
    if "/" in raw:   # 同 Go:ParseCIDR 只接受带斜杠的形式
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            net = None
    if net is not None:
        ones = net.prefixlen
        bits = net.max_prefixlen
        if bits == 32 and ones < 16:
            raise ScopeError(f"网段过宽(IPv4 需 >= /16): {raw}")
        if bits == 128 and ones < 32:
            raise ScopeError(f"网段过宽(IPv6 需 >= /32): {raw}")
        return ParsedScope(kind="cidr", net=str(net), raw=raw)

    ip = _parse_ip(raw)
    if ip is not None:
        suffix = "/32" if ip.version == 4 else "/128"
        return ParsedScope(kind="ip", net=f"{ip}{suffix}", raw=raw)

    try:
        host = scope_hostname(raw)
    except ScopeError as exc:
        raise ScopeError(f"无法识别为有效域名/IP/CIDR: {raw}") from exc

    ip = _parse_ip(host)
    if ip is not None:
        suffix = "/32" if ip.version == 4 else "/128"
        return ParsedScope(kind="ip", net=f"{ip}{suffix}", raw=raw)

    if looks_like_ip_address(host):
        raise ScopeError(f"无效 IP: {raw}")

    if "-" in raw and raw.count(".") >= 6:
        raise ScopeError(f"IP 段请用 CIDR 表示(如 1.2.3.0/24): {raw}")

    # 根域:拒绝裸 TLD / public suffix
    domain = host.lower().rstrip(".")
    suffix, icann = _public_suffix(domain)
    if icann and suffix == domain:
        raise ScopeError(f"不能用裸 TLD 作为范围: {raw}")
    return ParsedScope(kind="domain", domain=domain, raw=raw)