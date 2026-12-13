"""归一化自然键(nkey)。

说明(Go 注释里的那句):这些键来自旧 graph 的 StableID 哈希,PG 化之后
哈希去掉了,改为 BIGSERIAL 主键 + UNIQUE(type, nkey);子资产的 nkey 仍内嵌
父资产的 id,把层级编码进键里。

eTLD+1 的 Go 实现用 ``golang.org/x/net/publicsuffix``;Python 用 ``tldextract``
(离线快照,不联网更新)。两者对「无法归类的主机」都回退为主机本身且 isApex。
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlsplit

import tldextract

#: 只用 tldextract 内置的 PSL 快照,不在运行时联网下载。
_extract = tldextract.TLDExtract(suffix_list_urls=())


# ---------------------------------------------------------------- 域名 / IP
def domain_key(fqdn: str) -> str:
    """域名归一化键。

    Go: ``TrimSuffix(ToLower(TrimSpace(fqdn)), ".")`` —— 只去掉**一个**尾点。
    """
    s = fqdn.strip().lower()
    return s[:-1] if s.endswith(".") else s


def ip_key(ip: str) -> str:
    """IP 归一化键。(仅 trim,不做压缩重排)。"""
    return ip.strip()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _effective_tld_plus_one(host: str) -> str:
    """返回 eTLD+1;无法归类时返回空串(调用方回退)。"""
    parts = _extract(host)
    if not parts.suffix or not parts.domain:
        return ""
    return f"{parts.domain}.{parts.suffix}"


def root_domain(host: str) -> tuple[str, bool]:
    """返回可注册域(eTLD+1)以及该主机本身是否就是这个 apex。

    边界情况与 Go 一致:IP 字面量、publicsuffix 无法归类
    的主机(localhost / 内网 / 非 ICANN TLD)原样返回并标 ``isApex=True`` ——
    尽力而为,绝不把它们误判成子域。
    """
    h = domain_key(host)
    if h == "" or _is_ip_literal(h):
        return h, True
    etld1 = _effective_tld_plus_one(h)
    if not etld1:
        return h, True
    return etld1, h == etld1


# ---------------------------------------------------------------- 组合键
def itoa(n: int) -> str:
    """Go ``strconv.FormatInt(n, 10)`` 的等价物。"""
    return str(int(n))


def port_key(ip_id: int, proto: str, port: int) -> str:
    return f"{itoa(ip_id)}|{proto.lower()}|{int(port)}"


def service_key(port_id: int, svc_name: str) -> str:
    return f"{itoa(port_id)}|{svc_name.lower()}"


def site_key(scheme: str, host: str, port: int) -> str:
    return f"{scheme.lower()}|{host.lower()}|{int(port)}"


def endpoint_key(site_id: int, method: str, url_template: str) -> str:
    return f"{itoa(site_id)}|{method.upper()}|{url_template}"


def parameter_key(endpoint_id: int, location: str, name: str) -> str:
    return f"{itoa(endpoint_id)}|{location.lower()}|{name}"


def normalize_param_name(name: str) -> str:
    """参数名归一化。

    规则:lower + trim,不做同义词合并(userId / user_id / uid 视为不同)。
    写入与查询共用此实现,保证「按参数名查同公司接口」可复现。
    """
    return name.strip().lower()


def tech_key(name: str, version: str) -> str:
    return f"{name.lower()}|{version}"


# ---------------------------------------------------------------- 路径模板
_RE_NUMERIC = re.compile(r"^\d+$")
_RE_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_RE_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_RE_LONG = re.compile(r"^[A-Za-z0-9_-]{24,}$")


def template_path(path: str) -> str:
    """把高基数路径段折叠成占位符,避免图被实例灌满。

    ``/user/123`` -> ``/user/{id}``。空路径返回 ``"/"``。
    """
    if not path:
        return "/"
    segs = path.split("/")
    for i, seg in enumerate(segs):
        if seg == "":
            continue
        if _RE_NUMERIC.match(seg):
            segs[i] = "{id}"
        elif _RE_UUID.match(seg):
            segs[i] = "{uuid}"
        elif _RE_HEX.match(seg):
            segs[i] = "{hex}"
        elif _RE_LONG.match(seg):
            segs[i] = "{token}"
    return "/".join(segs)


def default_port(scheme: str, port: str) -> int:
    """按 scheme 补默认端口。"""
    if port:
        try:
            return int(port)
        except ValueError:
            pass
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return 0


def split_url(raw: str, method: str) -> tuple[str, str, int, str, list[str]]:
    """拆 URL 为 scheme/host/port/模板路径/查询参数名。

    ``method`` 在 Go 版签名里存在但**函数体未使用**
    (保留是为了调用点一致);这里同样保留并标注。
    """
    u = urlsplit(raw)
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").lower()
    port = default_port(scheme, str(u.port) if u.port is not None else "")
    url_template = template_path(u.path)
    params = list(parse_qs(u.query, keep_blank_values=True).keys())
    return scheme, host, port, url_template, params