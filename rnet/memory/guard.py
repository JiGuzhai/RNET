"""写入前守卫：扫描「目标标识」与凭据，拒绝把可定位目标的信息写进记忆库。

规则（Task B 验收口径）：

- text/title 命中 域名 / IPv4 / IPv6 / URL / 账号 / 密码 / token → 拒绝；
- ``refs`` 必须非空；
- 测试白名单：``example.com``、``localhost``（含其子域），其余一律拒绝。

本模块只做**扫描/拒绝**，不负责脱敏改写；命中时返回结构化原因。
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

#: 测试白名单：只有这些主机（及其子域）允许出现。
WHITELISTED_HOSTS: frozenset[str] = frozenset({"example.com", "localhost"})

#: 白名单判定用后缀。
_WHITELIST_SUFFIXES: tuple[str, ...] = (".example.com", ".localhost")

#: 常见文件扩展名：``core.js`` / ``data.json`` 这种不是域名。
_FILE_SUFFIXES = frozenset(
    """
    js mjs cjs jsx ts tsx json jsonc py pyc ipynb go rs java kt c h cpp hpp cs
    php rb pl lua sh bash zsh ps1 bat cmd sql html htm css scss less vue svelte
    md markdown txt log csv tsv xml yml yaml toml ini cfg conf env lock
    png jpg jpeg gif bmp webp svg ico pdf doc docx xls xlsx ppt pptx
    zip tar gz tgz bz2 xz 7z rar exe dll so dylib bin iso img
    woff woff2 ttf otf eot map wasm
    """.split()
)

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>]+")
_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._-])"
)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    # 先抓"至少两个冒号"的候选串，再用 ipaddress 校验；这样 :: 压缩、::1
    # 等写法都能识别，同时不会把 12:34:56 / dead:beef 这类误判成 IP。
    r"(?i)(?<![0-9a-z:])(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{2,45}(?![0-9a-z:])"
)
_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9@._-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9._-])"
)

#: 凭据：只匹配"像真实取值"的形态，避免把 LLM 的 token 预算误判成密钥。
_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("密码", re.compile(r"(?i)(?:password|passwd|pwd|密码|口令)\s*[:：=]\s*\S+")),
    (
        "账号",
        re.compile(r"(?i)(?:username|user|account|login|账号|帐号|账户|用户名)\s*[:：=]\s*\S+"),
    ),
    (
        "token",
        re.compile(
            r"(?i)(?:token|api[_-]?key|access[_-]?key|secret|密钥|凭据)"
            r"\s*[:：=]\s*[A-Za-z0-9._\-]{6,}"
        ),
    ),
    ("token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}")),
    ("token", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9]{10,}\b")),
    ("token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("token", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
)

#: 目标标识类命中 → 验收要求的原因文案。
_TARGET_REASON = "目标标识"


@dataclass(frozen=True, slots=True)
class GuardHit:
    """一处命中。``kind`` 如 域名 / URL / IPv4 / 账号 / token / refs。"""

    kind: str
    value: str = ""

    def describe(self) -> str:
        return self.kind + ((":" + self.value) if self.value else "")


class GuardRejection(Exception):
    """写入被守卫拒绝。``reason`` 是给模型/用户看的一级原因。"""

    def __init__(self, reason: str, hits: Iterable[GuardHit] | None = None) -> None:
        self.reason = str(reason)
        self.hits = list(hits or [])
        detail = ", ".join(hit.describe() for hit in self.hits) or self.reason
        super().__init__("%s: %s" % (self.reason, detail))


def _reason_for(hits: list[GuardHit]) -> str:
    kinds = {hit.kind for hit in hits}
    if kinds & {"域名", "URL", "IPv4", "IPv6"}:
        return _TARGET_REASON
    if "refs" in kinds:
        return "refs 不能为空"
    return "凭据"


def _clean_host(host: str) -> str:
    value = str(host or "").strip().lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if ":" in value and value.count(":") == 1:
        value = value.split(":", 1)[0]
    return value


def is_whitelisted_host(host: str) -> bool:
    """``example.com`` / ``localhost`` 及其子域放行。"""
    value = _clean_host(host)
    if not value:
        return False
    if value in WHITELISTED_HOSTS:
        return True
    return any(value.endswith(suffix) for suffix in _WHITELIST_SUFFIXES)


def _domain_hit(domain: str) -> GuardHit | None:
    value = str(domain or "").strip().lower().rstrip(".")
    if not value or is_whitelisted_host(value):
        return None
    suffix = value.rsplit(".", 1)[-1].lower()
    if suffix in _FILE_SUFFIXES:
        return None
    return GuardHit("域名", value)


def _scan_text(text: str) -> list[GuardHit]:
    """扫描一段文本；URL/邮箱先摘掉，避免域名被重复计数。"""
    if not text:
        return []
    hits: list[GuardHit] = []
    rest = text

    # 1) URL：白名单主机放行，其余直接命中
    for match in _URL_RE.finditer(rest):
        raw = match.group(0)
        try:
            host = urlsplit(raw).hostname or ""
        except ValueError:
            host = ""
        if not is_whitelisted_host(host):
            hits.append(GuardHit("URL", raw[:120]))
    rest = _URL_RE.sub(" ", rest)

    # 2) 邮箱 → 账号
    for match in _EMAIL_RE.finditer(rest):
        host = match.group(1)
        if not is_whitelisted_host(host):
            hits.append(GuardHit("账号", match.group(0)[:120]))
    rest = _EMAIL_RE.sub(" ", rest)

    # 3) IPv4 / IPv6（IP 没有白名单）
    for match in _IPV4_RE.finditer(rest):
        raw = match.group(0)
        try:
            ipaddress.IPv4Address(raw)
        except ValueError:
            continue
        hits.append(GuardHit("IPv4", raw))
    rest = _IPV4_RE.sub(" ", rest)
    for match in _IPV6_RE.finditer(rest):
        raw = match.group(0)
        try:
            ipaddress.IPv6Address(raw)
        except ValueError:
            continue
        hits.append(GuardHit("IPv6", raw))
    rest = _IPV6_RE.sub(" ", rest)

    # 4) 域名
    for match in _DOMAIN_RE.finditer(rest):
        hit = _domain_hit(match.group(0))
        if hit is not None:
            hits.append(hit)

    # 5) 凭据（账号 / 密码 / token）
    for kind, pattern in _CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            hits.append(GuardHit(kind, match.group(0)[:120]))
    return hits


def _has_refs(refs: Any) -> bool:
    if refs is None:
        return False
    if isinstance(refs, dict):
        return bool(refs)
    if isinstance(refs, (list, tuple, set)):
        for item in refs:
            if isinstance(item, str):
                if item.strip():
                    return True
            elif item is not None:
                return True
        return False
    if isinstance(refs, str):
        return bool(refs.strip())
    return True


def scan(*, text: str = "", title: str = "", refs: Any = None) -> list[GuardHit]:
    """只扫描不抛异常：返回全部命中（``refs`` 为空也作为一条命中）。"""
    hits = _scan_text(str(title or ""))
    hits.extend(_scan_text(str(text or "")))
    if not _has_refs(refs):
        hits.append(GuardHit("refs", "refs 必须非空"))
    return hits


def assert_allowed(*, text: str = "", title: str = "", refs: Any = None) -> None:
    """写入前调用；命中即抛 :class:`GuardRejection`。"""
    hits = scan(text=text, title=title, refs=refs)
    if hits:
        raise GuardRejection(_reason_for(hits), hits)


__all__ = [
    "GuardHit",
    "GuardRejection",
    "WHITELISTED_HOSTS",
    "assert_allowed",
    "is_whitelisted_host",
    "scan",
]