"""记忆写入硬规则：禁用措辞、目标标识清洗、refs 必填。

与 :mod:`rnet.memory.guard` 分工：
- guard 负责"目标标识/凭据"扫描；
- 本模块补上"未完成/待办/下一步/建议打/还需/尚未"这类**未决措辞**，并给 digest
  用的目标标识脱敏（去域名/IP/URL），避免把"下一步建议打 X"写进长期记忆。
"""

from __future__ import annotations

import re
from typing import Any

from . import guard

#: 禁止写进记忆的未决/承诺类措辞（任一命中即拒）。
FORBIDDEN_PHRASES: tuple[str, ...] = (
    "未完成",
    "待办",
    "下一步",
    "建议打",
    "还需",
    "尚未",
)

#: 目标标识脱敏：URL / IPv4 / 域名（保留 example.com / localhost 白名单）。
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>]+")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9@._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,24})(?![A-Za-z0-9._-])"
)
_PLACEHOLDER = "<目标>"


class MemoryRuleError(ValueError):
    """记忆写入被硬规则拒绝。``code`` 供调用方结构化回传。"""

    code = "memory_rule_rejected"

    def __init__(self, reason: str) -> None:
        self.reason = str(reason)
        super().__init__(self.reason)

    def to_dict(self) -> dict[str, Any]:
        return {"error": self.code, "reason": self.reason}


def forbidden_hits(text: str) -> list[str]:
    """返回命中的禁用措辞（空列表表示通过）。"""
    value = str(text or "")
    return [phrase for phrase in FORBIDDEN_PHRASES if phrase in value]


def redact_targets(text: str, limit: int = 0) -> str:
    """去掉目标标识：URL / IPv4 / 非白名单域名 → ``<目标>``。"""
    value = str(text or "")
    # 先摘 URL，再摘 IP，最后摘域名，避免域名被重复替换。
    value = _URL_RE.sub(_PLACEHOLDER, value)
    value = _IPV4_RE.sub(_PLACEHOLDER, value)

    def _dom(match: re.Match[str]) -> str:
        host = match.group(0)
        return host if guard.is_whitelisted_host(host) else _PLACEHOLDER

    value = _DOMAIN_RE.sub(_dom, value)
    if limit and len(value) > limit:
        value = value[: max(0, limit - 1)] + "…"
    return value


def has_refs(refs: Any) -> bool:
    return bool(guard._has_refs(refs))  # noqa: SLF001 - 与 guard 保持同一套判定


def assert_rememberable(text: str, *, refs: Any, title: str = "") -> None:
    """长期记忆写入前的硬校验；不通过抛 :class:`MemoryRuleError`。"""
    hits = forbidden_hits(str(title) + "\n" + str(text))
    if hits:
        raise MemoryRuleError("包含未决措辞，不能写入长期记忆: " + ", ".join(hits))
    if not has_refs(refs):
        raise MemoryRuleError("refs 不能为空（记忆必须可追溯来源）")
    try:
        guard.assert_allowed(text=str(text), title=str(title), refs=refs)
    except guard.GuardRejection as exc:
        raise MemoryRuleError("目标标识/凭据检查未通过: " + str(exc)) from None


def digest_line(label: str, text: str, *, limit: int = 300) -> str:
    """digest 单行：脱敏 + 截断，再走未决措辞检查（只做文本清洗，不写库）。"""
    cleaned = redact_targets(text, limit=limit).replace("\n", " ").strip()
    hits = forbidden_hits(cleaned)
    if hits:
        # digest 是派生摘要：命中未决措辞时只保留标签，不保留原文。
        cleaned = "(含未决措辞，已省略)"
    return ("%s %s" % (label, cleaned)).strip()


__all__ = [
    "FORBIDDEN_PHRASES",
    "MemoryRuleError",
    "assert_rememberable",
    "digest_line",
    "forbidden_hits",
    "has_refs",
    "redact_targets",
]
