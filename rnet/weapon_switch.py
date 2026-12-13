"""进程级武器开关（``weap config``）注册表 + 匹配逻辑。

设计目标：Bash 工具**不依赖 Runtime 启动顺序**也能拿到闸门。
``DB.__init__`` 在连接池就绪时调用 :func:`register_db`；Bash 工具在没有显式
``set_weapon_guard`` 时回落到 :func:`guard_error`。每次调用都现查
``db.list_weapons()``，所以 ``weap config set ...`` 立刻生效（不缓存集合）。

本模块位于 ``rnet`` 根层，刻意不 import ``rnet.db`` / ``rnet.server``，
避免 db → server 的循环依赖。
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable

log = logging.getLogger(__name__)

#: 关闭文案（契约字符串）。
DISABLED_MESSAGE = "工具 %s 已被用户关闭（weap config），不再启动"

#: ``weap/bin`` 之后的第一个路径片段（直到空白/引号/管道等）。
_WEAPON_BIN_RE = re.compile(r"weap[\\/]+bin[\\/]+([^\s'\";|&<>]+)", re.IGNORECASE)
#: shell 命令分隔符：逐段取首词，避免把 ``echo ffuf`` 误判成调用。
_SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|[;|\n\r]")
#: 段首的 ``FOO=bar`` 环境变量赋值。
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S+\s+")
#: 常见包装命令：跳过它们继续看真正的命令名。
_WRAPPERS = frozenset({"sudo", "nohup", "time", "env", "command", "exec", "nice"})

#: 最近一次注册的 DB（进程内通常只有一个）。
_DB: Any = None


def register_db(db: Any) -> None:
    """DB 创建时注册；Bash 闸门用它现查开关。"""
    global _DB
    _DB = db


def registered_db() -> Any:
    return _DB


def _stem(text: Any) -> str:
    value = str(text or "").strip().strip("'\"").lower()
    if value.endswith(".exe"):
        value = value[:-4]
    return value


def disabled_weapon_names(db: Any) -> set[str]:
    """当前被用户关闭的武器名（不含 capability 节点）。"""
    names: set[str] = set()
    for item in list(db.list_weapons() or []):
        name = _stem(item.get("name") or "")
        if not name or str(item.get("kind") or "") == "capability":
            continue
        enabled = item.get("enabled")
        if enabled is None:
            enabled = str(item.get("state") or "") != "disabled"
        if not bool(enabled) or str(item.get("state") or "") == "disabled":
            names.add(name)
    return names


def _first_command_name(segment: str) -> str:
    text = segment.strip()
    while True:
        match = _ENV_ASSIGN_RE.match(text)
        if not match:
            break
        text = text[match.end():]
    words = text.split()
    index = 0
    while index < len(words) and _stem(words[index]) in _WRAPPERS:
        index += 1
    if index >= len(words):
        return ""
    return _stem(re.split(r"[\\/]+", words[index])[-1])


def find_violation(command: str, names: set[str]) -> str:
    """返回命令里第一个被禁用的武器名；没有违规返回空串。"""
    text = str(command or "")
    if not text or not names:
        return ""
    # 1) 显式 weap/bin/<...> 路径
    for match in _WEAPON_BIN_RE.finditer(text):
        for component in re.split(r"[\\/]+", match.group(1)):
            stem = _stem(component)
            if stem in names:
                return stem
    # 2) 每个命令段的首词（跳过 env 赋值 / sudo 等包装）
    for segment in _SEGMENT_SPLIT_RE.split(text):
        first = _first_command_name(segment)
        if first and first in names:
            return first
    return ""


def make_weapon_guard(db: Any) -> Callable[[str], str]:
    """构造闸门：返回空串放行，返回文案即拒绝；每次调用现查 DB。"""

    def guard(command: str) -> str:
        try:
            names = disabled_weapon_names(db)
        except Exception as exc:  # noqa: BLE001 - DB 抖动不能把 Bash 全打死
            log.debug("[weap-guard] 读取武器开关失败: %s", exc)
            return ""
        hit = find_violation(command, names)
        return DISABLED_MESSAGE % hit if hit else ""

    return guard


def guard_error(command: str) -> str:
    """用注册的 DB 现查开关；没有 DB 时放行（单测/无库场景）。"""
    db = _DB
    if db is None:
        return ""
    return make_weapon_guard(db)(command)


__all__ = [
    "DISABLED_MESSAGE",
    "disabled_weapon_names",
    "find_violation",
    "guard_error",
    "make_weapon_guard",
    "register_db",
    "registered_db",
]