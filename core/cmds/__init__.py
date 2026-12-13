"""命令模块自动发现（扩展点）。

每个 ``core/cmds/<domain>.py`` 暴露：

    HELP: dict[str, str]        # 命令名 -> 用法说明。**必填**，它就是本模块的命令注册表。
    handle(session, cmd, rest)  -> str | None    # 返回渲染文本；None=自己已处理（无文本）
    json_payload(session, cmd, rest) -> dict | None   # 可选，json on 时用
    VIEW_NAMES: tuple[str, ...] = ()                 # 可选，模块注册的视图名
    OWN_FULL: tuple[str, ...] = ()                    # 可选，整条命令完全接管：
        # 例如 ("scope",) —— 该命令的内置视图不再处理；help 文案用模块的；
        # 模块加载失败时自动回落到内置视图。
    SUBCOMMANDS: dict[str, tuple[str, ...]] = {}     # 可选，子命令抢先：
        # 例如 {"conv": ("rm", "rename"), "tasks": ("--archived",)}
        # 声明后 ``conv rm ...`` 会先交给本模块，其余 ``conv <id>`` 仍走内置。

约定：

- ``cmd in HELP`` 即该模块声明处理这条命令；
- ``SUBCOMMANDS[cmd]`` 里的子命令会在内置命令之前抢到 ``cmd <sub> ...``；
- 模块文件按文件名排序加载，**先加载者为准**，重复命令名只告警不覆盖；
- 单个模块 import 失败只打一行 warning 并跳过，绝不让 console 起不来；
- 不引入第三方依赖。
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

_MODULE_DIR = Path(__file__).resolve().parent

_MODULES: list[Any] | None = None
_HELP: dict[str, str] | None = None
_OWNERS: dict[str, str] | None = None
_SUBS: dict[str, dict[str, str]] | None = None
_OWNED: dict[str, str] | None = None


def _warn(message: str) -> None:
    """模块层告警：只写 stderr 一行，不打断启动。"""
    print("[cmds] " + message, file=sys.stderr, flush=True)


def modules() -> list[Any]:
    """按文件名排序导入 ``core/cmds/*.py``（跳过 ``_`` 开头），并缓存。"""
    global _MODULES
    if _MODULES is not None:
        return _MODULES
    loaded: list[Any] = []
    # 目录内容会被 import 系统缓存；清一下才能发现运行时新加的模块。
    importlib.invalidate_caches()
    for path in sorted(_MODULE_DIR.glob("*.py")):
        if path.stem.startswith("_"):
            # 约定：下划线开头是私有/测试文件，不加载（也不会因它损坏而崩）。
            if path.stem != "__init__":
                _warn("跳过 _ 开头模块 %s（按约定不加载）" % path.stem)
            continue
        try:
            module = importlib.import_module("core.cmds." + path.stem)
        except Exception as exc:  # noqa: BLE001 - 一个模块坏掉不能拖垮 CLI
            _warn(
                "跳过命令模块 %s: %s: %s"
                % (path.stem, type(exc).__name__, str(exc)[:160])
            )
            continue
        loaded.append(module)
    _MODULES = loaded
    return loaded


def _build_help() -> tuple[dict[str, str], dict[str, str]]:
    """合并各模块的 HELP；先加载者优先，重复命令名告警。"""
    global _HELP, _OWNERS
    if _HELP is not None and _OWNERS is not None:
        return _HELP, _OWNERS
    help_map: dict[str, str] = {}
    owners: dict[str, str] = {}
    for module in modules():
        module_name = str(getattr(module, "__name__", "?"))
        module_help = getattr(module, "HELP", None)
        if not isinstance(module_help, dict):
            continue
        for raw_name, raw_text in module_help.items():
            name = str(raw_name)
            if name in help_map:
                _warn(
                    "命令 %s 已由 %s 定义，忽略 %s 的重复定义"
                    % (name, owners[name], module_name)
                )
                continue
            help_map[name] = str(raw_text)
            owners[name] = module_name
    _HELP, _OWNERS = help_map, owners
    return help_map, owners


def _build_subcommands() -> dict[str, dict[str, str]]:
    """合并 ``SUBCOMMANDS``：命令 -> {子命令 -> 模块}，先加载者优先。"""
    global _SUBS
    if _SUBS is not None:
        return _SUBS
    subs: dict[str, dict[str, str]] = {}
    for module in modules():
        module_name = str(getattr(module, "__name__", "?"))
        declared = getattr(module, "SUBCOMMANDS", None)
        if not isinstance(declared, dict):
            continue
        for raw_cmd, raw_names in declared.items():
            cmd_name = str(raw_cmd).lower()
            bucket = subs.setdefault(cmd_name, {})
            for raw_sub in raw_names or ():
                sub = str(raw_sub).lower()
                if sub in bucket:
                    _warn(
                        "子命令 %s %s 已由 %s 定义，忽略 %s 的重复定义"
                        % (cmd_name, sub, bucket[sub], module_name)
                    )
                    continue
                bucket[sub] = module_name
    _SUBS = subs
    return subs


def _build_owned() -> dict[str, str]:
    """合并 ``OWN_FULL``：命令 -> 模块（整条命令完全接管），先加载者优先。"""
    global _OWNED
    if _OWNED is not None:
        return _OWNED
    owned: dict[str, str] = {}
    for module in modules():
        module_name = str(getattr(module, "__name__", "?"))
        declared = getattr(module, "OWN_FULL", None)
        if isinstance(declared, str):
            declared = (declared,)
        for raw_name in declared or ():
            name = str(raw_name).lower()
            if name in owned:
                _warn(
                    "命令 %s 已由 %s 整体接管，忽略 %s 的重复声明"
                    % (name, owned[name], module_name)
                )
                continue
            owned[name] = module_name
    _OWNED = owned
    return owned


def owned_commands() -> dict[str, str]:
    """``命令 -> 模块``：被模块整体接管的命令（副本）。"""
    return dict(_build_owned())


def owns_full(cmd: str) -> bool:
    """该命令是否被某个模块整体接管。"""
    return str(cmd).lower() in _build_owned()


def help_entries() -> dict[str, str]:
    """模块提供的 ``命令 -> 用法``（副本）。"""
    return dict(_build_help()[0])


def _module_by_name(name: str) -> Any:
    for module in modules():
        if str(getattr(module, "__name__", "")) == name:
            return module
    return None


def owns_subcommand(cmd: str, sub: str) -> bool:
    """该命令的该子命令是否已被某个模块声明（用于内置命令的子命令抢先）。"""
    return str(sub).lower() in _build_subcommands().get(str(cmd).lower(), {})


def _call(session: Any, module: Any, cmd: str, rest: list[str]) -> tuple[bool, str | None]:
    handler = getattr(module, "handle", None) if module is not None else None
    if not callable(handler):
        return False, None
    try:
        return True, handler(session, cmd, list(rest))
    except Exception as exc:  # noqa: BLE001 - 模块异常转成一行错误，不崩会话
        return True, "命令失败: %s: %s" % (type(exc).__name__, str(exc)[:180])


def dispatch(session: Any, cmd: str, rest: list[str]) -> tuple[bool, str | None]:
    """把命令交给所属模块。返回 ``(是否已处理, 文本)``。"""
    _help_map, owners = _build_help()
    owner = owners.get(cmd)
    if owner is None:
        return False, None
    return _call(session, _module_by_name(owner), cmd, rest)


def dispatch_full(
    session: Any, cmd: str, rest: list[str]
) -> tuple[bool, str | None]:
    """整条命令交给 OWN_FULL 模块；模块缺失时返回 ``(False, None)`` 回落内置。"""
    owner = _build_owned().get(str(cmd).lower())
    if owner is None:
        return False, None
    module = _module_by_name(owner)
    if module is None:  # 模块 import 失败 → 内置视图兜底
        return False, None
    return _call(session, module, cmd, rest)


def dispatch_subcommand(
    session: Any, cmd: str, rest: list[str]
) -> tuple[bool, str | None]:
    """只在「模块声明过该子命令」时处理；否则 ``(False, None)`` 交回内置。"""
    if not rest:
        return False, None
    owner = _build_subcommands().get(str(cmd).lower(), {}).get(str(rest[0]).lower())
    if owner is None:
        return False, None
    return _call(session, _module_by_name(owner), cmd, rest)


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict | None:
    """模块版 JSON 输出；没有实现就返回 None。"""
    _help_map, owners = _build_help()
    owner = owners.get(cmd) or _build_owned().get(str(cmd).lower())
    if owner is None and rest:
        # 子命令模块（例如 conv rm）也可以有 json_payload
        owner = _build_subcommands().get(str(cmd).lower(), {}).get(
            str(rest[0]).lower()
        )
    if owner is None:
        return None
    module = _module_by_name(owner)
    payload_fn = getattr(module, "json_payload", None) if module is not None else None
    if not callable(payload_fn):
        return None
    try:
        value = payload_fn(session, cmd, list(rest))
    except Exception as exc:  # noqa: BLE001
        return {"error": "%s: %s" % (type(exc).__name__, str(exc)[:180])}
    return value if isinstance(value, dict) else None


def view_names() -> tuple[str, ...]:
    """所有模块注册的视图名。"""
    names: list[str] = []
    for module in modules():
        names.extend(str(n) for n in (getattr(module, "VIEW_NAMES", ()) or ()))
    return tuple(names)


def reload() -> None:
    """清缓存（测试用）：下次调用重新扫描模块。"""
    global _MODULES, _HELP, _OWNERS, _SUBS, _OWNED
    _MODULES = None
    _HELP = None
    _OWNERS = None
    _SUBS = None
    _OWNED = None


__all__ = [
    "dispatch",
    "dispatch_full",
    "dispatch_subcommand",
    "help_entries",
    "json_payload",
    "modules",
    "owned_commands",
    "owns_full",
    "owns_subcommand",
    "reload",
    "view_names",
]