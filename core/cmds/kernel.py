"""``kernel`` 子命令：内核后端热插拔。

只读写 ``settings`` 表里的 ``kernel_backend``，不启动内核、不发 LLM 请求。
切换后**下一次 run** 生效（``run_events`` 每次都重新解析后端名并新建实例）。
"""

from __future__ import annotations

from typing import Any

HELP: dict[str, str] = {
    "kernel": (
        "内核后端：list（列出 norma_python / norma_go / rnet 与当前值）"
        " / use <name>（切换全局默认；下一次 run 生效，不用重启）"
    ),
}

#: 子命令抢先：只接管 ``kernel list|use``，其余同名命令不被影响。
SUBCOMMANDS: dict[str, tuple[str, ...]] = {"kernel": ("list", "use", "show")}


def _db(session: Any) -> Any:
    return getattr(session, "db", None)


def _current(db: Any) -> str:
    from core.config import resolve_kernel_backend

    return resolve_kernel_backend(db)


def _setting(db: Any) -> str:
    from core.config import KERNEL_BACKEND_SETTING

    try:
        value, ok = db.get_setting(KERNEL_BACKEND_SETTING)
    except Exception:  # noqa: BLE001
        return ""
    return str(value or "").strip() if ok else ""


def _render_list(db: Any) -> str:
    from rnet.agent import kernel_registry as registry

    current = _current(db)
    saved = _setting(db) if db is not None else ""
    env = registry.env_name()

    lines = ["kernel backends（当前: %s）" % current]
    for name in registry.list_backends():
        ok, note = registry.backend_available(name)
        detail = note or ""
        kind = ""
        try:
            kind = str(getattr(registry.get_backend(name), "kind", "") or "")
        except Exception:  # noqa: BLE001
            kind = ""
        mark = "*" if name == current else " "
        state = "available" if ok else "not available"
        extra = kind if ok else detail
        lines.append(("%s %-13s %-14s %s" % (mark, name, state, extra)).rstrip())

    origin = []
    if env:
        origin.append("环境变量 RNET_KERNEL_BACKEND=%s" % env)
    if saved:
        origin.append("settings.kernel_backend=%s" % saved)
    lines.append("来源: " + (" / ".join(origin) if origin else "默认 norma_python"))
    lines.append("切换: pytex.py kernel use <name>（下一次 run 生效）")
    return "\n".join(lines)


def _render_use(db: Any, rest: list[str]) -> str:
    from rnet.agent import kernel_registry as registry

    if not rest:
        return "用法: kernel use <%s>" % " | ".join(registry.list_backends())
    name = str(rest[0]).strip()
    if db is None:
        return "kernel use: 没有可用的数据库连接"
    try:
        from core.config import set_kernel_backend

        applied = set_kernel_backend(db, name)
    except ValueError as exc:
        return "切换失败: %s" % exc
    except Exception as exc:  # noqa: BLE001
        return "切换失败: %s: %s" % (type(exc).__name__, str(exc)[:180])

    ok, note = registry.backend_available(applied)
    lines = ["已切换全局内核后端: %s（下一次 run 生效）" % applied]
    if not ok:
        lines.append("注意: 该后端当前不可用 —— %s" % note)
    if registry.env_name():
        lines.append(
            "注意: 环境变量 RNET_KERNEL_BACKEND=%s 优先级更高，实际会生效的是它"
            % registry.env_name()
        )
    lines.append("")
    lines.append(_render_list(db))
    return "\n".join(lines)


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd).lower() != "kernel":
        return None
    db = _db(session)
    sub = str(rest[0]).lower() if rest else "list"
    if sub in ("list", "show"):
        return _render_list(db)
    if sub == "use":
        return _render_use(db, rest[1:])
    return "用法: kernel list | kernel use <name>"


__all__ = ["HELP", "SUBCOMMANDS", "handle"]