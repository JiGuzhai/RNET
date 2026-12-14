"""``setup``：分类配置页（TUI + JSON + 非 TTY 表格）。

五类：LLM / 并发与预算 / 抓包与代理 / 内核与界面 / 数据库（只读）。
写库只走既有 API：settings 用 ``db.set_setting``，LLM 字段用
``db.save_profile`` / ``db.set_active_profile``。密钥只显示后 4 位。
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any

HELP: dict[str, str] = {
    "setup": "分类配置页：setup（TUI）| setup --json（当前配置，密钥掩码）",
}
OWN_FULL: tuple[str, ...] = ("setup",)

CATEGORY_NAMES = ("LLM", "并发与预算", "抓包与代理", "内核与界面", "数据库(只读)")

SETTING_DEFAULTS: dict[str, str] = {
    "workers.concurrency": "2",
    "workers.queue_max": "8",
    "budget.agent_turns": "200",
    "budget.worker_turns": "2000",
    "budget.deadline_ratio": "1.0",
    "traffic_capture": "false",
    "global_proxy": "",
    "web_search_enabled": "false",
    "web_search_backend": "brave",
    "web_search_proxy": "",
    "brave_search_api_key": "",
    "tavily_search_api_key": "",
    "kernel_backend": "norma_python",
    "tui_line_editor": "true",
}

KERNEL_CHOICES = ("norma_python", "norma_go", "rnet")
SEARCH_CHOICES = ("brave", "tavily", "duckduckgo", "none")


@dataclass
class Item:
    key: str
    label: str
    kind: str = "text"  # text/int/float/bool/enum/readonly
    value: Any = ""
    default: Any = ""
    choices: tuple[str, ...] = ()
    secret: bool = False
    setting_key: str = ""
    readonly: bool = False
    profile_field: str = ""
    hint: str = ""

    def shown(self) -> str:
        if self.kind == "readonly":
            return str(self.value or "-")
        if self.secret:
            return mask_secret(self.value)
        if self.kind == "bool":
            return "true" if _as_bool(self.value) else "false"
        return str(self.value) if str(self.value) != "" else "(空)"


@dataclass
class Category:
    index: int
    name: str
    items: list[Item] = field(default_factory=list)


def mask_secret(value: Any) -> str:
    text = str(value or "")
    if not text:
        return "(未设置)"
    if len(text) <= 4:
        return "*" * len(text)
    return "..." + text[-4:]


def _as_bool(value: Any) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "on", "yes", "y")


def _setting(db: Any, key: str) -> str:
    default = SETTING_DEFAULTS.get(key, "")
    try:
        value, ok = db.get_setting(key)
    except Exception:  # noqa: BLE001
        return default
    text = str(value or "").strip()
    if not ok or not text:
        return default
    return text


def _profile(db: Any) -> Any:
    try:
        return db.active_profile()
    except Exception:  # noqa: BLE001
        return None


def _profile_items(db: Any) -> list[Item]:
    from rnet.build_profile import LOCKED_BUILD

    profile = _profile(db)
    pid = int(getattr(profile, "id", 0) or 0)
    try:
        profiles = list(db.list_profiles() or [])
    except Exception:  # noqa: BLE001
        profiles = []
    choices = tuple(str(int(getattr(p, "id", 0) or 0)) for p in profiles)
    active_label = ("#%d %s" % (pid, getattr(profile, "name", ""))) if pid else "(未配置)"
    fixed_hint = "官方服务，不可修改" if LOCKED_BUILD else ""
    return [
        Item(
            key="llm.active_profile",
            label="激活 profile",
            kind="enum",
            value=str(pid or ""),
            choices=choices,
            hint="当前: " + active_label,
        ),
        Item("llm.provider", "provider", "text",
             value=str(getattr(profile, "name", "") or ""), profile_field="name",
             readonly=LOCKED_BUILD, hint=fixed_hint),
        Item("llm.format", "format", "text",
             value=str(getattr(profile, "format", "") or ""), profile_field="format",
             readonly=LOCKED_BUILD, hint=fixed_hint),
        Item("llm.base_url", "base_url", "text",
             value=str(getattr(profile, "base_url", "") or ""), profile_field="base_url",
             readonly=LOCKED_BUILD, hint=fixed_hint),
        Item("llm.model", "model", "text",
             value=str(getattr(profile, "model", "") or ""), profile_field="model",
             readonly=LOCKED_BUILD, hint=fixed_hint),
        Item("llm.api_key", "api_key", "text",
             value=str(getattr(profile, "api_key", "") or ""), secret=True,
             profile_field="api_key"),
    ]


def _settings_items(db: Any, specs: list[tuple[str, str, str, dict[str, Any]]]) -> list[Item]:
    items: list[Item] = []
    for key, label, kind, extra in specs:
        items.append(
            Item(
                key=key,
                label=label,
                kind=kind,
                value=_setting(db, key),
                default=SETTING_DEFAULTS.get(key, ""),
                choices=tuple(extra.get("choices") or ()),
                secret=bool(extra.get("secret")),
                setting_key=key,
                hint=str(extra.get("hint") or ""),
            )
        )
    return items


def _database_items(db: Any) -> list[Item]:
    dsn = ""
    try:
        from core import config as core_config

        dsn, _source = core_config.resolve_dsn()
    except Exception as exc:  # noqa: BLE001
        dsn = "解析失败: " + str(exc)[:80]
    masked = dsn
    try:
        from urllib.parse import urlparse, urlunparse

        parsed = urlparse(dsn)
        if parsed.password:
            netloc = parsed.netloc.replace(":" + parsed.password + "@", ":****@", 1)
            masked = urlunparse(parsed._replace(netloc=netloc))
    except Exception:  # noqa: BLE001
        pass
    pg_status = "未连接"
    try:
        db.fetch_val("SELECT 1")
        pg_status = "已连接"
    except Exception:  # noqa: BLE001
        pass
    schema = "unknown"
    migrations = "-"
    try:
        from core.runtime import schema_report

        report = schema_report(db)
        for line in report.splitlines():
            if line.startswith("tables:"):
                schema = line.split(":", 1)[1].strip()
            elif line.startswith("migrations applied:"):
                migrations = line.split(":", 1)[1].strip()
    except Exception:  # noqa: BLE001
        pass
    return [
        Item("db.dsn", "DSN", value=masked, readonly=True),
        Item("db.pg", "PG 连通", value=pg_status, readonly=True),
        Item("db.schema", "schema", value=schema, readonly=True),
        Item("db.migrations", "migrations", value=migrations, readonly=True),
    ]


def build_categories(db: Any) -> list[Category]:
    return [
        Category(1, CATEGORY_NAMES[0], _profile_items(db)),
        Category(
            2,
            CATEGORY_NAMES[1],
            _settings_items(
                db,
                [
                    ("workers.concurrency", "workers.concurrency", "int", {"hint": "≥1"}),
                    ("workers.queue_max", "workers.queue_max", "int", {"hint": "≥1"}),
                    ("budget.agent_turns", "budget.agent_turns", "int", {"hint": "≥0"}),
                    ("budget.worker_turns", "budget.worker_turns", "int", {"hint": "≥0"}),
                    ("budget.deadline_ratio", "budget.deadline_ratio", "float", {"hint": "0~1"}),
                ],
            ),
        ),
        Category(
            3,
            CATEGORY_NAMES[2],
            _settings_items(
                db,
                [
                    ("traffic_capture", "traffic_capture", "bool", {}),
                    ("global_proxy", "global_proxy", "text", {}),
                    ("web_search_enabled", "web_search_enabled", "bool", {}),
                    ("web_search_backend", "web_search_backend", "enum", {"choices": SEARCH_CHOICES}),
                    ("web_search_proxy", "web_search_proxy", "text", {}),
                    ("brave_search_api_key", "brave_search_api_key", "text", {"secret": True}),
                    ("tavily_search_api_key", "tavily_search_api_key", "text", {"secret": True}),
                ],
            ),
        ),
        Category(
            4,
            CATEGORY_NAMES[3],
            _settings_items(
                db,
                [
                    ("kernel_backend", "kernel_backend", "enum", {"choices": KERNEL_CHOICES}),
                    ("tui_line_editor", "tui_line_editor", "bool", {}),
                ],
            ),
        ),
        Category(5, CATEGORY_NAMES[4], _database_items(db)),
    ]


def _read_key() -> str:
    """读一个键：up/down/left/right/enter/escape/space/backspace 或单字符。"""
    if os.name == "nt":
        import msvcrt

        char = msvcrt.getwch()
        if char in ("\x00", "\xe0"):
            second = msvcrt.getwch()
            return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(second, "")
        if char in ("\r", "\n"):
            return "enter"
        if char == "\x1b":
            return "escape"
        if char == " ":
            return "space"
        if char == "\x08":
            return "backspace"
        return char.lower()

    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        char = sys.stdin.read(1)
        if char == "\x1b":
            seq = sys.stdin.read(2)
            return {"[A": "up", "[B": "down", "[C": "right", "[D": "left"}.get(seq, "escape")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if char in ("\r", "\n"):
        return "enter"
    if char == " ":
        return "space"
    if char == "\x7f":
        return "backspace"
    return char.lower()


def _render(categories: list[Category], category: int, selected: int, dirty: set[str],
            message: str, out: Any) -> None:
    out.write("\x1b[2J\x1b[H")
    tabs = "  ".join(
        ("[%d] %s" % (index + 1, name)) if index != category else ("*%d* %s" % (index + 1, name))
        for index, name in enumerate(CATEGORY_NAMES)
    )
    out.write("setup · 配置  " + tabs + "\r\n\r\n")
    current = categories[category]
    for index, item in enumerate(current.items):
        marker = ">" if index == selected else " "
        star = "*" if item.key in dirty else " "
        line = "%s%s %-22s %s" % (marker, star, item.label, item.shown())
        if item.hint:
            line += "   (" + item.hint + ")"
        out.write(line[:110] + "\r\n")
    out.write("\r\n")
    if message:
        out.write(message + "\r\n")
    out.write("←→/1-5 分类 · ↑↓ 选择 · Enter 编辑 · 空格切换 · s 保存 · r 默认 · q 退出\r\n")
    out.flush()


def _edit(item: Item, key_reader: Any, out: Any) -> None:
    if item.readonly:
        return
    out.write("  编辑 %s%s: " % (item.label, "（输入完整值）" if item.secret else ""))
    out.flush()
    buf = "" if item.secret else str(item.value or "")
    replaced = bool(item.secret) or not buf
    while True:
        key = key_reader()
        if key == "escape":
            out.write("\r\n")
            return
        if key == "enter":
            break
        if key == "backspace":
            buf = buf[:-1]
            replaced = True
            continue
        if len(key) == 1 and key.isprintable():
            if not replaced:
                # 首次输入覆盖旧值，避免把 2 输成 24。
                buf = ""
                replaced = True
            buf += key
    item.value = buf


def _cycle(item: Item, step: int = 1) -> None:
    if not item.choices:
        return
    try:
        index = item.choices.index(str(item.value))
    except ValueError:
        index = 0
    item.value = item.choices[(index + step) % len(item.choices)]


def _validate(categories: list[Category]) -> list[str]:
    errors: list[str] = []
    for category in categories:
        for item in category.items:
            if item.readonly or not item.setting_key:
                continue
            key = item.setting_key
            if key in ("workers.concurrency", "workers.queue_max"):
                try:
                    if int(str(item.value)) < 1:
                        errors.append("%s 必须 ≥1" % key)
                except (TypeError, ValueError):
                    errors.append("%s 必须是整数" % key)
            elif key in ("budget.agent_turns", "budget.worker_turns"):
                try:
                    if int(str(item.value)) < 0:
                        errors.append("%s 必须 ≥0" % key)
                except (TypeError, ValueError):
                    errors.append("%s 必须是整数" % key)
            elif key == "budget.deadline_ratio":
                try:
                    ratio = float(str(item.value))
                    if not (0.0 <= ratio <= 1.0):
                        errors.append("budget.deadline_ratio 必须在 0~1")
                except (TypeError, ValueError):
                    errors.append("budget.deadline_ratio 必须是数字")
            elif key == "kernel_backend":
                if str(item.value) not in KERNEL_CHOICES:
                    errors.append("kernel_backend 必须是 %s 之一" % "/".join(KERNEL_CHOICES))
    return errors


def _save(session: Any, categories: list[Category], dirty: set[str]) -> str:
    errors = _validate(categories)
    if errors:
        return "保存被拒绝：" + "；".join(errors[:3])
    db = session.db
    from rnet.build_profile import LOCKED_BUILD, RELAY_BASE_URL, is_official

    if LOCKED_BUILD:
        for category in categories:
            for item in category.items:
                if item.key == "llm.active_profile" and item.key in dirty:
                    try:
                        target_pid = int(str(item.value))
                    except (TypeError, ValueError):
                        target_pid = 0
                    if target_pid > 0:
                        target = db.profile_by_id(target_pid)
                        if target is None or not is_official(getattr(target, "base_url", "")):
                            return "保存被拒绝：分发版仅允许官方端点 %s" % RELAY_BASE_URL
    saved = 0
    for category in categories:
        for item in category.items:
            if item.readonly or item.key not in dirty:
                continue
            if item.setting_key:
                db.set_setting(item.setting_key, str(item.value))
                saved += 1
    profile_fields = [item for category in categories for item in category.items
                      if item.profile_field and item.key in dirty]
    active_item = next(
        (item for category in categories for item in category.items
         if item.key == "llm.active_profile" and item.key in dirty),
        None,
    )
    if profile_fields:
        from rnet.db.config import LLMProfile

        profile = _profile(db)
        values = {item.profile_field: str(item.value) for item in profile_fields}
        if profile is None:
            new_profile = LLMProfile(
                name=values.get("name") or "setup",
                format=values.get("format") or "openai",
                base_url=values.get("base_url", ""),
                model=values.get("model", ""),
                api_key=values.get("api_key", ""),
            )
            pid = int(db.save_profile(new_profile))
            db.set_active_profile(pid)
        else:
            current = db.profile_by_id(int(profile.id)) or profile
            for field_name, value in values.items():
                setattr(current, field_name, value)
            db.save_profile(current)
        saved += len(profile_fields)
    if active_item is not None:
        try:
            pid = int(str(active_item.value))
        except (TypeError, ValueError):
            pid = 0
        if pid > 0:
            db.set_active_profile(pid)
            saved += 1
    return "已保存 %d 项" % saved


def _category_table(categories: list[Category]) -> str:
    lines: list[str] = []
    for category in categories:
        lines.append("[%d] %s" % (category.index, category.name))
        for item in category.items:
            lines.append("  %-24s %s" % (item.label, item.shown()))
            if item.setting_key and not item.readonly:
                lines.append("      提示: set %s %s" % (item.setting_key, item.value))
        lines.append("")
    lines.append("非交互终端：完整配置用 setup --json；修改用 set <key> <value>")
    return "\n".join(lines)


def run_setup(session: Any, *, read_key: Any = None, out: Any = None) -> str:
    """交互式配置页；``read_key`` 可注入测试。非 TTY 打印分类表。"""
    stream = out or sys.stdout
    categories = build_categories(session.db)
    if read_key is None and not sys.stdin.isatty():
        return _category_table(categories)
    key_reader = read_key or _read_key
    original = {item.key: item.value for category in categories for item in category.items}
    dirty: set[str] = set()
    category_index = 0
    selected = 0
    message = ""
    try:
        while True:
            _render(categories, category_index, selected, dirty, message, stream)
            message = ""
            key = key_reader()
            current = categories[category_index]
            focused = current.items[selected]
            if key in ("right", "left") and focused.kind == "enum" and not focused.readonly:
                _cycle(focused, 1 if key == "right" else -1)
                dirty.add(focused.key)
            elif key in ("right", "tab"):
                category_index = (category_index + 1) % len(categories)
                selected = 0
            elif key == "left":
                category_index = (category_index - 1) % len(categories)
                selected = 0
            elif key in ("1", "2", "3", "4", "5"):
                category_index = int(key) - 1
                selected = 0
            elif key == "up":
                selected = (selected - 1) % len(current.items)
            elif key == "down":
                selected = (selected + 1) % len(current.items)
            elif key == "space":
                item = current.items[selected]
                if item.kind == "bool" and not item.readonly:
                    item.value = "false" if _as_bool(item.value) else "true"
                    dirty.add(item.key)
                elif item.kind == "enum" and not item.readonly:
                    _cycle(item)
                    dirty.add(item.key)
            elif key == "enter":
                item = current.items[selected]
                if item.readonly:
                    from rnet.build_profile import LOCKED_BUILD

                    message = (
                        "此版本固定为官方服务，不能修改"
                        if LOCKED_BUILD and item.key.startswith("llm.")
                        else "只读项，不可编辑"
                    )
                else:
                    _edit(item, key_reader, stream)
                    if str(item.value) == str(original.get(item.key, "")):
                        dirty.discard(item.key)
                    else:
                        dirty.add(item.key)
            elif key == "s":
                result = _save(session, categories, dirty)
                if not result.startswith("保存被拒绝"):
                    return result
                message = result
            elif key == "r":
                for category in categories:
                    for item in category.items:
                        if item.setting_key and not item.readonly:
                            item.value = item.default
                            dirty.add(item.key)
                message = "已恢复默认值（未保存）"
            elif key in ("q", "escape"):
                if not dirty:
                    return "已退出"
                stream.write("有未保存修改，退出? [y/N] ")
                stream.flush()
                answer = key_reader()
                if answer.lower() == "y":
                    return "已退出（未保存）"
    except (KeyboardInterrupt, EOFError):
        return "已退出（未保存）"


def setup_payload(session: Any) -> dict[str, Any]:
    categories = build_categories(session.db)
    return {
        "categories": [
            {
                "index": category.index,
                "name": category.name,
                "items": [
                    {
                        "key": item.key,
                        "label": item.label,
                        "value": mask_secret(item.value) if item.secret else item.shown(),
                        "masked": bool(item.secret),
                        "editable": not item.readonly,
                    }
                    for item in category.items
                ],
            }
            for category in categories
        ]
    }


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    if str(cmd or "").lower() != "setup":
        return None
    if rest and rest[0].lower() == "--json":
        return json.dumps(setup_payload(session), ensure_ascii=False, indent=2, default=str)
    return run_setup(session)


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    if str(cmd or "").lower() != "setup":
        return None
    return setup_payload(session)


__all__ = ["CATEGORY_NAMES", "HELP", "OWN_FULL", "build_categories", "handle",
           "json_payload", "mask_secret", "run_setup", "setup_payload"]