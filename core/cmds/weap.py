"""``weap`` 命令域：DB 武器图、状态机、导出与安装。

manifest.json 只是 ``weap export`` 的产物；本模块的 list/verify/doctor/graph
全部读 ``weapon_nodes`` / ``weapon_edges``。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HELP: dict[str, str] = {
    "weap": (
        "武器库：weap list|graph [--dot]|config [--list|--json|set <name> on|off]|"
        "verify|doctor|export|install --only a,b|enable|disable <name>|--all"
    ),
    "weapgraph": "武器图：weapgraph [--dot]",
}

SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "weap": ("list", "graph", "config", "verify", "doctor", "export", "install", "enable", "disable"),
}

VIEW_NAMES: tuple[str, ...] = ("weapgraph",)

_PROJECT = Path(__file__).resolve().parents[2]
_INSTALLER = _PROJECT / "weap" / "install.py"
_MANIFEST = _PROJECT / "weap" / "manifest.json"
_VENV_PY = _PROJECT / ".venv" / "Scripts" / "python.exe"
_CAPABILITY = "capability"


def _db(session: Any) -> Any:
    return getattr(session, "db", None) or getattr(getattr(session, "rt", None), "db", None)


def _rows(session: Any, *, capabilities: bool = False) -> list[dict[str, Any]]:
    db = _db(session)
    if db is None:
        return []
    try:
        return list(db.list_weapons(include_capabilities=capabilities))
    except Exception:
        return []


def _path(item: dict[str, Any]) -> Path:
    raw = str(item.get("path") or "")
    path = Path(raw)
    if path.is_absolute():
        return path
    return _PROJECT / "weap" / path


def _file_ok(item: dict[str, Any]) -> bool:
    if str(item.get("source") or "") == "pypi:impacket":
        return (_PROJECT / ".venv" / "Scripts" / "secretsdump.py").is_file()
    return _path(item).is_file()


def _run_version(item: dict[str, Any]) -> tuple[bool, str]:
    source = str(item.get("source") or "")
    if source == "pypi:impacket":
        scripts = _PROJECT / ".venv" / "Scripts"
        required = ("secretsdump.py", "psexec.py", "wmiexec.py", "smbclient.py")
        if not all((scripts / name).is_file() for name in required):
            return False, "missing Scripts: " + ", ".join(n for n in required if not (scripts / n).is_file())
        try:
            proc = subprocess.run(
                [str(_VENV_PY), "-c", "import impacket, importlib.metadata; print(importlib.metadata.version('impacket'))"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except Exception as exc:  # noqa: BLE001
            return False, "%s: %s" % (type(exc).__name__, exc)
        text = (proc.stdout or "").strip()
        return (proc.returncode == 0 and bool(text)), (text.splitlines()[-1] if text else "no output")
    path = _path(item)
    if not path.is_file():
        return False, "file missing: " + str(path)
    for flag in ("--version", "-version", "-V"):
        try:
            proc = subprocess.run(
                [str(path), flag],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except Exception:
            continue
        text = (proc.stdout or "").strip()
        if proc.returncode == 0 and text:
            for line in text.splitlines():
                match = re.search(r"(?i)(?:current\s+)?version\s*:?\s*(v?\d[\w.+\-]*)", line)
                if match:
                    return True, match.group(1)
            return True, next((line.strip() for line in text.splitlines() if line.strip()), text)[:120]
    return False, "version check failed: %s" % path


def _transition(session: Any, item: dict[str, Any], state: str, version: str = "") -> bool:
    db = _db(session)
    if db is None:
        return False
    try:
        fields = {"version": version} if version else {}
        db.set_weapon_state(item["name"], state, **fields)
        return True
    except Exception:
        return False


def _sync_after_check(session: Any, item: dict[str, Any], ok: bool, detail: str) -> str:
    state = str(item.get("state") or "missing")
    if state == "disabled":
        return "disabled"
    if ok:
        if state in ("missing", "broken"):
            _transition(session, item, "installed", detail)
            item = dict(item, state="installed")
        if state in ("missing", "broken", "installed"):
            _transition(session, item, "verified", detail)
        if str(item.get("source") or "") == "pypi:impacket":
            db = _db(session)
            if db is not None:
                try:
                    db.exec(
                        "UPDATE weapon_nodes SET path=%s, updated_at=now() WHERE name=%s",
                        (str(_PROJECT / ".venv" / "Scripts" / "secretsdump.py"), item["name"]),
                    )
                except Exception:
                    pass
        return "verified"
    if state in ("installed", "verified"):
        _transition(session, item, "broken")
        return "broken"
    return state


def _table(rows: list[dict[str, Any]]) -> str:
    from core import term as termlib

    headers = ["NAME", "KIND", "STATE", "SWITCH", "EFFECTS", "AUTHORITY", "HOST"]
    data = [
        (
            str(item.get("name") or "-"),
            str(item.get("kind") or "-"),
            str(item.get("state") or "-"),
            "ON" if _switch_on(item) else "OFF",
            ",".join(str(x) for x in item.get("effects") or []) or "-",
            str(item.get("authority") or "-"),
            "yes" if item.get("host_layer") else "no",
        )
        for item in rows
    ]
    return "\n".join(termlib.table(headers, data))


#: DB kind → 配置页展示分类（recon / brute / exploit / other）。
_KIND_CATEGORY = {
    "web-recon": "recon",
    "host-scan": "recon",
    "fuzz": "brute",
    "brute-force": "brute",
    "ad-attack": "exploit",
    "exploit": "exploit",
}


def _switch_on(item: dict[str, Any]) -> bool:
    """用户开关：enabled 布尔列；旧行缺省时回落 state。"""
    enabled = item.get("enabled")
    if enabled is None:
        return str(item.get("state") or "") != "disabled"
    return bool(enabled) and str(item.get("state") or "") != "disabled"


def _category(item: dict[str, Any]) -> str:
    return _KIND_CATEGORY.get(str(item.get("kind") or "").lower(), "other")


def _status_label(item: dict[str, Any]) -> str:
    return "installed" if str(item.get("state") or "") in ("installed", "verified") else "missing"


def _config_rows(session: Any) -> list[dict[str, Any]]:
    rows = []
    for item in _rows(session):
        if str(item.get("kind") or "") == _CAPABILITY:
            continue
        rows.append(
            dict(
                item,
                category=_category(item),
                status=_status_label(item),
                switch=_switch_on(item),
            )
        )
    return rows


def _config_stats(rows: list[dict[str, Any]]) -> tuple[int, int]:
    on = sum(1 for item in rows if item["switch"])
    return on, len(rows) - on


def _config_table(rows: list[dict[str, Any]]) -> str:
    on, off = _config_stats(rows)
    head = ("NAME", "KIND", "STATE", "SWITCH", "DESCRIPTION")
    data = [head]
    for item in rows:
        data.append(
            (
                str(item.get("name") or "-"),
                str(item.get("category") or "other"),
                str(item.get("status") or "missing"),
                "ON" if item.get("switch") else "OFF",
                str(item.get("summary") or ""),
            )
        )
    widths = [max(len(row[i]) for row in data) for i in range(len(head))]
    body = "\n".join(
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in data
    )
    return "已开启 %d / 已关闭 %d\n%s" % (on, off, body)


def _read_key() -> str:
    """读一个键：返回 up/down/space/enter/a/n/s/q 或单字符。"""
    if os.name == "nt":
        import msvcrt

        char = msvcrt.getwch()
        if char in ("\x00", "\xe0"):
            second = msvcrt.getwch()
            return {"H": "up", "P": "down"}.get(second, "")
        if char in ("\r", "\n"):
            return "enter"
        if char == " ":
            return "space"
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
            return {"[A": "up", "[B": "down"}.get(seq, "")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if char in ("\r", "\n"):
        return "enter"
    if char == " ":
        return "space"
    return char.lower()


def _render_config(rows: list[dict[str, Any]], selected: int, out: Any = None) -> None:
    stream = out or sys.stdout
    on, off = _config_stats(rows)
    stream.write("\x1b[2J\x1b[H")
    stream.write("武器开关  (weap config)    已开启 %d / 已关闭 %d\r\n\r\n" % (on, off))
    stream.write("  %-10s %-8s %-10s %-6s %s\r\n" % ("NAME", "KIND", "STATE", "SWITCH", "DESCRIPTION"))
    for index, item in enumerate(rows):
        marker = ">" if index == selected else " "
        stream.write(
            "%s %-10s %-8s %-10s %-6s %s\r\n"
            % (
                marker,
                str(item.get("name") or "")[:10],
                str(item.get("category") or "other"),
                str(item.get("status") or "missing"),
                "ON" if item.get("switch") else "OFF",
                str(item.get("summary") or "")[:60],
            )
        )
    stream.write("\r\n↑↓ 移动 · 空格/回车 切换 · a 全开 · n 全关 · s 保存 · q 退出不保存\r\n")
    stream.flush()


def run_config_interactive(
    session: Any,
    *,
    read_key: Any = None,
    out: Any = None,
) -> str:
    """交互式开关页；返回退出提示。``read_key`` 可注入以便测试。"""
    stream = out or sys.stdout
    rows = _config_rows(session)
    if not rows:
        return "no weapons"
    key_reader = read_key or _read_key
    if read_key is None and not sys.stdin.isatty():
        return _config_table(rows) + "\n（非交互终端：用 weap config --list / set <name> on|off）"
    selected = 0
    original = {item["name"]: item["switch"] for item in rows}
    try:
        while True:
            _render_config(rows, selected, stream)
            key = key_reader()
            if key == "up":
                selected = (selected - 1) % len(rows)
            elif key == "down":
                selected = (selected + 1) % len(rows)
            elif key in ("space", "enter"):
                rows[selected]["switch"] = not rows[selected]["switch"]
            elif key == "a":
                for item in rows:
                    item["switch"] = True
            elif key == "n":
                for item in rows:
                    item["switch"] = False
            elif key == "s":
                db = _db(session)
                changed = 0
                for item in rows:
                    if original.get(item["name"]) == item["switch"]:
                        continue
                    db.set_weapon_enabled(item["name"], bool(item["switch"]))
                    changed += 1
                on, off = _config_stats(rows)
                return "已保存：变更 %d 项（当前 已开启 %d / 已关闭 %d）" % (changed, on, off)
            elif key in ("q", "\x1b"):
                return "已退出（未保存）"
    except (KeyboardInterrupt, EOFError):
        return "已退出（未保存）"


def _config_payload(rows: list[dict[str, Any]]) -> dict[str, Any]:
    on, off = _config_stats(rows)
    return {
        "enabled": on,
        "disabled": off,
        "weapons": [
            {
                "name": str(item.get("name") or ""),
                "kind": str(item.get("kind") or ""),
                "category": str(item.get("category") or "other"),
                "state": str(item.get("state") or ""),
                "status": str(item.get("status") or "missing"),
                "enabled": bool(item.get("switch")),
                "summary": str(item.get("summary") or ""),
            }
            for item in rows
        ],
    }


def _config_command(session: Any, rest: list[str]) -> str:
    """``weap config`` 子命令：交互页 / --list / set / --json。"""
    args = list(rest)
    if not args:
        return run_config_interactive(session)
    if args[0] == "--list":
        return _config_table(_config_rows(session))
    if args[0] == "--json":
        return json.dumps(_config_payload(_config_rows(session)), ensure_ascii=False, indent=2)
    if args[0].lower() == "set":
        if len(args) != 3:
            return "用法: weap config set <name> on|off"
        name = str(args[1]).strip()
        value = str(args[2]).strip().lower()
        if value not in ("on", "off", "true", "false", "1", "0"):
            return "用法: weap config set <name> on|off"
        item = next((row for row in _config_rows(session) if row.get("name") == name), None)
        if item is None:
            available = ", ".join(str(row.get("name")) for row in _config_rows(session))
            return "unknown weapon: %s (available: %s)" % (name, available)
        db = _db(session)
        db.set_weapon_enabled(item["name"], value in ("on", "true", "1"))
        state = "ON" if value in ("on", "true", "1") else "OFF"
        return "武器 %s 开关 = %s（weap config）" % (item["name"], state)
    return "用法: weap config [--list|--json] | weap config set <name> on|off"


def _graph(session: Any, dot: bool = False) -> str:
    rows = _rows(session, capabilities=True)
    db = _db(session)
    edges = list(db.list_weapon_edges()) if db is not None else []
    if dot:
        lines = ["digraph weapons {", "  rankdir=LR;", '  node [shape=box];']
        for item in rows:
            label = "%s [%s] %s" % (
                item.get("name"),
                item.get("state"),
                " ".join(str(x) for x in item.get("effects") or []),
            )
            lines.append('  "%s" [label="%s"];' % (item.get("name"), label.replace('"', "'")))
        for edge in edges:
            lines.append(
                '  "%s" -> "%s" [label="%s"];'
                % (edge.get("from"), edge.get("to"), str(edge.get("rel") or "").replace('"', "'"))
            )
        lines.append("}")
        return "\n".join(lines)
    if not rows:
        return "no weapons"
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for item in rows:
        by_kind.setdefault(str(item.get("kind") or "other"), []).append(item)
    out_edges: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        out_edges.setdefault(str(edge.get("from")), []).append(edge)
    lines: list[str] = ["weapon graph"]
    for kind in sorted(by_kind):
        lines.append("")
        lines.append(kind)
        for item in by_kind[kind]:
            effects = " ".join(str(x) for x in item.get("effects") or [])
            lines.append("  %s [%s]%s" % (item.get("name"), item.get("state"), (" " + effects) if effects else ""))
            for edge in out_edges.get(str(item.get("name")), []):
                lines.append("    %s -> %s%s" % (
                    edge.get("rel"), edge.get("to"),
                    ("  # " + str(edge.get("note"))) if edge.get("note") else "",
                ))
    return "\n".join(lines)


def _run_installer(rest: list[str]) -> str:
    try:
        proc = subprocess.run(
            [sys.executable, str(_INSTALLER), *[str(x) for x in rest]],
            cwd=str(_PROJECT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    except Exception as exc:  # noqa: BLE001
        return "错误: installer 启动失败: %s: %s" % (type(exc).__name__, exc)
    text = (proc.stdout or "").strip()
    if text:
        return text
    error = (proc.stderr or "").strip()
    return "错误: " + (error.splitlines()[-1] if error else "installer 无输出")


def _sync_installed(session: Any, names: list[str]) -> None:
    for name in names:
        item = next((row for row in _rows(session) if row.get("name") == name), None)
        if item is None:
            continue
        ok, detail = _run_version(item)
        state = str(item.get("state") or "missing")
        if state == "disabled":
            continue
        if ok:
            if state in ("missing", "broken"):
                _transition(session, item, "installed", detail)
            if str(item.get("source") or "") == "pypi:impacket":
                db = _db(session)
                if db is not None:
                    try:
                        db.exec(
                            "UPDATE weapon_nodes SET path=%s, updated_at=now() WHERE name=%s",
                            (str(_PROJECT / ".venv" / "Scripts" / "secretsdump.py"), name),
                        )
                    except Exception:
                        pass
        elif state in ("installed", "verified"):
            _transition(session, item, "broken")


def handle(session: Any, cmd: str, rest: list[str]) -> str | None:
    command = str(cmd or "").lower()
    if command == "weapgraph":
        return _graph(session, dot="--dot" in rest)
    if command != "weap":
        return None
    sub = str(rest[0]).lower() if rest else "list"
    db = _db(session)
    if db is None:
        return "错误: 没有数据库连接"
    if sub == "list":
        return _table(_rows(session))
    if sub == "config":
        return _config_command(session, rest[1:])
    if sub == "graph":
        return _graph(session, dot="--dot" in rest or "--format=dot" in rest)
    if sub == "verify":
        lines = []
        for item in _rows(session):
            if str(item.get("state") or "missing") in ("missing", "disabled"):
                lines.append("%s: %s" % (item["name"], item["state"]))
                continue
            ok, detail = _run_version(item)
            state = _sync_after_check(session, item, ok, detail)
            lines.append("%s: %s %s" % (item["name"], "OK" if ok else "BAD", detail if ok else state))
        return "\n".join(lines)
    if sub == "doctor":
        data = [("NAME", "DB_STATE", "FILE", "EXEC", "STATE")]
        for item in _rows(session):
            if str(item.get("kind")) == _CAPABILITY:
                continue
            old_state = str(item.get("state") or "missing")
            file_ok = _file_ok(item)
            ok, detail = _run_version(item)
            if old_state == "disabled":
                new_state = "disabled"
                label = "disabled"
            else:
                new_state = _sync_after_check(session, item, ok, detail)
                if ok:
                    label = "OK"
                elif old_state in ("installed", "verified"):
                    label = "BROKEN"
                else:
                    label = new_state
            data.append(
                (
                    str(item.get("name")),
                    old_state,
                    "yes" if file_ok else "no",
                    "ok" if ok else "-",
                    label,
                )
            )
        widths = [max(len(row[i]) for row in data) for i in range(5)]
        return "\n".join("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in data)
    if sub == "enable":
        args = [x for x in rest[1:] if not x.startswith("--")]
        names = [str(x.get("name")) for x in _rows(session)] if "--all" in rest else args
        if not names:
            return "用法: weap enable <name>|--all"
        out = []
        for name in names:
            item = next((x for x in _rows(session) if x.get("name") == name), None)
            if item is None:
                out.append("unknown weapon: %s (available: %s)" % (name, ", ".join(x["name"] for x in _rows(session))))
                continue
            ok, detail = _run_version(item)
            target = "verified" if ok else "installed"
            try:
                db.enable_weapon(name, target=target)
                if ok:
                    db.set_weapon_state(name, "verified", version=detail)
                out.append("%s: enabled %s" % (name, target))
            except Exception as exc:
                out.append("%s: %s" % (name, exc))
        return "\n".join(out)
    if sub == "disable":
        args = [x for x in rest[1:] if not x.startswith("--")]
        names = [str(x.get("name")) for x in _rows(session)] if "--all" in rest else args
        if not names:
            return "用法: weap disable <name>|--all"
        out = []
        for name in names:
            if not any(x.get("name") == name for x in _rows(session)):
                out.append("unknown weapon: %s (available: %s)" % (name, ", ".join(x["name"] for x in _rows(session))))
                continue
            try:
                db.disable_weapon(name)
                out.append("%s: disabled" % name)
            except Exception as exc:
                out.append("%s: %s" % (name, exc))
        return "\n".join(out)
    if sub == "export":
        payload = db.export_weapon_manifest()
        _MANIFEST.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return "exported %d weapons to %s" % (len(payload), _MANIFEST)
    if sub == "install":
        text = _run_installer(rest)
        names = []
        for index, token in enumerate(rest):
            if token == "--only" and index + 1 < len(rest):
                names.extend(x.strip() for x in rest[index + 1].split(",") if x.strip())
        _sync_installed(session, names)
        return text
    return "用法: " + HELP["weap"]


def json_payload(session: Any, cmd: str, rest: list[str]) -> dict[str, Any] | None:
    command = str(cmd or "").lower()
    if command == "weapgraph":
        return {"view": "weapgraph", "text": _graph(session, dot="--dot" in rest)}
    if command != "weap":
        return None
    sub = str(rest[0]).lower() if rest else "list"
    if sub == "config":
        return {"view": "weap-config", **_config_payload(_config_rows(session))}
    if sub == "graph":
        return {"view": "weapgraph", "text": _graph(session, dot="--dot" in rest)}
    return {"view": "weap", "tools": _rows(session)}


__all__ = ["HELP", "SUBCOMMANDS", "VIEW_NAMES", "handle", "json_payload"]