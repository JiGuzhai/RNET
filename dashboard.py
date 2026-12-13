#!/usr/bin/env python
r"""pytex 状态板 —— 只读，一次性打印，不驻留。

    python dashboard.py            # 打印一次
    python dashboard.py --watch    # 每 2 秒刷新（Ctrl-C 退出）
    python dashboard.py --json     # 机器可读

数据全部来自数据库和已落盘的文件，不做任何写操作、不启动引擎。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from core import config, read  # noqa: E402


def open_db() -> tuple[object, str]:
    """连库；PG 没在跑就自己拉起来（与 console/watcher 完全同一套逻辑）。"""
    from core.runtime import StartupError, open_database

    try:
        dsn_str, source = config.resolve_dsn()
    except Exception as exc:  # noqa: BLE001 - 配置缺失属于可预期启动失败
        raise StartupError(str(exc)) from exc
    return open_database(dsn_str, source)


def human(n: int) -> str:
    for unit in ("B", "K", "M", "G"):
        if n < 1024 or unit == "G":
            return ("%d%s" % (n, unit)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024.0
    return str(n)


def bar(label: str, value: str, width: int = 14) -> str:
    return "  %-*s %s" % (width, label, value)


def rule(title: str, width: int = 74) -> str:
    left = "--[ " + title + " ]"
    return left + "-" * max(0, width - len(left))


def _db_label(source: str) -> str:
    """配置来源 → 一行可读文本（不打印 DSN 里的账号密码）。"""
    text = str(source or "")
    if "环境变量" in text:
        return "env"
    if "配置文件" in text:
        return "config.json"
    return text[:60] or "-"


def render(db, data_dir: str) -> str:
    ov = read.overview(db, data_dir)
    out: list[str] = []

    out.append("pytex  " + config.display_path(data_dir or config.resolve_data_dir("")))
    dsn, source = config.resolve_dsn()
    out.append("db     " + _db_label(source))
    out.append("")

    out.append(rule("tasks"))
    st = ov["task_status"]
    out.append(
        bar(
            "total %d" % len(ov["tasks"]),
            "  ".join("%s=%d" % (k, v) for k, v in sorted(st.items())) or "none",
        )
    )
    for t in ov["tasks"][-8:]:
        out.append(
            "  %-5s %-8s %-18s %s"
            % ("#" + str(t["id"]), t["status"], t["created"], t["goal"][:34])
        )
    if not ov["tasks"]:
        out.append("  -")
    out.append("")

    out.append(rule("findings"))
    sev = ov["severity"]
    out.append(
        "  total %d    %s"
        % (len(ov["findings"]), "  ".join("%s=%d" % (k, v) for k, v in sorted(sev.items())) or "none")
    )
    for f in sorted(ov["findings"], key=lambda x: -x["id"])[:8]:
        out.append(
            "  %-5s %-9s %-10s %s"
            % ("#" + str(f["id"]), f["severity"], f["vulnclass"], f["summary"][:34])
        )
    if not ov["findings"]:
        out.append("  -")
    out.append("")

    out.append(rule("traffic"))
    tr = ov["traffic"]
    out.append(
        bar(
            "exchanges %d" % tr["total"],
            "hosts=%d  index=%s  last=%s" % (tr["hosts"], human(tr["bytes"]), tr["last"]),
        )
    )
    for h in read.traffic_hosts(data_dir, 5):
        out.append("  %-46s %d" % (h["host"][:46], h["count"]))
    if not tr["total"]:
        out.append("  -")
    out.append("")

    out.append(rule("agents / config"))
    out.append(bar("agents %d" % ov["agents"], "tools=%d  mcp=%d" % (ov["tools"], ov["mcp"])))
    out.append(bar("llm profiles %d" % ov["profiles"], "active: " + ov["active_profile"]))
    out.append("")

    out.append(rule("conversations"))
    for c in ov["conversations"][-6:]:
        out.append("  %-5s %-10s %-20s %s" % ("#" + str(c["id"]), c["agent"], c["updated"], c["title"][:30]))
    if not ov["conversations"]:
        out.append("  -")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dashboard", description="pytex 只读状态板")
    parser.add_argument("--watch", action="store_true", help="每 2 秒刷新")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--data-dir", default="")
    args = parser.parse_args(argv)

    data_dir = config.resolve_data_dir(args.data_dir)
    from core.runtime import StartupError
    from core.screen import Startup

    starter = Startup(tty=False)
    try:
        db, source = open_db()
    except StartupError as exc:
        starter.abort(str(exc))
        return 1
    try:
        if args.json:
            print(json.dumps(read.overview(db, data_dir), ensure_ascii=False, indent=2, default=str))
            return 0
        if not args.watch:
            print(render(db, data_dir))
            return 0
        try:
            while True:
                if os.name == "nt":
                    os.system("cls")
                else:
                    os.system("clear")
                print(render(db, data_dir))
                print("\n[%s]  Ctrl-C 退出" % time.strftime("%H:%M:%S"))
                time.sleep(max(0.5, args.interval))
        except KeyboardInterrupt:
            print()
            return 0
    finally:
        try:
            db.close()
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    raise SystemExit(main())