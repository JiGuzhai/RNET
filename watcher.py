#!/usr/bin/env python
r"""pytex watcher —— 直接进入某个任务的监视视图。

    python watcher.py 12          # 全屏，进去就是 #12 的树 + 实时流水
    python watcher.py 12 --plain  # 行式

和 console.py 是同一个程序，只是启动时先把视图切到 ``watch <12>``。
进图之后底部就是命令行：say / tail / stop / tasks / ... 都可以直接用。
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0].startswith("-"):
        print("用法: python watcher.py <task_id> [--plain]")
        return 2
    try:
        task_id = int(args[0].lstrip("#"))
    except ValueError:
        print("task_id 必须是数字")
        return 2
    plain = "--plain" in args

    from core.runtime import Runtime, StartupError
    from core.screen import Startup
    from console import Session, run_plain, run_tui

    starter = Startup(tty=False)
    rt = Runtime(with_proxy=True, auto_start_pg=True)
    try:
        rt.__enter__()
    except StartupError as exc:
        starter.abort(str(exc))
        return 1
    try:
        from core import read

        if read.task(rt.db, task_id) is None:
            print("没有任务 #%d" % task_id)
            return 1
        session = Session(rt, plain=plain)
        session.task_id = task_id
        session.view = "watch"
        if plain:
            return run_plain(session)
        return run_tui(session)
    finally:
        rt.__exit__(None, None, None)


if __name__ == "__main__":
    raise SystemExit(main())