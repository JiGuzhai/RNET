#!/usr/bin/env python
r"""pytex 统一入口。

    python pytex.py                 # 进控制台（全屏）
    python pytex.py --plain         # 行式控制台
    python pytex.py run "<目标>"     # 建任务并盯到结束
    python pytex.py findings        # 直接跑一条 console 命令（行式）
    python pytex.py <任意子命令>     # 同上

``first_setup.py`` 完成页提示的就是这个入口。启动失败（配置缺失、库连不上）
只打印一行错误并返回 1，不抛栈。
"""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def _venv_python() -> Path:
    scripts = ".venv\\Scripts\\python.exe" if os.name == "nt" else ".venv/bin/python"
    return HERE / scripts


def _inside_project_venv() -> bool:
    try:
        return Path(sys.executable).resolve().is_relative_to((HERE / ".venv").resolve())
    except (OSError, ValueError):
        return False


def _bootstrap_venv() -> bool:
    """若当前解释器不在项目 venv，则原地 exec 到 venv 的 python。

    返回 ``True`` 表示已经 exec（正常情况下不会返回）；失败时只 warn 并继续
    用当前解释器，避免把项目入口彻底弄死。
    """
    if _inside_project_venv() or os.environ.get("PYTEX_NO_VENV_REEXEC") == "1":
        return False
    target = _venv_python()
    if not target.is_file():
        print(
            "warning: 项目 venv 不存在 (%s)，继续使用当前解释器" % target,
            file=sys.stderr,
        )
        return False
    try:
        os.execv(str(target), [str(target), str(HERE / "pytex.py"), *sys.argv[1:]])
    except Exception as exc:  # noqa: BLE001 - 自举失败必须可回落
        print(
            "warning: 无法进入项目 venv (%s: %s)，继续使用当前解释器"
            % (type(exc).__name__, exc),
            file=sys.stderr,
        )
        return False
    return True


USAGE = """用法:
  python pytex.py                    进控制台（全屏；stdin 不是终端时自动行式）
  python pytex.py --plain            行式控制台
  python pytex.py run "<目标>"        建任务并盯到结束
  python pytex.py doctor             诊断库结构（表/列/迁移），不启动代理引擎
  python pytex.py <命令> [参数]       直接跑一条 console 命令，例如 findings / tasks / dash
"""


def _install_break_handler() -> None:
    """把 Windows 的 SIGBREAK 也映射成 ``KeyboardInterrupt``。

    否则 Ctrl-Break 会让进程直接以 0xC000013A 退出，既不打印反馈也不收任务。
    """
    sig = getattr(signal, "SIGBREAK", None)
    if sig is None:
        return

    def _handler(signum, _frame):  # noqa: ANN001
        raise KeyboardInterrupt

    try:
        signal.signal(sig, _handler)
    except (ValueError, OSError):  # 非主线程 / 平台不支持
        pass


def _enter_runtime():
    """建 Runtime；启动失败打印一行并退出 1（不打印任何启动步骤）。"""
    from core.runtime import Runtime, StartupError, health_lines
    from core.screen import Startup

    hint = health_lines(env=True)
    if hint:
        print(hint, file=sys.stderr)
    starter = Startup(tty=False)
    rt = Runtime(with_proxy=True, auto_start_pg=True)
    try:
        rt.__enter__()
    except StartupError as exc:
        text = str(exc)
        if "postgres" in text.lower() or "连接" in text or "ping" in text.lower():
            print(
                "[!] PostgreSQL 未连接：检查 database.dsn，或运行 python first_setup.py",
                file=sys.stderr,
            )
        starter.abort(text)
        raise SystemExit(1) from exc
    hint = health_lines(rt, env=False)
    if hint:
        print(hint, file=sys.stderr)
    return rt


def _activity_line(activity) -> str:
    """一行 activity，格式与 console 的 watch 流水一致。"""
    from core.read import fmt_time

    try:
        when = fmt_time(getattr(activity, "created_at", None))[-5:]
    except Exception:  # noqa: BLE001
        when = "-"
    tool = str(getattr(activity, "tool", "") or getattr(activity, "kind", "") or "-")
    summary = str(getattr(activity, "summary", "") or "").replace("\n", " ")
    mark = "!" if bool(getattr(activity, "is_error", False)) else " "
    return "%s %-8s %-9s %s" % (mark, when, tool[:9], summary[:100])


def _run_goal(goal: str) -> int:
    """``run "<目标>"``：建任务并在当前进程里跟到终态。

    必须留在同一进程：引擎/worker 都是本进程的线程，进程退出任务就停了。
    """
    from core.runtime import launch_failure_text

    rt = _enter_runtime()
    try:
        task = rt.new_task(goal, notify=False)
        if not bool(getattr(task, "launch_ok", True)):
            reason = str(getattr(task, "launch_reason", "") or "")
            print(launch_failure_text(task, reason), file=sys.stderr, flush=True)
            return 1
        task_id = int(getattr(task, "id", 0) or 0)
        print(
            "task #%d 已创建，开始跟随（Ctrl-C 只停止跟随，任务仍在库里）" % task_id,
            flush=True,
        )

        def _printer(activity) -> None:
            print(_activity_line(activity), flush=True)

        interrupted = False
        try:
            for _activity in rt.follow(task, printer=_printer):
                pass
        except KeyboardInterrupt:
            interrupted = True
            # 引擎/worker 都是本进程线程，进程一退任务就没人跑了；不主动收掉的话
            # 库里会留一个永远 running 的孤儿。Ctrl-C 的语义就是「停了这个任务」。
            try:
                rt.engine.stop_task(str(task_id))
            except Exception:  # noqa: BLE001 - 收不掉也必须退出
                pass
            print("\n已停止任务 #%d" % task_id, flush=True)

        row = rt.db.get_task(task_id)
        status = str(getattr(row, "status", "") or "-")
        print("task #%d %s" % (task_id, status), flush=True)
        if interrupted:
            return 130
        return 0 if status == "done" else 1
    finally:
        rt.__exit__(None, None, None)


def _run_command(line: str) -> int:
    """把子命令当成 console 的一条命令跑一次（行式）。"""
    from console import Session

    rt = _enter_runtime()
    try:
        session = Session(rt, plain=True)
        print(session.header())
        print(session.run(line))
        return 0
    finally:
        rt.__exit__(None, None, None)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        _bootstrap_venv()
    args = list(sys.argv[1:] if argv is None else argv)
    _install_break_handler()

    if not args:
        from console import main as console_main

        return console_main([])

    head = args[0].lower()
    if head in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if head == "--plain":
        from console import main as console_main

        return console_main(["--plain", *args[1:]])

    if head == "doctor":
        from core.runtime import StartupError, schema_report

        try:
            print(schema_report())
        except StartupError as exc:
            print("错误: " + str(exc), file=sys.stderr)
            return 1
        return 0

    # run "<目标>"：建任务后盯到任务结束
    if head == "run":
        goal = " ".join(args[1:]).strip()
        if not goal:
            print('用法: python pytex.py run "<目标>"', file=sys.stderr)
            return 2
        return _run_goal(goal)

    # 其余子命令：转成 console 的一条命令，行式跑一次
    return _run_command(" ".join(args))


if __name__ == "__main__":
    raise SystemExit(main())