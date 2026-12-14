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
import subprocess
import sys
import time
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
  python pytex.py resume <id>        恢复任务并前台跟随（--no-follow 只启动）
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


def _enter_runtime(*, with_proxy: bool = True):
    """建 Runtime；启动失败打印一行并退出 1（不打印任何启动步骤）。"""
    from core.runtime import Runtime, StartupError, health_lines
    from core.screen import Startup

    hint = health_lines(env=True)
    if hint:
        print(hint, file=sys.stderr)
    starter = Startup(tty=False)
    rt = Runtime(with_proxy=with_proxy, auto_start_pg=True)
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


def _runner_log_path(task_id: int) -> Path:
    path = HERE / "data" / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path / ("runner-%d.log" % int(task_id))


def _latest_runner_pid(db, task_id: int) -> int:
    """从最近一条 heartbeat activity 取 runner pid；没有返回 0。"""
    try:
        row = db.fetch_one("SELECT exploration_id FROM tasks WHERE id=%s", (int(task_id),))
        if row is None:
            return 0
        hb = db.fetch_one(
            "SELECT COALESCE(summary,'') FROM activity "
            "WHERE exploration_id=%s AND kind='heartbeat' ORDER BY id DESC LIMIT 1",
            (int(row[0]),),
        )
        if hb is None:
            return 0
        text = str(hb[0] or "")
        marker = "runner pid="
        pos = text.find(marker)
        if pos < 0:
            return 0
        return int(text[pos + len(marker):].split()[0])
    except Exception:  # noqa: BLE001
        return 0


def _spawn_runner(task_id: int, *, takeover: bool = False) -> tuple[int, Path]:
    """启动 detached runner 子进程，返回 (pid, 日志路径)。"""
    log_path = _runner_log_path(task_id)
    args = [sys.executable, str(HERE / "pytex.py"), "_runner", str(int(task_id))]
    if takeover:
        args.append("--takeover")
    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(
            args,
            cwd=str(HERE),
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            creationflags=creationflags,
            close_fds=True,
            env=dict(os.environ),
        )
    return int(proc.pid), log_path


def _detach_parent_runtime(rt, task_id: int) -> None:
    """Ctrl-C 交给 detached runner 前，先停掉父进程的线程但不落终态。"""
    engine = getattr(rt, "engine", None)
    if engine is None:
        return
    try:
        with engine._lock:
            runtime = engine._runtimes.pop(str(task_id), None)
    except Exception:  # noqa: BLE001
        runtime = None
    if runtime is None:
        return
    try:
        runtime.stop.set()
        runtime.cancel.set()
        runtime.notify.set()
        loop = getattr(runtime, "agent_loop", None)
        if loop is not None:
            loop.stop()
    except Exception:  # noqa: BLE001
        pass


def _runner_main(raw_args: list[str]) -> int:
    """隐藏子命令：在独立进程里启动任务并阻塞到终态。"""
    from core import config as core_config
    from core import ids

    task_id = 0
    takeover = False
    for item in raw_args:
        if item == "--takeover":
            takeover = True
            continue
        kind, value = ids.parse_ref(item)
        if kind in ("", "tsk") and value > 0:
            task_id = int(value)
    if task_id <= 0:
        print("_runner: 缺少 task id", file=sys.stderr)
        return 2

    from rnet.db.tasks import is_terminal

    rt = _enter_runtime(with_proxy=True)
    try:
        try:
            addr = rt.proxy_listen_addr()
        except Exception:  # noqa: BLE001
            addr = ""
        print(
            "_runner: proxy %s capture=%s"
            % (addr or "未启动", "on" if getattr(rt, "traffic", None) is not None else "off"),
            flush=True,
        )
        row = rt.db.get_task(task_id)
        if row is None:
            print("_runner: 任务 t%d 不存在" % task_id, flush=True)
            return 1
        status = str(getattr(row, "status", "") or "")
        if is_terminal(status):
            print("_runner: 任务 t%d 已是终态 %s，退出" % (task_id, status), flush=True)
            return 0
        if not takeover:
            pid = _latest_runner_pid(rt.db, task_id)
            if pid and pid != os.getpid() and core_config.pid_alive(pid):
                print(
                    "_runner: 任务 t%d 已有 runner pid=%d，退出" % (task_id, pid),
                    flush=True,
                )
                return 0
        from console import Session

        session = Session(rt, plain=True)
        result = str(session.run("resume t%d" % task_id) or "")
        print("_runner: " + result, flush=True)
        row = rt.db.get_task(task_id)
        status = str(getattr(row, "status", "") or "")
        if "已恢复" not in result and status != "running":
            return 1
        ticks = 0
        while True:
            row = rt.db.get_task(task_id)
            status = str(getattr(row, "status", "") or "")
            if is_terminal(status):
                print("_runner: task t%d %s" % (task_id, status), flush=True)
                return 0 if status == "done" else 1
            ticks += 1
            if ticks % 10 == 0:
                # 每 5 秒写一行进度，保证 detached runner 的日志持续增长。
                print(
                    "_runner: task t%d 仍在运行（heartbeat，status=%s）"
                    % (task_id, status or "?"),
                    flush=True,
                )
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("_runner: 收到 Ctrl-C，退出", flush=True)
        return 0
    finally:
        rt.__exit__(None, None, None)


def _open_db_only():
    """只连库（不建 Engine/代理），供前台 tail 读取状态。"""
    from core import config
    from core.runtime import open_database

    conninfo, source = config.resolve_dsn()
    db, _source = open_database(conninfo, source, auto_start=True)
    return db


def _read_new_log(log_path: Path, offset: int) -> tuple[str, int]:
    try:
        data = log_path.read_bytes()
    except OSError:
        return "", offset
    if len(data) <= offset:
        return "", offset
    chunk = data[offset:]
    return chunk.decode("utf-8", "replace"), len(data)


def _resume_cli(raw_args: list[str]) -> int:
    """``resume <id>``：runner 先行，前台只 tail 日志，不再在进程内跑 engine。"""
    from core import ids

    follow = True
    task_id = 0
    for item in raw_args:
        if item in ("--no-follow", "-n"):
            follow = False
            continue
        kind, value = ids.parse_ref(item)
        if kind in ("", "tsk") and value > 0:
            task_id = int(value)
    if task_id <= 0:
        print("用法: python pytex.py resume <id> [--no-follow]", file=sys.stderr)
        return 2

    from core import config as core_config
    from rnet.db.tasks import is_terminal

    db = _open_db_only()
    try:
        row = db.get_task(task_id)
        if row is None:
            print("任务 t%d 不存在" % task_id, file=sys.stderr)
            return 1
        status = str(getattr(row, "status", "") or "")
        if status in ("done", "stopped"):
            print("任务 t%d 已是终态 %s，不能 resume" % (task_id, status), file=sys.stderr)
            return 1

        pid = _latest_runner_pid(db, task_id)
        alive = bool(pid) and core_config.pid_alive(pid)
        if not alive:
            try:
                pid, log_path = _spawn_runner(task_id)
            except Exception as exc:  # noqa: BLE001
                print("启动后台 runner 失败: %s" % exc, file=sys.stderr)
                return 1
            print(
                "任务 t%d 已在后台运行（runner pid=%d，日志 %s）"
                % (task_id, pid, log_path),
                flush=True,
            )
        else:
            log_path = _runner_log_path(task_id)
            print(
                "任务 t%d 已有 runner pid=%d，直接 tail（日志 %s）"
                % (task_id, pid, log_path),
                flush=True,
            )

        if not follow:
            return 0

        offset = 0
        dead_rounds = 0
        print("开始 tail（Ctrl-C 只脱离，任务仍在后台运行）", flush=True)
        try:
            while True:
                try:
                    row = db.get_task(task_id)
                except Exception:  # noqa: BLE001 - 短暂断连按未终态处理
                    row = None
                status = str(getattr(row, "status", "") or "") if row is not None else ""
                chunk, offset = _read_new_log(Path(log_path), offset)
                if chunk:
                    print(chunk, end="", flush=True)
                if status and is_terminal(status):
                    print("task t%d %s" % (task_id, status), flush=True)
                    return 0 if status == "done" else 1
                if pid and not core_config.pid_alive(pid):
                    dead_rounds += 1
                    if dead_rounds >= 4:
                        chunk, offset = _read_new_log(Path(log_path), offset)
                        if chunk:
                            print(chunk, end="", flush=True)
                        print("runner pid=%d 已退出，任务 %s" % (pid, status or "?"), flush=True)
                        return 0 if status == "done" else 1
                else:
                    dead_rounds = 0
                time.sleep(0.5)
        except KeyboardInterrupt:
            print(
                "\n已脱离，任务仍在后台运行（t%d，runner pid=%d，日志 %s）"
                % (task_id, pid, log_path),
                flush=True,
            )
            return 130
    finally:
        try:
            db.close()
        except Exception:  # noqa: BLE001
            pass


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

    # 隐藏命令：detached runner（不进 help）
    if head == "_runner":
        return _runner_main(args[1:])

    # resume <id>：默认前台跟随；--no-follow 用 detached runner 后台跑
    if head == "resume":
        return _resume_cli(args[1:])

    # 其余子命令：转成 console 的一条命令，行式跑一次
    return _run_command(" ".join(args))


if __name__ == "__main__":
    raise SystemExit(main())