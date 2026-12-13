"""单兵渗透 agent：一个独立任务、一个循环、无 planner 多意图编排。

与 engine 的差别（刻意的）：不建意图、不跑 planner、不做 reminder，直接让
内核带着 ``Bash/Read/Write/WebFetch/record_fact/insert_assets/report_finding``
跑完一轮多步循环。适合"给一个目标、跑一遍、出结论"的轻量场景。

约束（派单要求）：

- 独立 task：``goal = 目标``，描述里写明范围；独立预算（默认 40 turns / 600s）；
- 独立日志：``<data_dir>/solo-<ts>.log``；
- 可中断：``Ctrl-C`` 或另一进程写 ``<data_dir>/solo.stop``（``pytex.py agent stop``）；
- 结束落终态 ``done`` / ``timeout`` / ``stopped`` / ``failed``，并写一条总结 activity；
- 后端走 ``kernel_registry``（默认跟随全局设置/任务级覆盖）。
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable

from .agent_loop import CancelScope

log = logging.getLogger(__name__)

#: 默认预算。
DEFAULT_MAX_TURNS = 40
DEFAULT_TIMEOUT_SECONDS = 600
#: 单兵使用的角色（只读引用 roles 包，不修改提示词）。
SOLO_ROLE_KEY = "worker-exploit"
#: 单兵可用的工具（对应派单清单）。
SOLO_TOOL_NAMES: tuple[str, ...] = (
    "Bash",
    "Read",
    "Write",
    "WebFetch",
    "record_fact",
    "insert_assets",
    "report_finding",
)
#: 中断标志文件（``pytex.py agent stop`` 写它）。
STOP_FLAG_NAME = "solo.stop"

SOLO_SYSTEM = """你是 RNET 的单兵渗透 agent（solo）。用户给出一个目标，你独立完成
"侦察 → 验证 → 写回 → 总结"的完整一轮，**不需要**规划器或其它 agent 协作。

纪律：
1. 只在给定目标及其直接范围内行动；不确定边界时停手并在总结里说明。
2. 优先用 WebFetch/Bash 做只读侦察，确认可利用性后再做最小化验证，保留可复现证据。
3. 真实漏洞必须用 report_finding 登记（vulnclass / severity / summary 必填），
   已识别的资产用 insert_assets 写回，结论性事实用 record_fact 写回。
4. 不伪造证据、不夸大影响；失败方向写清原因。
5. 命令有上限：前台 ≤300s；预算用尽前给出一段可读总结。"""


@dataclass
class SoloResult:
    """单兵运行结果。"""

    task_id: int = 0
    status: str = ""
    reason: str = ""
    turns: int = 0
    events: int = 0
    text: str = ""
    error: str = ""
    log_path: str = ""
    elapsed: float = 0.0
    tools_used: list[str] = field(default_factory=list)
    interrupted: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "status": self.status,
            "reason": self.reason,
            "turns": self.turns,
            "events": self.events,
            "text": self.text,
            "error": self.error,
            "log_path": self.log_path,
            "elapsed": round(self.elapsed, 3),
            "tools_used": list(self.tools_used),
            "interrupted": self.interrupted,
        }


class _SoloServer:
    """事实/资产/Web 工具需要的 server 适配器（只提供 DB）。"""

    def __init__(self, db: Any) -> None:
        self.db = db
        self.traffic = None
        self.manager = None

    def pg(self) -> Any:
        return self.db


def _build_custom_tools(db: Any, task_id: int) -> list[Any]:
    """装配写回三件套 + WebFetch/web_search；任何一段失败只降级该段。"""
    shim = _SoloServer(db)
    tools: list[Any] = []

    try:
        from .worker_tools import worker_tools

        tools.extend(worker_tools(shim, task_id, worker="solo"))
    except Exception as exc:  # noqa: BLE001
        log.warning("[solo] report_finding 装配失败: %s", exc)

    try:
        from .fact_tools import record_fact_tool

        built = record_fact_tool(shim, int(task_id), worker="solo")
        if built is not None:
            tools.append(built)
    except Exception as exc:  # noqa: BLE001
        log.warning("[solo] record_fact 装配失败: %s", exc)

    try:
        from .asset_tools import insert_assets_tool

        built = insert_assets_tool(shim, int(task_id))
        if built is not None:
            tools.append(built)
    except Exception as exc:  # noqa: BLE001
        log.warning("[solo] insert_assets 装配失败: %s", exc)

    try:
        from .web_tools import web_tools

        tools.extend(web_tools(shim, int(task_id)))
    except Exception as exc:  # noqa: BLE001
        log.warning("[solo] WebFetch/web_search 装配失败: %s", exc)

    return tools


def _log_writer(path: str) -> tuple[Any, Callable[[str], None]]:
    handle = open(path, "a", encoding="utf-8")

    def write(line: str) -> None:
        try:
            handle.write(line.rstrip("\n") + "\n")
            handle.flush()
        except Exception:  # noqa: BLE001 - 日志失败不影响运行
            pass

    return handle, write


def run_solo(
    db: Any,
    data_dir: str,
    target: str,
    *,
    manager: Any = None,
    max_turns: int = DEFAULT_MAX_TURNS,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    backend: str = "",
    on_event: Callable[[Any], None] | None = None,
    cancel_event: Any = None,
    profile: Any = None,
) -> SoloResult:
    """跑一次单兵渗透。阻塞当前线程直到结束/中断。"""
    goal = str(target or "").strip()
    if not goal:
        raise ValueError('目标不能为空：pytex.py agent solo "<目标>"')

    from ..agent.kernel import KernelRequest, run_events
    from ..agent.kernel_registry import resolve_for
    from ..agent.roles import get_role
    from ..db.exploration import Activity
    from ..kernel.tools.custom import temporary_tools
    from ..server.manager import Manager

    manager = manager or Manager(db)
    manager.dir = str(data_dir or manager.dir)
    profile = profile or db.active_profile()
    if profile is None:
        raise RuntimeError("还没有 LLM 配置，先跑 pytex.py llm add / first_setup.py")
    timeout_seconds = int(timeout_seconds or DEFAULT_TIMEOUT_SECONDS)
    max_turns = int(max_turns or DEFAULT_MAX_TURNS)

    os.makedirs(str(data_dir), exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    log_path = os.path.join(str(data_dir), "solo-%s.log" % stamp)
    stop_flag = os.path.join(str(data_dir), STOP_FLAG_NAME)
    try:
        if os.path.exists(stop_flag):
            os.remove(stop_flag)
    except OSError:
        pass

    description = "单兵模式（solo）\n目标/范围：%s\n预算：%d turns / %ds" % (
        goal,
        max_turns,
        timeout_seconds,
    )
    task = manager.create_task(
        description,
        goal,
        llm_profile_id=int(getattr(profile, "id", 0) or 0) or None,
        timeout_seconds=timeout_seconds,
    )
    task_id = int(getattr(task, "id", 0) or 0)
    # manager.Task 字段名是 exp_id；db.Task 才是 exploration_id，两者都兜住。
    exp_id = int(
        getattr(task, "exp_id", 0)
        or getattr(task, "exploration_id", 0)
        or 0
    )
    store = None
    if exp_id > 0:
        try:
            store = db.exploration(exp_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("[solo] 取 exploration store 失败: %s", exc)

    handle, write = _log_writer(log_path)
    write("# solo task #%s goal=%s" % (task_id, goal))
    write("# backend=%s budget=%dturns/%ds" % (backend or "auto", max_turns, timeout_seconds))

    runtime = SimpleNamespace(cancel=threading.Event(), stop=threading.Event())
    cancel_scope = CancelScope(runtime)
    result = SoloResult(task_id=task_id, log_path=log_path)

    def _activity(kind: str, summary: str) -> None:
        if store is None:
            return
        try:
            store.append_activity(
                Activity(id=0, worker="solo", kind=kind, summary=summary, detail=summary)
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("[solo] 写 activity 失败: %s", exc)

    started = time.monotonic()
    try:
        manager.set_task_status(str(task_id), "running")
        _activity("text", "单兵任务启动：%s" % goal)
        role = get_role(SOLO_ROLE_KEY)
        names = [name for name in SOLO_TOOL_NAMES if role.allows(name) or not role.tools]
        request = KernelRequest(
            prompt=goal,
            system=[SOLO_SYSTEM, role.prompt],
            format=str(getattr(profile, "format", "") or "openai"),
            base_url=str(getattr(profile, "base_url", "") or ""),
            api_key=str(getattr(profile, "api_key", "") or ""),
            model=str(getattr(profile, "model", "") or ""),
            proxy=str(getattr(profile, "proxy", "") or ""),
            max_turns=max_turns,
            workdir=str(data_dir),
            tools=names,
            permission_mode="bypass",
            timeout_seconds=timeout_seconds,
            kernel_backend=str(backend or "") or resolve_for(db, task),
        )
        write("# tools=%s" % ",".join(names))

        custom_tools = _build_custom_tools(db, task_id)
        write("# custom_tools=%s" % ",".join(str(getattr(t, "name", "")) for t in custom_tools))

        deadline = started + float(timeout_seconds)
        try:
            with temporary_tools(custom_tools):
                for event in run_events(request, cancel_event=runtime.cancel):
                    result.events += 1
                    kind = str(getattr(event, "kind", "") or "")
                    text = str(getattr(event, "text", "") or "")
                    name = str(getattr(event, "name", "") or "")
                    write(
                        "[%s] %s%s"
                        % (kind, name + " " if name else "", text[:500])
                    )
                    if kind == "text":
                        result.text += text
                    elif kind == "tool_use":
                        if name and name not in result.tools_used:
                            result.tools_used.append(name)
                    elif kind == "result":
                        result.reason = str(getattr(event, "reason", "") or "")
                        result.turns = int(getattr(event, "turns", 0) or 0)
                        if getattr(event, "error", ""):
                            result.error = str(event.error)
                        if getattr(event, "text", "") and not result.text:
                            result.text = str(event.text)
                    if on_event is not None:
                        try:
                            on_event(event)
                        except Exception:  # noqa: BLE001
                            pass

                    # 中断信号：外部 cancel / stop 文件 / 自己的预算
                    if cancel_event is not None and getattr(
                        cancel_event, "is_set", lambda: False
                    )():
                        runtime.cancel.set()
                    if os.path.exists(stop_flag):
                        runtime.cancel.set()
                        result.interrupted = True
                        write("# 收到 agent stop 标志")
                    if time.monotonic() >= deadline:
                        runtime.cancel.set()
                        write("# 预算到期")
                    if cancel_scope.cancelled():
                        break
        except KeyboardInterrupt:
            runtime.cancel.set()
            result.interrupted = True
            write("# Ctrl-C 中断")

        result.elapsed = time.monotonic() - started
        if result.interrupted or runtime.stop.is_set():
            status = "stopped"
        elif result.reason == "aborted_streaming" and "timeout" in (result.error or "").lower():
            status = "timeout"
        elif time.monotonic() >= deadline:
            status = "timeout"
        elif result.error:
            status = "failed"
        else:
            status = "done"

        result.status = status
        won = False
        try:
            won = bool(manager.set_task_status_guarded(str(task_id), status))
        except Exception as exc:  # noqa: BLE001
            log.warning("[solo] 写终态失败: %s", exc)
        summary = (
            "单兵任务结束：status=%s reason=%s turns=%d events=%d 用时=%.1fs 工具=%s"
            % (
                status,
                result.reason or "-",
                result.turns,
                result.events,
                result.elapsed,
                ",".join(result.tools_used) or "-",
            )
        )
        _activity("text", summary)
        write("# " + summary + (" (terminal written)" if won else ""))
    finally:
        try:
            handle.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if os.path.exists(stop_flag):
                os.remove(stop_flag)
        except OSError:
            pass

    log.info("[solo] task %s 结束 status=%s 用时 %.1fs", task_id, result.status, result.elapsed)
    return result


__all__ = [
    "DEFAULT_MAX_TURNS",
    "DEFAULT_TIMEOUT_SECONDS",
    "SOLO_TOOL_NAMES",
    "SoloResult",
    "run_solo",
]