"""对话轮次运行时：把一条用户消息变成一轮 agent 执行。

TUI 的聊天页用它；命令行也能直接用。逻辑对应原 ``chat.py`` 里的
``_run_kernel_turn``，但去掉了 HTTP 那层。
"""

from __future__ import annotations

import logging
from typing import Any, Callable

log = logging.getLogger(__name__)

#: 拼进 prompt 的历史最多回看多少步。
MAX_HISTORY_STEPS = 40
#: 一轮对话最多几次模型调用（工具往返算一轮）。
CHAT_MAX_TURNS = 20


class ChatError(Exception):
    """对话失败，消息可直接展示。"""


# ---------------------------------------------------------------------------
# 历史
# ---------------------------------------------------------------------------
def _history(db: Any, conversation_id: int, limit: int = MAX_HISTORY_STEPS) -> list[dict[str, str]]:
    """从 conversation_activities 里还原消息历史。"""
    try:
        rows, _cursor = db.conv_activity_list(int(conversation_id), 0, limit)
    except Exception:  # noqa: BLE001
        return []
    out: list[dict[str, str]] = []
    for row in rows or []:
        kind = str(getattr(row, "kind", "") or "")
        text = str(getattr(row, "summary", "") or "")
        if not text:
            continue
        if kind in ("user", "assistant"):
            out.append({"role": kind, "content": text})
        elif kind == "tool":
            tool = str(getattr(row, "tool", "") or "tool")
            out.append({"role": "tool", "content": tool + ": " + text})
    return out


def _compose_prompt(history: list[dict[str, str]], message: str) -> str:
    """把历史与当前消息拼成一个 prompt（内核每次都是新的一轮）。"""
    if not history:
        return message
    lines = ["以下是本次对话之前的往来（供参考）：", ""]
    for item in history:
        role = {"user": "用户", "assistant": "你", "tool": "工具"}.get(
            item["role"], item["role"]
        )
        lines.append(role + "：" + item["content"])
        lines.append("")
    lines.append("用户现在说：")
    lines.append(message)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 一轮对话
# ---------------------------------------------------------------------------
def _resolve_profile(db: Any, conversation: Any, agent_key: str) -> Any:
    """按 会话 > agent > 全局激活 的顺序挑 LLM 配置。"""
    profile_id = getattr(conversation, "llm_profile_id", None)
    if profile_id:
        profile = db.profile_by_id(int(profile_id))
        if profile is not None:
            return profile
    if agent_key:
        agent = None
        try:
            agent = db.get_agent_by_key(agent_key)
        except Exception:  # noqa: BLE001
            agent = None
        if agent is not None and getattr(agent, "llm_profile_id", None):
            profile = db.profile_by_id(int(agent.llm_profile_id))
            if profile is not None:
                return profile
    profile = db.active_profile()
    if profile is None:
        raise ChatError("还没有 LLM 配置。跑一次 python first_setup.py，或用 pytex llm add 加一个。")
    return profile


def _agent_prompt(db: Any, agent_key: str) -> str:
    """DB ``agent_prompts`` 里该 agent 的当前提示词；读不到返回空串。"""
    if not agent_key:
        return ""
    try:
        agent = db.get_agent_by_key(agent_key)
        if agent is None:
            return ""
        return str(db.current_prompt(int(agent.id)) or "")
    except Exception:  # noqa: BLE001
        return ""


def _skills_block(db: Any, agent_key: str) -> str:
    """段 [D]：可用技能 listing（4 个角色共用同一函数与预算）。"""
    try:
        from ..kernel.tools.skill import skills_prompt_block_for_agent

        return str(skills_prompt_block_for_agent(db, agent_key) or "")
    except Exception:  # noqa: BLE001
        return ""


def _resolve_system(db: Any, agent_key: str) -> list[str]:
    """取这个 agent 的系统提示词（DB 模板 + 技能段 + 调度摘要）。"""
    prompt = _agent_prompt(db, agent_key)
    block = _skills_block(db, agent_key)
    if str(agent_key or "") == "earer":
        try:
            from .scheduling import earer_block

            line = earer_block(db)
            if line:
                prompt = (prompt + "\n\n" + line) if prompt else line
        except Exception:  # noqa: BLE001
            pass
    if not prompt and not block:
        return []
    return [prompt + block]


def _tool_names(server: Any, db: Any, agent_key: str) -> tuple[list[str] | None, list[Any]]:
    """按 agent 绑定解析工具，返回 (名字列表, 工具对象列表)。"""
    if not agent_key:
        return None, []
    try:
        from .agent_tool_resolver import resolve_bound_tools
    except Exception:  # noqa: BLE001
        return None, []
    try:
        tools = resolve_bound_tools(db, server, agent_key, 0)
    except Exception as exc:  # noqa: BLE001
        log.warning("[chat] 装配工具失败: %s", exc)
        return None, []
    names = [str(getattr(tool, "name", "") or "") for tool in tools]
    return names, tools


def _append(db: Any, conversation_id: int, role: str, text: str, *, tool: str = "") -> None:
    """往会话里追加一条消息。role 映射到 activity.kind。"""
    try:
        from rnet.db.exploration import Activity

        db.append_conv_activity(
            int(conversation_id),
            Activity(id=0, worker="mainagent", kind=role, tool=tool, summary=text),
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("[chat] 写入消息失败: %s", exc)


def _finish_retest_if_running(
    db: Any, conversation_id: int, status: str, reason: str = ""
) -> None:
    """会话结束后自动收尾该会话关联的复测。

    对应 ARTEX 语义：retester 会话一轮结束（正常/异常/取消）即封存结论；
    否则 chat/工具路径写完成结论后没人调 ``finish_finding_retest``，复测会
    永远卡在 running。已处于终态的复测不在这里改动（幂等）。
    """
    try:
        retest = db.finding_retest_for_conversation(int(conversation_id))
    except Exception as exc:  # noqa: BLE001
        log.debug("[chat] 查询复测记录失败: %s", exc)
        return
    if retest is None:
        return
    if str(getattr(retest, "status", "") or "") not in ("pending", "running"):
        return
    try:
        db.finish_finding_retest(int(retest.id), status, str(reason or "")[:500])
        log.info("[chat] 复测 #%s 会话结束自动收尾: %s", getattr(retest, "id", "?"), status)
    except Exception as exc:  # noqa: BLE001 - 收尾失败不能吞掉本轮异常/回复
        log.warning("[chat] 复测 #%s 自动收尾失败: %s", getattr(retest, "id", "?"), exc)


def run_turn(
    *,
    db: Any,
    server: Any,
    conversation_id: int,
    message: str,
    agent_key: str = "",
    role: str = "",
    on_event: Callable[[Any], None] | None = None,
    cancel_event: Any = None,
) -> str:
    """跑一轮对话，返回 assistant 回复文本。

    ``on_event`` 会收到内核事件（``text`` / ``tool_use`` / ``tool_result``），
    TUI 用它做实时显示。

    ``role``:仅 ``kernel_backend=rnet`` 时生效。按该角色从
    :mod:`rnet.agent.roles` 取提示词与工具白名单（缺省 ``earer``）；
    ``norma_python`` 后端保持原逻辑（DB agent 提示词 + 绑定工具）。

    本轮结束时若会话关联了复测（``finding_retest_for_conversation``）且仍在
    pending/running，会按结果自动 ``finish_finding_retest``：正常 completed、
    异常/取消 failed（已终态的复测幂等跳过）。
    """
    text = str(message or "").strip()
    if not text:
        raise ChatError("消息不能为空")

    try:
        conversation = db.get_conversation(int(conversation_id))
    except Exception as exc:  # noqa: BLE001
        raise ChatError("读取会话失败: " + str(exc)[:120]) from exc
    if conversation is None:
        raise ChatError("会话不存在")
    if not agent_key:
        agent_key = str(getattr(conversation, "agent_key", "") or "")

    try:
        profile = _resolve_profile(db, conversation, agent_key)
        history = _history(db, conversation_id)
        prompt = _compose_prompt(history, text)

        # retester 的两个工具要从宿主拿 conversation_id。给 server 挂一个临时属性，
        # 否则真实 chat 路径永远写不进复测结论（"缺少 conversation_id"）。
        injected = hasattr(server, "conversation_id")
        try:
            if not injected:
                setattr(server, "conversation_id", int(conversation_id))
            names, tools = _tool_names(server, db, agent_key)
        finally:
            if not injected:
                try:
                    delattr(server, "conversation_id")
                except Exception:  # noqa: BLE001
                    pass
        system = _resolve_system(db, agent_key)

        # 先落用户消息，界面立刻能看到
        _append(db, conversation_id, "user", text)

        from rnet.agent.kernel import KernelRequest, run_once
        from rnet.agent.kernel_registry import resolve_for

        backend = resolve_for(db)
        max_turns = CHAT_MAX_TURNS if names else 1
        if backend == "rnet":
            # rnet 原生内核：按角色取提示词 + 工具白名单。
            # 已知角色：角色提示词 + 白名单；未知角色：保留 DB 绑定工具，只叠加提示词。
            from ..agent.roles import apply_role_tools, get_role, has_role

            role_key = role or agent_key or "earer"
            known = has_role(role_key)
            role_obj = get_role(role_key)
            if known:
                if role_obj.prompt_resolver is not None:
                    try:
                        db_prompt = str(role_obj.prompt_resolver(db) or "")
                    except Exception as exc:  # noqa: BLE001
                        log.warning("[chat] 角色 %s 读 DB 提示词失败: %s", role_obj.key, exc)
                        db_prompt = ""
                    skills = _skills_block(db, agent_key)
                    system = [db_prompt or role_obj.prompt] + ([skills] if skills else [])
                else:
                    system = [role_obj.prompt] + [segment for segment in system if segment]
                names = apply_role_tools(role_obj, names)
                if role_obj.expand_tools and role_obj.tools:
                    missing = [name for name in role_obj.tools if name not in names]
                    if missing:
                        from .agent_tool_resolver import resolve_tools_by_names

                        extra = resolve_tools_by_names(db, server, 0, missing)
                        names = list(dict.fromkeys(list(names) + [tool.name for tool in extra]))
                        have = {str(getattr(tool, "name", "")) for tool in tools}
                        tools = list(tools) + [
                            tool for tool in extra if str(getattr(tool, "name", "")) not in have
                        ]
                if not names and role_obj.tools:
                    # 没有绑定工具（例如 DB 里没有该 agent）时回落到角色白名单：
                    # 只读内置工具能由内核补全，未知的图工具会被 collect 跳过。
                    names = list(role_obj.tools)
                if role_obj.max_turns:
                    max_turns = min(max_turns, role_obj.max_turns)
            else:
                # 未知角色兜底：不裁剪 DB 绑定工具，只叠加默认角色提示词。
                system = [role_obj.prompt] + [segment for segment in system if segment]
            log.info(
                "[chat] backend=rnet role=%s known=%s tools=%d",
                role_obj.key,
                known,
                len(names or []),
            )

        request = KernelRequest(
            prompt=prompt,
            system=system,
            format=str(getattr(profile, "format", "") or "openai"),
            base_url=str(getattr(profile, "base_url", "") or ""),
            api_key=str(getattr(profile, "api_key", "") or ""),
            model=str(getattr(profile, "model", "") or ""),
            proxy=str(getattr(profile, "proxy", "") or ""),
            max_turns=max_turns,
            workdir=str(getattr(server, "work_dir", "") or ""),
            tools=names,
            permission_mode="bypass" if names else "plan",
            # chat 没有任务上下文:按全局设置/环境变量解析。
            kernel_backend=backend,
        )

        try:
            from rnet.kernel.tools.custom import temporary_tools

            with temporary_tools(tools):
                result = run_once(request, cancel_event=cancel_event, on_event=on_event)
        except Exception as exc:  # noqa: BLE001
            _append(db, conversation_id, "assistant", "（执行失败：" + str(exc)[:200] + "）")
            raise ChatError(str(exc)[:300]) from exc

        # 把工具调用落成 activity，界面上能看到做了什么
        for call in getattr(result, "tool_calls", []) or []:
            try:
                _append(
                    db,
                    conversation_id,
                    "tool",
                    str(getattr(call, "text", "") or "")[:500],
                    tool=str(getattr(call, "name", "") or ""),
                )
            except Exception:  # noqa: BLE001
                pass

        reply = str(getattr(result, "text", "") or "").strip()
        error = str(getattr(result, "error", "") or "")
        if not reply and error:
            reply = "（出错：" + error[:300] + "）"
        if not reply:
            reply = "（没有输出）"
        _append(db, conversation_id, "assistant", reply)

        # 复测收尾：正常 completed；取消/内核报错 failed（带上原因）。
        cancelled = bool(
            cancel_event is not None
            and getattr(cancel_event, "is_set", lambda: False)()
        ) or str(getattr(result, "reason", "") or "") == "cancelled"
        if cancelled:
            _finish_retest_if_running(
                db, conversation_id, "failed", "复测会话被取消"
            )
        elif error:
            _finish_retest_if_running(db, conversation_id, "failed", error[:500])
        else:
            _finish_retest_if_running(db, conversation_id, "completed", "")
        return reply
    except ChatError as exc:
        _finish_retest_if_running(db, conversation_id, "failed", str(exc)[:500])
        raise
    except Exception as exc:  # noqa: BLE001 - 未预期异常同样封存 failed
        _finish_retest_if_running(db, conversation_id, "failed", str(exc)[:500])
        raise


__all__ = ["ChatError", "run_turn", "MAX_HISTORY_STEPS", "CHAT_MAX_TURNS"]