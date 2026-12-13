"""终止原因的文案、进度后缀与耗时格式化(对应 ``agent/terminalreason.go`` 的纯逻辑)。

一次运行可能没有任何文字就结束(中断/步数耗尽/模型报错),但调用方仍要知道**为什么结束、
跑到哪一步、正在执行什么工具**。``terminal_text`` 产出 summary(一行,给日志/UI)与
detail(Markdown,给用户)。**summary 里不能有换行**。

``TerminalReason`` 的字符串值就是显示值(``aborted_tools`` / ``model_error`` 等);部分值
在 norma 里无法直接确认,按 snake_case 风格推断,不符时只改常量、逻辑不变。

``round_dur`` 必须复刻 Go ``Duration.String()``:``1.5s`` / ``2m30s`` / ``1h0m0s``,不是
``00:02:30``;分段阈值 ``<1m`` 按 100ms 取整、``<1h`` 按秒、否则按分钟。"""

from __future__ import annotations

from dataclasses import dataclass

from .cancelcause import first_line

# ---------------------------------------------------------------- 终止原因常量
#
# **前两个有测试断言证实,其余按命名惯例推断** —— 见模块文档的表格。

REASON_ABORTED_TOOLS = "aborted_tools"        # ✅ 测试证实
REASON_MODEL_ERROR = "model_error"            # ✅ 测试证实
REASON_COMPLETED = "completed"                # ⚠️ 推断
REASON_MAX_TURNS = "max_turns"                # ⚠️ 推断
REASON_TIMEOUT = "timeout"                    # ⚠️ 推断
REASON_BLOCKING_LIMIT = "blocking_limit"      # ⚠️ 推断
REASON_PROMPT_TOO_LONG = "prompt_too_long"    # ⚠️ 推断
REASON_IMAGE_ERROR = "image_error"            # ⚠️ 推断
REASON_STOP_HOOK_PREVENTED = "stop_hook_prevented"  # ⚠️ 推断
REASON_HOOK_STOPPED = "hook_stopped"          # ⚠️ 推断
REASON_ABORTED_STREAMING = "aborted_streaming"  # ⚠️ 推断

#: 空 reason 的合成分派标签。
LABEL_CONTEXT_CANCELED = "context_canceled"

#: 每个终止原因的一句解释。
REASON_HINTS: dict[str, str] = {
    REASON_COMPLETED: (
        "模型正常结束了本轮，但没有留下文字总结；事实和资产以本轮工具调用记录为准"
    ),
    REASON_MAX_TURNS: (
        "达到步数上限(MaxTurns)：SDK 已执行收尾并写回事实和资产，"
        "意图会标记为 exhausted，供规划者换方向继续，而不是作为失败处理"
    ),
    REASON_TIMEOUT: (
        "达到单次运行的墙钟预算(MaxDuration)：到点会打断在跑的工具并就地进收尾，"
        "把已识别的事实和资产写回，意图会标记为 exhausted"
    ),
    REASON_MODEL_ERROR: (
        "模型或 API 调用失败（网络、鉴权、限流、供应商 5xx 等），重试用尽后意图标记为 blocked"
        "——传输层故障导致这条意图基本没真正探成；"
        "查其执行过程（get_worker_trace）后再决定重派或换法"
    ),
    REASON_BLOCKING_LIMIT: (
        "上下文长度达到硬上限，请求在发出前被拦截；应收窄意图粒度或压缩工具返回"
    ),
    REASON_PROMPT_TOO_LONG: "提示词过长且上下文压缩重试已经用尽，无法继续执行",
    REASON_IMAGE_ERROR: "当前模型不支持本轮多模态内容；请切换支持视觉的模型或避免工具返回图片",
    REASON_STOP_HOOK_PREVENTED: "Stop 钩子阻止本轮结束，随后未能继续；请检查任务 Guard 规则是否过严",
    REASON_HOOK_STOPPED: (
        "工具或钩子主动停止继续执行，例如越界目标或禁用命令；请检查最后一条 tool_result 的拦截说明"
    ),
    REASON_ABORTED_STREAMING: "运行在模型输出流式生成阶段被取消",
    REASON_ABORTED_TOOLS: "运行在工具执行阶段被取消",
}

#: 被中断的两种原因。
ABORTED_REASONS: frozenset[str] = frozenset(
    {REASON_ABORTED_STREAMING, REASON_ABORTED_TOOLS}
)

#: 预算耗尽的两种原因。
BUDGET_REASONS: frozenset[str] = frozenset({REASON_MAX_TURNS, REASON_TIMEOUT})

#: 中断阶段的中文描述。
STAGE_STREAMING = "模型输出阶段"
STAGE_TOOLS = "工具执行阶段"
STAGE_GENERIC = "执行过程中"

#: 取不到取消原因时的占位。
UNKNOWN_ABORT_REASON = "未能取得取消原因"


@dataclass(slots=True)
class RunTrace:
    """保留最近一次工具调用,以便中断时能说出"卡在哪个操作上"。对应 ``runTrace``。"""

    started_at: float = 0.0
    id: str = ""
    name: str = ""
    input: str = ""
    at: float = 0.0
    pending: bool = False

    def start(self, request_id: str, name: str, tool_input: str, now: float = 0.0) -> None:
        """记录一次工具调用开始。对应 ``start``。"""
        self.id = request_id
        self.name = name
        self.input = tool_input
        self.at = now
        self.pending = True

    def done(self, request_id: str) -> None:
        """记录一次工具调用完成。对应 ``done``。

        **只匹配同一个 id** —— 并发的多个工具调用不会互相干扰。
        """
        if request_id == self.id:
            self.pending = False


@dataclass(slots=True)
class Terminal:
    """一次运行的终态。对应 ``harness.Terminal`` 的可控子集。"""

    reason: str = ""
    #: 底层错误(可为 None)。
    err: BaseException | str | None = None
    #: 已执行的模型回合数。
    turns: int = 0
    #: 取消前已生成的部分输出。
    text: str = ""
    #: token 用量。
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0


def terminal_reason_label(reason: str) -> str:
    """终止原因的显示标签。对应 ``terminalReasonLabel``。

    空 reason 合成为 ``context_canceled``。
    """
    if not reason:
        return LABEL_CONTEXT_CANCELED
    return reason


def terminal_reason_hint(reason: str) -> str:
    """终止原因的一句解释。对应 ``terminalReasonHint``。"""
    hint = REASON_HINTS.get(reason, "")
    if hint:
        return hint
    if not reason:
        return "运行的 context 已取消，但底层没有产生 Terminal 事件"
    return "未知终态；harness 可能新增了 TerminalReason，请补充 reasonHint"


def round_dur(seconds: float) -> str:
    """把秒数格式化成 Go ``time.Duration.String()`` 的风格。对应 ``roundDur``。

    三档四舍五入:

    | 范围 | 精度 | 例 |
    | --- | --- | --- |
    | < 1 分钟 | 100 毫秒 | ``1.5s`` / ``15.3s`` |
    | < 1 小时 | 1 秒 | ``45s`` / ``1m30s`` |
    | ≥ 1 小时 | 1 分钟 | ``1h0m0s`` / ``2h5m0s`` |

    注意 ``1h0m0s`` 里的 ``0m`` —— Go 显示零值的中间单位。
    """
    total = float(seconds or 0.0)
    if total < 0:
        total = 0.0

    if total < 60.0:
        # 100ms 精度
        millis = round(total * 10) / 10
        return _format_sub_minute(millis)
    if total < 3600.0:
        # 1s 精度
        whole = int(round(total))
        return _format_seconds(whole)
    # 1 分钟精度
    minutes_total = int(round(total / 60.0))
    return _format_minutes(minutes_total)


def _format_sub_minute(seconds: float) -> str:
    """格式化 < 1 分钟的时长(100ms 精度)。"""
    if seconds == 0:
        return "0s"
    if seconds < 1.0:
        millis = int(round(seconds * 1000))
        return f"{millis}ms"
    # 1 秒以上:去掉多余的零
    text = f"{seconds:.1f}".rstrip("0").rstrip(".")
    return text + "s"


def _format_seconds(total_seconds: int) -> str:
    """格式化 1 分钟以内的整数秒。"""
    if total_seconds < 60:
        return f"{total_seconds}s"
    minutes, secs = divmod(total_seconds, 60)
    if secs == 0:
        return f"{minutes}m0s"
    return f"{minutes}m{secs}s"


def _format_minutes(total_minutes: int) -> str:
    """格式化 ≥ 1 小时的时长(1 分钟精度)。"""
    hours, minutes = divmod(total_minutes, 60)
    if hours == 0:
        return f"{minutes}m0s"
    return f"{hours}h{minutes}m0s"


def progress_suffix(terminal: Terminal, trace: RunTrace | None = None) -> str:
    """生成"已运行 N 轮 / X 秒"的进度后缀。对应 ``progressSuffix``。

    没回合数也没起始时间时返回空串。
    """
    parts: list[str] = []
    if terminal.turns > 0:
        parts.append(f"{terminal.turns} 轮")
    if trace is not None and trace.started_at:
        # 调用方负责传"已用秒数";这里用 at 字段承载
        parts.append(round_dur(trace.at))
    if not parts:
        return ""
    return "，已运行 " + " / ".join(parts)


def terminal_text(
    terminal: Terminal,
    trace: RunTrace | None = None,
    abort_reason: tuple[str, str, str, bool] | None = None,
    elapsed_seconds: float = 0.0,
) -> tuple[str, str]:
    """把"没有最终文字"的终态渲染成 summary + Markdown detail。对应 ``terminalText``。

    参数:

    - ``terminal`` —— 终态
    - ``trace`` —— 最近的工具调用记录
    - ``abort_reason`` —— ``abort_reason()`` 的返回值 ``(code, short, text, ok)``
    - ``elapsed_seconds`` —— 本次运行耗时

    返回 ``(summary, detail)``。**summary 不含换行**。
    """
    reason = terminal.reason
    aborted = reason in ABORTED_REASONS
    # Prompt 可能直接返回 ctx 错误而没有 terminal 事件 —— 保住取消原因
    if not reason and abort_reason is not None and abort_reason[3]:
        aborted = True

    progress = _progress_suffix_for(terminal, elapsed_seconds, trace)

    if aborted:
        short = abort_reason[1] if abort_reason is not None and abort_reason[3] else UNKNOWN_ABORT_REASON
        if reason == REASON_ABORTED_STREAMING:
            stage = STAGE_STREAMING
        elif reason == REASON_ABORTED_TOOLS:
            stage = STAGE_TOOLS
        else:
            stage = STAGE_GENERIC
        summary = f"（运行被中断：{short}；停在{stage}{progress}，未完成）"
    elif reason in BUDGET_REASONS:
        summary = f"（达到运行预算上限({reason})，已收尾写回事实{progress}；本次无文字总结）"
    else:
        hint = terminal_reason_hint(reason)
        summary = f"（无文字总结，终态 {terminal_reason_label(reason)}：{first_line(hint, 80)}）"

    lines: list[str] = [summary, "", ""]
    display_reason = terminal_reason_label(reason)
    lines.append(f"- **终态**: `{display_reason}` - {terminal_reason_hint(reason)}\n")

    if aborted:
        if abort_reason is not None and abort_reason[3]:
            lines.append(f"- **中断原因** (`{abort_reason[0]}`): {abort_reason[2]}\n")
        else:
            lines.append(
                "- **中断原因**: 无法取得；"
                "取消方可能没有通过 context.WithCancelCause 附加具名原因\n"
            )

    if terminal.err is not None:
        lines.append(f"- **底层错误**: `{terminal.err}`\n")

    if aborted and (terminal.text or "").strip():
        lines.append("- **取消前已生成的部分输出**:\n\n")
        lines.append(terminal.text)
        lines.append("\n\n")

    if terminal.turns > 0:
        lines.append(f"- **已执行**: {terminal.turns} 轮模型回合\n")

    if elapsed_seconds:
        lines.append(f"- **本次运行耗时**: {round_dur(elapsed_seconds)}\n")

    total_tokens = (
        terminal.input_tokens
        + terminal.output_tokens
        + terminal.cache_read_tokens
        + terminal.cache_write_tokens
    )
    if total_tokens > 0:
        lines.append(
            f"- **累计 token**: 输入 {terminal.input_tokens} / "
            f"输出 {terminal.output_tokens} / "
            f"缓存读 {terminal.cache_read_tokens} / "
            f"缓存写 {terminal.cache_write_tokens}\n"
        )

    if trace is None or not trace.name:
        lines.append("- **工具调用**: 本次运行还没有发出工具调用就结束了\n")
    elif trace.pending:
        lines.append(
            f"- **中断时正在执行的工具**: `{trace.name}`"
            f"（已运行 {round_dur(trace.at)}，**未返回结果**）\n\n"
            f"  ```json\n  {first_line(trace.input, 300)}\n  ```\n"
        )
    else:
        lines.append(f"- **中断前最后一个工具**: `{trace.name}`（已正常返回）\n")

    return summary, "".join(lines)


def _progress_suffix_for(
    terminal: Terminal, elapsed_seconds: float, trace: RunTrace | None
) -> str:
    """``progress_suffix`` 的内部变体,直接接收已用秒数。"""
    parts: list[str] = []
    if terminal.turns > 0:
        parts.append(f"{terminal.turns} 轮")
    has_start = elapsed_seconds > 0 or (trace is not None and trace.started_at)
    if has_start:
        parts.append(round_dur(elapsed_seconds if elapsed_seconds else (trace.at if trace else 0.0)))
    if not parts:
        return ""
    return "，已运行 " + " / ".join(parts)


__all__ = [
    "ABORTED_REASONS",
    "BUDGET_REASONS",
    "LABEL_CONTEXT_CANCELED",
    "REASON_ABORTED_STREAMING",
    "REASON_ABORTED_TOOLS",
    "REASON_BLOCKING_LIMIT",
    "REASON_COMPLETED",
    "REASON_HINTS",
    "REASON_HOOK_STOPPED",
    "REASON_IMAGE_ERROR",
    "REASON_MAX_TURNS",
    "REASON_MODEL_ERROR",
    "REASON_PROMPT_TOO_LONG",
    "REASON_STOP_HOOK_PREVENTED",
    "REASON_TIMEOUT",
    "RunTrace",
    "Terminal",
    "UNKNOWN_ABORT_REASON",
    "progress_suffix",
    "round_dur",
    "terminal_reason_hint",
    "terminal_reason_label",
    "terminal_text",
]