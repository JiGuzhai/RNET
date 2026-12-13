"""旁路问答(sidequestion)。

模块对应关系:

| 模块 | ARTEX | 内容 |
| --- | --- | --- |
| ``budget`` | request.go | token 预算、溢出判定、``Snapshot`` 估算视图 |
| ``types`` | capture.go / service.go / context.go | ``Answer`` / ``Memory`` / ``ContextInfo`` / ``Replay`` / ``SideSnapshot`` / ``Exchange`` |
| ``request`` | request.go | ``instruction``、``question_message``、``assemble``、``build_request`` |
| ``context`` | context.go | ``summaryInstruction``、``ContextBuilder``(摘要/折叠/压缩/prepare) |
| ``service`` | service.go + context.go ``Respond`` | ``SideQuestionService``(一次补全 + 有界准备 + 溢出恢复) |

**未翻译**:``capture.go`` 的 ``Attach`` / ``Bind`` / ``Finish`` / ``Publisher`` ——
它们需要把 provider 钩子接进主 Agent 的模型调用循环(``kernel``/``engine`` 的
写权不在本包),宿主侧快照仍由既有 ``server`` 捕获路径写入 ``side_question_sessions``。
"""

from .context import (
    ContextBuilder,
    SUMMARY_CALL_CAP,
    SUMMARY_CHUNK_BYTES_CAP,
    SUMMARY_INPUT_LIMIT,
    SUMMARY_MAX_TOKENS,
    SideQuestionCancelled,
    SideQuestionError,
    SummaryError,
    message_groups,
    snapshot_summary_messages,
    summaryInstruction,
)
from .request import (
    assemble,
    build_request,
    clone_request,
    exchange_messages,
    instruction,
    question_message,
)
from .service import (
    EMPTY_ANSWER_ERROR,
    MAX_ANSWER_ATTEMPTS,
    TOOL_USE_MESSAGE,
    Provider,
    SideQuestionService,
)
from .capture import (
    Capture,
    CapturingClient,
    Model as CaptureModel,
    Parent as CaptureParent,
    Snapshot as CaptureSnapshot,
    arm as arm_capture,
    clear_pending_capture,
    current_capture,
    take_pending_capture,
    to_db_snapshot,
    wrap_client,
)
from .types import (
    USAGE_FIELDS,
    Answer,
    Completion,
    ContextInfo,
    ContextOptions,
    Exchange,
    Memory,
    Replay,
    SideSnapshot,
    add_usage,
)
from .budget import (
    BYTES_PER_TOKEN,
    DEFAULT_OUTPUT_TOKENS,
    DEFAULT_WINDOW_TOKENS,
    MAX_OUTPUT_TOKENS,
    MAX_RECENT_EXCHANGES,
    MAX_SAFETY_MARGIN,
    MIN_SAFETY_MARGIN,
    OVERFLOW_MARKERS,
    CompletionRequest,
    ContextBudgetError,
    Message,
    Snapshot,
    estimate_input_tokens,
    estimate_message_tokens,
    input_budget,
    is_context_overflow,
    is_running,
    output_budget,
)

__all__ = [
    "BYTES_PER_TOKEN",
    "Completion",
    "CompletionRequest",
    "ContextBudgetError",
    "ContextBuilder",
    "ContextInfo",
    "ContextOptions",
    "DEFAULT_OUTPUT_TOKENS",
    "DEFAULT_WINDOW_TOKENS",
    "EMPTY_ANSWER_ERROR",
    "Exchange",
    "MAX_ANSWER_ATTEMPTS",
    "MAX_OUTPUT_TOKENS",
    "MAX_RECENT_EXCHANGES",
    "MAX_SAFETY_MARGIN",
    "MIN_SAFETY_MARGIN",
    "Memory",
    "Message",
    "OVERFLOW_MARKERS",
    "Provider",
    "Replay",
    "SUMMARY_CALL_CAP",
    "SUMMARY_CHUNK_BYTES_CAP",
    "SUMMARY_INPUT_LIMIT",
    "SUMMARY_MAX_TOKENS",
    "SideQuestionCancelled",
    "SideQuestionError",
    "SideQuestionService",
    "SideSnapshot",
    "Snapshot",
    "SummaryError",
    "TOOL_USE_MESSAGE",
    "USAGE_FIELDS",
    "Answer",
    "Capture",
    "CaptureModel",
    "CaptureParent",
    "CaptureSnapshot",
    "CapturingClient",
    "add_usage",
    "arm_capture",
    "assemble",
    "build_request",
    "clone_request",
    "estimate_input_tokens",
    "estimate_message_tokens",
    "exchange_messages",
    "input_budget",
    "instruction",
    "is_context_overflow",
    "is_running",
    "message_groups",
    "output_budget",
    "clear_pending_capture",
    "current_capture",
    "question_message",
    "snapshot_summary_messages",
    "take_pending_capture",
    "to_db_snapshot",
    "wrap_client",
    "summaryInstruction",
]
