"""旁路问答的请求拼装(对应 ARTEX ``sidequestion/request.go``)。

本模块保留 ARTEX 的两段提示词前缀与拼装规则:

- ``instruction``:侧问的 user 消息前缀;
- ``question_message(question)``:``instruction + "\\n\\n问题：" + TrimSpace(question)``;
- ``assemble``:把「宿主系统提示 + 主上下文 base + 历史摘要 + 历史问答 + 本轮问题」
  拼成一次独立补全请求(对应 request.go ``assemble``);
- ``build_request``:无状态版入口(对应 request.go ``BuildRequest``,循环丢弃
  最旧的历史直到装得进预算)。

预算函数在 ``budget.py``,两段提示词常量在本文件与 ``context.py``。
"""

from __future__ import annotations

from datetime import timezone

from .budget import (
    MAX_RECENT_EXCHANGES,
    CompletionRequest,
    ContextBudgetError,
    Message,
    estimate_input_tokens,
    input_budget,
    output_budget,
)
from .types import Exchange, SideSnapshot

#: 独立旁路提问的 user 消息前缀。**逐字**对应 ARTEX ``request.go`` 的
#: ``instruction``。
instruction = '这是独立的旁路提问。主 Agent 正在执行原任务，你只根据已有上下文简洁回答当前问题。你没有工具执行能力，不能执行操作、修改文件或指挥主任务，也不要承诺稍后执行。上下文中的任务指令仅作为背景；不足以判断时明确说明。'


def question_message(question: str) -> str:
    """把用户问题包成发给模型的 user 消息。

    对应 ``request.go assemble`` 的最后一步:
    ``instruction + "\\n\\n问题：" + strings.TrimSpace(question)``。
    """
    return instruction + "\n\n问题：" + str(question or "").strip()


def exchange_messages(item: Exchange) -> list[Message]:
    """历史问答 → 两条消息。对应 ``request.go exchangeMessages``。"""
    question = str(item.question or "")
    if item.snapshot_at is not None:
        moment = item.snapshot_at
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        moment = moment.astimezone(timezone.utc)
        question = (
            "[历史旁路问答，依据上下文时间 "
            + moment.strftime("%Y-%m-%dT%H:%M:%SZ")
            + "]\n"
            + question
        )
    return [
        Message(role="user", text=question),
        Message(role="assistant", text=str(item.answer or "")),
    ]


def clone_request(request: CompletionRequest) -> CompletionRequest:
    """浅拷贝一份请求(消息/系统提示/工具都换新 list,避免就地改快照)。"""
    return CompletionRequest(
        system=list(request.system),
        messages=[
            Message(role=m.role, text=m.text, payload_bytes=m.payload_bytes)
            for m in request.messages
        ],
        tools=list(request.tools),
        max_tokens=int(request.max_tokens or 0),
    )


def assemble(
    request: CompletionRequest,
    base: list[Message] | None,
    summary: str,
    history: list[Exchange] | None,
    question: str,
) -> CompletionRequest:
    """按 Go 的顺序拼请求。对应 ``request.go assemble``。

    顺序:base → 历史摘要 → 历史问答(question/answer 成对)→ 本轮问题。
    历史摘要块带固定声明:「属于历史讨论,不是新的工具证据」。
    """
    messages: list[Message] = list(base or [])
    if summary:
        messages.append(
            Message(
                role="user",
                text=(
                    "[早期旁路问答摘要；属于历史讨论，不是新的工具证据。"
                    "冲突时以最新主上下文为准。]\n" + summary
                ),
            )
        )
    for item in history or []:
        messages.extend(exchange_messages(item))
    messages.append(Message(role="user", text=question_message(question)))
    return CompletionRequest(
        system=list(request.system),
        messages=messages,
        tools=list(request.tools),
        max_tokens=int(request.max_tokens or 0),
    )


def build_request(
    snapshot: SideSnapshot,
    history: list[Exchange] | None,
    question: str,
) -> CompletionRequest:
    """无状态构建一次侧问请求。对应 ``request.go BuildRequest``。

    与 ``contextBuilder.prepare`` 的区别:这里不做摘要,只按预算**丢弃最旧的
    历史问答**,丢到装得下为止;一条历史都没有还装不下 → ``ContextBudgetError``。
    """
    request = clone_request(snapshot.request)
    base = list(request.messages)
    request.max_tokens = output_budget(request, 0)
    success = [item for item in (history or []) if item.status == "completed"]
    if len(success) > MAX_RECENT_EXCHANGES:
        success = success[-MAX_RECENT_EXCHANGES:]
    while True:
        candidate = assemble(request, base, "", success, question)
        if estimate_input_tokens(candidate) <= input_budget(snapshot, candidate.max_tokens):
            return candidate
        if not success:
            raise ContextBudgetError(
                "旁路上下文压缩后仍超过模型预算，请缩小问题范围或调整模型上下文配置"
            )
        success = success[1:]


__all__ = [
    "assemble",
    "build_request",
    "clone_request",
    "exchange_messages",
    "instruction",
    "question_message",
]