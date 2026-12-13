"""记忆库目录渲染：只给 id / title / tags / 字数，控在 token 预算内并分页。

设计约束：

- 单次渲染 ≤ ``max_tokens``（默认 4000），超出时从尾部截断并明确标注；
- 条目数 > ``page_size``（默认 40）时只渲染当前页，并给出分页信息。

token 计数不依赖模型 tokenizer：中文按 1 字≈1 token，其余按 4 字符≈1 token
估算，偏保守（宁少不超）。
"""

from __future__ import annotations

from typing import Any, Sequence

DEFAULT_MAX_TOKENS = 4000
DEFAULT_PAGE_SIZE = 40

#: 单行标题/tag 的展示上限，防止一条超长标题把整页预算吃光。
_TITLE_LIMIT = 60
_TAG_LIMIT = 5
_TAG_CHARS = 24


def _is_cjk(ch: str) -> bool:
    code = ord(ch)
    return (
        0x3400 <= code <= 0x4DBF
        or 0x4E00 <= code <= 0x9FFF
        or 0xF900 <= code <= 0xFAFF
        or 0x3040 <= code <= 0x30FF
        or 0xAC00 <= code <= 0xD7AF
    )


def estimate_tokens(text: str) -> int:
    """保守估算 token 数：CJK 1 字 ≈ 1 token，其余 4 字符 ≈ 1 token。"""
    if not text:
        return 0
    cjk = 0
    for ch in text:
        if _is_cjk(ch):
            cjk += 1
    other = len(text) - cjk
    return cjk + (other + 3) // 4


def _clip(text: str, limit: int) -> str:
    value = str(text or "").replace("\n", " ").strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _chars(item: dict[str, Any]) -> int:
    value = item.get("chars")
    if value is not None:
        return int(value)
    return len(str(item.get("text") or ""))


def _tags(item: dict[str, Any]) -> list[str]:
    raw = item.get("tags") or []
    if isinstance(raw, str):
        raw = [raw]
    return [_clip(str(tag), _TAG_CHARS) for tag in raw[:_TAG_LIMIT] if str(tag).strip()]


def _item_line(item: dict[str, Any]) -> str:
    item_id = str(item.get("id") or "?")
    title = _clip(str(item.get("title") or ""), _TITLE_LIMIT) or "(无标题)"
    kind = str(item.get("kind") or "").strip()
    tags = ",".join(_tags(item)) or "-"
    parts = ["- %s" % item_id]
    if kind:
        parts.append("[%s]" % _clip(kind, 16))
    parts.append(title)
    parts.append("tags:%s" % tags)
    parts.append("字数:%d" % _chars(item))
    if item.get("archived"):
        parts.append("[已归档]")
    return " | ".join(parts)


def render_catalog(
    items: Sequence[dict[str, Any]],
    *,
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> str:
    """渲染一页目录文本（保证 ``estimate_tokens(result) <= max_tokens``）。"""
    all_items = list(items or [])
    size = max(1, int(page_size or DEFAULT_PAGE_SIZE))
    total = len(all_items)
    pages = max(1, (total + size - 1) // size)
    current = min(max(1, int(page or 1)), pages)
    start = (current - 1) * size
    window = all_items[start : start + size]

    header = "记忆库目录（共 %d 条，第 %d/%d 页）" % (total, current, pages)
    lines = [_item_line(item) for item in window]
    if not lines:
        lines = ["(空)"]
    footer_bits: list[str] = []
    if pages > 1:
        footer_bits.append("分页: 第 %d/%d 页，每页 %d 条" % (current, pages, size))
    footer = "\n".join(footer_bits)
    truncated_note = "…（本页超出 token 预算，已截断）"
    budget = max(1, int(max_tokens or DEFAULT_MAX_TOKENS))

    def assemble(truncated: bool) -> str:
        chunks = [header, *lines]
        if truncated:
            chunks.append(truncated_note)
        if footer:
            chunks.append(footer)
        return "\n".join(chunks)

    text = assemble(False)
    truncated = False
    while estimate_tokens(text) > budget and len(lines) > 1:
        lines.pop()
        truncated = True
        text = assemble(truncated)
    if estimate_tokens(text) > budget:
        # 极端情况：连一条都放不下，只留标题/说明。
        text = _clip(assemble(truncated), max(1, budget * 2))
        while estimate_tokens(text) > budget and len(text) > 8:
            text = text[: max(8, len(text) - 16)]
    return text


def render_catalog_page(
    items: Sequence[dict[str, Any]],
    **kwargs: Any,
) -> dict[str, Any]:
    """方便调用方同时拿到文本与预算信息。"""
    text = render_catalog(items, **kwargs)
    size = max(1, int(kwargs.get("page_size") or DEFAULT_PAGE_SIZE))
    total = len(list(items or []))
    return {
        "text": text,
        "tokens": estimate_tokens(text),
        "total": total,
        "page_size": size,
        "pages": max(1, (total + size - 1) // size),
    }


__all__ = [
    "DEFAULT_MAX_TOKENS",
    "DEFAULT_PAGE_SIZE",
    "estimate_tokens",
    "render_catalog",
    "render_catalog_page",
]