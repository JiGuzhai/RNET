"""LLM 配置的解析、窗口钳制与**配额耗尽判定**(对应 ``agent/provider.go`` 的纯逻辑)。

配额判定决定**何时切到下一个 LLM 配置**,两个方向判错都有害:该切没切 → 任务撞墙卡死;
不该切却切 → 偶发限流就丢上下文、浪费配额。三条规则:

① 认证/授权/5xx **永不轮换**(换 key 解决不了 401,即使响应体回显配额字样);
② 普通限流**不轮换**(Google 风格错误里 ``quota`` 是高频词,误判会一秒钟就切走);
③ gRPC ``RESOURCE_EXHAUSTED`` 有歧义 —— 只有**没有** rate limit / too many requests
   字样时才当欠费。

429 → 402 归一化:普通 429 原样交给上游重试;**仅当响应体明确说账户配额/余额耗尽**时
改状态码为 402 让路由立即切换,同时**保留响应体**供下游分类与审计。

``is_quota_exhausted_message`` 先把输入整体转小写,标记清单中英并含(``余额不足`` /
``额度不足`` / ``额度已用尽`` / ``欠费``)。"""

from __future__ import annotations

import re

#: 未配置时的默认上下文窗口(千 token)。
DEFAULT_WINDOW_K = 200

#: 窗口下限(千 token)。
MIN_WINDOW_K = 32

#: 窗口上限(千 token)。
MAX_WINDOW_K = 1000

#: 日志里裁剪响应体的字节上限。
CLIP_BODY_MAX = 4096

#: 认证/授权失败与 5xx 的状态码标记 —— 出现时**永不轮换**。
#:
#: 匹配形如 ``status code: 401`` / ``HTTP 403`` / ``status=500`` 的文本。
#:
#: **与 Go 的一处小差异**:Go 的原正则没写 ``(?i)``,因为它唯一的调用点
#: (``IsQuotaExhaustedMessage``)已经先 ``strings.ToLower`` 了。这里加上
#: ``(?i)`` —— 对现有调用是幂等的,但让正则**单独使用时也正确**。
NON_FAILOVER_HTTP_STATUS = re.compile(
    r"(?i)(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b"
)

#: 瞬时限流的识别正则 —— 出现时**留在当前 provider**。
#:
#: 覆盖:rpm / tpm / rpd / qps 指标名、quota metric、rate limit、
#: too many requests、X per second/minute、generate_requests_per_minute 等。
TRANSIENT_QUOTA_LIMIT = re.compile(
    r"(?i)(?:"
    r"\b(?:rpm|tpm|rpd|qps)\b"
    r"|quota[_\s-]*metric"
    r"|rate[_\s-]*limit"
    r"|too many requests"
    r"|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)"
    r"|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)"
    r"|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)"
    r"|tokens?[_\s-]*per[_\s-]*(?:minute|second)"
    r")"
)

#: 明确的"配额耗尽"标记(全部小写)。
EXHAUSTION_MARKERS: tuple[str, ...] = (
    "insufficient_quota",
    "quota_exceeded",
    "quota exceeded",
    "quota exhausted",
    "exceeded your current quota",
    "billing_hard_limit_reached",
    "billing hard limit",
    "billing_not_active",
    "credit balance",
    "insufficient credit",
    "insufficient balance",
    "balance is too low",
    "payment required",
    "status 402",
    "余额不足",
    "额度不足",
    "额度已用尽",
    "欠费",
)


def is_falsy(value: str) -> bool:
    """判断一个字符串是否表示"假"。对应 ``isFalsy``。"""
    return (value or "").strip().lower() in ("0", "false", "off", "no")


def compaction_window(context_window_k: int) -> int:
    """把用户配置的上下文窗口(千 token)换算成 token,并钳制到合理范围。对应 ``CompactionWindow``。

    - ``<=0`` → 用默认 200K
    - 下限 32K,上限 1000K(1M)

    钳制的目的:让 ``effectiveWindow`` 始终"舒适地为正" ——
    太小会让压缩阈值算成负数,太大会让预算失控。
    """
    value = context_window_k
    if value <= 0:
        value = DEFAULT_WINDOW_K
    if value < MIN_WINDOW_K:
        value = MIN_WINDOW_K
    if value > MAX_WINDOW_K:
        value = MAX_WINDOW_K
    return value * 1000


def clip_body(text: str) -> str:
    """裁剪响应体供日志使用。对应 ``clipBody``。

    4K 足够看清一个错误 JSON 或 SSE 流的开头,同时避免失控的响应撑爆日志。
    """
    value = (text or "").strip()
    if not value:
        return "(空)"
    if len(value) > CLIP_BODY_MAX:
        return value[:CLIP_BODY_MAX] + f"…(截断,共 {len(value)} 字节)"
    return value


def is_quota_exhausted_message(message: str) -> bool:
    """判断一个错误响应体是否表示**账户配额已耗尽**。对应 ``IsQuotaExhaustedMessage``。

    这是决定"要不要切到下一个 LLM 配置"的核心判定。三层过滤见模块文档。

    返回 ``True`` 表示**应当立刻切换配置**(欠费);``False`` 表示
    "留在当前配置重试"(限流 / 认证失败 / 服务端错误)。
    """
    text = (message or "").lower()

    # ① 认证/授权失败与 5xx:永不轮换,即使体里出现配额字样
    if NON_FAILOVER_HTTP_STATUS.search(text):
        return False

    # ② 瞬时限流:会随时间恢复,留在当前 provider
    if TRANSIENT_QUOTA_LIMIT.search(text):
        return False

    # ③ 明确的欠费标记
    for marker in EXHAUSTION_MARKERS:
        if marker in text:
            return True

    # ④ gRPC RESOURCE_EXHAUSTED:有歧义,只在没有限流字样时才当欠费
    return (
        "resource_exhausted" in text
        and "rate limit" not in text
        and "too many requests" not in text
    )


def normalize_status(status_code: int, body: str) -> tuple[int, str]:
    """按需把 429 归一化成 402。对应 ``quotaAwareTransport.RoundTrip`` 的判定部分。

    返回 ``(status_code, reason)``。

    **只在**状态码是 429 **且** 体里明确说欠费时才改成 402。
    其余情况原样返回 —— 让上层按正常重试处理。

    保留响应体的原因:下游还要按体里的内容做 provider 特定分类和审计。
    """
    if status_code != 429:
        return status_code, _reason(status_code)
    if is_quota_exhausted_message(body):
        return 402, "Payment Required"
    return status_code, _reason(status_code)


def _reason(status_code: int) -> str:
    """状态码 → 标准短语。"""
    return {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        402: "Payment Required",
        403: "Forbidden",
        404: "Not Found",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }.get(status_code, "")


__all__ = [
    "CLIP_BODY_MAX",
    "DEFAULT_WINDOW_K",
    "EXHAUSTION_MARKERS",
    "MAX_WINDOW_K",
    "MIN_WINDOW_K",
    "NON_FAILOVER_HTTP_STATUS",
    "TRANSIENT_QUOTA_LIMIT",
    "clip_body",
    "compaction_window",
    "is_falsy",
    "is_quota_exhausted_message",
    "normalize_status",
]