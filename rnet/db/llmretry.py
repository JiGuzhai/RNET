"""LLM 五层重试策略(全局配置,存 settings 表)。

存在 settings 表的一个 JSON 值里——它是整机一份的运行参数,不值得为它开一张表;
读取走内置默认兜底,所以键不存在(全新库/从未配置)时行为与写死常量时代完全一致。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .db import DB

#: settings 表里的键名。
SETTING_LLM_RETRY_POLICY = "llm_retry_policy"

#: 次数上限:再往上就把一次抖动点成 token 篝火。
MAX_RETRY_ATTEMPTS = 20
#: 间隔上限 1 小时:再久就不是"值得等的瞬时故障"了。
MAX_RETRY_INTERVAL_MS = 3_600_000


@dataclass(slots=True)
class RetryRule:
    """一层的旋钮对。零值表示"未设置"。

    -= 用内置默认次数;-1 = 关闭该层重试;>0 = 用该值
    -= 用该层原本的间隔策略(通常指数退避);>0 = 固定毫秒

    -1 是"显式关掉"而不是"0 次",因为 0 已被"未配置"占用。
    """

    attempts: int = 0
    interval_ms: int = 0

    def interval(self) -> int:
        """配置的固定间隔(毫秒);未设置返回 0(调用方保留自己的阶梯)。"""
        return 0 if self.interval_ms <= 0 else self.interval_ms

    def or_with(self, fallback: RetryRule) -> RetryRule:
        """每个未设置字段从 fallback 补齐。

        用于把 profile 覆盖逐字段叠到全局策略上,所以只钉了间隔的 profile
        仍会继承全局的次数。
        """
        return RetryRule(
            attempts=self.attempts if self.attempts != 0 else fallback.attempts,
            interval_ms=self.interval_ms if self.interval_ms != 0 else fallback.interval_ms,
        )

    def clamped(self) -> RetryRule:
        """把越界值拉回合理区间(次数 [-1, 20],间隔 [0, 1h])。"""
        attempts = self.attempts
        if attempts < -1:
            attempts = -1
        if attempts > MAX_RETRY_ATTEMPTS:
            attempts = MAX_RETRY_ATTEMPTS
        interval = self.interval_ms
        if interval < 0:
            interval = 0
        if interval > MAX_RETRY_INTERVAL_MS:
            interval = MAX_RETRY_INTERVAL_MS
        return RetryRule(attempts=attempts, interval_ms=interval)


@dataclass(slots=True)
class RetryOverride:
    """profile 级覆盖(llm_profiles.go 的 LLMProfile.Retry)。

    该文件尚未翻译;这里先定义等价形状,翻译后改为导入。
    """

    connect: RetryRule = field(default_factory=RetryRule)
    empty: RetryRule = field(default_factory=RetryRule)
    stream: RetryRule = field(default_factory=RetryRule)

    def clamped(self) -> RetryOverride:
        """与全局策略同样的夹取,避免手工构造的 API 载荷撞 CHECK 约束。"""
        return RetryOverride(
            connect=self.connect.clamped(),
            empty=self.empty.clamped(),
            stream=self.stream.clamped(),
        )


@dataclass(slots=True)
class LLMRetryPolicy:
    """五层重试配置。

    connect / empty / stream 是**请求级**层(profile 可以覆盖);
    breaker / intent 是**进程级**的,只在这里配。
    """

    #: SDK 建连重试(连接重置/超时/429/5xx,流开始前)。默认 3 次、指数退避。
    connect: RetryRule = field(default_factory=RetryRule)
    #: SDK 空响应重试(完成但无 content block,仅 openai 格式)。默认 2 次、指数退避。
    empty: RetryRule = field(default_factory=RetryRule)
    #: 同 provider 安全窗口重试(未交付输出前的断流重放)。默认 2 次、0.5s 起指数(封顶 4s)。
    stream: RetryRule = field(default_factory=RetryRule)
    #: 轮询熔断。attempts=连续几次瞬时失败触发熔断(默认 3;-1=瞬时失败不熔断,
    #: 硬失败如余额不足/密钥失效仍立即熔断);interval_ms=固定冷却时长(0=默认 1/5/30min 梯度)。
    breaker: RetryRule = field(default_factory=RetryRule)
    #: worker 以 model_error 收场后整条意图重跑。默认 2 次、固定 3s。
    intent: RetryRule = field(default_factory=RetryRule)

    def clamped(self) -> LLMRetryPolicy:
        """每一层都夹取。"""
        return LLMRetryPolicy(
            connect=self.connect.clamped(),
            empty=self.empty.clamped(),
            stream=self.stream.clamped(),
            breaker=self.breaker.clamped(),
            intent=self.intent.clamped(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "connect": {"attempts": self.connect.attempts, "interval_ms": self.connect.interval_ms},
            "empty": {"attempts": self.empty.attempts, "interval_ms": self.empty.interval_ms},
            "stream": {"attempts": self.stream.attempts, "interval_ms": self.stream.interval_ms},
            "breaker": {"attempts": self.breaker.attempts, "interval_ms": self.breaker.interval_ms},
            "intent": {"attempts": self.intent.attempts, "interval_ms": self.intent.interval_ms},
        }


def _rule_from_dict(data: Any) -> RetryRule:
    if not isinstance(data, dict):
        return RetryRule()
    return RetryRule(
        attempts=int(data.get("attempts") or 0),
        interval_ms=int(data.get("interval_ms") or 0),
    )


def _policy_from_dict(data: Any) -> LLMRetryPolicy:
    if not isinstance(data, dict):
        return LLMRetryPolicy()
    return LLMRetryPolicy(
        connect=_rule_from_dict(data.get("connect")),
        empty=_rule_from_dict(data.get("empty")),
        stream=_rule_from_dict(data.get("stream")),
        breaker=_rule_from_dict(data.get("breaker")),
        intent=_rule_from_dict(data.get("intent")),
    )


def _llm_retry_policy(self: DB) -> LLMRetryPolicy:
    """读全局重试策略。缺失或无法解析 → 零策略(每层走内置默认)。"""
    if self is None:
        return LLMRetryPolicy()
    raw, ok = self.get_setting(SETTING_LLM_RETRY_POLICY)
    if not ok or not raw:
        return LLMRetryPolicy()
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return LLMRetryPolicy()
    return _policy_from_dict(data).clamped()


def _set_llm_retry_policy(self: DB, policy: LLMRetryPolicy) -> None:
    """持久化全局策略(先夹取)。"""
    raw = json.dumps(
        policy.clamped().to_dict(), ensure_ascii=False, separators=(",", ":")
    )
    self.set_setting(SETTING_LLM_RETRY_POLICY, raw)


DB.llm_retry_policy = _llm_retry_policy  # type: ignore[attr-defined]
DB.set_llm_retry_policy = _set_llm_retry_policy  # type: ignore[attr-defined]