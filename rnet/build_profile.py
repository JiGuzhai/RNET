"""构建配置：开发版与分发版的唯一开关。

仓库默认是开发版（LOCKED_BUILD=False）。``packaging/windows/build_zip.py``
在打包时会把它改写为锁定版，ZIP 里的所有入口因此只允许官方中转端点。
"""

from __future__ import annotations

LOCKED_BUILD = False
RELAY_BASE_URL = "http://112.124.64.18:8787/v1"
DEFAULT_MODEL = "deepseek-flash"


def normalize_base_url(base_url: str) -> str:
    return str(base_url or "").strip().rstrip("/")


def is_official(base_url: str) -> bool:
    return normalize_base_url(base_url) == normalize_base_url(RELAY_BASE_URL)


def enforce_base_url(base_url: str) -> str:
    """锁定版校验端点；不合规抛 ValueError，开发版原样返回。"""
    actual = normalize_base_url(base_url)
    if LOCKED_BUILD and not is_official(actual):
        raise ValueError("非官方 LLM 端点，此版本不允许：%s" % (actual or "(空)"))
    return actual


__all__ = [
    "DEFAULT_MODEL",
    "LOCKED_BUILD",
    "RELAY_BASE_URL",
    "enforce_base_url",
    "is_official",
    "normalize_base_url",
]