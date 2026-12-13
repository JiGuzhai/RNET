"""agent 包内部的共享小工具(目前只有 JSON 载荷归一)。"""

from __future__ import annotations

import json
from typing import Any

__all__ = ["json_dict", "node_payload"]


def json_dict(value: Any) -> dict[str, Any]:
    """把 JSON 载荷(dict / bytes / str)归一成 dict;解不出来时返回空 dict。"""
    if isinstance(value, dict):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            parsed = json.loads(bytes(value).decode("utf-8", "replace"))
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    if isinstance(value, str):
        if not value.strip():
            return {}
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def node_payload(node: Any) -> dict[str, Any]:
    """取出 ``node.payload`` 并归一成 dict;解不出来时返回空 dict。"""
    return json_dict(getattr(node, "payload", None))