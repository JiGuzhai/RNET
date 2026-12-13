"""触发器调度的**空实现**。

WONTFIX（有意裁剪，不是待修 bug）
================================
CLI 版按需求不做自动触发器、通知和触发器令牌签发。Python 移植里保留本模块，
只是为了让 ``engine.py`` 的 ``ensure_trigger_scheduler`` 入口不报
``No module named``，它不会轮询、不会建复测任务、不会更新任何
``agent_triggers.last_fire``。**``last_fire`` 永远为空是预期行为，不要为了
"看起来活着" 去造假数据。**

需要人工复测/复核漏洞时走显式入口：``db.create_finding_retest(...)``（或 CLI 的
``retest <finding_id>``）。

原 ``triggers_tokens.py``（1,021 行）负责「漏洞登记后自动建复测任务 / 重跑任务」
以及那些任务的访问令牌；这部分能力在 CLI 版被整体裁剪。
"""

from __future__ import annotations

from typing import Any

#: 触发调度是否启用（CLI 版恒为 False）。
TRIGGERS_ENABLED = False


def ensure_trigger_scheduler(server: Any = None) -> None:
    """空操作：CLI 版不跑自动触发器。"""
    return None


def trigger_token(_server: Any = None, _trigger: Any = None) -> str:
    """空实现：不再签发触发器令牌。"""
    return ""


__all__ = ["TRIGGERS_ENABLED", "ensure_trigger_scheduler", "trigger_token"]