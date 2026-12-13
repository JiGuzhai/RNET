"""RNET 原生内核的角色提示词与工具白名单（代码自有）。

与 ARTEX 四段模板（``rnet/agent/worker_render.py`` / ``prompt_catalog.py``）
**完全分离**：这里只给 ``rnet`` 内核按 ``request.agent_key`` 选角色用，不改
任何既有模板，也不向 ``agent_prompts`` 表播种。

角色键：

``earer``           对人类：解释进度、确认范围；只读查询
``planner``         读 STM → 派意图
``reminder``        维护记忆与流程（本切片只做只读侧）
``worker-recon``    情报：DNS/指纹/端点/参数
``worker-exploit``  渗透：利用/验证
``worker-report``   写报告
``retester``        漏洞复测：读原证据、复核、写独立结论

每个模块导出 ``ROLE``；本包再汇总成 ``ROLES``，按 key 解析。未知 key 回落
``DEFAULT_ROLE_KEY``，绝不抛异常（调用方可先用 :func:`has_role` 区分未知）。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable

log = logging.getLogger(__name__)

#: 没有 agent_key 时的默认角色（面向人的入口）。
DEFAULT_ROLE_KEY = "earer"

#: 层：agent 层（earer/planner/reminder）或 worker 层。
LAYER_AGENT = "agent"
LAYER_WORKER = "worker"

#: agent_key 旧值/简写 → 规范角色键。
_ALIASES: dict[str, str] = {
    "": DEFAULT_ROLE_KEY,
    "default": DEFAULT_ROLE_KEY,
    "agent": "planner",
    "worker": "worker-recon",
    "recon": "worker-recon",
    "exploit": "worker-exploit",
    "report": "worker-report",
    "reporter": "worker-report",
}


@dataclass(frozen=True, slots=True)
class Role:
    """一套角色：提示词 + 工具白名单 + 所属层。"""

    key: str
    layer: str
    prompt: str
    #: 允许的工具名。空元组表示"不额外限制"（沿用 request.tools）。
    tools: tuple[str, ...] = ()
    #: 建议的单轮最大步数；0 = 不限制（由 AgentLoop 的 Budget 管）。
    max_turns: int = 0
    #: 可选：从 DB 等外部源解析提示词（返回空串时回落 ``prompt``）。
    #: 目前只有 ``retester`` 用（提示词以 ``agent_prompts`` 为准）。
    prompt_resolver: Callable[[Any], str] | None = None
    #: 为 True 时，角色白名单里未绑定到 DB 的工具也会由 resolver 额外装配
    #: （``retester`` 需要只读图工具，即使 DB 里只绑了两个复测工具）。
    expand_tools: bool = False

    def allows(self, tool_name: str) -> bool:
        return not self.tools or str(tool_name) in self.tools


_ROLES: dict[str, Role] = {}


def register(role: Role) -> Role:
    """注册一个角色（同名覆盖，便于测试替身）。"""
    _ROLES[str(role.key).strip().lower()] = role
    return role


def _load_builtin() -> None:
    if _ROLES:
        return
    from . import (
        earer,
        planner,
        reminder,
        retester,
        worker_exploit,
        worker_recon,
        worker_report,
    )

    for module in (
        earer,
        planner,
        reminder,
        worker_recon,
        worker_exploit,
        worker_report,
        retester,
    ):
        register(module.ROLE)


def role_keys() -> tuple[str, ...]:
    _load_builtin()
    return tuple(_ROLES)


def has_role(key: str) -> bool:
    """key（含别名）是否是已注册角色；未知返回 False，不回落默认。"""
    _load_builtin()
    text = str(key or "").strip().lower()
    text = _ALIASES.get(text, text)
    return text in _ROLES


def get_role(key: str) -> Role:
    """按 key 取角色；未知/别名都安全回落默认角色。"""
    _load_builtin()
    text = str(key or "").strip().lower()
    text = _ALIASES.get(text, text)
    role = _ROLES.get(text)
    if role is not None:
        return role
    if text:
        log.warning("[roles] 未知角色 %r，回落 %s", key, DEFAULT_ROLE_KEY)
    return _ROLES[DEFAULT_ROLE_KEY]


def apply_role_tools(role: Role, tools: Any) -> list[str]:
    """把 request.tools 夹到角色白名单。

    ``tools is None``（只读核心集语义）→ 用角色白名单本身；显式列表 → 取交集。
    """
    if isinstance(tools, list):
        wanted = [str(name) for name in tools]
    else:
        wanted = list(role.tools)
    if not role.tools:
        return wanted
    allowed = set(role.tools)
    return [name for name in wanted if name in allowed]


#: 意图文本 → worker 角色的关键词（exploit 优先，避免"报告漏洞利用"误判）。
_REPORT_WORDS: tuple[str, ...] = (
    "report", "报告", "撰写", "写报告", "整理报告", "update_finding_report",
)
_EXPLOIT_WORDS: tuple[str, ...] = (
    "exploit", "利用", "拿shell", "getshell", "rce", "注入", "提权", "绕过",
    "验证漏洞", "打点", "payload", "复现",
)


def infer_worker_role(*texts: Any) -> str:
    """按意图标题/正文推断 worker 角色（默认 worker-recon）。"""
    text = " ".join(str(t or "") for t in texts).lower()
    if any(word.lower() in text for word in _EXPLOIT_WORDS):
        return "worker-exploit"
    if any(word.lower() in text for word in _REPORT_WORDS):
        return "worker-report"
    return "worker-recon"


__all__ = [
    "DEFAULT_ROLE_KEY",
    "LAYER_AGENT",
    "LAYER_WORKER",
    "ROLES",
    "Role",
    "apply_role_tools",
    "get_role",
    "has_role",
    "infer_worker_role",
    "register",
    "role_keys",
]


class _RoleTable(dict):
    """惰性角色表：``ROLES["planner"]`` / ``ROLES.items()`` 都走解析。"""

    def __getitem__(self, key: Any) -> Role:
        return get_role(str(key))

    def get(self, key: Any, default: Any = None) -> Any:  # type: ignore[override]
        try:
            return get_role(str(key))
        except Exception:  # noqa: BLE001
            return default

    def __iter__(self):  # type: ignore[override]
        return iter(role_keys())

    def __len__(self) -> int:  # type: ignore[override]
        _load_builtin()
        return len(_ROLES)

    def keys(self):  # type: ignore[override]
        return role_keys()

    def values(self):  # type: ignore[override]
        _load_builtin()
        return _ROLES.values()

    def items(self):  # type: ignore[override]
        _load_builtin()
        return _ROLES.items()


ROLES: _RoleTable = _RoleTable()
