"""系统提示词渲染(对应 ``agent/prompt.go``)。

三级回落:DB 里用户编辑过的模板 → 渲染失败用内置默认模板 → 再失败用默认模板**原文**,
保证 agent 不会拿到半个提示词。

每个角色的变量镜像它自己的目录(引用目录外的变量会渲染失败并回落):planner =
Goal/Scope/AssetSummary/DataDir/Now;worker = ProxyAddr/WorkerName/DataDir/Now;
mainagent = Goal/AssetSummary/FindingsSummary/DataDir/Now;goals =
EngagementDescription/DataDir/Now。``Now`` 每次运行重新渲染。

Python 用 ``string.Template`` 的 ``${var}`` + 显式校验(缺变量返回错误标记让调用方回落),
不是复刻 Go ``text/template`` 的 ``missingkey=error``;需要完整模板语义时应当换 Jinja2。"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

#: 服务器本地时间的格式(对应 Go 的 ``"2006-01-02 15:04:05 MST"``)。
NOW_FORMAT = "%Y-%m-%d %H:%M:%S"


def now_str(moment: float | None = None) -> str:
    """返回服务器本地墙钟时间字符串。对应 ``nowStr``。

    用作所有角色共有的 ``Now`` 提示词变量。每次运行都重新取,
    所以提示词可以拿它推算已用时长。
    """
    stamp = time.localtime(moment if moment is not None else time.time())
    zone = time.strftime("%Z", stamp)
    return time.strftime(NOW_FORMAT, stamp) + " " + zone


def render_template(template: str, variables: dict[str, str]) -> str:
    """渲染 Go 模板子集。对应 ``renderTmpl``。

    委托给 :mod:`rnet.agent.template` 的完整实现 —— 支持
    ``{{.Var}}`` 与 ``{{if}}...{{else}}...{{end}}``。

    **缺失的变量会让渲染失败**,与 Go 的 ``missingkey=error`` 语义一致 ——
    这是刻意的:静默渲染成空串会让提示词缺一块内容却没人发现。
    """
    from .template import TemplateError, render_template as _render

    try:
        return _render(template, variables)
    except TemplateError as exc:
        # 沿用旧的异常基类,让现有的 except LookupError 继续生效
        raise _MissingVariable(str(exc)) from exc


class _MissingVariable(LookupError):
    """模板渲染失败(变量缺失 / 语法不支持)。"""


@dataclass(slots=True)
class PlannerVars:
    """planner 的提示词变量。对应 ``PlannerVars``。"""

    Goal: str = ""
    Scope: str = ""
    AssetSummary: str = ""
    DataDir: str = ""
    Now: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "Goal": self.Goal,
            "Scope": self.Scope,
            "AssetSummary": self.AssetSummary,
            "DataDir": self.DataDir,
            "Now": self.Now,
        }


@dataclass(slots=True)
class WorkerVars:
    """worker 的提示词变量。对应 ``WorkerVars``。"""

    ProxyAddr: str = ""
    WorkerName: str = ""
    DataDir: str = ""
    Now: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "ProxyAddr": self.ProxyAddr,
            "WorkerName": self.WorkerName,
            "DataDir": self.DataDir,
            "Now": self.Now,
        }


@dataclass(slots=True)
class MainVars:
    """mainagent 的提示词变量。对应 ``MainVars``。"""

    Goal: str = ""
    AssetSummary: str = ""
    FindingsSummary: str = ""
    DataDir: str = ""
    Now: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "Goal": self.Goal,
            "AssetSummary": self.AssetSummary,
            "FindingsSummary": self.FindingsSummary,
            "DataDir": self.DataDir,
            "Now": self.Now,
        }


@dataclass(slots=True)
class GoalsVars:
    """goals 的提示词变量。对应 ``GoalsVars``。"""

    EngagementDescription: str = ""
    DataDir: str = ""
    Now: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "EngagementDescription": self.EngagementDescription,
            "DataDir": self.DataDir,
            "Now": self.Now,
        }


@dataclass(slots=True)
class ChatVars:
    """自定义(对话)agent 的提示词变量。对应 ``chatVars``。

    **只有两个** —— 自定义 agent 的提示词能引用 ``DataDir`` 和 ``Now``,
    引用其它任何变量都会导致渲染失败、回落到 ``DefaultAssistantPrompt``。
    """

    DataDir: str = ""
    Now: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"DataDir": self.DataDir, "Now": self.Now}


def render_system(
    agent_key: str,
    default_template: str,
    variables: Any,
    override: Callable[[str], tuple[str, bool]] | None = None,
) -> str:
    """渲染某个 agent 的系统提示词正文。对应 ``renderSystem``。

    优先级:DB 存的模板(若有) > 内置默认模板。
    渲染失败时回落到默认模板,再失败则返回默认模板**原文**。

    ``override`` 是"按 agent key 取存储模板"的回调,签名
    ``(agent_key) -> (template, exists)``。
    """
    template = default_template
    if override is not None:
        try:
            stored, exists = override(agent_key)
        except Exception:  # noqa: BLE001
            stored, exists = "", False
        if exists and stored:
            template = stored

    values = (
        variables if isinstance(variables, dict) else _as_dict(variables)
    )

    try:
        return render_template(template, values)
    except (LookupError, ValueError):
        pass

    # DB 模板坏了(比如引用了目录外的变量)→ 用代码默认
    try:
        return render_template(default_template, values)
    except (LookupError, ValueError):
        pass

    return default_template


def _as_dict(variables: Any) -> dict[str, str]:
    """把变量对象归一成 ``dict[str, str]``。"""
    if hasattr(variables, "as_dict"):
        return dict(variables.as_dict())
    if hasattr(variables, "__dict__"):
        return {key: str(value) for key, value in vars(variables).items()}
    return {}


__all__ = [
    "NOW_FORMAT",
    "ChatVars",
    "GoalsVars",
    "MainVars",
    "PlannerVars",
    "WorkerVars",
    "now_str",
    "render_system",
    "render_template",
]