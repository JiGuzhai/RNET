"""Python 内核的权限层。

替代 norma ``permission`` 包在本项目里实际用到的部分:四种权限模式、路径越界
检查、危险命令规则表。对应 ``kernel/main.go`` 里给 norma Agent 传的
``permission.Context``(模式 + 工作目录)。

## 与 norma 的差异

norma 的 ``Evaluate`` 是四段流水线:deny 规则 → 模式短路 → allow 规则/只读 →
交互确认。Python 内核**没有确认 UI**(没有 CLI 提示,也没有回传给宿主的审批
回环),所以本模块把「ask」折叠成 deny,只保留项目使用的四种模式:

- ``default`` / ``accept_edits``:Bash 需要人工审批 → 无 UI → **拒绝**;
  文件写入放行(norma 的 ``default`` 会 ask,Python 侧改为直接放行,
  因为工具白名单 ``KernelRequest.effective_tools()`` 已经限制了能力范围)。
- ``plan``:只读工具,所有写操作与 Bash 拒绝。
- ``bypass``:全部工具放行(norma 的 ``ModeBypass`` 语义),但保留两道
  绝对安全底线(见下)。

**自定义工具不受模式限制**:名字不在 ``types.BUILTIN_TOOLS`` 里的工具是宿主
代码注册的能力(如复测的 ``get_finding_retest_context``),不是模型能任意调用
的通用危险工具;``default`` / ``plan`` / ``accept_edits`` 下同样放行,只保留
路径越界检查。

## 路径越界检查是硬边界

不管哪种模式(**包括 ``bypass``**),带路径参数的工具都必须落在 ``workdir``
内。这是 Python 侧防止 agent 写到工作目录外的最后一道坎。

路径先 ``resolve()`` 再比较,所以:

- ``a/b.txt`` → 放行(相对 workdir 内部)
- ``build/../inside.txt`` → 放行(resolve 后仍在 workdir 内)
- ``../etc/passwd`` / 绝对路径越界 / 符号链接指到外面 → 拒绝

Go 工具用两种键名承载路径:``Read`` / ``Write`` / ``Edit`` / ``MultiEdit`` 用
``file_path``,``LS`` / ``Glob`` / ``Grep`` 用 ``path``;本模块两个都检查
(``PATH_KEYS``),避免写入类工具漏检。

``allow_outside=True`` 是宿主(受信脚本/测试)显式打开的逃生门;内核正常构造
时永远用默认 ``False``。``Bash`` 不做路径检查(它执行任意命令,检查命令里的
路径没有意义)。

## 危险命令安全底线

``default`` / ``accept_edits`` 下 Bash 整类拒绝;``bypass`` 放行 Bash。
但无论哪种模式,命中 ``DANGEROUS_PATTERNS`` 的命令都会在模式判断**之前**被拒绝。
这与 norma 的 ``catastrophicBash`` 安全底线一致:灾难命令的 deny 是绝对优先级,
连 ``bypassPermissions`` 也不会放过。``bypass`` 的「全部放行」因此有两个显式
例外:路径越界(见上)与灾难命令(本节)。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .types import BUILTIN_TOOLS, READONLY_TOOLS, resolve_permission_mode

#: 写类工具(norma 的 ``editTools`` 去掉了 NotebookEdit —— 本项目没这个工具)。
WRITE_TOOLS: frozenset[str] = frozenset({"Write", "Edit", "MultiEdit"})

#: Bash 工具名。
BASH_TOOL = "Bash"

#: 内核内置工具集合;不在这里的名字一律视为宿主注入的自定义工具。
_BUILTIN_TOOLS: frozenset[str] = frozenset(BUILTIN_TOOLS)

#: 后台任务管理工具:查询/读取/停止自己起的进程,不碰文件系统。
#: 对 agent 来说是**只读/控制类**能力,``plan`` / ``default`` / ``accept_edits``
#: 也应放行(否则 run_in_background 起的任务没有工具能读输出或停止)。
TASK_TOOLS: frozenset[str] = frozenset(
    {"TaskOutput", "TaskStop", "TaskList", "Monitor"}
)

#: 需要做路径检查的工具:所有带路径参数的内置工具(见 ``PATH_KEYS``)。
PATH_TOOLS: frozenset[str] = frozenset(READONLY_TOOLS) | WRITE_TOOLS

#: payload 里承载路径的键:Go 的 Read/Write/Edit/MultiEdit 用 ``file_path``,
#: LS/Glob/Grep 用 ``path``。
PATH_KEYS: tuple[str, ...] = ("path", "file_path")

#: 危险命令规则(任务契约里给定的最小集合)。
DANGEROUS_PATTERNS: tuple[str, ...] = (
    r"\brm\s+-rf\s+/",
    r"\bformat\s+[a-z]:",
    r"\bmkfs\.",
    r"\bdd\s+if=.*of=/dev/",
    r":\(\)\s*\{.*\};:",  # fork bomb
    r"\bshutdown\b",
    r"\breboot\b",
    r"\bdiskpart\b",
)

_DANGEROUS_COMPILED: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (pattern, re.compile(pattern, re.IGNORECASE)) for pattern in DANGEROUS_PATTERNS
)

#: ``default`` / ``accept_edits`` 拒绝 Bash 的理由。
BASH_NEEDS_APPROVAL = (
    "Bash requires approval but the Python kernel has no approval UI"
)

#: 路径越界的理由(测试按这个字符串断言)。
PATH_ESCAPES_WORKDIR = "path escapes working directory"

#: 命中灾难命令规则时的拒绝理由(对应 norma 的 safety floor 文案)。
DANGEROUS_COMMAND_REASON = (
    "denied: command appears irreversibly destructive and is blocked by the safety floor"
)

def match_dangerous_command(command: str) -> str:
    """返回命中的危险命令规则;安全命令返回空串。

    规则见 ``DANGEROUS_PATTERNS``。``Permission.check`` 对 Bash 无条件先跑它
    (deny-priority,连 ``bypass`` 也拦);也可以单独调用做预检。
    """
    text = str(command or "")
    for pattern, regex in _DANGEROUS_COMPILED:
        if regex.search(text):
            return pattern
    return ""

def is_dangerous_command(command: str) -> bool:
    """``match_dangerous_command`` 的布尔版本。"""
    return bool(match_dangerous_command(command))

class Permission:
    """一次内核运行的权限判决器。对应 norma 的 ``permission.Evaluate`` 的宿主侧。

    ``mode`` 用 ``types.resolve_permission_mode()`` 规范化(接受
    ``acceptEdits`` / ``bypass_permissions`` 这类别名,未知值落回 ``default``)。
    """

    def __init__(self, mode: str, *, workdir: str, allow_outside: bool = False) -> None:
        self.mode = resolve_permission_mode(mode)
        self.allow_outside = bool(allow_outside)
        raw_workdir = str(workdir or "").strip() or "."
        # 先 resolve 一次:之后每条路径都跟同一个绝对根比较。
        self.workdir = Path(raw_workdir).expanduser().resolve()

    def __repr__(self) -> str:  # pragma: no cover - 仅调试用
        return (
            f"Permission(mode={self.mode!r}, workdir={str(self.workdir)!r}, "
            f"allow_outside={self.allow_outside!r})"
        )

    def check(self, tool_name: str, payload: dict[str, Any]) -> tuple[bool, str]:
        """判决一次工具调用,返回 ``(allowed, reason)``。

        ``allowed=False`` 时 ``reason`` 是给模型看的原因(非空)。
        顺序:内置工具路径硬边界 → 自定义工具(只做路径检查) → 灾难命令安全
        底线 → 模式规则。前两者对 ``bypass`` 同样生效。
        """
        name = str(tool_name or "").strip()
        data: dict[str, Any] = payload if isinstance(payload, dict) else {}

        # 1. 路径硬边界:所有模式(含 bypass)都做。
        if name in PATH_TOOLS:
            ok, reason = self._check_path(data)
            if not ok:
                return False, reason

        # 1.2 自定义工具(宿主注入):不受模式限制,但仍然不能越出 workdir。
        # 它们不是模型能任意调用的通用危险工具 —— 是宿主代码给的能力。
        if name not in _BUILTIN_TOOLS:
            return self._check_path(data)

        # 1.5 灾难命令安全底线:deny-priority,连 bypass 也拦(norma 的
        # catastrophicBash 在 Evaluate 的 Stage 1 就返回 Deny)。
        if name == BASH_TOOL:
            command = data.get("command")
            if isinstance(command, str) and match_dangerous_command(command):
                return False, DANGEROUS_COMMAND_REASON

        # 2. bypass:除路径与灾难命令外不做任何检查。
        if self.mode == "bypass":
            return True, ""

        # 3. plan:只读 + 后台任务管理(读输出/停进程,不碰文件)。
        if self.mode == "plan":
            if name in READONLY_TOOLS or name in TASK_TOOLS:
                return True, ""
            return False, "plan mode permits read-only tools only"

        # 4. default / accept_edits:只读 + 文件写入 + 后台任务管理放行,Bash 拒绝。
        if name in READONLY_TOOLS or name in WRITE_TOOLS or name in TASK_TOOLS:
            return True, ""
        if name == BASH_TOOL:
            return False, BASH_NEEDS_APPROVAL
        return False, f"tool {name!r} is not permitted in {self.mode} mode"

    def _check_path(self, payload: dict[str, Any]) -> tuple[bool, str]:
        """检查 payload 里的路径字段是否都在 ``workdir`` 内。

        Go 工具用两种键名:Read/Write/Edit/MultiEdit 是 ``file_path``,
        LS/Glob/Grep 是 ``path``;两个都检查,避免漏掉写入类工具。
        """
        for key in PATH_KEYS:
            if key not in payload:
                continue
            raw = payload.get(key)
            if raw is None:
                continue
            ok, reason = self._check_one_path(raw)
            if not ok:
                return False, reason
        return True, ""

    def _check_one_path(self, raw: Any) -> tuple[bool, str]:
        """检查单个路径值是否在 ``workdir`` 内。"""
        if not isinstance(raw, str):
            return False, "path must be a string"
        text = raw.strip()
        if not text:
            return True, ""

        candidate = Path(text)
        if not candidate.is_absolute():
            candidate = self.workdir / candidate
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            return False, f"cannot resolve path {text!r}: {exc}"

        if self.allow_outside:
            return True, ""
        if resolved.is_relative_to(self.workdir):
            return True, ""
        return False, PATH_ESCAPES_WORKDIR

__all__ = [
    "BASH_NEEDS_APPROVAL",
    "BASH_TOOL",
    "DANGEROUS_COMMAND_REASON",
    "DANGEROUS_PATTERNS",
    "PATH_ESCAPES_WORKDIR",
    "PATH_KEYS",
    "PATH_TOOLS",
    "Permission",
    "TASK_TOOLS",
    "WRITE_TOOLS",
    "is_dangerous_command",
    "match_dangerous_command",
]