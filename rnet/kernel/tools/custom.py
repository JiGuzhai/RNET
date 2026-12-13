"""自定义工具通道 —— Python 内核能直接调用宿主进程里注册的 Python 函数。

这是把内核从 Go 子进程换成 Python 的**核心动机**:见 ``finding_retests.py`` 的
``get_finding_retest_context`` —— Go 版能读库是因为工具是 server 进程内的闭包,
Python 内核用同一个进程跑,一样能拿到 ``rnet.db``。前提是**同进程**:注册表是
模块级单例,跨进程(``python -m rnet.kernel.main`` 子进程)不共享。

用法::

    from rnet.kernel.tools.custom import register_tool, collect

    register_tool(
        name="get_finding_retest_context",
        description="读取当前对话的复测上下文",
        input_schema={"type": "object", "properties": {}},
        fn=lambda payload, workdir: ToolResult.ok("..."),
    )

    tools = collect(["Read", "get_finding_retest_context"])

线程安全:内核可能多线程跑多个对话(每个对话一个 ``Session``),``Registry`` 用
``threading.Lock`` 保护,注册/查询/清空互斥。
"""

from __future__ import annotations

import sys
import threading
from contextlib import contextmanager
from typing import Any, Iterator

from ..types import (
    BUILTIN_TOOLS,
    READONLY_TOOLS,
    CustomToolFn,
    Tool,
    ToolResult,
)

def _warn(message: str) -> None:
    """诊断信息一律走 stderr —— 内核进程的 stdout 只允许 NDJSON 事件。"""
    print(f"[custom-tool] {message}", file=sys.stderr)

class CustomTool:
    """把一个 Python 函数包成内核工具。

    ``fn`` 的签名是 ``(payload, workdir) -> ToolResult``;返回值不是 ``ToolResult``
    时按 ``ToolResult.ok(str(result))`` 包装(方便注册一行 lambda)。
    """

    def __init__(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        fn: CustomToolFn,
    ) -> None:
        if not str(name or "").strip():
            raise ValueError("custom tool name must not be empty")
        if not callable(fn):
            raise TypeError("custom tool fn must be callable")
        self.name = str(name)
        self.description = str(description or "")
        self.input_schema = dict(input_schema or {})
        self._fn = fn

    def required_keys(self) -> list[str]:
        """``input_schema.required`` 里的键(非 list 时当没有)。"""
        raw = self.input_schema.get("required")
        if not isinstance(raw, list):
            return []
        return [str(item) for item in raw]

    def missing_required(self, payload: dict[str, Any]) -> list[str]:
        """返回 ``payload`` 里缺失的必填键。

        只做**轻量**校验:没有用 jsonschema 依赖,也不校验类型/格式 —— 类型错误
        交给 ``fn`` 自己抛,再由 ``call`` 统一转成 ``ToolResult.fail``。
        """
        missing: list[str] = []
        for key in self.required_keys():
            if key not in payload:
                missing.append(key)
        return missing

    def call(self, payload: dict[str, Any], *, workdir: str) -> ToolResult:
        """执行一次。**不允许抛异常** —— 任何错误都转成 ``ToolResult``。"""
        try:
            data = payload if isinstance(payload, dict) else {}
            missing = self.missing_required(data)
            if missing:
                return ToolResult.fail(f"missing required: {missing[0]}")
            result = self._fn(data, workdir)
            if isinstance(result, ToolResult):
                return result
            return ToolResult.ok(str(result))
        except Exception as exc:  # noqa: BLE001
            return ToolResult.fail(f"custom tool {self.name} failed: {exc}")

#: 当前线程的「运行作用域」栈。``chat._run_kernel_turn`` 在 ``asyncio.to_thread``
#: 的独立线程里跑,所以每个会话天然一个线程 —— thread-local 即可隔离并发会话,
#: 不需要进程级加锁,也不会串号。
_scope = threading.local()

def _scope_stack() -> list[dict[str, "CustomTool"]]:
    """当前线程的作用域栈(最内层在最后)。"""
    stack = getattr(_scope, "stack", None)
    if stack is None:
        stack = []
        _scope.stack = stack
    return stack

def _scoped(name: str) -> "CustomTool | None":
    """从当前线程的作用域栈里由内向外找工具。"""
    for layer in reversed(_scope_stack()):
        found = layer.get(name)
        if found is not None:
            return found
    return None

class Registry:
    """进程级工具注册表。

    同名注册是**覆盖**语义(后注册的生效),并写 stderr 警告 —— 内核允许宿主按
    会话重新注册工具,静默覆盖会让人查很久。
    """

    def __init__(self) -> None:
        self._tools: dict[str, CustomTool] = {}
        self._lock = threading.Lock()

    def register(self, tool: CustomTool) -> None:
        with self._lock:
            if tool.name in self._tools:
                _warn(f"tool {tool.name!r} already registered; overwriting")
            self._tools[tool.name] = tool

    def get(self, name: str) -> CustomTool | None:
        """取工具:当前线程的运行作用域优先,其次进程级注册表。"""
        key = str(name)
        with self._lock:
            found = _scoped(key)
            if found is not None:
                return found
            return self._tools.get(key)

    def names(self) -> list[str]:
        """当前线程可见的全部工具名(运行作用域 + 进程级),排序后返回。"""
        with self._lock:
            merged = set(self._tools)
            for layer in _scope_stack():
                merged.update(layer)
            return sorted(merged)

    def unregister(self, name: str) -> CustomTool | None:
        """从进程级注册表摘掉一个工具,返回被摘掉的实例(没有则 None)。

        只动进程级注册表;运行作用域里的工具由 ``temporary_tools`` 退出时回收。
        """
        with self._lock:
            return self._tools.pop(str(name), None)

    def clear(self) -> None:
        """清空进程级注册表(测试用)。运行作用域不受影响。"""
        with self._lock:
            self._tools.clear()

    def __len__(self) -> int:
        return len(self.names())

_registry = Registry()

def registry() -> Registry:
    """进程级单例。"""
    return _registry

def reset() -> None:
    """清空注册表(测试用)。"""
    _registry.clear()

def register_tool(
    *,
    name: str,
    description: str,
    input_schema: dict[str, Any],
    fn: CustomToolFn,
) -> CustomTool:
    """构造 ``CustomTool`` 并注册,返回它(便于调用方保留引用)。"""
    tool = CustomTool(
        name=name,
        description=description,
        input_schema=input_schema,
        fn=fn,
    )
    _registry.register(tool)
    return tool

@contextmanager
def temporary_tools(tools: list[CustomTool]) -> Iterator[dict[str, CustomTool]]:
    """把工具挂到**当前线程**的运行作用域,退出时自动恢复。

    并发隔离依赖 thread-local:内核每个会话在自己的线程里跑
    (``chat._run_kernel_turn`` 经 ``asyncio.to_thread``),两个会话即使工具同名,
    也只会看到各自 ``temporary_tools`` 里的实例。支持嵌套(内层覆盖外层)。

    用法::

        with temporary_tools([tool_for_conv_101]):
            for event in run_events(request):
                ...
    """
    layer: dict[str, CustomTool] = {}
    for tool in tools or []:
        layer[tool.name] = tool
    stack = _scope_stack()
    stack.append(layer)
    try:
        yield layer
    finally:
        # 正常路径就是栈顶;防御性地按身份移除,避免异步/异常路径留下脏作用域。
        if stack and stack[-1] is layer:
            stack.pop()
        else:
            try:
                stack.remove(layer)
            except ValueError:
                pass

def builtin_tools() -> dict[str, Tool]:
    """当前可用的内置工具实现。

    ``fs.py`` / ``shell.py`` 由其他模块提供,这里**延迟导入**:内核正在并行开发,
    某个工具模块缺失时不应该让 ``collect()`` 整个炸掉,只降级为「这个工具没有」。
    """
    tools: dict[str, Tool] = {}
    try:
        from .fs import builtin_fs_tools

        tools.update(builtin_fs_tools())
    except ImportError as exc:
        _warn(f"file tools unavailable: {exc}")
    # Skill 工具：加载技能文档（SKILL.md + 引用文件）
    try:
        from .skill import skill_tool

        tools.setdefault("Skill", skill_tool())
    except Exception as exc:  # noqa: BLE001 - 技能模块缺失不该挡住其它工具
        _warn(f"skill tool unavailable: {exc}")
    try:
        from .shell import bash_tool

        tool = bash_tool()
        tools[tool.name] = tool
    except ImportError as exc:
        _warn(f"shell tool unavailable: {exc}")
    try:
        from .tasks import builtin_task_tools

        tools.update(builtin_task_tools())
    except ImportError as exc:
        _warn(f"background task tools unavailable: {exc}")
    return tools

def collect(
    names: list[str] | None, *, include_task_tools: bool | None = None
) -> dict[str, Any]:
    """按名字收集工具实例(内置 + 自定义)。

    - ``names is None`` → 只取内置只读核心集(``READONLY_TOOLS``)
    - 自定义工具优先(允许宿主覆盖同名内置工具)
    - 其余按内置实现补齐(``Read`` / ``Bash`` / ...)
    - 不存在的名字跳过并写 stderr,不抛异常
    - 4 个后台任务工具(``TaskOutput`` / ``TaskStop`` / ``TaskList`` /
      ``Monitor``)只在名单含 ``Bash`` 时自动补 —— Bash 能
      ``run_in_background=True`` 起任务,必须有配套工具读输出/停止;
      宿主也可用 ``include_task_tools=True`` 显式要求。
    """
    requested = list(READONLY_TOOLS) if names is None else [str(n) for n in names]
    # 只有名单里**真的要**内置工具时才装配内置集（以前只要名单非空就装配，
    # 即使全是未知名字也会额外塞进 4 个后台任务工具）。
    builtins = builtin_tools() if any(n in BUILTIN_TOOLS for n in requested) else {}
    out: dict[str, Any] = {}
    for name in requested:
        tool = _registry.get(name)
        if tool is None:
            tool = builtins.get(name)
        if tool is None:
            _warn(f"unknown tool {name!r}; skipped")
            continue
        out[name] = tool

    # 4 个后台任务工具只在「名单里有 Bash」或「宿主显式要求」时补:
    #   - Bash 能 ``run_in_background=True`` 起任务,必须有配套工具读输出/停止;
    #   - 名单里没有 Bash（例如 ``["Read"]`` / ``["Ghost"]``）时不该被额外授权;
    #   - ``names is None`` = 只读核心集、``[]`` = 显式零工具，都不追加。
    include_tasks = (
        ("Bash" in requested)
        if include_task_tools is None
        else bool(include_task_tools)
    )
    if include_tasks and requested:
        try:
            from .tasks import builtin_task_tools

            for name, tool in builtin_task_tools().items():
                if name in out:
                    continue
                scoped = _registry.get(name)
                out[name] = scoped if scoped is not None else tool
        except Exception as exc:  # noqa: BLE001
            _warn(f"background task tools unavailable: {exc}")
    return out

__all__ = [
    "CustomTool",
    "Registry",
    "builtin_tools",
    "collect",
    "register_tool",
    "registry",
    "reset",
    "temporary_tools",
]