"""内核后端注册表（热插拔 ABI）。

内核实现不再写死在 ``kernel.run_events`` 里：这里定义 :class:`KernelBackend`
协议，三个内置后端各自适配，运行时按名字解析、**每次 run 新建实例**（不缓存），
所以切换后端后下一次 run 就生效，不用重启进程。

内置后端：

``norma_python``
    现有同进程 Python 内核（``rnet.kernel.loop``）。自定义工具通道是进程级
    注册表，只有它能用。
``norma_go``
    现有子进程路径：起 ``kernel/rnet-kernel.exe``，写一行 JSON、逐行读 NDJSON。
    本机没编 Go 内核时 :func:`backend_available` 会返回
    ``(False, "not available: ...")``，不会抛异常。
``rnet``
    RNET 原生内核（``kernel/native``）：按 ``request.agent_key`` 选七套角色
    提示词与工具白名单，复用现有薄执行层（LLM 客户端 + 工具循环 + 事件流）。

后端名解析顺序（:func:`resolve`）::

    显式覆盖(request.kernel_backend)
    > RNET_KERNEL_BACKEND 环境变量（兼容旧的 python/go 取值）
    > 任务级 tasks.kernel_backend
    > 全局 settings.kernel_backend
    > 默认 norma_python

无效名字只告警并继续下一层，绝不因为配置写错让 run 崩掉。
"""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any, Callable, Iterator, Protocol, runtime_checkable

if TYPE_CHECKING:  # 仅类型标注：运行时不导入，避免与 kernel.py 循环导入
    from .kernel import KernelEvent, KernelRequest

log = logging.getLogger(__name__)

#: 同进程 Python 内核（现有实现）。
BACKEND_NORMA_PYTHON = "norma_python"
#: Go 子进程内核（旧实现）。
BACKEND_NORMA_GO = "norma_go"
#: RNET 原生内核（占位，待 kernel/native）。
BACKEND_RNET = "rnet"

#: 内置后端名单（展示顺序）。
BACKEND_NAMES: tuple[str, ...] = (
    BACKEND_NORMA_PYTHON,
    BACKEND_NORMA_GO,
    BACKEND_RNET,
)
#: 默认后端。
DEFAULT_BACKEND = BACKEND_NORMA_PYTHON
#: 全局设置键（``settings`` 表）。
SETTING_KEY = "kernel_backend"
#: 环境变量名（显式覆盖，兼容旧 ``python``/``go`` 取值）。
ENV_NAME = "RNET_KERNEL_BACKEND"

#: 旧环境变量取值 → 新后端名。
_ENV_ALIASES = {"python": BACKEND_NORMA_PYTHON, "go": BACKEND_NORMA_GO}


class BackendUnavailable(RuntimeError):
    """后端不存在或当前环境不可用。"""


@runtime_checkable
class KernelBackend(Protocol):
    """内核后端协议。

    最小契约::

        def run(self, request, cancel=None) -> Iterator[KernelEvent]

    ``on_event`` 是可选扩展：现有 ``run_events(on_event=...)`` 依赖它，
    三个内置后端都实现了；自定义后端可以不接。
    """

    #: 后端名（与注册表键一致）。
    name: str

    def run(
        self,
        request: "KernelRequest",
        cancel: Any = None,
        on_event: Callable[["KernelEvent"], None] | None = None,
    ) -> Iterator["KernelEvent"]:
        """跑一次内核，逐条产出事件。"""
        ...

    def available(self) -> tuple[bool, str]:
        """``(可用, 说明)``；不实现时视为可用。"""
        ...


_FACTORIES: dict[str, Callable[[], KernelBackend]] = {}


# ================================================================ 注册表
def register(
    name: str,
    factory: Callable[[], KernelBackend],
    *,
    replace: bool = False,
) -> None:
    """注册一个后端工厂。工厂**每次调用都返回新实例**（不缓存）。"""
    key = str(name or "").strip()
    if not key:
        raise ValueError("内核后端名不能为空")
    if not callable(factory):
        raise TypeError("factory 必须可调用")
    if key in _FACTORIES and not replace:
        raise ValueError(f"内核后端已注册: {key}")
    _FACTORIES[key] = factory


def _ensure_defaults() -> None:
    """导入 ``kernel`` 触发内置三后端注册（幂等）。"""
    if _FACTORIES:
        return
    from . import kernel as _kernel  # noqa: F401  —— 导入即注册


def get_backend(name: str) -> KernelBackend:
    """按名字取后端实例；未注册时抛 :class:`BackendUnavailable`。"""
    key = str(name or "").strip()
    _ensure_defaults()
    factory = _FACTORIES.get(key)
    if factory is None:
        raise BackendUnavailable(
            f"未知内核后端: {key!r}（可选: {', '.join(list_backends())}）"
        )
    backend = factory()
    if not callable(getattr(backend, "run", None)):
        raise BackendUnavailable(f"内核后端 {key!r} 没有实现 run()")
    return backend


def list_backends() -> tuple[str, ...]:
    """已注册的后端名（内置名单优先，其余按字母序）。"""
    _ensure_defaults()
    order = {name: index for index, name in enumerate(BACKEND_NAMES)}
    return tuple(sorted(_FACTORIES, key=lambda item: (order.get(item, 99), item)))


def backend_available(name: str) -> tuple[bool, str]:
    """报告后端当前是否可用；永不抛异常。"""
    try:
        backend = get_backend(name)
    except BackendUnavailable as exc:
        return False, str(exc)
    except Exception as exc:  # noqa: BLE001 - 构造失败也算不可用
        return False, f"{type(exc).__name__}: {exc}"
    checker = getattr(backend, "available", None)
    if not callable(checker):
        return True, ""
    try:
        return checker()
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


# ================================================================ 名字解析
def env_name() -> str:
    """环境变量给出的后端名（旧值已映射）；未设置返回空串。"""
    raw = os.environ.get(ENV_NAME, "").strip().lower()
    if not raw:
        return ""
    return _ENV_ALIASES.get(raw, raw)


def default_name() -> str:
    """没有显式配置时用的后端名（环境变量有效则优先）。"""
    name = env_name()
    if name:
        _ensure_defaults()
        if name in _FACTORIES:
            return name
        log.warning(
            "[kernel] 忽略无效的 %s=%r，改用默认 %s", ENV_NAME, name, DEFAULT_BACKEND
        )
    return DEFAULT_BACKEND


def resolve(
    *,
    override: str = "",
    task_value: str = "",
    setting_value: str = "",
) -> str:
    """按「覆盖 > 环境变量 > 任务级 > 全局设置 > 默认」解析后端名。"""
    _ensure_defaults()
    candidates = (
        ("显式覆盖", override),
        (f"环境变量 {ENV_NAME}", env_name()),
        ("任务级 tasks.kernel_backend", task_value),
        ("全局设置 settings.kernel_backend", setting_value),
    )
    for source, candidate in candidates:
        text = str(candidate or "").strip()
        if not text:
            continue
        if text in _FACTORIES:
            return text
        log.warning("[kernel] 忽略无效后端名 %r（来源: %s）", text, source)
    return DEFAULT_BACKEND


def _task_value(task: Any, db: Any) -> str:
    """任务级覆盖：先看对象属性，再按 id 读 ``tasks.kernel_backend``。"""
    if task is None:
        return ""
    value = str(getattr(task, "kernel_backend", "") or "").strip()
    if value:
        return value
    try:
        task_id = int(getattr(task, "id", 0) or 0)
    except (TypeError, ValueError):
        return ""
    if not task_id or db is None:
        return ""
    try:
        row = db.fetch_val("SELECT kernel_backend FROM tasks WHERE id=%s", (task_id,))
    except Exception as exc:  # noqa: BLE001 - 列缺失/连接异常都不该阻断 run
        log.debug("[kernel] 读任务 %s 的 kernel_backend 失败: %s", task_id, exc)
        return ""
    return str(row or "").strip()


def _setting_value(db: Any) -> str:
    if db is None:
        return ""
    try:
        value, ok = db.get_setting(SETTING_KEY)
    except Exception as exc:  # noqa: BLE001
        log.debug("[kernel] 读全局 kernel_backend 失败: %s", exc)
        return ""
    return str(value or "").strip() if ok else ""


def resolve_for(db: Any = None, task: Any = None) -> str:
    """带 DB/任务上下文的解析：任务级 > 全局设置，环境变量优先于两者。"""
    return resolve(
        task_value=_task_value(task, db),
        setting_value=_setting_value(db),
    )


def run(
    name: str,
    request: "KernelRequest",
    cancel: Any = None,
    on_event: Callable[["KernelEvent"], None] | None = None,
) -> Iterator["KernelEvent"]:
    """按名字取一个新实例并驱动它。"""
    backend = get_backend(name)
    yield from backend.run(request, cancel=cancel, on_event=on_event)


# ================================================================ 内置后端
class NormaPythonBackend:
    """现有同进程 Python 内核。"""

    name = BACKEND_NORMA_PYTHON
    kind = "同进程 Python 内核（自定义工具通道可用）"

    def available(self) -> tuple[bool, str]:
        try:
            import importlib

            importlib.import_module("rnet.kernel.llm")
            importlib.import_module("rnet.kernel.loop")
            return True, "python"
        except Exception as exc:  # noqa: BLE001
            return False, f"python 内核不可用: {exc}"

    def run(
        self,
        request: "KernelRequest",
        cancel: Any = None,
        on_event: Callable[["KernelEvent"], None] | None = None,
    ) -> Iterator["KernelEvent"]:
        from .kernel import _run_events_python

        yield from _run_events_python(request, on_event=on_event, cancel_event=cancel)


class NormaGoBackend:
    """旧 Go 子进程内核。"""

    name = BACKEND_NORMA_GO
    kind = "Go 子进程内核（无法调用进程内自定义工具）"

    def available(self) -> tuple[bool, str]:
        from .kernel import kernel_path

        path = kernel_path()
        if not path.exists():
            return False, f"not available: Go 内核不存在 {path}（先 cd kernel && go build）"
        if os.name != "nt" and not os.access(path, os.X_OK):
            return False, f"not available: Go 内核不可执行 {path}"
        return True, str(path)

    def run(
        self,
        request: "KernelRequest",
        cancel: Any = None,
        on_event: Callable[["KernelEvent"], None] | None = None,
    ) -> Iterator["KernelEvent"]:
        from .kernel import _run_events_go

        yield from _run_events_go(request, on_event=on_event, cancel_event=cancel)


class RnetBackend:
    """RNET 原生内核：七角色提示词 + 复用现有薄执行层。

    实现在 :mod:`rnet.kernel.native`；本类只做注册表适配（每次都懒加载，
    避免 kernel_registry 反向依赖 agent 包造成循环导入）。
    """

    name = BACKEND_RNET
    kind = "RNET 原生内核（七角色提示词 + 薄执行层）"

    def available(self) -> tuple[bool, str]:
        try:
            from ..kernel.native import available as native_available

            return native_available()
        except Exception as exc:  # noqa: BLE001
            return False, "native 不可用: %s: %s" % (type(exc).__name__, exc)

    def run(
        self,
        request: "KernelRequest",
        cancel: Any = None,
        on_event: Callable[["KernelEvent"], None] | None = None,
    ) -> Iterator["KernelEvent"]:
        from ..kernel.native import run as native_run

        yield from native_run(request, cancel=cancel, on_event=on_event)


def register_defaults() -> None:
    """注册三个内置后端（幂等）。"""
    for factory in (NormaPythonBackend, NormaGoBackend, RnetBackend):
        name = factory.name
        if name not in _FACTORIES:
            register(name, factory)


__all__ = [
    "BACKEND_NAMES",
    "BACKEND_NORMA_GO",
    "BACKEND_NORMA_PYTHON",
    "BACKEND_RNET",
    "BackendUnavailable",
    "DEFAULT_BACKEND",
    "ENV_NAME",
    "KernelBackend",
    "NormaGoBackend",
    "NormaPythonBackend",
    "RnetBackend",
    "SETTING_KEY",
    "backend_available",
    "default_name",
    "env_name",
    "get_backend",
    "list_backends",
    "register",
    "register_defaults",
    "resolve",
    "resolve_for",
    "run",
]