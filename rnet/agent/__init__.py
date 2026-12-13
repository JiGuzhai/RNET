"""Agent 执行层:提示词渲染、图谱压缩、终止原因、以及 norma 内核装配。

**ARTEX 适配层**(对应 ``ARTEX/agent/*.go``):``coldgraph`` / ``compaction`` /
``cancelcause`` / ``prompt`` / ``prompt_catalog`` / ``worker_render`` /
``planner_render`` / ``graph_overview`` / ``overview`` / ``related_overview`` /
``terminal_reason`` / ``tool_catalog`` / ``tools_digest`` /
``provider`` / ``small`` / ``template`` / ``wrapup`` / ``asset_input``。

**内核装配**:``kernel.py`` 同进程(或回退子进程)驱动 norma 内核,不在 Python 侧重写
norma 本身;其余模块都是喂提示词的纯逻辑。"""

from .asset_input import *
from .cancelcause import *
from .coldgraph import *
from .compaction import *
from .graph_overview import *
from .overview import *
from .planner_render import *
from .prompt import *
from .prompt_catalog import *
from .provider import *
from .related_overview import *
from .small import *
from .template import *
from .terminal_reason import *
from .tool_catalog import *
from .tools_digest import *
from .worker_render import *
from .wrapup import *

# ---- norma 内核装配(新增)
from .kernel import (
    FULL_TOOLS,
    READ_TOOLS,
    KernelError,
    KernelEvent,
    KernelRequest,
    KernelResult,
    kernel_available,
    kernel_path,
    run_events,
    run_once,
)

# ---- 内核后端注册表(热插拔:norma_python / norma_go / rnet)
from . import kernel_registry
from .kernel_registry import (
    BACKEND_NORMA_GO,
    BACKEND_NORMA_PYTHON,
    BACKEND_RNET,
    DEFAULT_BACKEND,
    KernelBackend,
    get_backend,
    list_backends,
    resolve,
    resolve_for,
)

#: MCP deferred-tool 解锁（`agent/deferred.go`）**未实现**：
#: 当前没有 MCP 工具注册/延迟 schema 机制，因此 `seedUnlockFromHistory` 这层
#: 没有可解锁的对象；原 `deferred.py` 的死代码已删除，等 MCP 工具链路落地后
#: 再按 ARTEX 语义接回。
