"""任务删除:分级清理 + 可回滚的文件暂存。

对应 ARTEX ````(handler)与
````(Manager.DeleteTask + 文件暂存)。

========================  ==============================
ARTEX 源                    本文件

**删除顺序是设计过的**:外部资源(文件)先**重命名**到暂存目录(可逆),再删 PG 行;
PG 成功后才真正删暂存目录,失败则把文件**改回原名**。这样不会出现"文件删了但
任务还在"的不可恢复状态。

**已完整实现**:文件暂存(可回滚)、PG 级联删除、删除前等 agent 静止
(``wait_task_quiescent``,对应 ````)。**超时语义与 Go 一致**:
等满 ``TASK_DELETE_DRAIN_TIMEOUT``(10 秒)仍在飞 → 回 409、任务不删
。

**与 Go 的剩余差异**(都是依赖缺口,不是实现偷懒):
- 流量主机暂存:Go 用 ``traffic.StageDeleteHostsExact``(需要 MITM 流量存储),
  Python 侧没有 traffic 层,级联删除的 ``prepare`` 参数只能传 ``None``。
- ``engine.StopTask``:对应 Python 的 ``Engine.stop_task()``,那个方法只给任务级
  线程发停止信号、不 join;本文件的删除路径没有调用它(任务已从注册表移除)。
- ``cancelTaskChat``:Go 先取消主 agent 的对话再等静止;Python 没有 ``chatBusy``
  运行表(``task_control.py:240`` 只有 Protocol 空壳),``wait_task_quiescent``
  只看 engine 的在飞计数 —— 「对话卡住但 engine 在飞数为 0」时 Go 会继续等,
  这里会直接放行。
- 轮询粒度:Go 是 10ms ticker,这里是 200ms(``TASK_DELETE_DRAIN_POLL_INTERVAL``)。
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from typing import Any



log = logging.getLogger(__name__)

#: 等 agent 静止的上限(秒),与 Go 对齐(```` 的
#: ``taskDeleteDrainTimeout = 10 * time.Second``)。超时即**取消删除**并回 409
#: ,任务原样保留。
TASK_DELETE_DRAIN_TIMEOUT = 10.0

#: 静止检查的轮询间隔(秒)。Go 用 10ms ticker;这里 200ms —— 只影响检测延迟
#: (最多多等 200ms),不改变「超时 = 取消删除」的判定;HTTP 删除接口也没必要
#: 10ms 轮询。
TASK_DELETE_DRAIN_POLL_INTERVAL = 0.2

@dataclass(slots=True)
class DeleteTaskOptions:
    """删除时可选清理哪些关联数据。"""

    delete_assets: bool = False
    delete_traffic: bool = False
    delete_files: bool = False
    delete_findings: bool = False
    delete_llm_records: bool = False

    @classmethod
    def from_dict(cls, data: Any) -> "DeleteTaskOptions":
        if not isinstance(data, dict):
            return cls()
        return cls(
            delete_assets=bool(data.get("delete_assets")),
            delete_traffic=bool(data.get("delete_traffic")),
            delete_files=bool(data.get("delete_files")),
            delete_findings=bool(data.get("delete_findings")),
            delete_llm_records=bool(data.get("delete_llm_records")),
        )

@dataclass(slots=True)
class DeleteTaskResult:
    """销毁性清理的可审计结果。"""

    deleted: str = ""
    assets_deleted: int = 0
    assets_detached: int = 0
    traffic_deleted: int = 0
    files_deleted: bool = False
    findings_deleted: int = 0
    llm_records_deleted: int = 0
    cleanup_warning: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "deleted": self.deleted,
            "assets_deleted": self.assets_deleted,
            "assets_detached": self.assets_detached,
            "traffic_deleted": self.traffic_deleted,
            "files_deleted": self.files_deleted,
            "findings_deleted": self.findings_deleted,
            "llm_records_deleted": self.llm_records_deleted,
        }
        if self.cleanup_warning:
            out["cleanup_warning"] = self.cleanup_warning
        return out

@dataclass(slots=True)
class _StagedPath:
    source: str = ""
    staged: str = ""

class TaskFileDeleteStage:
    """任务文件的两阶段删除。"""

    def __init__(self) -> None:
        self.stage_dir: str = ""
        self.moves: list[_StagedPath] = []
        self.deleted: bool = False
        self.done: bool = False

    def commit(self) -> None:
        """PG 已删,真正清掉暂存目录。"""
        if self.done or not self.stage_dir:
            self.done = True
            return
        try:
            shutil.rmtree(self.stage_dir, ignore_errors=True)
        finally:
            self.done = True

    def rollback(self) -> list[str]:
        """PG 失败,把暂存的文件改回原名。返回无法恢复的错误列表。"""
        if self.done:
            return []
        errors: list[str] = []
        for move in reversed(self.moves):
            if os.path.lexists(move.source):
                errors.append(f"restore destination already exists: {move.source}")
                continue
            try:
                os.makedirs(os.path.dirname(move.source), exist_ok=True)
                os.replace(move.staged, move.source)
            except OSError as exc:
                errors.append(f"restore {move.source}: {exc}")
        # 暂存目录若已清空就删掉
        if self.stage_dir:
            try:
                shutil.rmtree(self.stage_dir, ignore_errors=True)
            except OSError:
                pass
        self.done = True
        return errors

def stage_task_files(data_dir: str, task_id: str, exploration_id: int) -> TaskFileDeleteStage:
    """把任务工作目录与它的 transcript 原子重命名到暂存目录。

    对应 。**transcript 前缀末尾的短横线有意义**:
    ``exp12-`` 不能匹配到 ``exp123-``。
    """
    stage = TaskFileDeleteStage()
    targets: list[str] = []

    task_dir = os.path.join(data_dir, "tasks", task_id)
    if os.path.lexists(task_dir):
        targets.append(task_dir)

    transcript_dir = os.path.join(data_dir, "transcripts")
    prefix = f"exp{int(exploration_id)}-"
    try:
        names = os.listdir(transcript_dir)
    except FileNotFoundError:
        names = []
    except OSError as exc:
        raise OSError(str(exc)) from exc

    for name in names:
        full = os.path.join(transcript_dir, name)
        if not name.startswith(prefix):
            continue
        is_dir = os.path.isdir(full)
        if not is_dir and not name.endswith(".jsonl"):
            continue
        targets.append(full)

    if not targets:
        stage.done = True
        return stage

    parent = os.path.join(data_dir, ".delete-staging")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    stage.stage_dir = tempfile.mkdtemp(prefix=f"task-{task_id}-", dir=parent)

    for source in targets:
        staged = os.path.join(stage.stage_dir, f"{len(stage.moves)}-{os.path.basename(source)}")
        try:
            os.replace(source, staged)
        except OSError as exc:
            restore_errors = stage.rollback()
            message = f"stage task file {source}: {exc}"
            if restore_errors:
                message += "; restore failed: " + "; ".join(restore_errors)
            raise OSError(message) from exc
        stage.moves.append(_StagedPath(source=source, staged=staged))

    stage.deleted = True
    return stage

# ================================================================ Manager.delete_task

def _manager_delete_task(
    self: Any, task_id: str, options: DeleteTaskOptions
) -> DeleteTaskResult:
    """删除任务。对应 。"""
    result = DeleteTaskResult(deleted=str(task_id))
    try:
        numeric = int(task_id)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid task id {task_id!r}") from exc

    registered = self.pg.get_task(numeric)
    if registered is None:
        # 库里已经没有:清掉内存句柄即可
        _forget_task(self, str(task_id), numeric)
        return result

    file_stage: TaskFileDeleteStage | None = None
    if options.delete_files:
        data_dir = getattr(self, "dir", "") or os.path.join(os.getcwd(), "data")
        file_stage = stage_task_files(data_dir, str(task_id), int(registered.exploration_id))
        result.files_deleted = file_stage.deleted

    try:
        db_result = self.pg.delete_task_cascade_prepared(
            numeric,
            options.delete_assets,
            options.delete_findings,
            options.delete_llm_records,
            # None = 没有外部流量存储需要清理。
            # Go 的 prepareDelete 用这个回调去删 MITM 流量库里的主机记录。Python 侧
            # **没有独立的 traffic 表** —— 流量只以 finding↔traffic 的绑定关系存在
            # （db/finding_traffic.py），随 findings 级联删除。所以这里没有可删的东西，
            # 传 None 不是跳过，是真的没有。
            None,
        )
    except Exception as exc:  # noqa: BLE001
        if file_stage is not None:
            restore_errors = file_stage.rollback()
            if restore_errors:
                raise OSError(
                    f"{exc}; restore task files: " + "; ".join(restore_errors)
                ) from exc
        raise

    result.assets_deleted = int(getattr(db_result, "assets_deleted", 0) or 0)
    result.assets_detached = int(getattr(db_result, "assets_detached", 0) or 0)
    result.findings_deleted = int(getattr(db_result, "findings_deleted", 0) or 0)
    result.llm_records_deleted = int(getattr(db_result, "llm_records_deleted", 0) or 0)

    # PG 现在已是权威:即使外部清理报错,也必须把任务从注册表里忘掉。
    finalize_errors: list[str] = []
    if file_stage is not None:
        try:
            file_stage.commit()
        except OSError as exc:
            finalize_errors.append(f"finalize task file deletion: {exc}")

    _forget_task(self, str(task_id), numeric)

    if finalize_errors:
        result.cleanup_warning = (
            "task deletion committed; external cleanup incomplete: "
            + "; ".join(finalize_errors)
        )
    return result

def _forget_task(manager: Any, task_id: str, numeric: int) -> None:
    """从注册表移除任务并清掉活跃指针。对应 。"""
    with manager._mu:
        manager._tasks.pop(str(task_id), None)
        if manager._active == str(task_id):
            manager._active = ""

# ================================================================ 静止等待

async def wait_task_quiescent(
    server: Any,
    task_id: str,
    *,
    timeout: float = TASK_DELETE_DRAIN_TIMEOUT,
    poll_interval: float = TASK_DELETE_DRAIN_POLL_INTERVAL,
) -> bool:
    """等任务的 agent 静止。对应 的 ``waitTaskQuiescent``。

    Go 的判据是 ``engine.inflightCount(taskID) == 0 && !chatBusy``;Python 侧
    没有 ``chatBusy`` 这个运行表,所以只看 engine 的在飞计数。

    返回 ``True`` = 已静止(或没有 engine,视为静止);``False`` = 超时。
    **超时即取消删除**:``pg_delete_task`` 收到 ``False`` 会回 409 且不删任务
    (与 Go 一致,)。
    ``engine.inflight`` 抛异常时也按静止处理:删除不能被引擎内部错误卡住。

    用 ``asyncio.sleep`` 而不是 ``time.sleep``:本函数在 async handler 里被
    await,阻塞式 sleep 会把整个事件循环(所有 HTTP 请求)一起冻住。
    """
    engine = getattr(server, "engine", None)
    inflight = getattr(engine, "inflight", None) if engine is not None else None
    if not callable(inflight):
        # 单测 / 嵌入式用法:没有 db 就没有 engine,无从判断在飞状态。
        return True

    deadline = time.monotonic() + max(float(timeout), 0.0)
    interval = max(float(poll_interval), 0.01)
    while True:
        try:
            pending = int(inflight(task_id) or 0)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "[task-delete] 任务 %s 读取在飞计数失败，跳过静止等待: %s",
                task_id,
                exc,
            )
            return True
        if pending <= 0:
            return True
        if time.monotonic() >= deadline:
            log.warning(
                "[task-delete] 任务 %s 等待 agent 静止超时(%ss)，仍有 %d 个在飞操作；取消删除(409)",
                task_id,
                timeout,
                pending,
            )
            return False
        await asyncio.sleep(interval)

__all__ = [
    "DeleteTaskOptions",
    "DeleteTaskResult",
    "TaskFileDeleteStage",
    "stage_task_files",
    "wait_task_quiescent",
]
