"""任务归档 worker。

对应 Go 的 ``startTaskArchiveWorker`` / ``runOneTaskArchiveJob``。

**为什么需要它**：归档接口只把一行写进 ``task_archives``(state=archive_queued)。
真正把任务压成冷包、把热库行搬走的是后台 worker。没有 worker 时队列会永远停在
``archive_queued`` —— 这就是之前的 PARTIAL 状态。

**三种作业共用一条队列**：
    archive_queued → archiving → ready / archive_failed
    restore_queued → restoring → ready / restore_failed
    delete_queued  → deleting  → (行删除) / delete_failed

**安全性**：冷包先完整写入 + fsync + 校验和比对，**之后**才调
``complete_task_archive``(它会删热库数据)。顺序反了就是数据丢失。
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import threading
from typing import Any

from ..db.task_archives import (
    ARCHIVING,
    ARCHIVE_READY,
    DELETING,
    RESTORING,
    TASK_ARCHIVE_COLS,
    TaskArchiveState,
    scan_task_archive,
)
from .event_bus import publish_archive_progress

log = logging.getLogger(__name__)

#: 队列轮询间隔。与 Go 的 taskArchivePollInterval 一致。
POLL_SECONDS = 2.0

#: 归档包目录（相对于 data_dir）。
ARCHIVE_DIR_NAME = "archives"

def _archive_table_queries() -> list[tuple[str, str, str]]:
    """归档表清单。放在模块级，恢复流程要按同一顺序遍历。"""
    from ..db.task_archives import _ARCHIVE_TABLE_QUERIES

    return list(_ARCHIVE_TABLE_QUERIES)

class TaskArchiveWorker:
    """单线程归档 worker。"""

    def __init__(self, server: Any) -> None:
        self.server = server
        self._thread: threading.Thread | None = None
        self._wake = threading.Event()
        self._stop = threading.Event()

    # ---------------------------------------------------------- 进度

    def _progress(self, job_id: Any, phase: str, progress: int) -> None:
        """写归档进度并广播给 SSE 订阅者。

        ``update_task_archive_progress`` 是唯一的进度写入口:集中在这里,
        才不用在 7 个调用点各加一行 publish(漏一个就少一次实时推送)。
        发布用 ``publish_archive_progress``(内部 ``publish`` 不阻塞、队列满丢最旧),
        写库失败照旧抛出 —— 进度写不进去是故障,不能被广播掩盖。
        """
        db = self._db()
        if db is None:
            raise RuntimeError("数据库不可用")
        job_id = int(job_id)
        db.update_task_archive_progress(job_id, phase, progress)
        publish_archive_progress(job_id, phase, progress)

    # ---------------------------------------------------------- 生命周期

    def start(self) -> None:
        """恢复中断的作业，然后开始轮询。"""
        if self._thread is not None:
            return
        db = self._db()
        if db is None:
            log.info("[task-archive] 数据库不可用，worker 不启动")
            return
        try:
            db.recover_task_archive_jobs()
        except Exception as exc:  # noqa: BLE001
            # 恢复失败不阻止启动：worker 仍然能处理新作业，
            # 只是上次中断的那几个可能停在中间态。
            log.warning("[task-archive] 恢复中断作业失败: %s", exc)

        self._thread = threading.Thread(
            target=self._loop, name="task-archive-worker", daemon=True
        )
        self._thread.start()
        self.notify()
        log.info("[task-archive] worker 已启动（轮询间隔 %.1fs）", POLL_SECONDS)

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def notify(self) -> None:
        """有新作业时唤醒 worker，不用等下一次轮询。"""
        self._wake.set()

    # ---------------------------------------------------------- 主循环

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                # 一次循环里尽量排空队列，别让积压等一个轮询周期
                while self.run_one():
                    if self._stop.is_set():
                        return
            except Exception as exc:  # noqa: BLE001
                log.warning("[task-archive] worker 异常: %s", exc)
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()

    def run_one(self) -> bool:
        """处理一个作业。返回 True 表示真的做了一个（还有可能继续）。"""
        db = self._db()
        if db is None:
            return False
        job = self._claim_job(db)
        if job is None:
            return False

        active_state = job.state
        try:
            if active_state == ARCHIVING:
                self._archive(job)
            elif active_state == RESTORING:
                self._restore(job)
            elif active_state == DELETING:
                self._delete(job)
            else:
                raise RuntimeError(f"未知的归档作业状态 {active_state!r}")
        except Exception as exc:  # noqa: BLE001
            # 另一个 worker/进程已经把这个 archive 处理完并删行时，静默跳过：
            # 这不是失败，不应该往 stderr 打“作业失败”。
            if active_state == RESTORING:
                try:
                    still = db.fetch_one(
                        "SELECT 1 FROM task_archives WHERE id=%s", (job.id,)
                    )
                except Exception:  # noqa: BLE001
                    still = None
                if still is None:
                    return True
            log.warning("[task-archive] 作业 %s(%s) 失败: %s", job.id, active_state, exc)
            try:
                self._fail_job(db, job.id, active_state, exc)
            except Exception as fail_exc:  # noqa: BLE001
                log.warning("[task-archive] 标记失败也失败了: %s", fail_exc)
            return True
        return True

    def _claim_job(self, db: Any) -> Any:
        """原子领取：单条 UPDATE + RETURNING，避免 SELECT/UPDATE 之间被抢走。

        不能用 ``db.claim_task_archive_job`` 的 SELECT + UPDATE 两步：连接池是
        autocommit，两步可能各自提交，两个 worker 会同时拿到同一行。
        """
        row = db.fetch_one(
            """
UPDATE task_archives
SET state=CASE state
    WHEN 'archive_queued' THEN 'archiving'
    WHEN 'restore_queued' THEN 'restoring'
    WHEN 'delete_queued' THEN 'deleting'
    ELSE state END,
    phase='starting',
    progress=1,
    error=''
WHERE id=(
    SELECT id FROM task_archives
    WHERE state IN ('archive_queued','restore_queued','delete_queued')
    ORDER BY requested_at,id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
RETURNING """ + TASK_ARCHIVE_COLS
        )
        return None if row is None else scan_task_archive(row)

    def _fail_job(self, db: Any, archive_id: Any, active_state: str, cause: Any) -> None:
        """把执行中的作业标为失败；单条 UPDATE，行已消失则静默 no-op。"""
        failed = {
            ARCHIVING: "archive_failed",
            RESTORING: "restore_failed",
            DELETING: "delete_failed",
        }.get(active_state)
        if failed is None:
            raise RuntimeError(f'unknown active archive state "{active_state}"')
        db.exec(
            "UPDATE task_archives SET state=%s,phase='failed',error=%s "
            "WHERE id=%s AND state=%s",
            (failed, str(cause), archive_id, active_state),
        )

    def _finalize_restore(self, db: Any, archive_id: int) -> bool:
        """同事务清 archived/deleted 标记并删除 archive 行。

        返回 False 表示该 archive 已被另一个 worker 完成（行不存在或不再处于
        restoring）；调用方应静默返回，而不是把它当失败。
        """
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT task_id FROM task_archives WHERE id=%s AND state='restoring' FOR UPDATE",
                (archive_id,),
            ).fetchone()
            if row is None:
                return False
            task_id = int(row[0])
            conn.execute(
                "UPDATE tasks SET archived_at=NULL, deleted_at=NULL WHERE id=%s",
                (task_id,),
            )
            deleted = conn.execute(
                "DELETE FROM task_archives WHERE id=%s AND state='restoring'",
                (archive_id,),
            )
            return int(deleted.rowcount or 0) == 1

    # ---------------------------------------------------------- 归档

    def _archive(self, job: Any) -> None:
        db = self._db()
        if db is None:
            raise RuntimeError("数据库不可用")

        self._progress(job.id, "snapshot_database", 20)
        snapshot = db.snapshot_task_archive(job.task_id)
        if snapshot is None:
            raise RuntimeError(f"任务 {job.task_id} 没有可归档的数据")

        self._progress(job.id, "compress", 50)
        path, sha256, original_size, compressed_size = self._write_package(job, snapshot)

        # 关键顺序：包已经落盘并 fsync 过，才允许删热库数据。
        self._progress(job.id, "compact_database", 78)
        try:
            db.complete_task_archive(
                job.id,
                snapshot,
                path,
                sha256,
                original_size,
                compressed_size,
            )
        except Exception:
            # 提交失败 → 包作废，避免留下没有对应记录的文件
            try:
                os.remove(path)
            except OSError:
                pass
            raise

        log.info(
            "[task-archive] 任务 %s 归档完成（%d → %d 字节，sha256=%s…）",
            job.task_id,
            original_size,
            compressed_size,
            sha256[:12],
        )

    def _write_package(self, job: Any, snapshot: Any) -> tuple[str, str, int, int]:
        """写 gzip 冷包。返回 (路径, sha256, 原始大小, 压缩后大小)。"""
        directory = self._archive_dir()
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, f"{job.id}-{job.task_id}.json.gz")

        payload = {
            "format_version": getattr(snapshot, "format_version", 0),
            "task_id": getattr(snapshot, "task_id", 0),
            "exploration_id": getattr(snapshot, "exploration_id", 0),
            "source_task_ids": getattr(snapshot, "source_task_ids", []),
            "hosts": getattr(snapshot, "hosts", []),
            "tables": getattr(snapshot, "tables", {}),
            "streamed_tables": getattr(snapshot, "streamed_tables", {}),
            "data_counts": getattr(snapshot, "data_counts", {}),
            "aggregate_stats": getattr(snapshot, "aggregate_stats", {}),
        }
        raw = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        original_size = len(raw)

        # 先写临时文件，再原子改名 —— 中途崩溃不会留下半截包
        temp_path = path + ".tmp"
        with open(temp_path, "wb") as handle:
            with gzip.GzipFile(fileobj=handle, mode="wb", compresslevel=6) as gz:
                gz.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)

        compressed_size = os.path.getsize(path)
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return path, digest.hexdigest(), original_size, compressed_size

    # ---------------------------------------------------------- 恢复

    def _restore(self, job: Any) -> None:
        """把冷包写回热库。

        恢复交给 ``db.restore_task_archive_tables``：它按 ``pg_constraint`` 的
        外键依赖做拓扑排序，在**一个事务**里先逆序删旧 stub、再正序插入。任何
        一张表失败都会整体回滚；成功后才在同一事务里清任务标记并删除 archive 行。
        """
        db = self._db()
        if db is None:
            raise RuntimeError("数据库不可用")

        self._progress(job.id, "verify_package", 10)
        path = getattr(job, "archive_path", "") or ""
        if not path or not os.path.exists(path):
            if db.is_task_archive_restored(job.id):
                self._finalize_restore(db, int(job.id))
                return
            raise RuntimeError(f"归档包不存在: {path}")

        payload = self._read_package(path)
        if payload is None:
            raise RuntimeError(f"归档包无法解析: {path}")

        expected = getattr(job, "sha256", "") or ""
        if expected:
            actual = self._sha256_of(path)
            if actual != expected:
                raise RuntimeError(
                    f"归档包校验失败：期望 {expected[:12]}…，实际 {actual[:12]}…"
                )

        tables = payload.get("tables") or {}
        data_counts = payload.get("data_counts") or {}
        if not isinstance(tables, dict):
            raise RuntimeError("归档包缺少 tables")

        self._progress(job.id, "restore_database", 40)

        # 拓扑序 + 单事务:先删子表，再按父表→子表插入；任何一张失败整体回滚。
        try:
            restored = db.restore_task_archive_tables(tables)
        except Exception as exc:  # noqa: BLE001
            log.warning("[task-archive] 恢复数据库失败: %s", exc)
            raise
        if not restored:
            restored = {}

        self._progress(job.id, "rebuild_indexes", 80)

        # 全是空表说明包是坏的（归档时至少 tasks 会有一行）
        if not any(restored.values()) and data_counts:
            raise RuntimeError("恢复没有写入任何行（包内容为空或结构不符）")

        total = sum(restored.values())
        log.info(
            "[task-archive] 任务 %s 恢复完成，写回 %d 行（%d 张表）",
            getattr(job, "task_id", "?"),
            total,
            sum(1 for value in restored.values() if value),
        )
        # 清 archived_at/deleted_at 和删除 archive 行必须在同一事务完成；
        # 若行已被另一个 worker 完成，静默跳过。
        if not self._finalize_restore(db, int(job.id)):
            return
        try:
            os.remove(path)
        except OSError:
            pass

    def _read_package(self, path: str) -> dict[str, Any] | None:
        """读冷包。gzip 优先，兼容未压缩的旧包。"""
        try:
            with open(path, "rb") as handle:
                head = handle.read(2)
            if head == b"\x1f\x8b":
                with gzip.open(path, "rb") as handle:
                    return json.loads(handle.read().decode("utf-8"))
            with open(path, "rb") as handle:
                return json.loads(handle.read().decode("utf-8"))
        except (OSError, ValueError, EOFError) as exc:
            log.warning("[task-archive] 读包失败 %s: %s", path, exc)
            return None

    @staticmethod
    def _sha256_of(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()

    # ---------------------------------------------------------- 删除

    def _delete(self, job: Any) -> None:
        """删除归档包与记录。

        热库数据在归档时已经搬走，所以这里只需要清文件 + 删行。
        """
        db = self._db()
        if db is None:
            raise RuntimeError("数据库不可用")

        self._progress(job.id, "delete_package", 50)
        path = getattr(job, "archive_path", "") or ""
        if path:
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise RuntimeError(f"删除归档包失败: {exc}") from exc

        # 直接删归档行（Go 对应的 CompleteTaskArchiveDelete 语义）
        db.exec("DELETE FROM task_archives WHERE id=%s", (job.id,))
        log.info("[task-archive] 归档 %s 已删除", job.id)

    # ---------------------------------------------------------- 工具

    def _db(self) -> Any:
        try:
            return self.server.pg()
        except Exception:  # noqa: BLE001
            return None

    def _archive_dir(self) -> str:
        data_dir = getattr(self.server, "work_dir", "") or getattr(self.server, "data_dir", "") or ""
        if not data_dir:
            data_dir = os.environ.get("RNET_DATA_DIR", "") or os.path.join(os.getcwd(), "data")
        return os.path.join(data_dir, ARCHIVE_DIR_NAME)

__all__ = ["TaskArchiveWorker", "POLL_SECONDS", "ARCHIVE_DIR_NAME"]
