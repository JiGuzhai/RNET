"""删除、GC 与索引压实。

## 删除顺序(不能乱)

```
ex_fts       ← 先删全文索引(用 rowid 子查询)
exchange_bodies
blob_refs
exchanges    ← 最后删主表,前面全靠它的子查询
```

反过来做的话,子查询就找不到行,后面三张表会留垃圾。"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Iterable

from .bodies import blob_path, blob_root, sanitize
from .store import AUTO_VACUUM_INCREMENTAL

log = logging.getLogger(__name__)

#: blob 存储根目录名。
BLOB_ROOT_NAME = "_blobs"

#: 删除暂存目录名。
STAGE_DIR_NAME = "_delete_staging"


@dataclass(slots=True)
class DeleteResult:
    """一次删除的结果。"""

    deleted: int = 0
    reclaimed: int = 0


def delete_where(
    connection: sqlite3.Connection,
    fts_enabled: bool,
    where: str,
    args: Iterable[Any] = (),
) -> int:
    """删掉所有匹配条件的交换(索引 + 正文 + 全文 + blob 引用)。

    对应 ``deleteWhere``。

    调用方负责事务边界(这里是**同一条** SQL 序列,只在自己的事务里跑)。
    返回删除的交换条数。

    异常 ``sqlite3.Error``。
    """
    params = list(args)

    if fts_enabled:
        # ex_fts 是 contentless 且按 rowid 寻址,所以必须用 rowid 子查询
        try:
            connection.execute(
                f"DELETE FROM ex_fts WHERE rowid IN "
                f"(SELECT rowid FROM exchanges WHERE {where})",
                params,
            )
        except sqlite3.Error as exc:
            raise RuntimeError(f"删除全文索引: {exc}") from exc

    try:
        connection.execute(
            f"DELETE FROM exchange_bodies WHERE id IN "
            f"(SELECT id FROM exchanges WHERE {where})",
            params,
        )
        connection.execute(
            f"DELETE FROM blob_refs WHERE exchange_id IN "
            f"(SELECT id FROM exchanges WHERE {where})",
            params,
        )
        cursor = connection.execute(f"DELETE FROM exchanges WHERE {where}", params)
    except sqlite3.Error as exc:
        raise RuntimeError(f"删除索引行: {exc}") from exc

    return int(cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 0)


def host_trees(
    connection: sqlite3.Connection, traffic_dir: str, where: str, args: Iterable[Any] = ()
) -> list[str]:
    """返回匹配条件的每个主机的磁盘目录。对应 ``hostTrees``。

    新记录的交换**没有目录**(正文在 SQLite 里),所以这里返回的大部分路径
    并不存在 —— 删除时跳过即可。

    刻意**不**限制到有 ``path`` 的行:索引行已经没了但目录还在的孤儿目录
    也应该被删掉。
    """
    rows = connection.execute(
        f"SELECT DISTINCT host FROM exchanges WHERE {where}", list(args)
    ).fetchall()
    return [os.path.join(traffic_dir, sanitize(str(row["host"] or ""))) for row in rows]


def all_host_trees(traffic_dir: str) -> list[str]:
    """列出磁盘上所有主机目录(**不看索引**)。对应 ``allHostTrees``。

    下划线开头的条目是存储自己的(``_index`` / ``_blobs`` / ``_ca`` /
    ``_delete_staging``),永远不是主机。
    """
    try:
        entries = os.listdir(traffic_dir)
    except FileNotFoundError:
        return []
    dirs: list[str] = []
    for name in entries:
        if name.startswith("_"):
            continue
        full = os.path.join(traffic_dir, name)
        if os.path.isdir(full):
            dirs.append(full)
    return dirs


def _stage_trees(traffic_dir: str, dirs: list[str]) -> tuple[str, list[tuple[str, str]]]:
    """把目录挪到暂存区。对应 ``stageTrees``。

    返回 ``(暂存目录, [(原路径, 暂存路径), ...])``。

    1. **提交前可回退** —— 事务失败时能原样挪回去
    2. **立刻从活集合消失** —— blob GC 跳过下划线开头的目录,
       所以暂存区里的内容不会被当成引用"""
    existing = [path for path in dirs if os.path.isdir(path)]
    if not existing:
        return "", []

    stage_dir = os.path.join(traffic_dir, STAGE_DIR_NAME, f"stage-{int(time.time() * 1000)}")
    try:
        os.makedirs(stage_dir, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"创建暂存目录: {exc}") from exc

    moves: list[tuple[str, str]] = []
    for index, source in enumerate(existing):
        target = os.path.join(stage_dir, f"{index}-{os.path.basename(source)}")
        try:
            os.replace(source, target)
        except OSError as exc:
            # 已经挪走的要放回去,否则调用方看到的是半个状态
            _restore_trees(moves)
            raise RuntimeError(f"暂存 {source}: {exc}") from exc
        moves.append((source, target))
    return stage_dir, moves


def _restore_trees(moves: list[tuple[str, str]]) -> None:
    """把暂存的目录挪回原位。对应 ``restoreTrees``。"""
    for source, staged in reversed(moves):
        try:
            if os.path.isdir(staged):
                os.replace(staged, source)
        except OSError as exc:
            log.warning("[traffic] 恢复目录 %s 失败：%s", source, exc)


def _reap_stage(stage_dir: str) -> None:
    """删掉暂存目录(尽力而为)。对应 ``reapStage``。"""
    if not stage_dir:
        return
    shutil.rmtree(stage_dir, ignore_errors=True)
    parent = os.path.dirname(stage_dir)
    try:
        if parent and os.path.isdir(parent) and not os.listdir(parent):
            os.rmdir(parent)
    except OSError:
        pass


def gc_blobs(connection: sqlite3.Connection, traffic_dir: str) -> int:
    """回收没有引用的 blob。对应 ``gcBlobs``。

    返回删掉的文件数。

    做法:先收集 ``blob_refs`` 里所有哈希,再扫 blob 存储,
    没被引用的删掉。空的桶目录也一并清掉。
    """
    referenced: set[str] = set()
    rows = connection.execute("SELECT DISTINCT hash FROM blob_refs").fetchall()
    for row in rows:
        digest = str(row["hash"] or "")
        if digest:
            referenced.add(digest)

    root = os.path.join(traffic_dir, BLOB_ROOT_NAME, "sha256")
    if not os.path.isdir(root):
        return 0

    removed = 0
    buckets: list[str] = []
    for bucket in os.listdir(root):
        bucket_path = os.path.join(root, bucket)
        if not os.path.isdir(bucket_path):
            continue
        buckets.append(bucket_path)
        for filename in os.listdir(bucket_path):
            if not filename.endswith(".bin"):
                continue
            digest = filename[: -len(".bin")]
            if digest in referenced:
                continue
            try:
                os.remove(os.path.join(bucket_path, filename))
                removed += 1
            except OSError:
                pass

    # 最深的先删:旧布局留下的两级桶能完整塌陷。
    # 非空目录的 rmdir 会失败,正好是"桶里还有活 blob"需要的保护。
    for bucket_path in sorted(buckets, key=len, reverse=True):
        try:
            os.rmdir(bucket_path)
        except OSError:
            pass
    return removed


def index_bytes(traffic_dir: str) -> int:
    """索引文件占用的字节数(含 WAL / SHM)。对应 ``indexBytes``。"""
    base = os.path.join(traffic_dir, "_index", "index.sqlite")
    total = 0
    for path in (base, base + "-wal", base + "-shm"):
        try:
            total += os.path.getsize(path)
        except OSError:
            pass
    return total


def compact_index(connection: sqlite3.Connection, fts_enabled: bool) -> None:
    """把索引重写成新文件,真正把页还给文件系统。对应 ``compactIndex``。

    **只在 ``delete_all`` 清空索引之后调用** —— ``VACUUM`` 的耗时与临时空间
    随它保留的内容伸缩,索引空的时候是唯一免费的时刻。

    顺带也是"给老库打开 ``auto_vacuum=incremental``"的转换路径:
    这个 pragma 只在下一次 ``VACUUM`` 时才生效,两者必须在同一连接上跑。

    ``INSERT ex_fts('optimize')`` 会开启隐式事务;而 SQLite 禁止在事务中
    ``VACUUM``。所以 optimize 后显式提交，再执行 pragma/VACUUM。压实只是
    磁盘空间优化，失败只记一条 warning，不影响已经完成的删除。
    """
    try:
        if fts_enabled:
            # 完整合并(不是回收用的有界合并):索引已空,这里只是清墓碑
            connection.execute("INSERT INTO ex_fts(ex_fts) VALUES('optimize')")
        # VACUUM 不能在事务内执行；optimize 可能刚开了一个隐式事务。
        connection.commit()
        connection.execute(f"PRAGMA auto_vacuum={AUTO_VACUUM_INCREMENTAL}")
        connection.execute("VACUUM")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error as exc:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        log.warning("[traffic] 压实索引失败：%s", exc)


def delete_host(
    connection: sqlite3.Connection,
    traffic_dir: str,
    host: str,
    fts_enabled: bool = False,
) -> int:
    """按主机**子串**删除。对应 ``DeleteHost``。

    子串匹配,与 UI 的主机过滤一致 —— 你过滤掉什么就删掉什么。

    返回删除的交换条数。

    异常 ``RuntimeError``。
    """
    like = f"%{host}%"

    # 在行消失之前解析目录:子串匹配下,索引是唯一记录"过滤实际命中哪些目录"的地方
    legacy = host_trees(connection, traffic_dir, "host LIKE ?", [like])

    stage_dir = ""
    moves: list[tuple[str, str]] = []
    try:
        connection.execute("BEGIN")
        deleted = delete_where(connection, fts_enabled, "host LIKE ?", [like])
        # 在提交之前暂存,这样文件系统失败还能把整次删除回滚
        stage_dir, moves = _stage_trees(traffic_dir, legacy)
        connection.execute("COMMIT")
    except Exception:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        _restore_trees(moves)
        raise

    _reap_stage(stage_dir)
    if deleted > 0:
        try:
            gc_blobs(connection, traffic_dir)
        except Exception as exc:  # noqa: BLE001
            log.warning("[traffic] blob 回收失败：%s", exc)
    return deleted


def delete_hosts_exact(
    connection: sqlite3.Connection,
    traffic_dir: str,
    hosts: Iterable[str],
    fts_enabled: bool = False,
) -> int:
    """按**精确**主机名批量删除。对应 ``DeleteHostsExact``。

    精确匹配,所以选 ``api.example.com`` 不会连带扫掉 ``api.example.com.cn``。

    异常 ``RuntimeError``。
    """
    unique = sorted({(host or "").strip() for host in hosts if (host or "").strip()})
    if not unique:
        return 0

    placeholders = ",".join("?" for _ in unique)
    legacy = host_trees(
        connection, traffic_dir, f"host IN ({placeholders})", unique
    )

    stage_dir = ""
    moves: list[tuple[str, str]] = []
    try:
        connection.execute("BEGIN")
        deleted = delete_where(
            connection, fts_enabled, f"host IN ({placeholders})", unique
        )
        stage_dir, moves = _stage_trees(traffic_dir, legacy)
        connection.execute("COMMIT")
    except Exception:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        _restore_trees(moves)
        raise

    _reap_stage(stage_dir)
    if deleted > 0:
        try:
            gc_blobs(connection, traffic_dir)
        except Exception as exc:  # noqa: BLE001
            log.warning("[traffic] blob 回收失败：%s", exc)
    return deleted


def delete_all(
    connection: sqlite3.Connection,
    traffic_dir: str,
    fts_enabled: bool = False,
) -> DeleteResult:
    """删除全部交换并压实索引。对应 ``DeleteAll``。

    与按主机删除有两点不同:

    异常 ``RuntimeError``。"""
    before = index_bytes(traffic_dir)
    trees = all_host_trees(traffic_dir)

    stage_dir = ""
    moves: list[tuple[str, str]] = []
    try:
        connection.execute("BEGIN")
        deleted = delete_where(connection, fts_enabled, "1=1")
        stage_dir, moves = _stage_trees(traffic_dir, trees)
        connection.execute("COMMIT")
    except Exception:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        _restore_trees(moves)
        raise

    _reap_stage(stage_dir)

    try:
        gc_blobs(connection, traffic_dir)
    except Exception as exc:  # noqa: BLE001
        log.warning("[traffic] blob 回收失败：%s", exc)
        return DeleteResult(deleted=deleted, reclaimed=0)

    try:
        compact_index(connection, fts_enabled)
    except Exception as exc:  # noqa: BLE001
        # 删除已经持久化;压实只是磁盘空间,不是正确性,
        # 不该把一次完成的清空变成失败的
        log.warning("[traffic] 压实索引失败：%s", exc)
        return DeleteResult(deleted=deleted, reclaimed=0)

    return DeleteResult(deleted=deleted, reclaimed=max(0, before - index_bytes(traffic_dir)))


def blob_for_download(
    traffic_dir: str, digest: str
) -> tuple[Any, int]:
    """打开一个 blob 供下载,返回 ``(文件对象, 大小)``。

    这是 ``getTrafficBlob`` 的底座 —— 流式发,不缓冲:
    这些正是大到不能整块放进内存的正文。

    异常 ``FileNotFoundError``。
    """
    path = blob_path(blob_root(traffic_dir), digest)
    handle = open(path, "rb")  # noqa: SIM115 - 调用方负责关闭
    return handle, os.path.getsize(path)


__all__ = [
    "BLOB_ROOT_NAME",
    "STAGE_DIR_NAME",
    "DeleteResult",
    "all_host_trees",
    "blob_for_download",
    "compact_index",
    "delete_all",
    "delete_host",
    "delete_hosts_exact",
    "delete_where",
    "gc_blobs",
    "host_trees",
    "index_bytes",
]