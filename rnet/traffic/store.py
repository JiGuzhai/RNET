"""SQLite 索引:表结构 + 打开/初始化。

与 176-296 行(``Open`` / ``initIndex``)。

## 为什么用 SQLite 而不是 PostgreSQL

抓包是**高频写、低价值单条**的场景:一次渗透测试可能产生几万条交换,
但每一条只在"当前任务"上下文里有意义。放进主库会污染 RNET 的业务表、
拖慢任务查询。SQLite 单文件随任务归档一起走,也便于导出。"""

from __future__ import annotations

import os
import sqlite3

#: 索引表结构。
INDEX_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

-- 录包元信息(截断 / 原始长度 / 协议)。单独建表是为了不动
-- exchanges 的历史列布局,旧索引打开时 CREATE IF NOT EXISTS 自动补齐。
CREATE TABLE IF NOT EXISTS exchange_meta (
  id             TEXT PRIMARY KEY,
  req_truncated  INTEGER NOT NULL DEFAULT 0,
  resp_truncated INTEGER NOT NULL DEFAULT 0,
  req_total_len  INTEGER,
  resp_total_len INTEGER,
  client_proto   TEXT NOT NULL DEFAULT 'HTTP/1.1',
  target_proto   TEXT NOT NULL DEFAULT 'HTTP/1.1'
);
"""

#: 全文索引。与 ``INDEX_SCHEMA`` 分开应用(见模块文档)。
FTS_SCHEMA = """CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);"""

#: auto_vacuum=incremental 的数值。
AUTO_VACUUM_INCREMENTAL = 2

#: 一次锁定步骤最多回收多少页索引空间(页 4KiB,约 32MB)。
RECLAIM_CHUNK_PAGES = 8192

#: 每块同时做的全文合并页数上限。
RECLAIM_MERGE_PAGES = 256

#: 一次回收最多做多少次合并。
RECLAIM_MERGE_STEPS = 16

#: 回收循环的兜底步数。
RECLAIM_MAX_STEPS = 512

#: 单次后台回收的时间预算(秒)。删一个繁忙主机会释放几 GB,
#: 下一次删除从这次停下的地方继续。
RECLAIM_BUDGET_SECONDS = 5 * 60.0


def open_index(db_path: str) -> sqlite3.Connection:
    """打开(或创建)索引库并建表。对应 ``Open`` + ``initIndex``。

    返回的连接已设置 ``auto_vacuum=incremental``;``row_factory`` 设为
    ``sqlite3.Row`` 以便按列名取值。

    异常 ``sqlite3.Error``。
    """
    directory = os.path.dirname(os.path.abspath(db_path))
    if directory:
        os.makedirs(directory, exist_ok=True)

    connection = sqlite3.connect(db_path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    try:
        # auto_vacuum 必须在建表之前设,建表之后就改不动了
        connection.execute(f"PRAGMA auto_vacuum={AUTO_VACUUM_INCREMENTAL}")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(INDEX_SCHEMA)
        connection.commit()
    except sqlite3.Error:
        connection.close()
        raise
    return connection


def has_fts(connection: sqlite3.Connection) -> bool:
    """尝试建全文索引,返回是否可用。对应 ``initIndex`` 里的 fts 探测。

    没编译 FTS5 时 ``CREATE VIRTUAL TABLE`` 会抛错 —— 这里吞掉并返回 False,
    让录制器退化运行。
    """
    try:
        connection.executescript(FTS_SCHEMA)
        connection.commit()
        return True
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False


def table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    """列出某张表的列名(测试与迁移用)。"""
    rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    return [str(row["name"]) for row in rows]


def index_names(connection: sqlite3.Connection) -> list[str]:
    """列出索引名。"""
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
    ).fetchall()
    return sorted(str(row["name"]) for row in rows)


__all__ = [
    "AUTO_VACUUM_INCREMENTAL",
    "FTS_SCHEMA",
    "INDEX_SCHEMA",
    "RECLAIM_BUDGET_SECONDS",
    "RECLAIM_CHUNK_PAGES",
    "RECLAIM_MAX_STEPS",
    "RECLAIM_MERGE_PAGES",
    "RECLAIM_MERGE_STEPS",
    "has_fts",
    "index_names",
    "open_index",
    "table_columns",
]