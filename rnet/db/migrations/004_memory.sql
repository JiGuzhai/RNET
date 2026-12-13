-- 004_memory
--
-- 记忆系统底层：LTM/STM 图节点、注入台账、hippo 游标。
-- schema.sql 必须保持与 ARTEX 字节一致，所以增量只放 migrations。
-- 与文件库（data/memory/library）互补：memory_items 是库条目的 DB 镜像，
-- 文件才是正文真相源；本迁移不触碰任何既有表。

CREATE TABLE IF NOT EXISTS memory_nodes (
  id bigserial PRIMARY KEY,
  scope text NOT NULL CHECK (scope IN ('ltm', 'stm')),
  kind text NOT NULL DEFAULT '',
  text text NOT NULL,
  refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  score double precision NOT NULL DEFAULT 0,
  state text NOT NULL DEFAULT 'active',
  task_id bigint,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 同一作用域内按 (kind, text 摘要) 幂等：graph_upsert 不重复插同一条结论。
CREATE UNIQUE INDEX IF NOT EXISTS uq_memory_nodes_ltm
  ON memory_nodes (kind, md5(text))
  WHERE scope = 'ltm';
CREATE UNIQUE INDEX IF NOT EXISTS uq_memory_nodes_stm
  ON memory_nodes (task_id, kind, md5(text))
  WHERE scope = 'stm';
CREATE INDEX IF NOT EXISTS idx_memory_nodes_scope_task
  ON memory_nodes (scope, task_id);
CREATE INDEX IF NOT EXISTS idx_memory_nodes_created
  ON memory_nodes (created_at);

CREATE TABLE IF NOT EXISTS memory_edges (
  id bigserial PRIMARY KEY,
  src_id bigint NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
  dst_id bigint NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
  rel text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (src_id, dst_id, rel)
);
CREATE INDEX IF NOT EXISTS idx_memory_edges_src ON memory_edges(src_id);
CREATE INDEX IF NOT EXISTS idx_memory_edges_dst ON memory_edges(dst_id);

CREATE TABLE IF NOT EXISTS memory_items (
  id text PRIMARY KEY,
  title text NOT NULL,
  kind text NOT NULL DEFAULT '',
  text text NOT NULL,
  tags text[] NOT NULL DEFAULT '{}',
  refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  hits integer NOT NULL DEFAULT 0,
  adopted integer NOT NULL DEFAULT 0,
  archived boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_memory_items_archived
  ON memory_items (archived);
CREATE INDEX IF NOT EXISTS idx_memory_items_created
  ON memory_items (created_at);

CREATE TABLE IF NOT EXISTS memory_injections (
  id bigserial PRIMARY KEY,
  task_id bigint NOT NULL,
  layer text NOT NULL DEFAULT '',
  target text NOT NULL DEFAULT '',
  item_ids bigint[] NOT NULL DEFAULT '{}',
  used boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_memory_injections_task
  ON memory_injections (task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hippo_cursor (
  task_id bigint PRIMARY KEY,
  activity_id bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);