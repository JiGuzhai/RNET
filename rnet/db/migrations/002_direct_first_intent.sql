-- 002_direct_first_intent
--
-- 首轮直派：任务创建时先写一条 open intent，引擎看到已有活跃意图就不 kick
-- 首轮 planner，worker 直接认领这条意图；planner 之后照常接管。
-- schema.sql 必须保持与 ARTEX 字节一致，所以列增量走迁移。

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS direct_first_intent BOOLEAN NOT NULL DEFAULT false;