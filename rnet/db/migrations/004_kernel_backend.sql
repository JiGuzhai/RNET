-- 004_kernel_backend
--
-- 内核后端热插拔：每任务可覆盖后端（任务级 > 全局 settings > 默认）。
-- schema.sql 必须保持与 ARTEX 字节一致，所以这一列只能走增量。
--
-- 空串 = 不覆盖，回退到全局 settings.kernel_backend，再回退到 norma_python。
-- 幂等：列已存在时什么都不做。

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS kernel_backend TEXT NOT NULL DEFAULT '';