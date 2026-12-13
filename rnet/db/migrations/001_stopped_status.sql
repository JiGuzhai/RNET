-- 001_stopped_status
--
-- Python 侧的 tasks 允许 "stopped" 终态（CLI 的 Ctrl-C 收任务会写它）。
-- ARTEX 的 schema.sql 里 tasks.status 只允许
--   created / running / paused / done / failed / timeout
-- 所以这一增量**不能**写进 schema.sql（那里必须与 ARTEX 字节一致），
-- 由 open_db 在建表后按顺序执行本目录的迁移。
--
-- 幂等：约束已经包含 stopped 时什么都不做。

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        WHERE t.relname = 'tasks'
          AND c.conname = 'tasks_status_check'
          AND pg_get_constraintdef(c.oid) LIKE '%stopped%'
    ) THEN
        ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_status_check;
        ALTER TABLE tasks ADD CONSTRAINT tasks_status_check
            CHECK (status IN ('created','running','paused','done','failed','timeout','stopped'));
    END IF;
END $$;