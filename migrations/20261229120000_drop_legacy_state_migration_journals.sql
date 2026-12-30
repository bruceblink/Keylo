-- 删除旧状态迁移记录。索引、约束和表权限随表删除。
-- 先删除引用批次的明细。外部依赖存在时停止迁移，避免删除其他对象。
DROP TABLE IF EXISTS public.security_state_migration_items;
DROP TABLE IF EXISTS public.security_state_migration_batches;
DROP TABLE IF EXISTS public.security_rate_state_migration_items;
DROP TABLE IF EXISTS public.security_rate_state_migration_batches;
DROP TABLE IF EXISTS public.security_lock_state_migration_items;
DROP TABLE IF EXISTS public.security_lock_state_migration_batches;
