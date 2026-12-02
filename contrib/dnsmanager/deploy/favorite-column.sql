-- PROPOSAL ONLY. Requires reviewed schema-change approval and backup.
-- Run separately on the seven missing-column peers after checking the live
-- preimage. Suppress binlogging to avoid replaying this local parity repair
-- into the primary, where this column already exists. Retain the new column
-- on application rollback; never drop customer favorite values.
SET SESSION sql_log_bin = 0;
USE did;
SET @favorite_ddl = IF((SELECT COUNT(*) FROM information_schema.columns WHERE TABLE_SCHEMA='did' AND TABLE_NAME='cloudflare_zones' AND COLUMN_NAME='favorite')=0,
  'ALTER TABLE cloudflare_zones ADD COLUMN favorite TINYINT(1) NOT NULL DEFAULT 0',
  'SELECT 1');
PREPARE favorite_stmt FROM @favorite_ddl;
EXECUTE favorite_stmt;
DEALLOCATE PREPARE favorite_stmt;
