DROP INDEX IF EXISTS idx_verification_artifacts_retention_due;

ALTER TABLE verification_artifacts
    DROP COLUMN IF EXISTS deleted_at;
