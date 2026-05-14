-- Migration: 000003_artifact_retention_deleted_at
-- Description: Track artifact deletion after retention expiry.

ALTER TABLE verification_artifacts
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_verification_artifacts_retention_due
    ON verification_artifacts (delete_after)
    WHERE delete_after IS NOT NULL AND deleted_at IS NULL;
