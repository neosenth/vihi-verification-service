DROP INDEX IF EXISTS idx_user_verification_summaries_selfie_cooldown;

ALTER TABLE user_verification_summaries
    DROP COLUMN IF EXISTS selfie_cooldown_until,
    DROP COLUMN IF EXISTS selfie_failed_attempt_count;
