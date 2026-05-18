ALTER TABLE user_verification_summaries
    ADD COLUMN IF NOT EXISTS selfie_failed_attempt_count INT NOT NULL DEFAULT 0 CHECK (selfie_failed_attempt_count >= 0),
    ADD COLUMN IF NOT EXISTS selfie_cooldown_until TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_user_verification_summaries_selfie_cooldown
    ON user_verification_summaries (selfie_cooldown_until)
    WHERE selfie_cooldown_until IS NOT NULL;
