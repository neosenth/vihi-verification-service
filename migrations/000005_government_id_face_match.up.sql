ALTER TABLE verification_attempts
    ADD COLUMN IF NOT EXISTS analysis_job_id TEXT;

CREATE INDEX IF NOT EXISTS idx_verification_attempts_analysis_job
    ON verification_attempts (analysis_job_id)
    WHERE analysis_job_id IS NOT NULL AND analysis_job_id <> '';

ALTER TABLE verification_artifacts
    DROP CONSTRAINT IF EXISTS verification_artifacts_artifact_type_check;

ALTER TABLE verification_artifacts
    ADD CONSTRAINT verification_artifacts_artifact_type_check
    CHECK (artifact_type IN (
        'selfie_image', 'selfie_video', 'selfie_best_frame',
        'provider_request', 'provider_response',
        'liveness_analysis_report', 'digilocker_document',
        'aadhaar_portrait'
    ));
