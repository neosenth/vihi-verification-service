ALTER TABLE verification_artifacts
    DROP CONSTRAINT IF EXISTS verification_artifacts_artifact_type_check;

ALTER TABLE verification_artifacts
    ADD CONSTRAINT verification_artifacts_artifact_type_check
    CHECK (artifact_type IN (
        'selfie_image', 'selfie_video', 'selfie_best_frame',
        'provider_request', 'provider_response',
        'liveness_analysis_report', 'digilocker_document'
    ));

DROP INDEX IF EXISTS idx_verification_attempts_analysis_job;

ALTER TABLE verification_attempts
    DROP COLUMN IF EXISTS analysis_job_id;
