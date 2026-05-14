ALTER TABLE verification_artifacts
    DROP CONSTRAINT IF EXISTS verification_artifacts_artifact_type_check;

ALTER TABLE verification_artifacts
    ADD CONSTRAINT verification_artifacts_artifact_type_check
    CHECK (artifact_type IN (
        'selfie_image', 'selfie_video', 'provider_request',
        'provider_response', 'digilocker_document'
    ));

