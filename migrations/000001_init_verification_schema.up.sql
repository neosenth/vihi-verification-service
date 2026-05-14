-- Migration: 000001_init_verification_schema
-- Description: Create identity verification schema for selfie and government ID flows.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_user WHERE usename = current_user AND usesuper = true) THEN
        CREATE EXTENSION IF NOT EXISTS pgcrypto;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto') THEN
            RAISE EXCEPTION 'Extension "pgcrypto" is required before running verification schema as user %.', current_user;
        END IF;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS verification_attempts (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL,
    verification_type       TEXT NOT NULL CHECK (verification_type IN ('selfie_liveness', 'government_id')),
    provider                TEXT NOT NULL DEFAULT 'digio',
    provider_flow           TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'created' CHECK (status IN (
                                'created', 'awaiting_artifact', 'processing', 'verified',
                                'rejected', 'expired', 'cancelled'
                            )),
    reason                  TEXT,
    failure_code            TEXT,
    provider_reference_id   TEXT,
    provider_request_id     TEXT,
    provider_workflow_id    TEXT,
    provider_url            TEXT,
    provider_url_expires_at TIMESTAMPTZ,
    score                   NUMERIC(5,2) CHECK (score IS NULL OR (score >= 0 AND score <= 100)),
    document_type           TEXT,
    subject_identifier_hmac TEXT,
    consent_version         TEXT NOT NULL,
    consent_text_hash       TEXT NOT NULL,
    consented_at            TIMESTAMPTZ NOT NULL,
    client_ip               INET,
    user_agent              TEXT,
    device_id               TEXT,
    geo_lat                 DOUBLE PRECISION CHECK (geo_lat IS NULL OR (geo_lat >= -90 AND geo_lat <= 90)),
    geo_lng                 DOUBLE PRECISION CHECK (geo_lng IS NULL OR (geo_lng >= -180 AND geo_lng <= 180)),
    geo_accuracy_m          DOUBLE PRECISION CHECK (geo_accuracy_m IS NULL OR geo_accuracy_m >= 0),
    geo_captured_at         TIMESTAMPTZ,
    metadata                JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ,
    completed_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_verification_attempts_user_type_created
    ON verification_attempts (user_id, verification_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_attempts_status_created
    ON verification_attempts (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_attempts_provider_reference
    ON verification_attempts (provider, provider_reference_id)
    WHERE provider_reference_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_verification_attempts_subject_hmac
    ON verification_attempts (subject_identifier_hmac)
    WHERE subject_identifier_hmac IS NOT NULL;

CREATE TRIGGER update_verification_attempts_updated_at
    BEFORE UPDATE ON verification_attempts
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE IF NOT EXISTS verification_artifacts (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    attempt_id       UUID NOT NULL REFERENCES verification_attempts(id) ON DELETE CASCADE,
    user_id          UUID NOT NULL,
    artifact_type    TEXT NOT NULL CHECK (artifact_type IN (
                         'selfie_image', 'selfie_video', 'selfie_best_frame',
                         'provider_request', 'provider_response',
                         'liveness_analysis_report', 'digilocker_document'
                     )),
    storage_provider TEXT NOT NULL DEFAULT 'cloudflare_r2',
    bucket           TEXT NOT NULL,
    object_key       TEXT NOT NULL,
    content_type     TEXT,
    byte_size        BIGINT CHECK (byte_size IS NULL OR byte_size >= 0),
    sha256_hex       CHAR(64),
    geo_lat          DOUBLE PRECISION CHECK (geo_lat IS NULL OR (geo_lat >= -90 AND geo_lat <= 90)),
    geo_lng          DOUBLE PRECISION CHECK (geo_lng IS NULL OR (geo_lng >= -180 AND geo_lng <= 180)),
    geo_accuracy_m   DOUBLE PRECISION CHECK (geo_accuracy_m IS NULL OR geo_accuracy_m >= 0),
    geo_captured_at  TIMESTAMPTZ,
    metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delete_after     TIMESTAMPTZ,
    UNIQUE (storage_provider, bucket, object_key)
);

CREATE INDEX IF NOT EXISTS idx_verification_artifacts_attempt
    ON verification_artifacts (attempt_id, artifact_type);
CREATE INDEX IF NOT EXISTS idx_verification_artifacts_user_created
    ON verification_artifacts (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_artifacts_delete_after
    ON verification_artifacts (delete_after)
    WHERE delete_after IS NOT NULL;

CREATE TABLE IF NOT EXISTS identity_documents (
    id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                  UUID NOT NULL,
    verification_attempt_id  UUID NOT NULL REFERENCES verification_attempts(id) ON DELETE RESTRICT,
    document_type            TEXT NOT NULL,
    provider                 TEXT NOT NULL DEFAULT 'digio',
    status                   TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'superseded')),
    country_code             CHAR(2) NOT NULL DEFAULT 'IN',
    issuer                   TEXT NOT NULL DEFAULT 'UIDAI',
    masked_identifier        TEXT,
    identifier_hmac          TEXT,
    display_name             TEXT,
    verified_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at               TIMESTAMPTZ,
    metadata                 JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_identity_document_per_type
    ON identity_documents (user_id, document_type)
    WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_identity_documents_identifier_hmac
    ON identity_documents (identifier_hmac)
    WHERE identifier_hmac IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_identity_documents_attempt
    ON identity_documents (verification_attempt_id);

CREATE TRIGGER update_identity_documents_updated_at
    BEFORE UPDATE ON identity_documents
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE IF NOT EXISTS user_verification_summaries (
    user_id                     UUID PRIMARY KEY,
    selfie_status               TEXT NOT NULL DEFAULT 'not_started' CHECK (selfie_status IN (
                                  'not_started', 'pending', 'verified', 'rejected', 'expired'
                                )),
    selfie_verified_at          TIMESTAMPTZ,
    selfie_attempt_id           UUID REFERENCES verification_attempts(id) ON DELETE SET NULL,
    government_id_status        TEXT NOT NULL DEFAULT 'not_started' CHECK (government_id_status IN (
                                  'not_started', 'pending', 'verified', 'rejected', 'expired'
                                )),
    government_id_verified_at   TIMESTAMPTZ,
    government_id_attempt_id    UUID REFERENCES verification_attempts(id) ON DELETE SET NULL,
    government_id_document_type TEXT,
    completed_pro_gigs_count    INT NOT NULL DEFAULT 0 CHECK (completed_pro_gigs_count >= 0),
    government_id_required      BOOLEAN NOT NULL DEFAULT FALSE,
    badge_state                 TEXT NOT NULL DEFAULT 'none' CHECK (badge_state IN (
                                  'none', 'selfie_verified', 'government_id_verified'
                                )),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_verification_summaries_badge
    ON user_verification_summaries (badge_state);
CREATE INDEX IF NOT EXISTS idx_user_verification_summaries_gov_required
    ON user_verification_summaries (government_id_required)
    WHERE government_id_required = TRUE;

CREATE TABLE IF NOT EXISTS provider_events (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider     TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    attempt_id   UUID REFERENCES verification_attempts(id) ON DELETE SET NULL,
    event_type   TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at TIMESTAMPTZ,
    status       TEXT NOT NULL DEFAULT 'received' CHECK (status IN ('received', 'processed', 'failed', 'ignored')),
    error        TEXT,
    UNIQUE (provider, event_id)
);

CREATE INDEX IF NOT EXISTS idx_provider_events_attempt
    ON provider_events (attempt_id);
CREATE INDEX IF NOT EXISTS idx_provider_events_status_received
    ON provider_events (status, received_at);

CREATE TABLE IF NOT EXISTS verification_audit_logs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID,
    attempt_id   UUID REFERENCES verification_attempts(id) ON DELETE SET NULL,
    actor_type   TEXT NOT NULL CHECK (actor_type IN ('user', 'service', 'provider', 'admin')),
    actor_id     TEXT,
    event_type   TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_ip    INET,
    user_agent   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verification_audit_logs_user_created
    ON verification_audit_logs (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_audit_logs_attempt_created
    ON verification_audit_logs (attempt_id, created_at DESC);
