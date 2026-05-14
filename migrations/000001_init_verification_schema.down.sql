-- Rollback: 000001_init_verification_schema

DROP TABLE IF EXISTS verification_audit_logs;
DROP TABLE IF EXISTS provider_events;
DROP TABLE IF EXISTS user_verification_summaries;
DROP TRIGGER IF EXISTS update_identity_documents_updated_at ON identity_documents;
DROP TABLE IF EXISTS identity_documents;
DROP TABLE IF EXISTS verification_artifacts;
DROP TRIGGER IF EXISTS update_verification_attempts_updated_at ON verification_attempts;
DROP TABLE IF EXISTS verification_attempts;
DROP FUNCTION IF EXISTS update_updated_at_column();

-- Extensions are intentionally retained because they can be shared/operator-managed.
