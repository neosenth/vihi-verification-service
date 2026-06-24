package repository

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
)

type VerificationRepository struct {
	db *sqlx.DB
}

type VerificationTx struct {
	tx *sqlx.Tx
}

func NewVerificationRepository(db *sqlx.DB) *VerificationRepository {
	return &VerificationRepository{db: db}
}

// nullableAttemptID wraps a uuid placeholder so a zero-value UUID
// (00000000-…) is stored as SQL NULL rather than as a literal all-zero UUID.
// The *_attempt_id columns are FK-constrained to verification_attempts, where no
// zero row exists; without this, revoking a side that was never attempted (e.g.
// gov ID "Not Started") fails with a foreign-key violation.
func nullableAttemptID(placeholder string) string {
	return "NULLIF(" + placeholder + ", '00000000-0000-0000-0000-000000000000'::uuid)"
}

func (r *VerificationRepository) WithTx(ctx context.Context, fn func(*VerificationTx) error) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin verification transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(&VerificationTx{tx: tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit verification transaction: %w", err)
	}
	committed = true
	return nil
}

func (r *VerificationRepository) CreateAttempt(ctx context.Context, attempt *models.VerificationAttempt) (*models.VerificationAttempt, error) {
	ensureJSONObject(&attempt.Metadata)
	query := `
		INSERT INTO verification_attempts (
			user_id, verification_type, provider, provider_flow, status, reason,
			provider_reference_id, provider_request_id, provider_workflow_id, provider_url,
			provider_url_expires_at, document_type, consent_version, consent_text_hash,
			consented_at, client_ip, user_agent, device_id, geo_lat, geo_lng,
			geo_accuracy_m, geo_captured_at, metadata, expires_at
		)
		VALUES (
			:user_id, :verification_type, :provider, :provider_flow, :status, :reason,
			:provider_reference_id, :provider_request_id, :provider_workflow_id, :provider_url,
			:provider_url_expires_at, :document_type, :consent_version, :consent_text_hash,
			:consented_at, :client_ip, :user_agent, :device_id, :geo_lat, :geo_lng,
			:geo_accuracy_m, :geo_captured_at, CAST(:metadata AS jsonb), :expires_at
		)
		RETURNING *`
	rows, err := r.db.NamedQueryContext(ctx, query, attempt)
	if err != nil {
		return nil, fmt.Errorf("create verification attempt: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		created := &models.VerificationAttempt{}
		if err := rows.StructScan(created); err != nil {
			return nil, fmt.Errorf("scan verification attempt: %w", err)
		}
		return created, nil
	}
	return nil, sql.ErrNoRows
}

func (r *VerificationRepository) GetAttemptByID(ctx context.Context, id uuid.UUID) (*models.VerificationAttempt, error) {
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, `SELECT * FROM verification_attempts WHERE id = $1`, id); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get verification attempt by id: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) GetAttemptByProviderRequestID(ctx context.Context, provider string, providerRequestID string) (*models.VerificationAttempt, error) {
	attempt := &models.VerificationAttempt{}
	query := `
		SELECT *
		FROM verification_attempts
		WHERE provider = $1 AND provider_request_id = $2
		ORDER BY created_at DESC
		LIMIT 1`
	if err := r.db.GetContext(ctx, attempt, query, provider, providerRequestID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get verification attempt by provider request id: %w", err)
	}
	return attempt, nil
}

// ListStaleAttempts returns non-terminal attempts that are either past their TTL
// (expires_at) or have not changed in longer than processingDeadline (stuck in a
// provider/AI stage). Used by the stale-attempt reaper.
func (r *VerificationRepository) ListStaleAttempts(ctx context.Context, now time.Time, processingDeadline time.Time, limit int) ([]*models.VerificationAttempt, error) {
	// Pre-submit attempts (created/awaiting_artifact) are stale once their TTL
	// (expires_at) passes — the user never finished uploading. A `processing`
	// attempt, by contrast, already has its media and a live AI/provider job, so
	// it must NOT be reaped merely because the original creation TTL elapsed:
	// it gets the full processing window measured from when processing began
	// (updated_at). Reaping it on expires_at would race a near-complete AI job
	// and wrongly fail a successful verification.
	query := `
		SELECT *
		FROM verification_attempts
		WHERE (
		    status IN ('created', 'awaiting_artifact')
		    AND expires_at IS NOT NULL AND expires_at < $1
		  )
		  OR (
		    status = 'processing'
		    AND updated_at < $2
		  )
		ORDER BY updated_at ASC
		LIMIT $3`
	attempts := []*models.VerificationAttempt{}
	if err := r.db.SelectContext(ctx, &attempts, query, now, processingDeadline, limit); err != nil {
		return nil, fmt.Errorf("list stale verification attempts: %w", err)
	}
	return attempts, nil
}

// SupersedeOpenAttempts cancels every still-open attempt of a type for a user
// except the one just created, so a fresh re-attempt doesn't leave previous
// attempts lingering as pending/processing. Returns the number cancelled.
func (r *VerificationRepository) SupersedeOpenAttempts(ctx context.Context, userID uuid.UUID, verificationType string, exceptID uuid.UUID, failureCode, reason string) (int64, error) {
	query := `
		UPDATE verification_attempts
		SET status = 'cancelled',
		    failure_code = NULLIF($4, ''),
		    reason = NULLIF($5, ''),
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE user_id = $1
		  AND verification_type = $2
		  AND id <> $3
		  AND status IN ('created', 'awaiting_artifact', 'processing')`
	result, err := r.db.ExecContext(ctx, query, userID, verificationType, exceptID, failureCode, reason)
	if err != nil {
		return 0, fmt.Errorf("supersede open verification attempts: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows, nil
}

// RejectAttemptIfPending transitions an attempt to rejected ONLY if it is still
// non-terminal, as a single atomic compare-and-set. This closes the reaper's
// race with a concurrent provider/AI completion: if the attempt was verified
// (or otherwise finalized) between the reaper's scan and this write, the WHERE
// clause matches no rows and we return (nil, nil) so the real result stands.
func (r *VerificationRepository) RejectAttemptIfPending(ctx context.Context, id uuid.UUID, failureCode, reason, metadata string) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = 'rejected',
		    score = 0,
		    failure_code = NULLIF($2, ''),
		    reason = NULLIF($3, ''),
		    metadata = CAST($4 AS jsonb),
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1
		  AND status IN ('created', 'awaiting_artifact', 'processing')
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, failureCode, reason, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("reject stale attempt if pending: %w", err)
	}
	return attempt, nil
}

// WithAdvisoryLock runs fn while holding a session-scoped Postgres advisory lock,
// so only one replica executes a guarded job (e.g. the reaper) at a time. Returns
// (false, nil) without running fn when the lock is already held elsewhere.
func (r *VerificationRepository) WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) (bool, error) {
	conn, err := r.db.Connx(ctx)
	if err != nil {
		return false, fmt.Errorf("acquire advisory-lock connection: %w", err)
	}
	defer conn.Close()
	var acquired bool
	if err := conn.GetContext(ctx, &acquired, `SELECT pg_try_advisory_lock($1)`, key); err != nil {
		return false, fmt.Errorf("pg_try_advisory_lock: %w", err)
	}
	if !acquired {
		return false, nil
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, key) }()
	return true, fn(ctx)
}

func (r *VerificationRepository) GetAttemptByAnalysisJobID(ctx context.Context, analysisJobID string) (*models.VerificationAttempt, error) {
	attempt := &models.VerificationAttempt{}
	query := `
		SELECT *
		FROM verification_attempts
		WHERE analysis_job_id = $1
		ORDER BY created_at DESC
		LIMIT 1`
	if err := r.db.GetContext(ctx, attempt, query, analysisJobID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get verification attempt by analysis job id: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) ListAttemptsForReview(
	ctx context.Context,
	userID *uuid.UUID,
	verificationType string,
	status string,
	limit int,
	offset int,
) ([]*models.VerificationAttempt, int64, error) {
	where := make([]string, 0, 3)
	args := make([]any, 0, 5)
	addArg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if userID != nil {
		where = append(where, "user_id = "+addArg(*userID))
	}
	if strings.TrimSpace(verificationType) != "" {
		where = append(where, "verification_type = "+addArg(strings.TrimSpace(verificationType)))
	}
	if strings.TrimSpace(status) != "" {
		where = append(where, "status = "+addArg(strings.TrimSpace(status)))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int64
	if err := r.db.GetContext(ctx, &total, "SELECT COUNT(*) FROM verification_attempts"+whereSQL, args...); err != nil {
		return nil, 0, fmt.Errorf("count verification attempts for review: %w", err)
	}
	limitParam := addArg(limit)
	offsetParam := addArg(offset)
	query := "SELECT * FROM verification_attempts" + whereSQL + " ORDER BY created_at DESC LIMIT " + limitParam + " OFFSET " + offsetParam
	attempts := []*models.VerificationAttempt{}
	if err := r.db.SelectContext(ctx, &attempts, query, args...); err != nil {
		return nil, 0, fmt.Errorf("list verification attempts for review: %w", err)
	}
	return attempts, total, nil
}

func (r *VerificationRepository) GetLatestAttempt(ctx context.Context, userID uuid.UUID, verificationType string) (*models.VerificationAttempt, error) {
	attempt := &models.VerificationAttempt{}
	query := `
		SELECT *
		FROM verification_attempts
		WHERE user_id = $1 AND verification_type = $2
		ORDER BY created_at DESC
		LIMIT 1`
	if err := r.db.GetContext(ctx, attempt, query, userID, verificationType); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get latest verification attempt: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) UpdateAttemptStatus(ctx context.Context, id uuid.UUID, status string, failureCode sql.NullString, reason sql.NullString) error {
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    failure_code = $3,
		    reason = $4,
		    completed_at = CASE WHEN $2 IN ('verified', 'rejected', 'expired', 'cancelled') THEN NOW() ELSE completed_at END,
		    updated_at = NOW()
		WHERE id = $1`
	result, err := r.db.ExecContext(ctx, query, id, status, failureCode, reason)
	if err != nil {
		return fmt.Errorf("update verification attempt status: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (r *VerificationRepository) UpdateAttemptProcessing(ctx context.Context, id uuid.UUID, providerRequestID string) (*models.VerificationAttempt, error) {
	query := `
		UPDATE verification_attempts
		SET status = 'processing',
		    provider_request_id = NULLIF($2, ''),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, providerRequestID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("update verification attempt processing: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) UpdateAttemptAnalysisJob(
	ctx context.Context,
	id uuid.UUID,
	status string,
	analysisJobID string,
	metadata string,
) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    analysis_job_id = NULLIF($3, ''),
		    metadata = CAST($4 AS jsonb),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, status, analysisJobID, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("update verification attempt analysis job: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) UpdateGovernmentAttemptProviderState(
	ctx context.Context,
	id uuid.UUID,
	status string,
	providerReferenceID string,
	providerRequestID string,
	providerWorkflowID string,
	providerURL string,
	providerURLExpiresAt sql.NullTime,
	metadata string,
) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    provider_reference_id = NULLIF($3, ''),
		    provider_request_id = NULLIF($4, ''),
		    provider_workflow_id = NULLIF($5, ''),
		    provider_url = NULLIF($6, ''),
		    provider_url_expires_at = $7,
		    metadata = CAST($8 AS jsonb),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, status, providerReferenceID, providerRequestID, providerWorkflowID, providerURL, providerURLExpiresAt, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("update government id verification attempt provider state: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) CompleteSelfieAttempt(
	ctx context.Context,
	id uuid.UUID,
	status string,
	score float64,
	failureCode sql.NullString,
	reason sql.NullString,
	metadata string,
) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    score = $3,
		    failure_code = $4,
		    reason = $5,
		    metadata = CAST($6 AS jsonb),
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, status, score, failureCode, reason, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("complete selfie verification attempt: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) CompleteGovernmentIDAttempt(
	ctx context.Context,
	id uuid.UUID,
	status string,
	score float64,
	subjectIdentifierHMAC sql.NullString,
	failureCode sql.NullString,
	reason sql.NullString,
	metadata string,
) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    score = $3,
		    subject_identifier_hmac = $4,
		    failure_code = $5,
		    reason = $6,
		    metadata = CAST($7 AS jsonb),
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := r.db.GetContext(ctx, attempt, query, id, status, score, subjectIdentifierHMAC, failureCode, reason, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("complete government id verification attempt: %w", err)
	}
	return attempt, nil
}

func (r *VerificationRepository) CreateArtifact(ctx context.Context, artifact *models.VerificationArtifact) (*models.VerificationArtifact, error) {
	ensureJSONObject(&artifact.Metadata)
	query := `
		INSERT INTO verification_artifacts (
			attempt_id, user_id, artifact_type, storage_provider, bucket, object_key,
			content_type, byte_size, sha256_hex, geo_lat, geo_lng, geo_accuracy_m,
			geo_captured_at, metadata, delete_after
		)
		VALUES (
			:attempt_id, :user_id, :artifact_type, :storage_provider, :bucket, :object_key,
			:content_type, :byte_size, :sha256_hex, :geo_lat, :geo_lng, :geo_accuracy_m,
			:geo_captured_at, CAST(:metadata AS jsonb), :delete_after
		)
		ON CONFLICT (storage_provider, bucket, object_key) DO UPDATE SET
			content_type = EXCLUDED.content_type,
			byte_size = EXCLUDED.byte_size,
			sha256_hex = EXCLUDED.sha256_hex,
			geo_lat = EXCLUDED.geo_lat,
			geo_lng = EXCLUDED.geo_lng,
			geo_accuracy_m = EXCLUDED.geo_accuracy_m,
			geo_captured_at = EXCLUDED.geo_captured_at,
			metadata = EXCLUDED.metadata,
			delete_after = EXCLUDED.delete_after
		RETURNING *`
	rows, err := r.db.NamedQueryContext(ctx, query, artifact)
	if err != nil {
		return nil, fmt.Errorf("create verification artifact: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		created := &models.VerificationArtifact{}
		if err := rows.StructScan(created); err != nil {
			return nil, fmt.Errorf("scan verification artifact: %w", err)
		}
		return created, nil
	}
	return nil, sql.ErrNoRows
}

func (r *VerificationRepository) UpdateSelfieSummary(
	ctx context.Context,
	userID uuid.UUID,
	status string,
	attemptID uuid.UUID,
	verifiedAt sql.NullTime,
	badgeState string,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, selfie_status, selfie_verified_at, selfie_attempt_id, badge_state
		)
		VALUES ($1, $2, $3, ` + nullableAttemptID("$4") + `, $5)
		ON CONFLICT (user_id) DO UPDATE SET
			selfie_status = EXCLUDED.selfie_status,
			selfie_verified_at = EXCLUDED.selfie_verified_at,
			selfie_attempt_id = EXCLUDED.selfie_attempt_id,
			badge_state = CASE
				WHEN user_verification_summaries.government_id_status = 'verified'
					THEN 'government_id_verified'
				ELSE EXCLUDED.badge_state
			END,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, query, userID, status, verifiedAt, attemptID, badgeState); err != nil {
		return nil, fmt.Errorf("update selfie verification summary: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) UpdateSelfieSummaryWithFailureWindow(
	ctx context.Context,
	userID uuid.UUID,
	status string,
	attemptID uuid.UUID,
	verifiedAt sql.NullTime,
	badgeState string,
	failedAttemptCount int,
	cooldownUntil sql.NullTime,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, selfie_status, selfie_verified_at, selfie_attempt_id, badge_state,
			selfie_failed_attempt_count, selfie_cooldown_until
		)
		VALUES ($1, $2, $3, ` + nullableAttemptID("$4") + `, $5, $6, $7)
		ON CONFLICT (user_id) DO UPDATE SET
			selfie_status = EXCLUDED.selfie_status,
			selfie_verified_at = EXCLUDED.selfie_verified_at,
			selfie_attempt_id = EXCLUDED.selfie_attempt_id,
			selfie_failed_attempt_count = EXCLUDED.selfie_failed_attempt_count,
			selfie_cooldown_until = EXCLUDED.selfie_cooldown_until,
			badge_state = CASE
				WHEN user_verification_summaries.government_id_status = 'verified'
					THEN 'government_id_verified'
				ELSE EXCLUDED.badge_state
			END,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, query, userID, status, verifiedAt, attemptID, badgeState, failedAttemptCount, cooldownUntil); err != nil {
		return nil, fmt.Errorf("update selfie verification summary failure window: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) ResetSelfieFailureWindow(ctx context.Context, userID uuid.UUID) (*models.UserVerificationSummary, error) {
	query := `
		UPDATE user_verification_summaries
		SET selfie_failed_attempt_count = 0,
		    selfie_cooldown_until = NULL,
		    updated_at = NOW()
		WHERE user_id = $1
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, query, userID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("reset selfie failure window: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) UpdateGovernmentIDSummary(
	ctx context.Context,
	userID uuid.UUID,
	status string,
	attemptID uuid.UUID,
	documentType sql.NullString,
	verifiedAt sql.NullTime,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, government_id_status, government_id_verified_at,
			government_id_attempt_id, government_id_document_type, badge_state
		)
		VALUES (
			$1, $2, $3, ` + nullableAttemptID("$4") + `, $5,
			CASE WHEN $2 = 'verified' THEN 'government_id_verified' ELSE 'none' END
		)
		ON CONFLICT (user_id) DO UPDATE SET
			government_id_status = EXCLUDED.government_id_status,
			government_id_verified_at = EXCLUDED.government_id_verified_at,
			government_id_attempt_id = EXCLUDED.government_id_attempt_id,
			government_id_document_type = EXCLUDED.government_id_document_type,
			badge_state = CASE
				WHEN EXCLUDED.government_id_status = 'verified'
					THEN 'government_id_verified'
				WHEN user_verification_summaries.selfie_status = 'verified'
					THEN 'selfie_verified'
				ELSE 'none'
			END,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, query, userID, status, verifiedAt, attemptID, documentType); err != nil {
		return nil, fmt.Errorf("update government id verification summary: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) UpsertIdentityDocument(ctx context.Context, document *models.IdentityDocument) (*models.IdentityDocument, error) {
	ensureJSONObject(&document.Metadata)
	query := `
		INSERT INTO identity_documents (
			user_id, verification_attempt_id, document_type, provider, status,
			country_code, issuer, masked_identifier, identifier_hmac,
			display_name, verified_at, expires_at, metadata
		)
		VALUES (
			:user_id, :verification_attempt_id, :document_type, :provider, :status,
			:country_code, :issuer, :masked_identifier, :identifier_hmac,
			:display_name, :verified_at, :expires_at, CAST(:metadata AS jsonb)
		)
		ON CONFLICT (user_id, document_type) WHERE status = 'active' DO UPDATE SET
			verification_attempt_id = EXCLUDED.verification_attempt_id,
			provider = EXCLUDED.provider,
			masked_identifier = EXCLUDED.masked_identifier,
			identifier_hmac = EXCLUDED.identifier_hmac,
			display_name = EXCLUDED.display_name,
			verified_at = EXCLUDED.verified_at,
			expires_at = EXCLUDED.expires_at,
			metadata = EXCLUDED.metadata,
			updated_at = NOW()
		RETURNING *`
	rows, err := r.db.NamedQueryContext(ctx, query, document)
	if err != nil {
		return nil, fmt.Errorf("upsert identity document: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		updated := &models.IdentityDocument{}
		if err := rows.StructScan(updated); err != nil {
			return nil, fmt.Errorf("scan identity document: %w", err)
		}
		return updated, nil
	}
	return nil, sql.ErrNoRows
}

func (r *VerificationRepository) GetActiveIdentityDocumentByIdentifierHMAC(ctx context.Context, identifierHMAC string) (*models.IdentityDocument, error) {
	if identifierHMAC == "" {
		return nil, nil
	}
	document := &models.IdentityDocument{}
	query := `
		SELECT *
		FROM identity_documents
		WHERE identifier_hmac = $1 AND status = 'active'
		ORDER BY verified_at DESC
		LIMIT 1`
	if err := r.db.GetContext(ctx, document, query, identifierHMAC); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get active identity document by identifier hmac: %w", err)
	}
	return document, nil
}

func (r *VerificationRepository) ListIdentityDocumentsByUserID(ctx context.Context, userID uuid.UUID) ([]models.IdentityDocument, error) {
	documents := []models.IdentityDocument{}
	query := `
		SELECT *
		FROM identity_documents
		WHERE user_id = $1
		ORDER BY verified_at DESC, created_at DESC`
	if err := r.db.SelectContext(ctx, &documents, query, userID); err != nil {
		return nil, fmt.Errorf("list identity documents by user id: %w", err)
	}
	return documents, nil
}

func (r *VerificationRepository) RevokeActiveIdentityDocuments(ctx context.Context, userID uuid.UUID, documentType string) (int64, error) {
	query := `
		UPDATE identity_documents
		SET status = 'revoked',
		    updated_at = NOW()
		WHERE user_id = $1
		  AND document_type = $2
		  AND status = 'active'`
	result, err := r.db.ExecContext(ctx, query, userID, documentType)
	if err != nil {
		return 0, fmt.Errorf("revoke active identity documents: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows, nil
}

func (r *VerificationRepository) ListArtifactsByAttemptID(ctx context.Context, attemptID uuid.UUID) ([]models.VerificationArtifact, error) {
	artifacts := []models.VerificationArtifact{}
	query := `
		SELECT *
		FROM verification_artifacts
		WHERE attempt_id = $1
		ORDER BY created_at DESC`
	if err := r.db.SelectContext(ctx, &artifacts, query, attemptID); err != nil {
		return nil, fmt.Errorf("list verification artifacts by attempt id: %w", err)
	}
	return artifacts, nil
}

func (r *VerificationRepository) GetLatestVerifiedArtifactByUserAndType(
	ctx context.Context,
	userID uuid.UUID,
	verificationType string,
	artifactType string,
) (*models.VerificationArtifact, error) {
	artifact := &models.VerificationArtifact{}
	query := `
		SELECT artifact.*
		FROM verification_artifacts artifact
		JOIN verification_attempts attempt ON attempt.id = artifact.attempt_id
		WHERE artifact.user_id = $1
		  AND attempt.user_id = $1
		  AND attempt.verification_type = $2
		  AND attempt.status = 'verified'
		  AND artifact.artifact_type = $3
		  AND artifact.deleted_at IS NULL
		ORDER BY artifact.created_at DESC
		LIMIT 1`
	if err := r.db.GetContext(ctx, artifact, query, userID, verificationType, artifactType); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get latest verified artifact by user and type: %w", err)
	}
	return artifact, nil
}

func (r *VerificationRepository) ListArtifactsDueForDeletion(ctx context.Context, limit int) ([]models.VerificationArtifact, error) {
	if limit <= 0 {
		limit = 100
	}
	artifacts := []models.VerificationArtifact{}
	query := `
		SELECT *
		FROM verification_artifacts
		WHERE delete_after IS NOT NULL
		  AND delete_after <= NOW()
		  AND deleted_at IS NULL
		ORDER BY delete_after ASC, created_at ASC
		LIMIT $1`
	if err := r.db.SelectContext(ctx, &artifacts, query, limit); err != nil {
		return nil, fmt.Errorf("list verification artifacts due for deletion: %w", err)
	}
	return artifacts, nil
}

func (r *VerificationRepository) MarkArtifactDeleted(ctx context.Context, artifactID uuid.UUID) error {
	query := `
		UPDATE verification_artifacts
		SET deleted_at = NOW()
		WHERE id = $1
		  AND deleted_at IS NULL`
	if _, err := r.db.ExecContext(ctx, query, artifactID); err != nil {
		return fmt.Errorf("mark verification artifact deleted: %w", err)
	}
	return nil
}

func (r *VerificationRepository) CreateAuditLog(ctx context.Context, log *models.VerificationAuditLog) error {
	if log.ID == uuid.Nil {
		log.ID = uuid.New()
	}
	ensureJSONObject(&log.PayloadJSON)
	query := `
		INSERT INTO verification_audit_logs (
			id, user_id, attempt_id, actor_type, actor_id, event_type,
			payload_json, client_ip, user_agent
		)
		VALUES (
			:id, :user_id, :attempt_id, :actor_type, :actor_id, :event_type,
			CAST(:payload_json AS jsonb), :client_ip, :user_agent
		)`
	if _, err := r.db.NamedExecContext(ctx, query, log); err != nil {
		return fmt.Errorf("create verification audit log: %w", err)
	}
	return nil
}

func (tx *VerificationTx) CreateAuditLog(ctx context.Context, log *models.VerificationAuditLog) error {
	if log.ID == uuid.Nil {
		log.ID = uuid.New()
	}
	ensureJSONObject(&log.PayloadJSON)
	query := `
		INSERT INTO verification_audit_logs (
			id, user_id, attempt_id, actor_type, actor_id, event_type,
			payload_json, client_ip, user_agent
		)
		VALUES (
			:id, :user_id, :attempt_id, :actor_type, :actor_id, :event_type,
			CAST(:payload_json AS jsonb), :client_ip, :user_agent
		)`
	if _, err := tx.tx.NamedExecContext(ctx, query, log); err != nil {
		return fmt.Errorf("create verification audit log: %w", err)
	}
	return nil
}

func (tx *VerificationTx) RevokeActiveIdentityDocuments(ctx context.Context, userID uuid.UUID, documentType string) (int64, error) {
	query := `
		UPDATE identity_documents
		SET status = 'revoked',
		    updated_at = NOW()
		WHERE user_id = $1
		  AND document_type = $2
		  AND status = 'active'`
	result, err := tx.tx.ExecContext(ctx, query, userID, documentType)
	if err != nil {
		return 0, fmt.Errorf("revoke active identity documents: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows, nil
}

func (tx *VerificationTx) UpdateGovernmentIDSummary(
	ctx context.Context,
	userID uuid.UUID,
	status string,
	attemptID uuid.UUID,
	documentType sql.NullString,
	verifiedAt sql.NullTime,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, government_id_status, government_id_verified_at,
			government_id_attempt_id, government_id_document_type, badge_state
		)
		VALUES (
			$1, $2, $3, ` + nullableAttemptID("$4") + `, $5,
			CASE WHEN $2 = 'verified' THEN 'government_id_verified' ELSE 'none' END
		)
		ON CONFLICT (user_id) DO UPDATE SET
			government_id_status = EXCLUDED.government_id_status,
			government_id_verified_at = EXCLUDED.government_id_verified_at,
			government_id_attempt_id = EXCLUDED.government_id_attempt_id,
			government_id_document_type = EXCLUDED.government_id_document_type,
			badge_state = CASE
				WHEN EXCLUDED.government_id_status = 'verified'
					THEN 'government_id_verified'
				WHEN user_verification_summaries.selfie_status = 'verified'
					THEN 'selfie_verified'
				ELSE 'none'
			END,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := tx.tx.GetContext(ctx, summary, query, userID, status, verifiedAt, attemptID, documentType); err != nil {
		return nil, fmt.Errorf("update government id verification summary: %w", err)
	}
	return summary, nil
}

func (tx *VerificationTx) UpdateSelfieSummary(
	ctx context.Context,
	userID uuid.UUID,
	status string,
	attemptID uuid.UUID,
	verifiedAt sql.NullTime,
	badgeState string,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, selfie_status, selfie_verified_at, selfie_attempt_id, badge_state
		)
		VALUES ($1, $2, $3, ` + nullableAttemptID("$4") + `, $5)
		ON CONFLICT (user_id) DO UPDATE SET
			selfie_status = EXCLUDED.selfie_status,
			selfie_verified_at = EXCLUDED.selfie_verified_at,
			selfie_attempt_id = EXCLUDED.selfie_attempt_id,
			badge_state = CASE
				WHEN user_verification_summaries.government_id_status = 'verified'
					THEN 'government_id_verified'
				ELSE EXCLUDED.badge_state
			END,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := tx.tx.GetContext(ctx, summary, query, userID, status, verifiedAt, attemptID, badgeState); err != nil {
		return nil, fmt.Errorf("update selfie verification summary: %w", err)
	}
	return summary, nil
}

func (tx *VerificationTx) UpsertIdentityDocument(ctx context.Context, document *models.IdentityDocument) (*models.IdentityDocument, error) {
	ensureJSONObject(&document.Metadata)
	query := `
		INSERT INTO identity_documents (
			user_id, verification_attempt_id, document_type, provider, status,
			country_code, issuer, masked_identifier, identifier_hmac,
			display_name, verified_at, expires_at, metadata
		)
		VALUES (
			:user_id, :verification_attempt_id, :document_type, :provider, :status,
			:country_code, :issuer, :masked_identifier, :identifier_hmac,
			:display_name, :verified_at, :expires_at, CAST(:metadata AS jsonb)
		)
		ON CONFLICT (user_id, document_type) WHERE status = 'active' DO UPDATE SET
			verification_attempt_id = EXCLUDED.verification_attempt_id,
			provider = EXCLUDED.provider,
			masked_identifier = EXCLUDED.masked_identifier,
			identifier_hmac = EXCLUDED.identifier_hmac,
			display_name = EXCLUDED.display_name,
			verified_at = EXCLUDED.verified_at,
			expires_at = EXCLUDED.expires_at,
			metadata = EXCLUDED.metadata,
			updated_at = NOW()
		RETURNING *`
	boundQuery, args, err := sqlx.Named(query, document)
	if err != nil {
		return nil, fmt.Errorf("bind identity document: %w", err)
	}
	boundQuery = tx.tx.Rebind(boundQuery)
	rows, err := tx.tx.QueryxContext(ctx, boundQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("upsert identity document: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		updated := &models.IdentityDocument{}
		if err := rows.StructScan(updated); err != nil {
			return nil, fmt.Errorf("scan identity document: %w", err)
		}
		return updated, nil
	}
	return nil, sql.ErrNoRows
}

func (tx *VerificationTx) CompleteGovernmentIDAttempt(
	ctx context.Context,
	id uuid.UUID,
	status string,
	score float64,
	subjectIdentifierHMAC sql.NullString,
	failureCode sql.NullString,
	reason sql.NullString,
	metadata string,
) (*models.VerificationAttempt, error) {
	ensureJSONObject(&metadata)
	query := `
		UPDATE verification_attempts
		SET status = $2,
		    score = $3,
		    subject_identifier_hmac = $4,
		    failure_code = $5,
		    reason = $6,
		    metadata = CAST($7 AS jsonb),
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING *`
	attempt := &models.VerificationAttempt{}
	if err := tx.tx.GetContext(ctx, attempt, query, id, status, score, subjectIdentifierHMAC, failureCode, reason, metadata); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("complete government id verification attempt: %w", err)
	}
	return attempt, nil
}

func ensureJSONObject(value *string) {
	if value == nil {
		return
	}
	if *value == "" {
		*value = "{}"
	}
}

func (r *VerificationRepository) GetSummaryByUserID(ctx context.Context, userID uuid.UUID) (*models.UserVerificationSummary, error) {
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, `SELECT * FROM user_verification_summaries WHERE user_id = $1`, userID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get user verification summary: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) GetOrCreateSummary(ctx context.Context, userID uuid.UUID) (*models.UserVerificationSummary, error) {
	summary, err := r.GetSummaryByUserID(ctx, userID)
	if err != nil || summary != nil {
		return summary, err
	}
	return r.UpsertSummary(ctx, &models.UserVerificationSummary{
		UserID:                    userID,
		SelfieStatus:              models.SummaryStatusNotStarted,
		GovernmentIDStatus:        models.SummaryStatusNotStarted,
		CompletedProServicesCount: 0,
		GovernmentIDRequired:      false,
		BadgeState:                models.BadgeStateNone,
	})
}

func (r *VerificationRepository) UpdateServicePolicyFields(
	ctx context.Context,
	userID uuid.UUID,
	completedProServicesCount int,
	governmentIDRequired bool,
	badgeState string,
) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, completed_pro_services_count, government_id_required, badge_state
		)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE SET
			completed_pro_services_count = EXCLUDED.completed_pro_services_count,
			government_id_required = EXCLUDED.government_id_required,
			badge_state = EXCLUDED.badge_state,
			updated_at = NOW()
		RETURNING *`
	summary := &models.UserVerificationSummary{}
	if err := r.db.GetContext(ctx, summary, query, userID, completedProServicesCount, governmentIDRequired, badgeState); err != nil {
		return nil, fmt.Errorf("update verification service policy fields: %w", err)
	}
	return summary, nil
}

func (r *VerificationRepository) UpsertSummary(ctx context.Context, summary *models.UserVerificationSummary) (*models.UserVerificationSummary, error) {
	query := `
		INSERT INTO user_verification_summaries (
			user_id, selfie_status, selfie_verified_at, selfie_attempt_id,
			government_id_status, government_id_verified_at, government_id_attempt_id,
			government_id_document_type, completed_pro_services_count, government_id_required, badge_state,
			selfie_failed_attempt_count, selfie_cooldown_until
		)
		VALUES (
			:user_id, :selfie_status, :selfie_verified_at, :selfie_attempt_id,
			:government_id_status, :government_id_verified_at, :government_id_attempt_id,
			:government_id_document_type, :completed_pro_services_count, :government_id_required, :badge_state,
			:selfie_failed_attempt_count, :selfie_cooldown_until
		)
		ON CONFLICT (user_id) DO UPDATE SET
			selfie_status = EXCLUDED.selfie_status,
			selfie_verified_at = EXCLUDED.selfie_verified_at,
			selfie_attempt_id = EXCLUDED.selfie_attempt_id,
			selfie_failed_attempt_count = EXCLUDED.selfie_failed_attempt_count,
			selfie_cooldown_until = EXCLUDED.selfie_cooldown_until,
			government_id_status = EXCLUDED.government_id_status,
			government_id_verified_at = EXCLUDED.government_id_verified_at,
			government_id_attempt_id = EXCLUDED.government_id_attempt_id,
			government_id_document_type = EXCLUDED.government_id_document_type,
			completed_pro_services_count = EXCLUDED.completed_pro_services_count,
			government_id_required = EXCLUDED.government_id_required,
			badge_state = EXCLUDED.badge_state,
			updated_at = NOW()
		RETURNING *`
	rows, err := r.db.NamedQueryContext(ctx, query, summary)
	if err != nil {
		return nil, fmt.Errorf("upsert user verification summary: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		updated := &models.UserVerificationSummary{}
		if err := rows.StructScan(updated); err != nil {
			return nil, fmt.Errorf("scan user verification summary: %w", err)
		}
		return updated, nil
	}
	return nil, sql.ErrNoRows
}

func (r *VerificationRepository) ApplyTestState(
	ctx context.Context,
	userID uuid.UUID,
	selfieStatus string,
	governmentIDStatus string,
	completedProServicesCount int,
	governmentIDRequired bool,
	badgeState string,
) (*models.UserVerificationSummary, error) {
	now := time.Now().UTC()
	summary := &models.UserVerificationSummary{
		UserID:                    userID,
		SelfieStatus:              selfieStatus,
		GovernmentIDStatus:        governmentIDStatus,
		CompletedProServicesCount: completedProServicesCount,
		GovernmentIDRequired:      governmentIDRequired,
		BadgeState:                badgeState,
	}
	if selfieStatus == models.SummaryStatusVerified {
		summary.SelfieVerifiedAt = sql.NullTime{Time: now, Valid: true}
	}
	if governmentIDStatus == models.SummaryStatusVerified {
		summary.GovernmentIDVerifiedAt = sql.NullTime{Time: now, Valid: true}
		summary.GovernmentIDDocumentType = sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}
	}
	return r.UpsertSummary(ctx, summary)
}

func (r *VerificationRepository) InsertProviderEvent(ctx context.Context, event *models.ProviderEvent) (bool, error) {
	if event.ID == uuid.Nil {
		event.ID = uuid.New()
	}
	ensureJSONObject(&event.PayloadJSON)
	query := `
		INSERT INTO provider_events (
			id, provider, event_id, attempt_id, event_type, payload_json, status, error
		)
		VALUES ($1, $2, $3, $4, $5, CAST($6 AS jsonb), $7, $8)
		ON CONFLICT (provider, event_id) DO NOTHING`
	result, err := r.db.ExecContext(
		ctx,
		query,
		event.ID,
		event.Provider,
		event.EventID,
		event.AttemptID,
		event.EventType,
		event.PayloadJSON,
		event.Status,
		event.Error,
	)
	if err != nil {
		return false, fmt.Errorf("insert provider event: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows > 0, nil
}

func (r *VerificationRepository) UpdateProviderEventStatus(ctx context.Context, provider string, eventID string, status string, errorMessage sql.NullString) error {
	query := `
		UPDATE provider_events
		SET status = $3,
		    error = $4,
		    processed_at = CASE WHEN $3 IN ('processed', 'failed', 'ignored') THEN NOW() ELSE processed_at END
		WHERE provider = $1 AND event_id = $2`
	if _, err := r.db.ExecContext(ctx, query, provider, eventID, status, errorMessage); err != nil {
		return fmt.Errorf("update provider event status: %w", err)
	}
	return nil
}

func (r *VerificationRepository) ListProviderEventsByAttemptID(ctx context.Context, attemptID uuid.UUID) ([]models.ProviderEvent, error) {
	events := []models.ProviderEvent{}
	query := `
		SELECT *
		FROM provider_events
		WHERE attempt_id = $1
		ORDER BY received_at DESC`
	if err := r.db.SelectContext(ctx, &events, query, attemptID); err != nil {
		return nil, fmt.Errorf("list provider events by attempt id: %w", err)
	}
	return events, nil
}
