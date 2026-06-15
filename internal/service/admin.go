package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/repository"
	"github.com/google/uuid"
)

var (
	ErrVerificationAttemptNotFound = errors.New("verification attempt not found")
	ErrInvalidAdminAction          = errors.New("invalid admin action")
)

// adminArtifactURLTTL is how long the presigned artifact download URLs handed to
// the admin console stay valid.
const adminArtifactURLTTL = 15 * time.Minute

const (
	auditEventAdminAttemptInspected                  = "admin.verification_attempt.inspected"
	auditEventAdminProviderRefreshRequested          = "admin.verification_attempt.provider_refresh_requested"
	auditEventAdminProviderRefreshCompleted          = "admin.verification_attempt.provider_refresh_completed"
	auditEventAdminProviderRefreshFailed             = "admin.verification_attempt.provider_refresh_failed"
	auditEventAdminGovernmentIDRevokeRequested       = "admin.government_id.revoke_requested"
	auditEventAdminGovernmentIDRevoked               = "admin.government_id.revoked"
	auditEventAdminGovernmentIDRevokeFailed          = "admin.government_id.revoke_failed"
	auditEventAdminAllVerificationsRevokeRequested   = "admin.verification.revoke_all_requested"
	auditEventAdminAllVerificationsRevoked           = "admin.verification.revoke_all"
	auditEventAdminAllVerificationsRevokeFailed      = "admin.verification.revoke_all_failed"
	auditEventAdminDuplicateOverrideApproveRequested = "admin.government_id.duplicate_override_approve_requested"
	auditEventAdminDuplicateOverrideApproved         = "admin.government_id.duplicate_override_approved"
	auditEventAdminDuplicateOverrideFailed           = "admin.government_id.duplicate_override_failed"
)

type AdminActor struct {
	ServiceName string
	ActorID     string
	Reason      string
	ClientIP    string
	UserAgent   string
}

type AdminAttemptInspection struct {
	Attempt        *models.VerificationAttempt
	Summary        *models.UserVerificationSummary
	Artifacts      []models.VerificationArtifact
	Documents      []models.IdentityDocument
	ProviderEvents []models.ProviderEvent
}

func (s *VerificationService) AdminListAttemptsForReview(
	ctx context.Context,
	userID *uuid.UUID,
	verificationType string,
	status string,
	limit int,
	offset int,
) ([]*models.VerificationAttempt, int64, error) {
	return s.repo.ListAttemptsForReview(ctx, userID, verificationType, status, limit, offset)
}

func (s *VerificationService) AdminInspectAttempt(ctx context.Context, attemptID uuid.UUID, actor AdminActor) (*AdminAttemptInspection, error) {
	if err := validateAdminActor(actor, false); err != nil {
		return nil, err
	}
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil {
		return nil, err
	}
	if attempt == nil {
		return nil, ErrVerificationAttemptNotFound
	}
	summary, err := s.GetSummary(ctx, attempt.UserID)
	if err != nil {
		return nil, err
	}
	artifacts, err := s.repo.ListArtifactsByAttemptID(ctx, attempt.ID)
	if err != nil {
		return nil, err
	}
	documents, err := s.repo.ListIdentityDocumentsByUserID(ctx, attempt.UserID)
	if err != nil {
		return nil, err
	}
	providerEvents, err := s.repo.ListProviderEventsByAttemptID(ctx, attempt.ID)
	if err != nil {
		return nil, err
	}
	if err := s.writeAdminAudit(ctx, auditEventAdminAttemptInspected, attempt, actor, map[string]any{
		"artifact_count":       len(artifacts),
		"identity_doc_count":   len(documents),
		"provider_event_count": len(providerEvents),
	}); err != nil {
		return nil, err
	}
	return &AdminAttemptInspection{
		Attempt:        attempt,
		Summary:        summary,
		Artifacts:      artifacts,
		Documents:      documents,
		ProviderEvents: providerEvents,
	}, nil
}

func (s *VerificationService) AdminRefreshAttemptProvider(ctx context.Context, attemptID uuid.UUID, actor AdminActor) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	if err := validateAdminActor(actor, true); err != nil {
		return nil, nil, err
	}
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil {
		return nil, nil, err
	}
	if attempt == nil {
		return nil, nil, ErrVerificationAttemptNotFound
	}
	beforeStatus := attempt.Status
	beforeFailureCode := nullStringValue(attempt.FailureCode)
	if err := s.writeAdminAudit(ctx, auditEventAdminProviderRefreshRequested, attempt, actor, map[string]any{
		"before_status":       beforeStatus,
		"before_failure_code": beforeFailureCode,
	}); err != nil {
		return nil, nil, err
	}
	refreshed, summary, err := s.RefreshAttempt(ctx, attempt.ID)
	if err != nil {
		_ = s.writeAdminAudit(ctx, auditEventAdminProviderRefreshFailed, attempt, actor, map[string]any{
			"before_status":       beforeStatus,
			"before_failure_code": beforeFailureCode,
			"error":               err.Error(),
		})
		return nil, nil, err
	}
	if err := s.writeAdminAudit(ctx, auditEventAdminProviderRefreshCompleted, refreshed, actor, map[string]any{
		"before_status":       beforeStatus,
		"after_status":        refreshed.Status,
		"before_failure_code": beforeFailureCode,
		"after_failure_code":  nullStringValue(refreshed.FailureCode),
	}); err != nil {
		return nil, nil, err
	}
	return refreshed, summary, nil
}

func (s *VerificationService) AdminRevokeGovernmentID(ctx context.Context, attemptID uuid.UUID, actor AdminActor) (*models.UserVerificationSummary, error) {
	if err := validateAdminActor(actor, true); err != nil {
		return nil, err
	}
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil {
		return nil, err
	}
	if attempt == nil {
		return nil, ErrVerificationAttemptNotFound
	}
	if attempt.VerificationType != models.VerificationTypeGovernmentID {
		return nil, fmt.Errorf("%w: attempt is not a government ID verification", ErrInvalidAdminAction)
	}
	requestLog, err := s.newAdminAuditLog(auditEventAdminGovernmentIDRevokeRequested, attempt, actor, map[string]any{
		"document_type": models.DocumentTypeAadhaar,
	})
	if err != nil {
		return nil, err
	}
	var summary *models.UserVerificationSummary
	var revokedCount int64
	err = s.repo.WithTx(ctx, func(tx *repository.VerificationTx) error {
		if err := tx.CreateAuditLog(ctx, requestLog); err != nil {
			return err
		}
		revokedCount, err = tx.RevokeActiveIdentityDocuments(ctx, attempt.UserID, models.DocumentTypeAadhaar)
		if err != nil {
			return err
		}
		summary, err = tx.UpdateGovernmentIDSummary(
			ctx,
			attempt.UserID,
			models.SummaryStatusRejected,
			attempt.ID,
			sql.NullString{String: models.DocumentTypeAadhaar, Valid: true},
			sql.NullTime{},
		)
		if err != nil {
			return err
		}
		completionLog, err := s.newAdminAuditLog(auditEventAdminGovernmentIDRevoked, attempt, actor, map[string]any{
			"document_type":          models.DocumentTypeAadhaar,
			"revoked_document_count": revokedCount,
			"summary_status":         summary.GovernmentIDStatus,
		})
		if err != nil {
			return err
		}
		return tx.CreateAuditLog(ctx, completionLog)
	})
	if err != nil {
		_ = s.writeAdminAudit(ctx, auditEventAdminGovernmentIDRevokeFailed, attempt, actor, map[string]any{
			"document_type": models.DocumentTypeAadhaar,
			"error":         err.Error(),
		})
		return nil, err
	}
	return summary, nil
}

// AdminRevokeAllUserVerifications revokes both the user's selfie and government
// ID verifications in a single transaction, returning the updated summary. It is
// the atomic, single-audit equivalent of issuing per-type RevokeVerification
// calls for selfie + Aadhaar.
func (s *VerificationService) AdminRevokeAllUserVerifications(ctx context.Context, userID uuid.UUID, actor AdminActor) (*models.UserVerificationSummary, error) {
	if err := validateAdminActor(actor, true); err != nil {
		return nil, err
	}
	if userID == uuid.Nil {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidAdminAction)
	}
	current, err := s.GetSummary(ctx, userID)
	if err != nil {
		return nil, err
	}

	documentType := current.GovernmentIDDocumentType
	if !documentType.Valid {
		documentType = sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}
	}
	requestLog, err := s.newAdminUserAuditLog(auditEventAdminAllVerificationsRevokeRequested, userID, actor, map[string]any{
		"before_selfie_status":        current.SelfieStatus,
		"before_government_id_status": current.GovernmentIDStatus,
	})
	if err != nil {
		return nil, err
	}

	var summary *models.UserVerificationSummary
	var revokedDocs int64
	err = s.repo.WithTx(ctx, func(tx *repository.VerificationTx) error {
		if err := tx.CreateAuditLog(ctx, requestLog); err != nil {
			return err
		}
		revokedDocs, err = tx.RevokeActiveIdentityDocuments(ctx, userID, documentType.String)
		if err != nil {
			return err
		}
		if _, err := tx.UpdateGovernmentIDSummary(
			ctx,
			userID,
			models.SummaryStatusRejected,
			nullUUIDValue(current.GovernmentIDAttemptID),
			documentType,
			sql.NullTime{},
		); err != nil {
			return err
		}
		summary, err = tx.UpdateSelfieSummary(
			ctx,
			userID,
			models.SummaryStatusRejected,
			nullUUIDValue(current.SelfieAttemptID),
			sql.NullTime{},
			models.BadgeStateNone,
		)
		if err != nil {
			return err
		}
		completionLog, err := s.newAdminUserAuditLog(auditEventAdminAllVerificationsRevoked, userID, actor, map[string]any{
			"revoked_document_count": revokedDocs,
			"selfie_status":          summary.SelfieStatus,
			"government_id_status":   summary.GovernmentIDStatus,
			"badge_state":            summary.BadgeState,
		})
		if err != nil {
			return err
		}
		return tx.CreateAuditLog(ctx, completionLog)
	})
	if err != nil {
		_ = s.writeAdminUserAudit(ctx, auditEventAdminAllVerificationsRevokeFailed, userID, actor, map[string]any{
			"error": err.Error(),
		})
		return nil, err
	}
	return summary, nil
}

func (s *VerificationService) AdminApplyManualReviewDecision(ctx context.Context, attemptID uuid.UUID, approved bool, actor AdminActor) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	if err := validateAdminActor(actor, true); err != nil {
		return nil, nil, err
	}
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil {
		return nil, nil, err
	}
	if attempt == nil {
		return nil, nil, ErrVerificationAttemptNotFound
	}

	status := models.AttemptStatusRejected
	summaryStatus := models.SummaryStatusRejected
	score := float64(0)
	reason := sql.NullString{String: strings.TrimSpace(actor.Reason), Valid: strings.TrimSpace(actor.Reason) != ""}
	if approved {
		status = models.AttemptStatusVerified
		summaryStatus = models.SummaryStatusVerified
		score = 100
		reason = sql.NullString{}
	}

	switch attempt.VerificationType {
	case models.VerificationTypeSelfieLiveness:
		updated, err := s.repo.CompleteSelfieAttempt(ctx, attempt.ID, status, score, sql.NullString{}, reason, attempt.Metadata)
		if err != nil {
			return nil, nil, err
		}
		var verifiedAt sql.NullTime
		if approved {
			verifiedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
		}
		badgeState := models.BadgeStateNone
		if approved {
			badgeState = models.BadgeStateSelfie
		}
		summary, err := s.repo.UpdateSelfieSummary(ctx, attempt.UserID, summaryStatus, attempt.ID, verifiedAt, badgeState)
		if err != nil {
			return nil, nil, err
		}
		return updated, summary, nil
	case models.VerificationTypeGovernmentID:
		updated, err := s.repo.CompleteGovernmentIDAttempt(ctx, attempt.ID, status, score, attempt.SubjectIdentifierHMAC, sql.NullString{}, reason, attempt.Metadata)
		if err != nil {
			return nil, nil, err
		}
		var verifiedAt sql.NullTime
		if approved {
			verifiedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
		}
		summary, err := s.repo.UpdateGovernmentIDSummary(
			ctx,
			attempt.UserID,
			summaryStatus,
			attempt.ID,
			attempt.DocumentType,
			verifiedAt,
		)
		if err != nil {
			return nil, nil, err
		}
		return updated, summary, nil
	default:
		return nil, nil, fmt.Errorf("%w: unsupported verification type", ErrInvalidAdminAction)
	}
}

func (s *VerificationService) AdminApproveDuplicateGovernmentID(ctx context.Context, attemptID uuid.UUID, actor AdminActor) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	if err := validateAdminActor(actor, true); err != nil {
		return nil, nil, err
	}
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil {
		return nil, nil, err
	}
	if attempt == nil {
		return nil, nil, ErrVerificationAttemptNotFound
	}
	if attempt.VerificationType != models.VerificationTypeGovernmentID {
		return nil, nil, fmt.Errorf("%w: attempt is not a government ID verification", ErrInvalidAdminAction)
	}
	if attempt.Status != models.AttemptStatusRejected || !attempt.FailureCode.Valid || attempt.FailureCode.String != "duplicate_government_id" {
		return nil, nil, fmt.Errorf("%w: only duplicate government ID rejections can be overridden", ErrInvalidAdminAction)
	}
	if !attempt.SubjectIdentifierHMAC.Valid || strings.TrimSpace(attempt.SubjectIdentifierHMAC.String) == "" {
		return nil, nil, fmt.Errorf("%w: duplicate rejection has no subject identifier hmac", ErrInvalidAdminAction)
	}

	existing, err := s.repo.GetActiveIdentityDocumentByIdentifierHMAC(ctx, attempt.SubjectIdentifierHMAC.String)
	if err != nil {
		return nil, nil, err
	}
	previousDuplicateDocumentID := ""
	if existing != nil {
		previousDuplicateDocumentID = existing.ID.String()
	}
	requestLog, err := s.newAdminAuditLog(auditEventAdminDuplicateOverrideApproveRequested, attempt, actor, map[string]any{
		"document_type":                   models.DocumentTypeAadhaar,
		"previous_duplicate_document_id":  previousDuplicateDocumentID,
		"subject_identifier_hmac_present": true,
	})
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	documentMetadata, _ := json.Marshal(map[string]any{
		"source":                         "admin_duplicate_override",
		"previous_duplicate_document_id": previousDuplicateDocumentID,
		"override_reason_recorded":       true,
	})
	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"admin_duplicate_override":       true,
		"previous_duplicate_document_id": previousDuplicateDocumentID,
		"admin_override_at":              now.Format(time.RFC3339Nano),
	})
	var completed *models.VerificationAttempt
	var summary *models.UserVerificationSummary
	err = s.repo.WithTx(ctx, func(tx *repository.VerificationTx) error {
		if err := tx.CreateAuditLog(ctx, requestLog); err != nil {
			return err
		}
		if _, err := tx.UpsertIdentityDocument(ctx, &models.IdentityDocument{
			UserID:                attempt.UserID,
			VerificationAttemptID: attempt.ID,
			DocumentType:          models.DocumentTypeAadhaar,
			Provider:              attempt.Provider,
			Status:                "active",
			CountryCode:           "IN",
			Issuer:                "UIDAI",
			IdentifierHMAC:        attempt.SubjectIdentifierHMAC,
			VerifiedAt:            now,
			Metadata:              string(documentMetadata),
		}); err != nil {
			return err
		}
		completed, err = tx.CompleteGovernmentIDAttempt(ctx, attempt.ID, models.AttemptStatusVerified, 100, attempt.SubjectIdentifierHMAC, sql.NullString{}, sql.NullString{}, metadata)
		if err != nil {
			return err
		}
		if completed == nil {
			return ErrVerificationAttemptNotFound
		}
		summary, err = tx.UpdateGovernmentIDSummary(
			ctx,
			attempt.UserID,
			models.SummaryStatusVerified,
			attempt.ID,
			sql.NullString{String: models.DocumentTypeAadhaar, Valid: true},
			sql.NullTime{Time: now, Valid: true},
		)
		if err != nil {
			return err
		}
		completionLog, err := s.newAdminAuditLog(auditEventAdminDuplicateOverrideApproved, completed, actor, map[string]any{
			"document_type":                  models.DocumentTypeAadhaar,
			"previous_duplicate_document_id": previousDuplicateDocumentID,
			"summary_status":                 summary.GovernmentIDStatus,
		})
		if err != nil {
			return err
		}
		return tx.CreateAuditLog(ctx, completionLog)
	})
	if err != nil {
		_ = s.writeAdminAudit(ctx, auditEventAdminDuplicateOverrideFailed, attempt, actor, map[string]any{
			"document_type":                  models.DocumentTypeAadhaar,
			"previous_duplicate_document_id": previousDuplicateDocumentID,
			"error":                          err.Error(),
		})
		return nil, nil, err
	}
	return completed, summary, nil
}

// AdminArtifactDownloadURL mints a short-lived presigned GET URL for a stored
// artifact so the admin console can render it inline. Returns ("", zero time)
// for artifacts purged by retention (the object no longer exists).
func (s *VerificationService) AdminArtifactDownloadURL(ctx context.Context, artifact models.VerificationArtifact) (string, time.Time, error) {
	if artifact.DeletedAt.Valid || strings.TrimSpace(artifact.ObjectKey) == "" {
		return "", time.Time{}, nil
	}
	return s.storage.PresignGetObject(ctx, artifact.Bucket, artifact.ObjectKey, adminArtifactURLTTL)
}

func validateAdminActor(actor AdminActor, reasonRequired bool) error {
	if strings.TrimSpace(actor.ActorID) == "" {
		return fmt.Errorf("%w: admin actor id is required", ErrInvalidAdminAction)
	}
	if reasonRequired && strings.TrimSpace(actor.Reason) == "" {
		return fmt.Errorf("%w: reason is required", ErrInvalidAdminAction)
	}
	return nil
}

func (s *VerificationService) writeAdminAudit(ctx context.Context, eventType string, attempt *models.VerificationAttempt, actor AdminActor, payload map[string]any) error {
	log, err := s.newAdminAuditLog(eventType, attempt, actor, payload)
	if err != nil {
		return err
	}
	return s.repo.CreateAuditLog(ctx, log)
}

func (s *VerificationService) writeAdminUserAudit(ctx context.Context, eventType string, userID uuid.UUID, actor AdminActor, payload map[string]any) error {
	log, err := s.newAdminUserAuditLog(eventType, userID, actor, payload)
	if err != nil {
		return err
	}
	return s.repo.CreateAuditLog(ctx, log)
}

// newAdminUserAuditLog builds an admin audit log keyed to a user rather than a
// single attempt (used by user-scoped actions such as revoke-all).
func (s *VerificationService) newAdminUserAuditLog(eventType string, userID uuid.UUID, actor AdminActor, payload map[string]any) (*models.VerificationAuditLog, error) {
	log, err := s.newAdminAuditLog(eventType, nil, actor, payload)
	if err != nil {
		return nil, err
	}
	log.UserID = uuid.NullUUID{UUID: userID, Valid: true}
	return log, nil
}

func nullUUIDValue(n uuid.NullUUID) uuid.UUID {
	if n.Valid {
		return n.UUID
	}
	return uuid.Nil
}

func (s *VerificationService) newAdminAuditLog(eventType string, attempt *models.VerificationAttempt, actor AdminActor, payload map[string]any) (*models.VerificationAuditLog, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["reason"] = strings.TrimSpace(actor.Reason)
	payload["service_name"] = strings.TrimSpace(actor.ServiceName)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	log := &models.VerificationAuditLog{
		ActorType:   "admin",
		ActorID:     sql.NullString{String: strings.TrimSpace(actor.ActorID), Valid: strings.TrimSpace(actor.ActorID) != ""},
		EventType:   eventType,
		PayloadJSON: string(payloadJSON),
		ClientIP:    sql.NullString{String: strings.TrimSpace(actor.ClientIP), Valid: strings.TrimSpace(actor.ClientIP) != ""},
		UserAgent:   sql.NullString{String: strings.TrimSpace(actor.UserAgent), Valid: strings.TrimSpace(actor.UserAgent) != ""},
	}
	if attempt != nil {
		log.UserID = uuid.NullUUID{UUID: attempt.UserID, Valid: true}
		log.AttemptID = uuid.NullUUID{UUID: attempt.ID, Valid: true}
	}
	return log, nil
}
