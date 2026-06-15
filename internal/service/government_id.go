package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/client"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"github.com/google/uuid"
)

const (
	governmentIDProviderFlow = "digio_digilocker_aadhaar_v1"
	defaultDigioReturnURL    = "https://vihi.app/verification/digio-return"
	faceMatchProvider        = "aws_rekognition"
)

type governmentIDOutcome struct {
	Terminal           bool
	Verified           bool
	Expired            bool
	FailureCode        string
	Reason             string
	ProviderStatus     string
	AadhaarEvidence    bool
	DigiLockerActionID string
	DigiLockerAction   client.DigioKYCAction
	Identity           governmentIdentity
}

type governmentIdentity struct {
	RawIdentifier       string
	MaskedIdentifier    string
	SubjectHMACValue    string
	SubjectHMACIsStrong bool
	DisplayName         string
	IDType              string
}

type governmentIDUserContact struct {
	CustomerIdentifier string
	IdentifierType     string
	DisplayName        string
}

func (s *VerificationService) InitiateGovernmentIDVerification(ctx context.Context, req InitiateGovernmentIDRequest) (*InitiateGovernmentIDResult, error) {
	if req.UserID == uuid.Nil {
		return nil, fmt.Errorf("user id is required")
	}
	if !req.ExplicitConsent {
		return nil, fmt.Errorf("explicit consent is required")
	}
	if strings.TrimSpace(req.ClientRequestID) == "" {
		return nil, fmt.Errorf("client request id is required")
	}
	if strings.TrimSpace(req.ConsentTextHash) == "" {
		return nil, fmt.Errorf("consent text hash is required")
	}
	if req.GeoLatitude < -90 || req.GeoLatitude > 90 || req.GeoLongitude < -180 || req.GeoLongitude > 180 {
		return nil, fmt.Errorf("valid capture location is required")
	}
	if req.GeoCapturedAtUnix <= 0 {
		return nil, fmt.Errorf("location capture timestamp is required")
	}
	if s.digio == nil {
		return nil, fmt.Errorf("Digio verification dependency is not configured")
	}
	currentSummary, err := s.GetSummary(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	if currentSummary.GovernmentIDStatus == models.SummaryStatusVerified {
		return nil, fmt.Errorf("government ID is already verified")
	}
	if currentSummary.SelfieStatus != models.SummaryStatusVerified {
		return nil, ErrSelfieRequiredForGovernmentID
	}
	userContact, err := s.governmentIDUserContact(ctx, req.UserID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	consentVersion := strings.TrimSpace(req.ConsentVersion)
	if consentVersion == "" {
		consentVersion = s.cfg.Verification.ConsentVersion
	}
	metadataBytes, _ := json.Marshal(map[string]any{
		"client_request_id":  req.ClientRequestID,
		"government_id_type": models.DocumentTypeAadhaar,
		"method":             "digilocker",
	})
	attempt, err := s.repo.CreateAttempt(ctx, &models.VerificationAttempt{
		UserID:           req.UserID,
		VerificationType: models.VerificationTypeGovernmentID,
		Provider:         models.ProviderDigio,
		ProviderFlow:     governmentIDProviderFlow,
		Status:           models.AttemptStatusCreated,
		DocumentType:     sql.NullString{String: models.DocumentTypeAadhaar, Valid: true},
		ConsentVersion:   consentVersion,
		ConsentTextHash:  req.ConsentTextHash,
		ConsentedAt:      time.Unix(req.ConsentedAtUnix, 0).UTC(),
		DeviceID:         sql.NullString{String: req.DeviceID, Valid: strings.TrimSpace(req.DeviceID) != ""},
		GeoLat:           sql.NullFloat64{Float64: req.GeoLatitude, Valid: true},
		GeoLng:           sql.NullFloat64{Float64: req.GeoLongitude, Valid: true},
		GeoAccuracyM:     sql.NullFloat64{Float64: req.GeoAccuracyMeters, Valid: req.GeoAccuracyMeters > 0},
		GeoCapturedAt:    sql.NullTime{Time: time.Unix(req.GeoCapturedAtUnix, 0).UTC(), Valid: true},
		Metadata:         string(metadataBytes),
		ExpiresAt:        sql.NullTime{Time: now.Add(s.cfg.Verification.AttemptTTL), Valid: true},
	})
	if err != nil {
		return nil, err
	}
	// Close any earlier still-open Aadhaar attempts so retries don't pile up.
	if _, err := s.repo.SupersedeOpenAttempts(ctx, req.UserID, models.VerificationTypeGovernmentID, attempt.ID, supersededFailureCode, "Replaced by a newer Aadhaar verification attempt"); err != nil {
		return nil, err
	}
	_, _ = s.repo.UpdateGovernmentIDSummary(ctx, req.UserID, models.SummaryStatusPending, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})

	referenceID := "VIHI_" + strings.ReplaceAll(attempt.ID.String(), "-", "")
	transactionID := digioSafeReference(req.ClientRequestID)
	if transactionID == "" {
		transactionID = referenceID
	}
	customerIdentifier := userContact.CustomerIdentifier
	resp, err := s.digio.CreateDigiLockerKYC(ctx, client.CreateDigiLockerKYCRequest{
		CustomerIdentifier: customerIdentifier,
		CustomerName:       userContact.DisplayName,
		TemplateName:       s.cfg.Digio.DigiLockerTemplateName,
		ReferenceID:        referenceID,
		TransactionID:      transactionID,
		ExpireInDays:       1,
		NotifyCustomer:     false,
	})
	if err != nil {
		_ = s.repo.UpdateAttemptStatus(ctx, attempt.ID, models.AttemptStatusRejected, sql.NullString{String: "digio_create_failed", Valid: true}, sql.NullString{String: err.Error(), Valid: true})
		_, _ = s.repo.UpdateGovernmentIDSummary(ctx, req.UserID, models.SummaryStatusRejected, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
		return nil, err
	}
	if strings.TrimSpace(resp.ID) == "" || strings.TrimSpace(resp.AccessToken.ID) == "" {
		reason := "Digio did not return a request id and gateway token"
		_ = s.repo.UpdateAttemptStatus(ctx, attempt.ID, models.AttemptStatusRejected, sql.NullString{String: "digio_gateway_token_missing", Valid: true}, sql.NullString{String: reason, Valid: true})
		_, _ = s.repo.UpdateGovernmentIDSummary(ctx, req.UserID, models.SummaryStatusRejected, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
		return nil, fmt.Errorf("%s", reason)
	}

	returnURL := normalizeReturnURL(req.ReturnURL)
	gatewayURL := s.digio.GatewayURL(resp.ID, resp.AccessToken.ID, customerIdentifier, returnURL)
	gatewayExpiresAt := parseDigioTime(resp.AccessToken.ValidTill)
	if gatewayExpiresAt.IsZero() {
		gatewayExpiresAt = now.Add(24 * time.Hour)
	}
	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"digio_request_id":               resp.ID,
		"digio_reference_id":             resp.ReferenceID,
		"digio_transaction_id":           resp.TransactionID,
		"digio_status":                   resp.Status,
		"digio_template_id":              resp.TemplateID,
		"digio_workflow_name":            resp.WorkflowName,
		"digio_access_token_expires_at":  resp.AccessToken.ValidTill,
		"digio_customer_identifier_type": userContact.IdentifierType,
		"digio_customer_identifier_hmac": s.hmacSHA256Hex("digio_customer_identifier:" + customerIdentifier),
	})
	attempt, err = s.repo.UpdateGovernmentAttemptProviderState(
		ctx,
		attempt.ID,
		models.AttemptStatusProcessing,
		referenceID,
		resp.ID,
		resp.TemplateID,
		gatewayURL,
		sql.NullTime{Time: gatewayExpiresAt.UTC(), Valid: true},
		metadata,
	)
	if err != nil {
		return nil, err
	}
	return &InitiateGovernmentIDResult{
		Attempt:             attempt,
		GatewayURL:          gatewayURL,
		GatewayURLExpiresAt: gatewayExpiresAt.Unix(),
	}, nil
}

func (s *VerificationService) refreshGovernmentIDAttempt(ctx context.Context, attempt *models.VerificationAttempt) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	if attempt.Status == models.AttemptStatusVerified ||
		attempt.Status == models.AttemptStatusRejected ||
		attempt.Status == models.AttemptStatusExpired ||
		attempt.Status == models.AttemptStatusCancelled {
		summary, err := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, err
	}
	if attempt.AnalysisJobID.Valid && strings.TrimSpace(attempt.AnalysisJobID.String) != "" {
		return s.FinalizeGovernmentIDFaceMatchJob(ctx, attempt.AnalysisJobID.String)
	}
	if attempt.ExpiresAt.Valid && time.Now().UTC().After(attempt.ExpiresAt.Time) {
		_ = s.repo.UpdateAttemptStatus(ctx, attempt.ID, models.AttemptStatusExpired, sql.NullString{String: "attempt_expired", Valid: true}, sql.NullString{String: "government ID verification attempt expired", Valid: true})
		summary, err := s.repo.UpdateGovernmentIDSummary(ctx, attempt.UserID, models.SummaryStatusExpired, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
		refreshed, _ := s.GetAttempt(ctx, attempt.ID)
		if err != nil {
			return refreshed, summary, err
		}
		return refreshed, summary, s.publishGovernmentIDStatusChanged(ctx, refreshed, summary, "attempt_expired")
	}
	if s.digio == nil || !attempt.ProviderRequestID.Valid || strings.TrimSpace(attempt.ProviderRequestID.String) == "" {
		summary, err := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, err
	}

	resp, err := s.digio.GetKYCResponse(ctx, attempt.ProviderRequestID.String)
	if err != nil {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}
	outcome := s.evaluateDigioGovernmentIDResponse(resp)
	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"digio_status":            outcome.ProviderStatus,
		"digio_last_status_check": time.Now().UTC().Format(time.RFC3339Nano),
		"digio_aadhaar_evidence":  outcome.AadhaarEvidence,
		"digio_action_id":         outcome.DigiLockerActionID,
	})
	if !outcome.Terminal {
		updated, updateErr := s.repo.UpdateGovernmentAttemptProviderState(
			ctx,
			attempt.ID,
			models.AttemptStatusProcessing,
			nullStringValue(attempt.ProviderReferenceID),
			nullStringValue(attempt.ProviderRequestID),
			nullStringValue(attempt.ProviderWorkflowID),
			nullStringValue(attempt.ProviderURL),
			attempt.ProviderURLExpiresAt,
			metadata,
		)
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		if updateErr != nil {
			return attempt, summary, updateErr
		}
		return updated, summary, summaryErr
	}

	if outcome.Verified {
		return s.startGovernmentIDFaceMatch(ctx, attempt, outcome, metadata)
	}
	status := models.AttemptStatusRejected
	summaryStatus := models.SummaryStatusRejected
	if outcome.Expired {
		status = models.AttemptStatusExpired
		summaryStatus = models.SummaryStatusExpired
	}
	failureCode := sql.NullString{String: outcome.FailureCode, Valid: outcome.FailureCode != ""}
	reason := sql.NullString{String: outcome.Reason, Valid: outcome.Reason != ""}
	completed, err := s.repo.CompleteGovernmentIDAttempt(ctx, attempt.ID, status, 0, sql.NullString{}, failureCode, reason, metadata)
	if err != nil {
		return nil, nil, err
	}
	summary, err := s.repo.UpdateGovernmentIDSummary(ctx, attempt.UserID, summaryStatus, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
	if err != nil {
		return completed, summary, err
	}
	return completed, summary, s.publishGovernmentIDStatusChanged(ctx, completed, summary, outcome.FailureCode)
}

func (s *VerificationService) HandleDigioWebhook(ctx context.Context, input DigioWebhookInput) (*DigioWebhookResult, error) {
	eventID := strings.TrimSpace(input.EventID)
	if eventID == "" {
		return nil, fmt.Errorf("digio webhook event id is required")
	}
	eventType := strings.TrimSpace(input.EventType)
	if eventType == "" {
		eventType = "unknown"
	}
	payloadJSON := strings.TrimSpace(input.PayloadJSON)
	if payloadJSON == "" {
		payloadJSON = "{}"
	}
	result := &DigioWebhookResult{EventID: eventID}

	var attempt *models.VerificationAttempt
	providerRequestID := strings.TrimSpace(input.ProviderRequestID)
	if providerRequestID != "" {
		found, err := s.repo.GetAttemptByProviderRequestID(ctx, models.ProviderDigio, providerRequestID)
		if err != nil {
			return nil, err
		}
		attempt = found
		result.AttemptFound = attempt != nil
	}

	providerEvent := &models.ProviderEvent{
		Provider:    models.ProviderDigio,
		EventID:     eventID,
		EventType:   eventType,
		PayloadJSON: payloadJSON,
		Status:      "received",
	}
	if attempt != nil {
		providerEvent.AttemptID = uuid.NullUUID{UUID: attempt.ID, Valid: true}
	} else {
		providerEvent.Status = "ignored"
		providerEvent.Error = sql.NullString{String: "matching verification attempt not found", Valid: true}
	}
	inserted, err := s.repo.InsertProviderEvent(ctx, providerEvent)
	if err != nil {
		return nil, err
	}
	if !inserted {
		result.Duplicate = true
		return result, nil
	}
	if attempt == nil {
		return result, nil
	}
	if attempt.VerificationType != models.VerificationTypeGovernmentID || attempt.Provider != models.ProviderDigio {
		_ = s.repo.UpdateProviderEventStatus(
			ctx,
			models.ProviderDigio,
			eventID,
			"ignored",
			sql.NullString{String: "event does not belong to a Digio government ID attempt", Valid: true},
		)
		return result, nil
	}

	_, _, err = s.refreshGovernmentIDAttempt(ctx, attempt)
	if err != nil {
		_ = s.repo.UpdateProviderEventStatus(ctx, models.ProviderDigio, eventID, "failed", sql.NullString{String: err.Error(), Valid: true})
		return result, err
	}
	if err := s.repo.UpdateProviderEventStatus(ctx, models.ProviderDigio, eventID, "processed", sql.NullString{}); err != nil {
		return result, err
	}
	result.Processed = true
	return result, nil
}

func (s *VerificationService) startGovernmentIDFaceMatch(ctx context.Context, attempt *models.VerificationAttempt, outcome governmentIDOutcome, metadata string) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	if attempt.AnalysisJobID.Valid && strings.TrimSpace(attempt.AnalysisJobID.String) != "" {
		return s.FinalizeGovernmentIDFaceMatchJob(ctx, attempt.AnalysisJobID.String)
	}
	if s.storage == nil || s.ai == nil {
		return nil, nil, fmt.Errorf("government ID face match dependencies are not configured")
	}
	selfieArtifact, err := s.repo.GetLatestVerifiedArtifactByUserAndType(ctx, attempt.UserID, models.VerificationTypeSelfieLiveness, models.ArtifactTypeSelfieImage)
	if err != nil {
		return nil, nil, err
	}
	if selfieArtifact == nil {
		return s.rejectGovernmentIDAttempt(ctx, attempt, metadata, "selfie_artifact_missing", "Verified selfie image was not available for Aadhaar face match")
	}
	portraitBytes, portraitContentType, err := aadhaarPortraitFromDigioOutcome(outcome)
	if err != nil {
		return s.rejectGovernmentIDAttempt(ctx, attempt, metadata, "aadhaar_portrait_missing", err.Error())
	}
	portraitArtifact, err := s.storage.PutVerificationArtifact(ctx, attempt.ID, models.ArtifactTypeAadhaarPortrait, portraitContentType, portraitBytes)
	if err != nil {
		return nil, nil, err
	}
	portraitArtifact.AttemptID = attempt.ID
	portraitArtifact.UserID = attempt.UserID
	portraitArtifact.DeleteAfter = sql.NullTime{Time: time.Now().UTC().Add(s.cfg.Verification.DigioArtifactRetention), Valid: true}
	portraitArtifact.Metadata = mergeAttemptMetadata("", map[string]any{
		"source":           "digio_digilocker",
		"digio_request_id": nullStringValue(attempt.ProviderRequestID),
		"digio_action_id":  outcome.DigiLockerActionID,
		"artifact_role":    "aadhaar_portrait",
	})
	createdPortrait, err := s.repo.CreateArtifact(ctx, portraitArtifact)
	if err != nil {
		return nil, nil, err
	}
	faceMatchMetadata := mergeAttemptMetadata(metadata, map[string]any{
		"digio_identity": map[string]any{
			"masked_identifier":      outcome.Identity.MaskedIdentifier,
			"subject_hmac":           outcome.Identity.SubjectHMACValue,
			"subject_hmac_is_strong": outcome.Identity.SubjectHMACIsStrong,
			"display_name":           outcome.Identity.DisplayName,
			"id_type":                outcome.Identity.IDType,
			"digio_action_id":        outcome.DigiLockerActionID,
		},
		"face_match_provider":       faceMatchProvider,
		"face_match_min_similarity": s.cfg.AI.GovernmentIDFaceMatchMinSimilarity,
		"aadhaar_portrait_artifact": createdPortrait.ID.String(),
		"selfie_artifact":           selfieArtifact.ID.String(),
	})
	metadataJSON := mergeAttemptMetadata("", map[string]any{
		"digio_request_id":          nullStringValue(attempt.ProviderRequestID),
		"digio_action_id":           outcome.DigiLockerActionID,
		"document_type":             models.DocumentTypeAadhaar,
		"face_match_min_similarity": s.cfg.AI.GovernmentIDFaceMatchMinSimilarity,
	})
	job, err := s.ai.CreateGovernmentIDFaceMatchJob(ctx, client.CreateGovernmentIDFaceMatchJobRequest{
		AttemptID:                 attempt.ID.String(),
		UserID:                    attempt.UserID.String(),
		SelfieArtifactID:          selfieArtifact.ID.String(),
		AadhaarPortraitArtifactID: createdPortrait.ID.String(),
		SelfieBucket:              selfieArtifact.Bucket,
		SelfieObjectKey:           selfieArtifact.ObjectKey,
		AadhaarPortraitBucket:     createdPortrait.Bucket,
		AadhaarPortraitObjectKey:  createdPortrait.ObjectKey,
		Provider:                  faceMatchProvider,
		MinSimilarity:             s.cfg.AI.GovernmentIDFaceMatchMinSimilarity,
		MetadataJSON:              metadataJSON,
		ClientRequestID:           attempt.ID.String(),
	})
	if err != nil {
		return nil, nil, err
	}
	updated, err := s.repo.UpdateAttemptAnalysisJob(ctx, attempt.ID, models.AttemptStatusProcessing, job.ID, faceMatchMetadata)
	if err != nil {
		return nil, nil, err
	}
	summary, err := s.GetSummary(ctx, attempt.UserID)
	return updated, summary, err
}

func (s *VerificationService) rejectGovernmentIDAttempt(ctx context.Context, attempt *models.VerificationAttempt, metadata string, failureCode string, reasonText string) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	completed, err := s.repo.CompleteGovernmentIDAttempt(
		ctx,
		attempt.ID,
		models.AttemptStatusRejected,
		0,
		sql.NullString{},
		sql.NullString{String: failureCode, Valid: failureCode != ""},
		sql.NullString{String: reasonText, Valid: reasonText != ""},
		metadata,
	)
	if err != nil {
		return nil, nil, err
	}
	summary, err := s.repo.UpdateGovernmentIDSummary(ctx, attempt.UserID, models.SummaryStatusRejected, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
	if err != nil {
		return completed, summary, err
	}
	return completed, summary, s.publishGovernmentIDStatusChanged(ctx, completed, summary, failureCode)
}

func (s *VerificationService) completeGovernmentIDVerified(ctx context.Context, attempt *models.VerificationAttempt, outcome governmentIDOutcome, metadata string) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	subjectHMAC := sql.NullString{String: outcome.Identity.SubjectHMACValue, Valid: outcome.Identity.SubjectHMACValue != ""}
	if outcome.Identity.SubjectHMACIsStrong && subjectHMAC.Valid {
		existing, err := s.repo.GetActiveIdentityDocumentByIdentifierHMAC(ctx, subjectHMAC.String)
		if err != nil {
			return nil, nil, err
		}
		if existing != nil && existing.UserID != attempt.UserID {
			rejectMetadata := mergeAttemptMetadata(metadata, map[string]any{"duplicate_identity_document_id": existing.ID.String()})
			completed, completeErr := s.repo.CompleteGovernmentIDAttempt(
				ctx,
				attempt.ID,
				models.AttemptStatusRejected,
				0,
				subjectHMAC,
				sql.NullString{String: "duplicate_government_id", Valid: true},
				sql.NullString{String: "government ID is already verified on another account", Valid: true},
				rejectMetadata,
			)
			if completeErr != nil {
				return nil, nil, completeErr
			}
			summary, summaryErr := s.repo.UpdateGovernmentIDSummary(ctx, attempt.UserID, models.SummaryStatusRejected, attempt.ID, sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
			if summaryErr != nil {
				return completed, summary, summaryErr
			}
			return completed, summary, s.publishGovernmentIDStatusChanged(ctx, completed, summary, "duplicate_government_id")
		}
	}

	now := time.Now().UTC()
	documentMetadata, _ := json.Marshal(map[string]any{
		"source":                 "digio_digilocker",
		"digio_request_id":       nullStringValue(attempt.ProviderRequestID),
		"digio_action_id":        outcome.DigiLockerActionID,
		"id_type":                outcome.Identity.IDType,
		"subject_hmac_is_strong": outcome.Identity.SubjectHMACIsStrong,
	})
	_, err := s.repo.UpsertIdentityDocument(ctx, &models.IdentityDocument{
		UserID:                attempt.UserID,
		VerificationAttemptID: attempt.ID,
		DocumentType:          models.DocumentTypeAadhaar,
		Provider:              models.ProviderDigio,
		Status:                "active",
		CountryCode:           "IN",
		Issuer:                "UIDAI",
		MaskedIdentifier:      sql.NullString{String: outcome.Identity.MaskedIdentifier, Valid: outcome.Identity.MaskedIdentifier != ""},
		IdentifierHMAC:        subjectHMAC,
		DisplayName:           sql.NullString{String: outcome.Identity.DisplayName, Valid: outcome.Identity.DisplayName != ""},
		VerifiedAt:            now,
		Metadata:              string(documentMetadata),
	})
	if err != nil {
		return nil, nil, err
	}
	completed, err := s.repo.CompleteGovernmentIDAttempt(ctx, attempt.ID, models.AttemptStatusVerified, 100, subjectHMAC, sql.NullString{}, sql.NullString{}, metadata)
	if err != nil {
		return nil, nil, err
	}
	summary, err := s.repo.UpdateGovernmentIDSummary(
		ctx,
		attempt.UserID,
		models.SummaryStatusVerified,
		attempt.ID,
		sql.NullString{String: models.DocumentTypeAadhaar, Valid: true},
		sql.NullTime{Time: now, Valid: true},
	)
	if err != nil {
		return completed, summary, err
	}
	return completed, summary, s.publishGovernmentIDStatusChanged(ctx, completed, summary, "")
}

func (s *VerificationService) publishGovernmentIDStatusChanged(ctx context.Context, attempt *models.VerificationAttempt, summary *models.UserVerificationSummary, failureCode string) error {
	if s.events == nil || attempt == nil || summary == nil {
		return nil
	}
	status := summary.GovernmentIDStatus
	if strings.TrimSpace(status) == "" {
		status = attempt.Status
	}
	documentType := models.DocumentTypeAadhaar
	if summary.GovernmentIDDocumentType.Valid && strings.TrimSpace(summary.GovernmentIDDocumentType.String) != "" {
		documentType = strings.TrimSpace(summary.GovernmentIDDocumentType.String)
	}
	return s.events.PublishGovernmentIDStatusChanged(ctx, GovernmentIDStatusChangedEvent{
		EventID:      "government_id:" + attempt.ID.String() + ":" + status,
		UserID:       attempt.UserID,
		AttemptID:    attempt.ID,
		Status:       status,
		FailureCode:  failureCode,
		DocumentType: documentType,
		OccurredAt:   time.Now().UTC(),
	})
}

func (s *VerificationService) FinalizeGovernmentIDFaceMatchJob(ctx context.Context, jobID string) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return nil, nil, fmt.Errorf("government ID face match job id is required")
	}
	if s.ai == nil {
		return nil, nil, fmt.Errorf("AI verification dependency is not configured")
	}
	attempt, err := s.repo.GetAttemptByAnalysisJobID(ctx, jobID)
	if err != nil || attempt == nil {
		return attempt, nil, err
	}
	if attempt.VerificationType != models.VerificationTypeGovernmentID {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}
	if attempt.Status != models.AttemptStatusProcessing {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		if summaryErr != nil {
			return attempt, summary, summaryErr
		}
		return attempt, summary, s.publishGovernmentIDStatusChanged(ctx, attempt, summary, nullStringValue(attempt.FailureCode))
	}
	job, err := s.ai.GetGovernmentIDFaceMatchJob(ctx, jobID)
	if err != nil {
		return attempt, nil, err
	}
	if job.Status == "queued" || job.Status == "processing" {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}
	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"face_match_job_id":                  job.ID,
		"face_match_job_status":              job.Status,
		"face_match_decision":                job.Decision,
		"face_match_similarity":              job.Similarity,
		"face_match_selfie_face_count":       job.SelfieFaceCount,
		"face_match_aadhaar_face_count":      job.AadhaarFaceCount,
		"face_match_selfie_face_confidence":  job.SelfieFaceConfidence,
		"face_match_aadhaar_face_confidence": job.AadhaarFaceConfidence,
		"face_match_min_similarity":          s.cfg.AI.GovernmentIDFaceMatchMinSimilarity,
	})
	if job.Status == "succeeded" &&
		job.Decision == "pass" &&
		job.Similarity >= s.cfg.AI.GovernmentIDFaceMatchMinSimilarity &&
		job.SelfieFaceCount == 1 &&
		job.AadhaarFaceCount == 1 {
		outcome := governmentIDOutcome{
			Verified:           true,
			DigiLockerActionID: stringFromAttemptMetadata(attempt.Metadata, "digio_identity", "digio_action_id"),
			Identity:           governmentIdentityFromAttemptMetadata(attempt.Metadata),
		}
		return s.completeGovernmentIDVerified(ctx, attempt, outcome, metadata)
	}
	failureCode := "aadhaar_face_match_failed"
	reason := "Aadhaar photo did not match the verified selfie"
	if job.FailureCode != "" {
		failureCode = job.FailureCode
	}
	if len(job.FailureReasons) > 0 {
		reason = strings.Join(job.FailureReasons, "; ")
	} else if job.Status == "failed" && strings.TrimSpace(job.ErrorMessage) != "" {
		failureCode = "face_match_analysis_failed"
		reason = job.ErrorMessage
	}
	return s.rejectGovernmentIDAttempt(ctx, attempt, metadata, failureCode, reason)
}

func (s *VerificationService) evaluateDigioGovernmentIDResponse(resp *client.DigioKYCResponse) governmentIDOutcome {
	outcome := governmentIDOutcome{
		ProviderStatus: strings.ToLower(strings.TrimSpace(resp.Status)),
		FailureCode:    "digio_verification_failed",
		Reason:         "Aadhaar DigiLocker verification failed",
	}
	for _, action := range resp.Actions {
		if strings.EqualFold(strings.TrimSpace(action.Type), "digilocker") {
			outcome.DigiLockerActionID = action.ID
			status := strings.ToLower(strings.TrimSpace(action.Status))
			if status == "failed" || status == "rejected" {
				outcome.Terminal = true
				outcome.FailureCode = "digilocker_action_failed"
				outcome.Reason = "DigiLocker Aadhaar action failed"
				return outcome
			}
			if status == "expired" {
				outcome.Terminal = true
				outcome.Expired = true
				outcome.FailureCode = "digilocker_action_expired"
				outcome.Reason = "DigiLocker Aadhaar action expired"
				return outcome
			}
			if status == "success" || status == "approved" {
				identity := s.identityFromDigioAction(action)
				outcome.AadhaarEvidence = true
				outcome.Identity = identity
				if identity.IDType == "" {
					outcome.Identity.IDType = "AADHAAR"
				}
				outcome.Terminal = true
				outcome.Verified = true
				outcome.FailureCode = ""
				outcome.Reason = ""
				outcome.DigiLockerAction = action
				return outcome
			}
		}
	}
	switch outcome.ProviderStatus {
	case "approved":
		outcome.Terminal = true
		outcome.Verified = false
		outcome.FailureCode = "aadhaar_evidence_missing"
		outcome.Reason = "Digio approved the request but Aadhaar DigiLocker evidence was not available"
	case "rejected", "failed", "skipped":
		outcome.Terminal = true
	case "expired":
		outcome.Terminal = true
		outcome.Expired = true
		outcome.FailureCode = "digio_request_expired"
		outcome.Reason = "Digio Aadhaar verification request expired"
	default:
		outcome.Terminal = false
	}
	return outcome
}

func (s *VerificationService) identityFromDigioAction(action client.DigioKYCAction) governmentIdentity {
	candidates := []map[string]any{action.IDCardDataResponse, action.IDCardData, action.ActionData, action.ValidationResult, action.Raw}
	var identity governmentIdentity
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if identity.IDType == "" {
			identity.IDType = firstStringByKeys(candidate, "id_type", "document_type")
		}
		if identity.RawIdentifier == "" {
			identity.RawIdentifier = firstStringByKeys(candidate, "id_no", "aadhaar_number", "aadhaar_no", "uid", "masked_aadhaar", "masked_identifier")
		}
		if identity.DisplayName == "" {
			identity.DisplayName = firstStringByKeys(candidate, "name", "customer_name", "full_name")
		}
	}
	if identity.IDType == "" || strings.Contains(strings.ToLower(identity.IDType), "aadhaar") {
		identity.IDType = "AADHAAR"
	}
	identity.MaskedIdentifier, identity.SubjectHMACValue, identity.SubjectHMACIsStrong = s.aadhaarIdentifierProtection(identity.RawIdentifier)
	return identity
}

func (s *VerificationService) hmacSHA256Hex(value string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(s.cfg.Verification.HMACSecret)))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *VerificationService) aadhaarIdentifierProtection(raw string) (masked string, subjectHMAC string, strong bool) {
	normalized := strings.ToUpper(strings.TrimSpace(raw))
	digits := onlyDigits(normalized)
	if len(digits) >= 12 {
		last12 := digits[len(digits)-12:]
		return "XXXXXXXX" + last12[8:], s.hmacSHA256Hex("aadhaar:" + last12), true
	}
	if len(digits) >= 4 {
		last4 := digits[len(digits)-4:]
		return "XXXXXXXX" + last4, s.hmacSHA256Hex("aadhaar_last4:" + last4), false
	}
	return "", "", false
}

func firstStringByKeys(payload map[string]any, keys ...string) string {
	wanted := map[string]struct{}{}
	for _, key := range keys {
		wanted[strings.ToLower(key)] = struct{}{}
	}
	if found := firstStringByKeysRecursive(payload, wanted, 0); found != "" {
		return strings.TrimSpace(found)
	}
	return ""
}

func firstStringByKeysRecursive(value any, keys map[string]struct{}, depth int) string {
	if depth > 6 || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if _, ok := keys[strings.ToLower(key)]; ok {
				if text, ok := child.(string); ok && strings.TrimSpace(text) != "" {
					return text
				}
			}
		}
		for _, child := range typed {
			if found := firstStringByKeysRecursive(child, keys, depth+1); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range typed {
			if found := firstStringByKeysRecursive(child, keys, depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

func onlyDigits(value string) string {
	var builder strings.Builder
	for _, r := range value {
		if r >= '0' && r <= '9' {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func (s *VerificationService) governmentIDUserContact(ctx context.Context, userID uuid.UUID) (*governmentIDUserContact, error) {
	if s.user == nil {
		return nil, fmt.Errorf("user contact lookup is not configured")
	}
	user, err := s.user.GetUserContact(ctx, userID)
	if err != nil {
		return nil, err
	}
	contact := &governmentIDUserContact{
		DisplayName: strings.TrimSpace(user.DisplayName),
	}
	if contact.DisplayName == "" {
		contact.DisplayName = strings.TrimSpace(user.Username)
	}
	if contact.DisplayName == "" {
		contact.DisplayName = "ViHi user"
	}
	if phone := strings.TrimSpace(user.Phone); phone != "" {
		contact.CustomerIdentifier = digioPhoneCustomerIdentifier(phone)
		contact.IdentifierType = "phone"
		return contact, nil
	}
	if email := strings.TrimSpace(user.Email); email != "" {
		contact.CustomerIdentifier = email
		contact.IdentifierType = "email"
		return contact, nil
	}
	return nil, fmt.Errorf("Aadhaar verification requires a verified phone number or email on your account")
}

var digioReferenceSanitizer = regexp.MustCompile(`[^0-9A-Za-z_\-/]`)

func digioPhoneCustomerIdentifier(phone string) string {
	trimmed := strings.TrimSpace(phone)
	digits := digitString(trimmed)
	if len(digits) == 10 {
		return digits
	}
	if len(digits) == 11 && strings.HasPrefix(digits, "0") {
		return digits[1:]
	}
	if len(digits) == 12 && strings.HasPrefix(digits, "91") {
		return digits[2:]
	}
	return trimmed
}

func digitString(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		if r >= '0' && r <= '9' {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func digioSafeReference(value string) string {
	cleaned := digioReferenceSanitizer.ReplaceAllString(strings.TrimSpace(value), "_")
	cleaned = strings.Trim(cleaned, "_-/")
	if len(cleaned) > 64 {
		cleaned = cleaned[:64]
	}
	return cleaned
}

func normalizeReturnURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultDigioReturnURL
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return defaultDigioReturnURL
	}
	if parsed.Scheme == "https" || parsed.Scheme == "vihi" {
		return trimmed
	}
	return defaultDigioReturnURL
}

func parseDigioTime(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return parsed.UTC()
		}
	}
	if loc, err := time.LoadLocation("Asia/Kolkata"); err == nil {
		if parsed, parseErr := time.ParseInLocation("2006-01-02 15:04:05", trimmed, loc); parseErr == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func aadhaarPortraitFromDigioOutcome(outcome governmentIDOutcome) ([]byte, string, error) {
	candidates := []map[string]any{
		outcome.DigiLockerAction.IDCardDataResponse,
		outcome.DigiLockerAction.IDCardData,
		outcome.DigiLockerAction.ActionData,
		outcome.DigiLockerAction.ValidationResult,
		outcome.DigiLockerAction.Raw,
	}
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if raw := firstImageStringByKeysRecursive(candidate, 0); raw != "" {
			body, contentType, err := decodeImageString(raw)
			if err == nil {
				return body, contentType, nil
			}
		}
	}
	return nil, "", fmt.Errorf("Aadhaar photo was not available in the DigiLocker response")
}

func firstImageStringByKeysRecursive(value any, depth int) string {
	if depth > 8 || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if isLikelyPortraitKey(key) {
				if text, ok := child.(string); ok && strings.TrimSpace(text) != "" {
					return strings.TrimSpace(text)
				}
			}
		}
		for _, child := range typed {
			if found := firstImageStringByKeysRecursive(child, depth+1); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range typed {
			if found := firstImageStringByKeysRecursive(child, depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

func isLikelyPortraitKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	switch normalized {
	case "photo", "photograph", "profile_photo", "profile_image", "portrait", "face_image", "aadhaar_photo", "aadhaar_image", "image", "photo_base64":
		return true
	default:
		return strings.Contains(normalized, "photo") || strings.Contains(normalized, "portrait")
	}
}

func decodeImageString(raw string) ([]byte, string, error) {
	trimmed := strings.TrimSpace(raw)
	contentType := ""
	if strings.HasPrefix(trimmed, "data:") {
		header, payload, ok := strings.Cut(trimmed, ",")
		if !ok || !strings.Contains(header, ";base64") {
			return nil, "", fmt.Errorf("unsupported image data URL")
		}
		contentType = strings.TrimPrefix(strings.Split(strings.TrimPrefix(header, "data:"), ";")[0], "data:")
		trimmed = payload
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, "", err
	}
	detected := detectImageContentType(decoded)
	if detected == "" {
		return nil, "", fmt.Errorf("unsupported portrait image format")
	}
	if contentType != "" && contentType != detected {
		return nil, "", fmt.Errorf("portrait image content type mismatch")
	}
	return decoded, detected, nil
}

func detectImageContentType(body []byte) string {
	if len(body) >= 3 && body[0] == 0xff && body[1] == 0xd8 && body[2] == 0xff {
		return "image/jpeg"
	}
	if len(body) >= 8 &&
		body[0] == 0x89 &&
		body[1] == 0x50 &&
		body[2] == 0x4e &&
		body[3] == 0x47 &&
		body[4] == 0x0d &&
		body[5] == 0x0a &&
		body[6] == 0x1a &&
		body[7] == 0x0a {
		return "image/png"
	}
	return ""
}

func governmentIdentityFromAttemptMetadata(raw string) governmentIdentity {
	return governmentIdentity{
		MaskedIdentifier:    stringFromAttemptMetadata(raw, "digio_identity", "masked_identifier"),
		SubjectHMACValue:    stringFromAttemptMetadata(raw, "digio_identity", "subject_hmac"),
		SubjectHMACIsStrong: boolFromAttemptMetadata(raw, "digio_identity", "subject_hmac_is_strong"),
		DisplayName:         stringFromAttemptMetadata(raw, "digio_identity", "display_name"),
		IDType:              stringFromAttemptMetadata(raw, "digio_identity", "id_type"),
	}
}

func stringFromAttemptMetadata(raw string, objectKey string, key string) string {
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return ""
	}
	child, _ := payload[objectKey].(map[string]any)
	if child == nil {
		return ""
	}
	text, _ := child[key].(string)
	return strings.TrimSpace(text)
}

func boolFromAttemptMetadata(raw string, objectKey string, key string) bool {
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return false
	}
	child, _ := payload[objectKey].(map[string]any)
	if child == nil {
		return false
	}
	value, _ := child[key].(bool)
	return value
}

func nullStringValue(value sql.NullString) string {
	if value.Valid {
		return value.String
	}
	return ""
}
