package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	verificationv1 "git.xsenth.com/neosenth/vihi-gen-go/verification/v1"
	aiclient "git.xsenth.com/neosenth/vihi-verification-service/internal/client"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/repository"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/storage"
	"github.com/google/uuid"
)

const (
	QuoteActionPlaceQuote  = "place_quote"
	QuoteActionAcceptQuote = "accept_quote"
	QuoteActionHireQuoter  = "hire_quoter"

	RequirementNone         = "none"
	RequirementSelfie       = "selfie_liveness"
	RequirementGovernmentID = "government_id"

	ReasonAllowed                     = "allowed"
	ReasonSelfieRequired              = "selfie_verification_required"
	ReasonGovernmentIDRequired        = "government_id_verification_required"
	ReasonInvalidCompletedProGigCount = "invalid_completed_pro_gig_count"

	selfieLivenessMode          = "passive_mlkit"
	selfieCaptureProfileVersion = "selfie-passive-mlkit-v2"
	selfieProviderFlow          = "gemini_passive_mlkit_liveness_v2"
	selfieTelemetryMaxBytes     = 256 * 1024
	selfieTelemetryMaxAge       = 10 * time.Minute
)

type VerificationService struct {
	repo    *repository.VerificationRepository
	cfg     *config.Config
	storage *storage.Client
	ai      *aiclient.AIClient
	digio   *aiclient.DigioClient
}

type QuoteEligibilityRequest struct {
	UserID                uuid.UUID
	CompletedProGigsCount int
	Action                string
}

type QuoteEligibilityDecision struct {
	UserID                uuid.UUID
	Allowed               bool
	RequiredVerification  string
	ReasonCode            string
	Message               string
	SelfieStatus          string
	GovernmentIDStatus    string
	CompletedProGigsCount int
	GovernmentIDRequired  bool
	BadgeState            string
}

type PublicVerification struct {
	UserID                   uuid.UUID
	SelfieVerified           bool
	GovernmentIDVerified     bool
	GovernmentIDDocumentType string
	BadgeState               string
}

type InitiateSelfieRequest struct {
	UserID            uuid.UUID
	ClientRequestID   string
	ConsentVersion    string
	ConsentTextHash   string
	ConsentedAtUnix   int64
	ExplicitConsent   bool
	DeviceID          string
	GeoLatitude       float64
	GeoLongitude      float64
	GeoAccuracyMeters float64
	GeoCapturedAtUnix int64
}

type InitiateSelfieResult struct {
	Attempt     *models.VerificationAttempt
	Constraints *verificationv1.SelfieCaptureConstraints
	Uploads     []*verificationv1.VerificationArtifactUpload
}

type SubmitSelfieRequest struct {
	UserID                   uuid.UUID
	AttemptID                uuid.UUID
	Artifacts                []*verificationv1.UploadedVerificationArtifact
	MLKitTelemetryJSON       string
	ClientCaptureStartedAt   int64
	ClientCaptureCompletedAt int64
}

type InitiateGovernmentIDRequest struct {
	UserID            uuid.UUID
	ClientRequestID   string
	ReturnURL         string
	ConsentVersion    string
	ConsentTextHash   string
	ConsentedAtUnix   int64
	ExplicitConsent   bool
	DeviceID          string
	GeoLatitude       float64
	GeoLongitude      float64
	GeoAccuracyMeters float64
	GeoCapturedAtUnix int64
}

type InitiateGovernmentIDResult struct {
	Attempt             *models.VerificationAttempt
	GatewayURL          string
	GatewayURLExpiresAt int64
}

type DigioWebhookInput struct {
	EventID           string
	EventType         string
	ProviderRequestID string
	PayloadJSON       string
}

type DigioWebhookResult struct {
	EventID      string
	Duplicate    bool
	AttemptFound bool
	Processed    bool
}

func NewVerificationService(repo *repository.VerificationRepository, cfg *config.Config, storageClient *storage.Client, ai *aiclient.AIClient, digio *aiclient.DigioClient) *VerificationService {
	return &VerificationService{repo: repo, cfg: cfg, storage: storageClient, ai: ai, digio: digio}
}

func (s *VerificationService) GetSummary(ctx context.Context, userID uuid.UUID) (*models.UserVerificationSummary, error) {
	if userID == uuid.Nil {
		return nil, fmt.Errorf("user id is required")
	}
	return s.repo.GetOrCreateSummary(ctx, userID)
}

func (s *VerificationService) GetAttempt(ctx context.Context, attemptID uuid.UUID) (*models.VerificationAttempt, error) {
	if attemptID == uuid.Nil {
		return nil, fmt.Errorf("attempt id is required")
	}
	return s.repo.GetAttemptByID(ctx, attemptID)
}

func (s *VerificationService) InitiateSelfieVerification(ctx context.Context, req InitiateSelfieRequest) (*InitiateSelfieResult, error) {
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
	if s.storage == nil || s.ai == nil {
		return nil, fmt.Errorf("selfie verification dependencies are not configured")
	}

	now := time.Now().UTC()
	metadataBytes, _ := json.Marshal(map[string]any{
		"client_request_id":       req.ClientRequestID,
		"liveness_mode":           selfieLivenessMode,
		"capture_profile_version": selfieCaptureProfileVersion,
	})
	consentVersion := strings.TrimSpace(req.ConsentVersion)
	if consentVersion == "" {
		consentVersion = s.cfg.Verification.ConsentVersion
	}
	attempt, err := s.repo.CreateAttempt(ctx, &models.VerificationAttempt{
		UserID:           req.UserID,
		VerificationType: models.VerificationTypeSelfieLiveness,
		Provider:         models.ProviderVihiAI,
		ProviderFlow:     selfieProviderFlow,
		Status:           models.AttemptStatusAwaitingArtifact,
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
	_, _ = s.repo.UpdateSelfieSummary(ctx, req.UserID, models.SummaryStatusPending, attempt.ID, sql.NullTime{}, models.BadgeStateNone)

	videoUpload, err := s.storage.GenerateVerificationUploadURL(ctx, attempt.ID, models.ArtifactTypeSelfieVideo, "video/mp4", "")
	if err != nil {
		return nil, err
	}
	imageUpload, err := s.storage.GenerateVerificationUploadURL(ctx, attempt.ID, models.ArtifactTypeSelfieImage, "image/jpeg", "")
	if err != nil {
		return nil, err
	}
	uploads := []*verificationv1.VerificationArtifactUpload{
		uploadToProto(videoUpload, verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_VIDEO, s.cfg.Verification.SelfieVideoMaxBytes),
		uploadToProto(imageUpload, verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_IMAGE, s.cfg.Verification.SelfiePhotoMaxBytes),
	}
	return &InitiateSelfieResult{
		Attempt: attempt,
		Constraints: &verificationv1.SelfieCaptureConstraints{
			MaxImageBytes:          s.cfg.Verification.SelfiePhotoMaxBytes,
			MaxVideoBytes:          s.cfg.Verification.SelfieVideoMaxBytes,
			MinVideoDurationMs:     int32(s.cfg.Verification.SelfieVideoMinDuration / time.Millisecond),
			MaxVideoDurationMs:     int32(s.cfg.Verification.SelfieVideoMaxDuration / time.Millisecond),
			TargetVideoDurationMs:  int32(5 * time.Second / time.Millisecond),
			LocationRequired:       true,
			ImageGeotagRequired:    true,
			MlKitTelemetryRequired: true,
		},
		Uploads: uploads,
	}, nil
}

func (s *VerificationService) SubmitSelfieVerification(ctx context.Context, req SubmitSelfieRequest) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	attempt, err := s.GetAttempt(ctx, req.AttemptID)
	if err != nil {
		return nil, nil, err
	}
	if attempt == nil {
		return nil, nil, fmt.Errorf("verification attempt not found")
	}
	if attempt.UserID != req.UserID {
		return nil, nil, fmt.Errorf("verification attempt is not accessible")
	}
	if attempt.Status == models.AttemptStatusProcessing {
		summary, _ := s.GetSummary(ctx, req.UserID)
		return attempt, summary, nil
	}
	if attempt.Status != models.AttemptStatusAwaitingArtifact {
		summary, _ := s.GetSummary(ctx, req.UserID)
		return attempt, summary, nil
	}
	if attempt.ExpiresAt.Valid && time.Now().UTC().After(attempt.ExpiresAt.Time) {
		_ = s.repo.UpdateAttemptStatus(ctx, attempt.ID, models.AttemptStatusExpired, sql.NullString{String: "attempt_expired", Valid: true}, sql.NullString{String: "selfie verification attempt expired", Valid: true})
		summary, _ := s.repo.UpdateSelfieSummary(ctx, req.UserID, models.SummaryStatusExpired, attempt.ID, sql.NullTime{}, models.BadgeStateNone)
		return attempt, summary, nil
	}
	video := findUploadedArtifact(req.Artifacts, verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_VIDEO)
	if video == nil {
		return nil, nil, fmt.Errorf("selfie liveness video is required")
	}
	image := findUploadedArtifact(req.Artifacts, verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_IMAGE)
	if image == nil {
		return nil, nil, fmt.Errorf("selfie image is required")
	}
	if req.ClientCaptureStartedAt <= 0 || req.ClientCaptureCompletedAt <= req.ClientCaptureStartedAt {
		return nil, nil, fmt.Errorf("valid client capture timestamps are required")
	}
	if err := s.validateSelfieTelemetry(req); err != nil {
		return nil, nil, err
	}
	if !strings.Contains(video.GetObjectKey(), attempt.ID.String()) || !strings.HasPrefix(video.GetObjectKey(), "verification/selfie/") {
		return nil, nil, fmt.Errorf("invalid selfie video object key")
	}
	if !strings.Contains(image.GetObjectKey(), attempt.ID.String()) || !strings.HasPrefix(image.GetObjectKey(), "verification/selfie/") {
		return nil, nil, fmt.Errorf("invalid selfie image object key")
	}
	head, err := s.storage.HeadObject(ctx, video.GetObjectKey())
	if err != nil {
		return nil, nil, fmt.Errorf("selfie video upload not found: %w", err)
	}
	if head.ContentLength != nil && *head.ContentLength > s.cfg.Verification.SelfieVideoMaxBytes {
		return nil, nil, fmt.Errorf("selfie video exceeds maximum size")
	}
	videoHash, videoBytes, err := s.storage.SHA256Hex(ctx, video.GetObjectKey(), s.cfg.Verification.SelfieVideoMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	if video.GetSha256Hex() != "" && !strings.EqualFold(video.GetSha256Hex(), videoHash) {
		return nil, nil, fmt.Errorf("selfie video hash mismatch")
	}
	imageHead, err := s.storage.HeadObject(ctx, image.GetObjectKey())
	if err != nil {
		return nil, nil, fmt.Errorf("selfie image upload not found: %w", err)
	}
	if imageHead.ContentLength != nil && *imageHead.ContentLength > s.cfg.Verification.SelfiePhotoMaxBytes {
		return nil, nil, fmt.Errorf("selfie image exceeds maximum size")
	}
	imageHash, imageBytes, err := s.storage.SHA256Hex(ctx, image.GetObjectKey(), s.cfg.Verification.SelfiePhotoMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	if image.GetSha256Hex() != "" && !strings.EqualFold(image.GetSha256Hex(), imageHash) {
		return nil, nil, fmt.Errorf("selfie image hash mismatch")
	}
	_, err = s.repo.CreateArtifact(ctx, artifactFromUpload(attempt, video, models.ArtifactTypeSelfieVideo, s.storage.Bucket(), videoHash, videoBytes, s.cfg.Verification.SelfieArtifactRetention))
	if err != nil {
		return nil, nil, err
	}
	_, err = s.repo.CreateArtifact(ctx, artifactFromUpload(attempt, image, models.ArtifactTypeSelfieImage, s.storage.Bucket(), imageHash, imageBytes, s.cfg.Verification.SelfieArtifactRetention))
	if err != nil {
		return nil, nil, err
	}
	job, err := s.ai.CreateSelfieLivenessAnalysisJob(ctx, aiclient.CreateSelfieLivenessAnalysisJobRequest{
		AttemptID:                attempt.ID.String(),
		UserID:                   attempt.UserID.String(),
		Bucket:                   s.storage.Bucket(),
		ObjectKey:                video.GetObjectKey(),
		VideoSHA256:              videoHash,
		MLKitTelemetryJSON:       req.MLKitTelemetryJSON,
		LocationLatitude:         attempt.GeoLat.Float64,
		LocationLongitude:        attempt.GeoLng.Float64,
		ClientCaptureStartedAt:   req.ClientCaptureStartedAt,
		ClientCaptureCompletedAt: req.ClientCaptureCompletedAt,
		ClientRequestID:          attempt.ID.String(),
		LivenessMode:             selfieLivenessMode,
		CaptureProfileVersion:    selfieCaptureProfileVersion,
	})
	if err != nil {
		return nil, nil, err
	}
	attempt, err = s.repo.UpdateAttemptProcessing(ctx, attempt.ID, job.ID)
	if err != nil {
		return nil, nil, err
	}
	summary, err := s.GetSummary(ctx, req.UserID)
	return attempt, summary, err
}

func (s *VerificationService) GetPublicVerification(ctx context.Context, userID uuid.UUID) (*PublicVerification, error) {
	summary, err := s.GetSummary(ctx, userID)
	if err != nil {
		return nil, err
	}
	documentType := ""
	if summary.GovernmentIDDocumentType.Valid {
		documentType = summary.GovernmentIDDocumentType.String
	}
	return &PublicVerification{
		UserID:                   userID,
		SelfieVerified:           summary.SelfieStatus == models.SummaryStatusVerified,
		GovernmentIDVerified:     summary.GovernmentIDStatus == models.SummaryStatusVerified,
		GovernmentIDDocumentType: documentType,
		BadgeState:               summary.BadgeState,
	}, nil
}

func (s *VerificationService) RefreshAttempt(ctx context.Context, attemptID uuid.UUID) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	attempt, err := s.GetAttempt(ctx, attemptID)
	if err != nil || attempt == nil {
		return attempt, nil, err
	}
	if attempt.VerificationType == models.VerificationTypeGovernmentID {
		return s.refreshGovernmentIDAttempt(ctx, attempt)
	}
	if attempt.VerificationType != models.VerificationTypeSelfieLiveness ||
		attempt.Status != models.AttemptStatusProcessing ||
		!attempt.ProviderRequestID.Valid ||
		strings.TrimSpace(attempt.ProviderRequestID.String) == "" {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}
	job, err := s.ai.GetSelfieLivenessAnalysisJob(ctx, attempt.ProviderRequestID.String)
	if err != nil {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}
	if job.Status == "queued" || job.Status == "processing" {
		summary, summaryErr := s.GetSummary(ctx, attempt.UserID)
		return attempt, summary, summaryErr
	}

	status := models.AttemptStatusRejected
	summaryStatus := models.SummaryStatusRejected
	failureCode := sql.NullString{String: "liveness_failed", Valid: true}
	reason := sql.NullString{String: "selfie liveness verification failed", Valid: true}
	if job.Status == "succeeded" &&
		job.Decision == "pass" &&
		job.Score >= s.cfg.AI.LivenessMinScore &&
		job.FaceCount == 1 &&
		job.LivenessCompleted {
		status = models.AttemptStatusVerified
		summaryStatus = models.SummaryStatusVerified
		failureCode = sql.NullString{}
		reason = sql.NullString{}
	} else if job.FailureCode != "" {
		failureCode = sql.NullString{String: job.FailureCode, Valid: true}
		reason = sql.NullString{String: strings.Join(job.FailureReasons, "; "), Valid: len(job.FailureReasons) > 0}
	} else if job.Status == "failed" {
		failureCode = sql.NullString{String: "ai_analysis_failed", Valid: true}
		reason = sql.NullString{String: job.ErrorMessage, Valid: job.ErrorMessage != ""}
	}

	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"ai_job_id":               job.ID,
		"ai_job_status":           job.Status,
		"ai_decision":             job.Decision,
		"ai_score":                job.Score,
		"face_count":              job.FaceCount,
		"liveness_completed":      job.LivenessCompleted,
		"failure_code":            failureCode.String,
		"liveness_mode":           selfieLivenessMode,
		"capture_profile_version": selfieCaptureProfileVersion,
		"liveness_min_score":      s.cfg.AI.LivenessMinScore,
		"selfie_verdict_source":   "vihi_ai_gemini_passive_mlkit_v2",
	})
	attempt, err = s.repo.CompleteSelfieAttempt(ctx, attempt.ID, status, job.Score*100, failureCode, reason, metadata)
	if err != nil {
		return nil, nil, err
	}
	verifiedAt := sql.NullTime{}
	badge := models.BadgeStateNone
	if summaryStatus == models.SummaryStatusVerified {
		verifiedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
		badge = models.BadgeStateSelfie
	}
	summary, err := s.repo.UpdateSelfieSummary(ctx, attempt.UserID, summaryStatus, attempt.ID, verifiedAt, badge)
	return attempt, summary, err
}

func (s *VerificationService) EvaluateQuoteEligibility(ctx context.Context, req QuoteEligibilityRequest) (*QuoteEligibilityDecision, error) {
	if req.UserID == uuid.Nil {
		return nil, fmt.Errorf("user id is required")
	}
	if req.CompletedProGigsCount < 0 {
		return &QuoteEligibilityDecision{
			UserID:               req.UserID,
			Allowed:              false,
			RequiredVerification: RequirementNone,
			ReasonCode:           ReasonInvalidCompletedProGigCount,
			Message:              "completed pro gigs count cannot be negative",
		}, nil
	}

	summary, err := s.repo.GetOrCreateSummary(ctx, req.UserID)
	if err != nil {
		return nil, err
	}

	governmentIDRequired := req.CompletedProGigsCount >= s.cfg.Verification.GovernmentIDRequiredAfterGigs
	badgeState := deriveBadgeState(summary.SelfieStatus, summary.GovernmentIDStatus)
	summary, err = s.repo.UpdateGigPolicyFields(ctx, req.UserID, req.CompletedProGigsCount, governmentIDRequired, badgeState)
	if err != nil {
		return nil, err
	}

	decision := &QuoteEligibilityDecision{
		UserID:                req.UserID,
		Allowed:               true,
		RequiredVerification:  RequirementNone,
		ReasonCode:            ReasonAllowed,
		Message:               "quote action allowed",
		SelfieStatus:          summary.SelfieStatus,
		GovernmentIDStatus:    summary.GovernmentIDStatus,
		CompletedProGigsCount: summary.CompletedProGigsCount,
		GovernmentIDRequired:  summary.GovernmentIDRequired,
		BadgeState:            summary.BadgeState,
	}

	if summary.SelfieStatus != models.SummaryStatusVerified {
		decision.Allowed = false
		decision.RequiredVerification = RequirementSelfie
		decision.ReasonCode = ReasonSelfieRequired
		decision.Message = "selfie verification is required before quoting on gigs"
		return decision, nil
	}
	if summary.GovernmentIDRequired && summary.GovernmentIDStatus != models.SummaryStatusVerified {
		decision.Allowed = false
		decision.RequiredVerification = RequirementGovernmentID
		decision.ReasonCode = ReasonGovernmentIDRequired
		decision.Message = "government ID verification is required after three completed gigs"
		return decision, nil
	}
	return decision, nil
}

func (s *VerificationService) ApplyTestState(
	ctx context.Context,
	userID uuid.UUID,
	selfieStatus string,
	governmentIDStatus string,
	completedProGigsCount int,
) (*models.UserVerificationSummary, error) {
	if userID == uuid.Nil {
		return nil, fmt.Errorf("user id is required")
	}
	if !isValidSummaryStatus(selfieStatus) {
		return nil, fmt.Errorf("invalid selfie status")
	}
	if !isValidSummaryStatus(governmentIDStatus) {
		return nil, fmt.Errorf("invalid government id status")
	}
	if completedProGigsCount < 0 {
		return nil, fmt.Errorf("completed pro gigs count cannot be negative")
	}
	required := completedProGigsCount >= s.cfg.Verification.GovernmentIDRequiredAfterGigs
	return s.repo.ApplyTestState(
		ctx,
		userID,
		selfieStatus,
		governmentIDStatus,
		completedProGigsCount,
		required,
		deriveBadgeState(selfieStatus, governmentIDStatus),
	)
}

func deriveBadgeState(selfieStatus, governmentIDStatus string) string {
	if governmentIDStatus == models.SummaryStatusVerified {
		return models.BadgeStateGovernmentID
	}
	if selfieStatus == models.SummaryStatusVerified {
		return models.BadgeStateSelfie
	}
	return models.BadgeStateNone
}

func isValidSummaryStatus(status string) bool {
	switch status {
	case models.SummaryStatusNotStarted,
		models.SummaryStatusPending,
		models.SummaryStatusVerified,
		models.SummaryStatusRejected,
		models.SummaryStatusExpired:
		return true
	default:
		return false
	}
}

type selfieTelemetryPayload struct {
	CaptureProfileVersion string                 `json:"capture_profile_version"`
	LivenessMode          string                 `json:"liveness_mode"`
	Capture               selfieTelemetryCapture `json:"capture"`
	Summary               selfieTelemetrySummary `json:"summary"`
	Frames                []selfieTelemetryFrame `json:"frames"`
}

type selfieTelemetryCapture struct {
	StartedAtUnix   int64 `json:"started_at_unix"`
	CompletedAtUnix int64 `json:"completed_at_unix"`
}

type selfieTelemetrySummary struct {
	SampleCount          int     `json:"sample_count"`
	OneFaceRatio         float64 `json:"one_face_ratio"`
	AcceptableFrameRatio float64 `json:"acceptable_frame_ratio"`
	BlinkCount           int     `json:"blink_count"`
	PassiveMotionScore   float64 `json:"passive_motion_score"`
}

type selfieTelemetryFrame struct {
	TMS            int64   `json:"t_ms"`
	TimestampMS    int64   `json:"timestamp_ms"`
	FaceCount      int     `json:"face_count"`
	Acceptable     bool    `json:"acceptable"`
	FaceWidthRatio float64 `json:"face_width_ratio"`
	CenterOffsetX  float64 `json:"center_offset_x"`
	CenterOffsetY  float64 `json:"center_offset_y"`
	Yaw            float64 `json:"yaw"`
	Pitch          float64 `json:"pitch"`
	Roll           float64 `json:"roll"`
}

func (s *VerificationService) validateSelfieTelemetry(req SubmitSelfieRequest) error {
	raw := strings.TrimSpace(req.MLKitTelemetryJSON)
	if raw == "" {
		return fmt.Errorf("ML Kit telemetry is required")
	}
	if len(raw) > selfieTelemetryMaxBytes {
		return fmt.Errorf("ML Kit telemetry exceeds maximum size")
	}

	var root map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil || len(root) == 0 {
		return fmt.Errorf("ML Kit telemetry must be a JSON object")
	}

	var payload selfieTelemetryPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return fmt.Errorf("ML Kit telemetry has invalid shape")
	}
	if payload.CaptureProfileVersion != selfieCaptureProfileVersion {
		return fmt.Errorf("unsupported selfie capture profile version")
	}
	if payload.LivenessMode != selfieLivenessMode {
		return fmt.Errorf("unsupported selfie liveness mode")
	}

	captureStarted := time.Unix(req.ClientCaptureStartedAt, 0).UTC()
	captureCompleted := time.Unix(req.ClientCaptureCompletedAt, 0).UTC()
	now := time.Now().UTC()
	if captureCompleted.After(now.Add(30 * time.Second)) {
		return fmt.Errorf("client capture timestamp is in the future")
	}
	if now.Sub(captureCompleted) > selfieTelemetryMaxAge {
		return fmt.Errorf("selfie capture is stale")
	}
	duration := captureCompleted.Sub(captureStarted)
	if duration < s.cfg.Verification.SelfieVideoMinDuration {
		return fmt.Errorf("selfie video is shorter than minimum duration")
	}
	if duration > s.cfg.Verification.SelfieVideoMaxDuration+time.Second {
		return fmt.Errorf("selfie video exceeds maximum duration")
	}
	if payload.Capture.StartedAtUnix > 0 && absInt64(payload.Capture.StartedAtUnix-req.ClientCaptureStartedAt) > 10 {
		return fmt.Errorf("telemetry capture start timestamp mismatch")
	}
	if payload.Capture.CompletedAtUnix > 0 && absInt64(payload.Capture.CompletedAtUnix-req.ClientCaptureCompletedAt) > 10 {
		return fmt.Errorf("telemetry capture completion timestamp mismatch")
	}

	sampleCount := payload.Summary.SampleCount
	if sampleCount == 0 {
		sampleCount = len(payload.Frames)
	}
	if sampleCount < 8 {
		return fmt.Errorf("ML Kit telemetry has too few samples")
	}
	if len(payload.Frames) > 0 && len(payload.Frames) < 8 {
		return fmt.Errorf("ML Kit telemetry has too few frame samples")
	}

	oneFaceRatio, acceptableRatio, passiveMotionScore, err := deriveSelfieTelemetryRatios(payload)
	if err != nil {
		return err
	}
	if payload.Summary.OneFaceRatio > 0 {
		oneFaceRatio = payload.Summary.OneFaceRatio
	}
	if payload.Summary.AcceptableFrameRatio > 0 {
		acceptableRatio = payload.Summary.AcceptableFrameRatio
	}
	if payload.Summary.PassiveMotionScore > 0 {
		passiveMotionScore = payload.Summary.PassiveMotionScore
	}
	if oneFaceRatio < 0.70 {
		return fmt.Errorf("ML Kit telemetry does not show one face for enough of the capture")
	}
	if acceptableRatio < 0.55 {
		return fmt.Errorf("ML Kit telemetry does not show acceptable framing for enough of the capture")
	}
	if payload.Summary.BlinkCount <= 0 && passiveMotionScore < 0.05 {
		return fmt.Errorf("ML Kit telemetry does not show enough passive liveness evidence")
	}
	return nil
}

func deriveSelfieTelemetryRatios(payload selfieTelemetryPayload) (oneFaceRatio float64, acceptableRatio float64, passiveMotionScore float64, err error) {
	if len(payload.Frames) == 0 {
		return payload.Summary.OneFaceRatio, payload.Summary.AcceptableFrameRatio, payload.Summary.PassiveMotionScore, nil
	}

	oneFaceFrames := 0
	acceptableFrames := 0
	minYaw, maxYaw := payload.Frames[0].Yaw, payload.Frames[0].Yaw
	minPitch, maxPitch := payload.Frames[0].Pitch, payload.Frames[0].Pitch
	minRoll, maxRoll := payload.Frames[0].Roll, payload.Frames[0].Roll
	lastTimestamp := int64(-1)
	for _, frame := range payload.Frames {
		timestamp := frame.TMS
		if timestamp == 0 {
			timestamp = frame.TimestampMS
		}
		if timestamp < 0 {
			return 0, 0, 0, fmt.Errorf("ML Kit telemetry contains invalid frame timestamps")
		}
		if lastTimestamp >= 0 && timestamp+250 < lastTimestamp {
			return 0, 0, 0, fmt.Errorf("ML Kit telemetry frame timestamps are not monotonic")
		}
		lastTimestamp = timestamp

		if frame.FaceCount == 1 {
			oneFaceFrames++
		}
		if frame.Acceptable || isAcceptableSelfieFrame(frame) {
			acceptableFrames++
		}
		minYaw, maxYaw = minFloat(minYaw, frame.Yaw), maxFloat(maxYaw, frame.Yaw)
		minPitch, maxPitch = minFloat(minPitch, frame.Pitch), maxFloat(maxPitch, frame.Pitch)
		minRoll, maxRoll = minFloat(minRoll, frame.Roll), maxFloat(maxRoll, frame.Roll)
	}
	total := float64(len(payload.Frames))
	motionDegrees := (maxYaw - minYaw) + (maxPitch - minPitch) + (maxRoll - minRoll)
	return float64(oneFaceFrames) / total, float64(acceptableFrames) / total, minFloat(1, motionDegrees/30), nil
}

func isAcceptableSelfieFrame(frame selfieTelemetryFrame) bool {
	return frame.FaceCount == 1 &&
		frame.FaceWidthRatio >= 0.18 &&
		frame.FaceWidthRatio <= 0.78 &&
		absFloat(frame.CenterOffsetX) <= 0.40 &&
		absFloat(frame.CenterOffsetY) <= 0.45 &&
		absFloat(frame.Yaw) <= 35 &&
		absFloat(frame.Pitch) <= 30 &&
		absFloat(frame.Roll) <= 25
}

func absInt64(value int64) int64 {
	if value < 0 {
		return -value
	}
	return value
}

func absFloat(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func uploadToProto(upload *storage.PresignedUploadResult, artifactType verificationv1.VerificationArtifactType, maxBytes int64) *verificationv1.VerificationArtifactUpload {
	return &verificationv1.VerificationArtifactUpload{
		ArtifactType:    artifactType,
		UploadUrl:       upload.UploadURL,
		ObjectKey:       upload.ObjectKey,
		ContentType:     upload.Headers["Content-Type"],
		MaxBytes:        maxBytes,
		ExpiresAt:       upload.ExpiresAt.Unix(),
		RequiredHeaders: upload.Headers,
	}
}

func findUploadedArtifact(artifacts []*verificationv1.UploadedVerificationArtifact, artifactType verificationv1.VerificationArtifactType) *verificationv1.UploadedVerificationArtifact {
	for _, artifact := range artifacts {
		if artifact.GetArtifactType() == artifactType {
			return artifact
		}
	}
	return nil
}

func artifactFromUpload(
	attempt *models.VerificationAttempt,
	upload *verificationv1.UploadedVerificationArtifact,
	artifactType string,
	bucket string,
	sha256Hex string,
	byteSize int64,
	retention time.Duration,
) *models.VerificationArtifact {
	artifact := &models.VerificationArtifact{
		AttemptID:       attempt.ID,
		UserID:          attempt.UserID,
		ArtifactType:    artifactType,
		StorageProvider: "cloudflare_r2",
		Bucket:          bucket,
		ObjectKey:       upload.GetObjectKey(),
		ContentType:     sql.NullString{String: upload.GetContentType(), Valid: upload.GetContentType() != ""},
		ByteSize:        sql.NullInt64{Int64: byteSize, Valid: byteSize > 0},
		SHA256Hex:       sql.NullString{String: sha256Hex, Valid: sha256Hex != ""},
		Metadata:        "{}",
		DeleteAfter:     sql.NullTime{Time: time.Now().UTC().Add(retention), Valid: retention > 0},
	}
	if geo := upload.GetGeoEvidence(); geo != nil {
		artifact.GeoLat = sql.NullFloat64{Float64: geo.GetLatitude(), Valid: true}
		artifact.GeoLng = sql.NullFloat64{Float64: geo.GetLongitude(), Valid: true}
		artifact.GeoAccuracyM = sql.NullFloat64{Float64: geo.GetAccuracyMeters(), Valid: geo.GetAccuracyMeters() > 0}
		artifact.GeoCapturedAt = sql.NullTime{Time: time.Unix(geo.GetCapturedAt(), 0).UTC(), Valid: geo.GetCapturedAt() > 0}
	}
	return artifact
}

func mergeAttemptMetadata(raw string, updates map[string]any) string {
	payload := map[string]any{}
	_ = json.Unmarshal([]byte(raw), &payload)
	for key, value := range updates {
		payload[key] = value
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(out)
}
