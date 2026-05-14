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

	selfieChallengeVersion = "selfie-video-challenge-v1"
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
	challenge := newSelfieChallenge(now.Add(s.cfg.Verification.AttemptTTL))
	metadataBytes, _ := json.Marshal(map[string]any{
		"client_request_id": req.ClientRequestID,
		"challenge_version": selfieChallengeVersion,
		"challenge_nonce":   challenge.Nonce,
		"challenge_steps":   challenge.Steps,
	})
	consentVersion := strings.TrimSpace(req.ConsentVersion)
	if consentVersion == "" {
		consentVersion = s.cfg.Verification.ConsentVersion
	}
	attempt, err := s.repo.CreateAttempt(ctx, &models.VerificationAttempt{
		UserID:           req.UserID,
		VerificationType: models.VerificationTypeSelfieLiveness,
		Provider:         models.ProviderVihiAI,
		ProviderFlow:     "gemini_video_challenge_v1",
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
			TargetVideoDurationMs:  int32(6 * time.Second / time.Millisecond),
			LocationRequired:       true,
			ImageGeotagRequired:    true,
			ChallengeNonce:         challenge.Nonce,
			ChallengeExpiresAt:     challenge.ExpiresAt.Unix(),
			ChallengeSteps:         challenge.Steps,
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
	if attempt.Status != models.AttemptStatusAwaitingArtifact && attempt.Status != models.AttemptStatusProcessing {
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
	if strings.TrimSpace(req.MLKitTelemetryJSON) == "" {
		return nil, nil, fmt.Errorf("ML Kit telemetry is required")
	}
	if req.ClientCaptureStartedAt <= 0 || req.ClientCaptureCompletedAt <= req.ClientCaptureStartedAt {
		return nil, nil, fmt.Errorf("valid client capture timestamps are required")
	}
	if !strings.Contains(video.GetObjectKey(), attempt.ID.String()) || !strings.HasPrefix(video.GetObjectKey(), "verification/selfie/") {
		return nil, nil, fmt.Errorf("invalid selfie video object key")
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
	_, err = s.repo.CreateArtifact(ctx, artifactFromUpload(attempt, video, models.ArtifactTypeSelfieVideo, s.storage.Bucket(), videoHash, videoBytes, s.cfg.Verification.SelfieArtifactRetention))
	if err != nil {
		return nil, nil, err
	}
	challenge := challengeFromMetadata(attempt.Metadata)
	challengeExpiresAt := int64(0)
	if attempt.ExpiresAt.Valid {
		challengeExpiresAt = attempt.ExpiresAt.Time.Unix()
	}
	job, err := s.ai.CreateSelfieLivenessAnalysisJob(ctx, aiclient.CreateSelfieLivenessAnalysisJobRequest{
		AttemptID:                attempt.ID.String(),
		UserID:                   attempt.UserID.String(),
		Bucket:                   s.storage.Bucket(),
		ObjectKey:                video.GetObjectKey(),
		VideoSHA256:              videoHash,
		ChallengeSequence:        challenge.Sequence(),
		ChallengeNonce:           challenge.Nonce,
		ChallengeExpiresAt:       challengeExpiresAt,
		PromptTimingWindows:      challenge.Windows(),
		MLKitTelemetryJSON:       req.MLKitTelemetryJSON,
		LocationLatitude:         attempt.GeoLat.Float64,
		LocationLongitude:        attempt.GeoLng.Float64,
		ClientCaptureStartedAt:   req.ClientCaptureStartedAt,
		ClientCaptureCompletedAt: req.ClientCaptureCompletedAt,
		ClientRequestID:          attempt.ID.String(),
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
		job.ChallengeCompleted {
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
		"ai_job_id":             job.ID,
		"ai_job_status":         job.Status,
		"ai_decision":           job.Decision,
		"ai_score":              job.Score,
		"face_count":            job.FaceCount,
		"challenge_completed":   job.ChallengeCompleted,
		"failure_code":          failureCode.String,
		"liveness_min_score":    s.cfg.AI.LivenessMinScore,
		"selfie_verdict_source": "vihi_ai_gemini_video_challenge_v1",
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

type selfieChallenge struct {
	Nonce     string                                `json:"nonce"`
	ExpiresAt time.Time                             `json:"expires_at"`
	Steps     []*verificationv1.SelfieChallengeStep `json:"steps"`
}

func newSelfieChallenge(expiresAt time.Time) selfieChallenge {
	return selfieChallenge{
		Nonce:     uuid.NewString(),
		ExpiresAt: expiresAt.UTC(),
		Steps: []*verificationv1.SelfieChallengeStep{
			{Action: "center", Prompt: "Look straight", StartMs: 0, EndMs: 1500},
			{Action: "look_left", Prompt: "Look left", StartMs: 1500, EndMs: 3000},
			{Action: "look_right", Prompt: "Look right", StartMs: 3000, EndMs: 4500},
			{Action: "center", Prompt: "Look straight", StartMs: 4500, EndMs: 6000},
		},
	}
}

func (c selfieChallenge) Sequence() []string {
	out := make([]string, 0, len(c.Steps))
	for _, step := range c.Steps {
		out = append(out, step.GetAction())
	}
	return out
}

func (c selfieChallenge) Windows() []aiclient.SelfiePromptTimingWindow {
	out := make([]aiclient.SelfiePromptTimingWindow, 0, len(c.Steps))
	for _, step := range c.Steps {
		out = append(out, aiclient.SelfiePromptTimingWindow{
			Action:  step.GetAction(),
			StartMS: step.GetStartMs(),
			EndMS:   step.GetEndMs(),
		})
	}
	return out
}

func challengeFromMetadata(raw string) selfieChallenge {
	var payload struct {
		ChallengeNonce string                                `json:"challenge_nonce"`
		ChallengeSteps []*verificationv1.SelfieChallengeStep `json:"challenge_steps"`
	}
	_ = json.Unmarshal([]byte(raw), &payload)
	challenge := selfieChallenge{
		Nonce: payload.ChallengeNonce,
		Steps: payload.ChallengeSteps,
	}
	if len(challenge.Steps) == 0 {
		challenge = newSelfieChallenge(time.Now().UTC().Add(10 * time.Minute))
	}
	return challenge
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
