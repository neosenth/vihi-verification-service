package handler

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	verificationv1 "git.xsenth.com/neosenth/vihi-gen-go/verification/v1"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
	"github.com/google/uuid"
)

func batchPublicVerifications(
	ctx context.Context,
	verificationService *service.VerificationService,
	rawUserIDs []string,
) (map[string]*verificationv1.PublicUserVerification, error) {
	out := make(map[string]*verificationv1.PublicUserVerification, len(rawUserIDs))
	for _, raw := range rawUserIDs {
		userID, err := parseUUID(raw, "user_ids")
		if err != nil {
			return nil, err
		}
		public, err := verificationService.GetPublicVerification(ctx, userID)
		if err != nil {
			return nil, toConnectError(err)
		}
		out[userID.String()] = publicToProto(public)
	}
	return out, nil
}

func parseUUID(raw string, field string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil || id == uuid.Nil {
		return uuid.Nil, connect.NewError(connect.CodeInvalidArgument, errors.New(field+" must be a valid UUID"))
	}
	return id, nil
}

func toConnectError(err error) error {
	if err == nil {
		return nil
	}
	var cooldownErr *service.SelfieCooldownError
	if errors.As(err, &cooldownErr) {
		return connect.NewError(connect.CodeResourceExhausted, err)
	}
	if errors.Is(err, service.ErrSelfieRequiredForGovernmentID) {
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}
	return connect.NewError(connect.CodeInternal, err)
}

func summaryToProto(summary *models.UserVerificationSummary, cfg *config.Config) *verificationv1.UserVerificationSummary {
	if summary == nil {
		return nil
	}
	return &verificationv1.UserVerificationSummary{
		UserId:                            summary.UserID.String(),
		SelfieStatus:                      modelStatusToProto(summary.SelfieStatus),
		SelfieVerifiedAt:                  nullTimeUnix(summary.SelfieVerifiedAt),
		SelfieAttemptId:                   nullUUIDString(summary.SelfieAttemptID),
		GovernmentIdStatus:                modelStatusToProto(summary.GovernmentIDStatus),
		GovernmentIdVerifiedAt:            nullTimeUnix(summary.GovernmentIDVerifiedAt),
		GovernmentIdAttemptId:             nullUUIDString(summary.GovernmentIDAttemptID),
		GovernmentIdType:                  documentTypeToProto(summary.GovernmentIDDocumentType),
		CompletedServicesAsProCount:       int32(summary.CompletedProServicesCount),
		GovernmentIdRequired:              summary.GovernmentIDRequired,
		GovernmentIdRequiredAfterServices: int32(cfg.Verification.GovernmentIDRequiredAfterServices),
		BadgeState:                        badgeStateToProto(summary.BadgeState),
		UpdatedAt:                         summary.UpdatedAt.Unix(),
		SelfieFailedAttemptCount:          int32(summary.SelfieFailedAttemptCount),
		SelfieCooldownUntil:               nullTimeUnix(summary.SelfieCooldownUntil),
	}
}

func publicToProto(public *service.PublicVerification) *verificationv1.PublicUserVerification {
	if public == nil {
		return nil
	}
	return &verificationv1.PublicUserVerification{
		UserId:               public.UserID.String(),
		SelfieVerified:       public.SelfieVerified,
		GovernmentIdVerified: public.GovernmentIDVerified,
		GovernmentIdType:     governmentDocumentStringToProto(public.GovernmentIDDocumentType),
		BadgeState:           badgeStateToProto(public.BadgeState),
	}
}

func decisionToProto(
	decision *service.QuoteEligibilityDecision,
	action verificationv1.QuoteEligibilityAction,
	cfg *config.Config,
) *verificationv1.QuoteEligibilityDecision {
	if decision == nil {
		return nil
	}
	detail := &verificationv1.VerificationRequiredDetail{
		RequiredVerificationType:          requirementToProto(decision.RequiredVerification),
		RequiredGovernmentIdType:          requirementGovernmentIDToProto(decision.RequiredVerification),
		RequiredMethod:                    requirementMethodToProto(decision.RequiredVerification),
		CompletedServicesAsProCount:       int32(decision.CompletedProServicesCount),
		GovernmentIdRequiredAfterServices: int32(cfg.Verification.GovernmentIDRequiredAfterServices),
		ReasonCode:                        decision.ReasonCode,
		Message:                           decision.Message,
	}
	return &verificationv1.QuoteEligibilityDecision{
		UserId:         decision.UserID.String(),
		Action:         action,
		Allowed:        decision.Allowed,
		RequiredDetail: detail,
		Summary: &verificationv1.UserVerificationSummary{
			UserId:                            decision.UserID.String(),
			SelfieStatus:                      modelStatusToProto(decision.SelfieStatus),
			GovernmentIdStatus:                modelStatusToProto(decision.GovernmentIDStatus),
			CompletedServicesAsProCount:       int32(decision.CompletedProServicesCount),
			GovernmentIdRequired:              decision.GovernmentIDRequired,
			GovernmentIdRequiredAfterServices: int32(cfg.Verification.GovernmentIDRequiredAfterServices),
			BadgeState:                        badgeStateToProto(decision.BadgeState),
		},
	}
}

// attemptToProto converts an attempt for an audience: admin=true returns the
// diagnostic admin failure copy, admin=false the friendly user copy. The raw
// stored reason is never surfaced — only catalog text — so internal/provider
// error strings can't leak.
func attemptToProto(attempt *models.VerificationAttempt, admin bool) *verificationv1.VerificationAttempt {
	if attempt == nil {
		return nil
	}
	return &verificationv1.VerificationAttempt{
		Id:                   attempt.ID.String(),
		UserId:               attempt.UserID.String(),
		VerificationType:     verificationTypeStringToProto(attempt.VerificationType),
		GovernmentIdType:     documentTypeToProto(attempt.DocumentType),
		Provider:             providerStringToProto(attempt.Provider),
		Method:               methodFromAttempt(attempt),
		Status:               attemptStatusToProto(attempt.Status),
		ReasonCode:           nullString(attempt.FailureCode),
		FailureMessage:       resolveAttemptReason(attempt, admin),
		ProviderRequestId:    nullString(attempt.ProviderRequestID),
		ProviderReferenceId:  nullString(attempt.ProviderReferenceID),
		ProviderUrl:          nullString(attempt.ProviderURL),
		ProviderUrlExpiresAt: nullTimeUnix(attempt.ProviderURLExpiresAt),
		ConfidenceScore:      nullFloat(attempt.Score),
		AnalysisJobId:        nullString(attempt.ProviderRequestID),
		PolicyVersion:        attempt.ConsentVersion,
		DeviceId:             nullString(attempt.DeviceID),
		GeoEvidence:          geoEvidenceToProto(attempt),
		CreatedAt:            attempt.CreatedAt.Unix(),
		UpdatedAt:            attempt.UpdatedAt.Unix(),
		ExpiresAt:            nullTimeUnix(attempt.ExpiresAt),
		CompletedAt:          nullTimeUnix(attempt.CompletedAt),
	}
}

// resolveAttemptReason returns clean, audience-appropriate failure copy for an
// attempt, and an empty string for non-failure statuses (so verified/pending/
// processing attempts carry no reason rather than a stale or "unknown" one).
func resolveAttemptReason(attempt *models.VerificationAttempt, admin bool) string {
	switch attempt.Status {
	case models.AttemptStatusRejected, models.AttemptStatusExpired, models.AttemptStatusCancelled:
		return service.FailureReasonText(nullString(attempt.FailureCode), admin)
	default:
		return ""
	}
}

func geoEvidenceToProto(attempt *models.VerificationAttempt) *verificationv1.GeoEvidence {
	if attempt == nil || !attempt.GeoLat.Valid || !attempt.GeoLng.Valid {
		return nil
	}
	return &verificationv1.GeoEvidence{
		Latitude:       attempt.GeoLat.Float64,
		Longitude:      attempt.GeoLng.Float64,
		AccuracyMeters: nullFloat(attempt.GeoAccuracyM),
		CapturedAt:     nullTimeUnix(attempt.GeoCapturedAt),
	}
}

func artifactDetailToProto(artifact models.VerificationArtifact, url string, urlExpiresAt int64) *verificationv1.VerificationArtifactDetail {
	return &verificationv1.VerificationArtifactDetail{
		Id:           artifact.ID.String(),
		ArtifactType: artifactTypeStringToProto(artifact.ArtifactType),
		ContentType:  nullString(artifact.ContentType),
		ByteSize:     nullInt64(artifact.ByteSize),
		Sha256Hex:    nullString(artifact.SHA256Hex),
		Url:          url,
		UrlExpiresAt: urlExpiresAt,
		Deleted:      artifact.DeletedAt.Valid,
		CreatedAt:    unixOrZero(artifact.CreatedAt),
		GeoEvidence:  artifactGeoToProto(artifact),
	}
}

func artifactGeoToProto(artifact models.VerificationArtifact) *verificationv1.GeoEvidence {
	if !artifact.GeoLat.Valid || !artifact.GeoLng.Valid {
		return nil
	}
	return &verificationv1.GeoEvidence{
		Latitude:       artifact.GeoLat.Float64,
		Longitude:      artifact.GeoLng.Float64,
		AccuracyMeters: nullFloat(artifact.GeoAccuracyM),
		CapturedAt:     nullTimeUnix(artifact.GeoCapturedAt),
	}
}

func artifactTypeStringToProto(t string) verificationv1.VerificationArtifactType {
	switch t {
	case models.ArtifactTypeSelfieImage:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_IMAGE
	case models.ArtifactTypeSelfieVideo:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_VIDEO
	case models.ArtifactTypeSelfieBestFrame:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_SELFIE_BEST_FRAME
	case models.ArtifactTypeProviderRequest:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_PROVIDER_REQUEST
	case models.ArtifactTypeProviderResponse:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_PROVIDER_RESPONSE
	case models.ArtifactTypeDigiLockerDocument:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_DIGILOCKER_DOCUMENT
	case models.ArtifactTypeLivenessAnalysisReport:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_LIVENESS_ANALYSIS_REPORT
	case models.ArtifactTypeAadhaarPortrait:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_AADHAAR_PORTRAIT
	default:
		return verificationv1.VerificationArtifactType_VERIFICATION_ARTIFACT_TYPE_UNSPECIFIED
	}
}

func identityDocumentToProto(doc models.IdentityDocument) *verificationv1.VerificationIdentityDocument {
	return &verificationv1.VerificationIdentityDocument{
		Id:               doc.ID.String(),
		DocumentType:     doc.DocumentType,
		Provider:         doc.Provider,
		Status:           doc.Status,
		CountryCode:      doc.CountryCode,
		Issuer:           doc.Issuer,
		MaskedIdentifier: nullString(doc.MaskedIdentifier),
		DisplayName:      nullString(doc.DisplayName),
		VerifiedAt:       unixOrZero(doc.VerifiedAt),
		ExpiresAt:        nullTimeUnix(doc.ExpiresAt),
		MetadataJson:     doc.Metadata,
	}
}

func providerEventToProto(event models.ProviderEvent) *verificationv1.VerificationProviderEvent {
	return &verificationv1.VerificationProviderEvent{
		Id:          event.ID.String(),
		Provider:    event.Provider,
		EventId:     event.EventID,
		EventType:   event.EventType,
		Status:      event.Status,
		Error:       nullString(event.Error),
		PayloadJson: event.PayloadJSON,
		ReceivedAt:  unixOrZero(event.ReceivedAt),
		ProcessedAt: nullTimeUnix(event.ProcessedAt),
	}
}

func quoteActionToString(action verificationv1.QuoteEligibilityAction) string {
	switch action {
	case verificationv1.QuoteEligibilityAction_QUOTE_ELIGIBILITY_ACTION_ACCEPT_QUOTE:
		return service.QuoteActionAcceptQuote
	case verificationv1.QuoteEligibilityAction_QUOTE_ELIGIBILITY_ACTION_HIRE_QUOTER:
		return service.QuoteActionHireQuoter
	default:
		return service.QuoteActionPlaceQuote
	}
}

func modelStatusToProto(status string) verificationv1.VerificationStatus {
	switch status {
	case models.SummaryStatusPending:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_PENDING
	case models.SummaryStatusVerified:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_VERIFIED
	case models.SummaryStatusRejected:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_FAILED
	case models.SummaryStatusExpired:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_EXPIRED
	default:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_NOT_STARTED
	}
}

func protoStatusToModel(status verificationv1.VerificationStatus) string {
	switch status {
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_PENDING,
		verificationv1.VerificationStatus_VERIFICATION_STATUS_PROCESSING,
		verificationv1.VerificationStatus_VERIFICATION_STATUS_MANUAL_REVIEW:
		return models.SummaryStatusPending
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_VERIFIED:
		return models.SummaryStatusVerified
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_FAILED,
		verificationv1.VerificationStatus_VERIFICATION_STATUS_REVOKED:
		return models.SummaryStatusRejected
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_EXPIRED:
		return models.SummaryStatusExpired
	default:
		return models.SummaryStatusNotStarted
	}
}

func attemptStatusToProto(status string) verificationv1.VerificationStatus {
	switch status {
	case models.AttemptStatusAwaitingArtifact:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_PENDING
	case models.AttemptStatusProcessing:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_PROCESSING
	case models.AttemptStatusVerified:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_VERIFIED
	case models.AttemptStatusRejected:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_FAILED
	case models.AttemptStatusExpired:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_EXPIRED
	case models.AttemptStatusCancelled:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_REVOKED
	default:
		return verificationv1.VerificationStatus_VERIFICATION_STATUS_PENDING
	}
}

func badgeStateToProto(state string) verificationv1.VerificationBadgeState {
	switch state {
	case models.BadgeStateSelfie:
		return verificationv1.VerificationBadgeState_VERIFICATION_BADGE_STATE_SELFIE_VERIFIED
	case models.BadgeStateGovernmentID:
		return verificationv1.VerificationBadgeState_VERIFICATION_BADGE_STATE_GOVERNMENT_ID_VERIFIED
	default:
		return verificationv1.VerificationBadgeState_VERIFICATION_BADGE_STATE_NONE
	}
}

func documentTypeToProto(value sql.NullString) verificationv1.GovernmentIdType {
	if !value.Valid {
		return verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_UNSPECIFIED
	}
	return governmentDocumentStringToProto(value.String)
}

func governmentDocumentStringToProto(value string) verificationv1.GovernmentIdType {
	if strings.EqualFold(strings.TrimSpace(value), models.DocumentTypeAadhaar) {
		return verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_AADHAAR
	}
	return verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_UNSPECIFIED
}

func requirementToProto(requirement string) verificationv1.VerificationType {
	switch requirement {
	case service.RequirementSelfie:
		return verificationv1.VerificationType_VERIFICATION_TYPE_SELFIE_LIVENESS
	case service.RequirementGovernmentID:
		return verificationv1.VerificationType_VERIFICATION_TYPE_GOVERNMENT_ID
	default:
		return verificationv1.VerificationType_VERIFICATION_TYPE_UNSPECIFIED
	}
}

func requirementGovernmentIDToProto(requirement string) verificationv1.GovernmentIdType {
	if requirement == service.RequirementGovernmentID {
		return verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_AADHAAR
	}
	return verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_UNSPECIFIED
}

func requirementMethodToProto(requirement string) verificationv1.VerificationMethod {
	switch requirement {
	case service.RequirementSelfie:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_SELFIE_PASSIVE_VIDEO
	case service.RequirementGovernmentID:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_DIGILOCKER
	default:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_UNSPECIFIED
	}
}

func verificationTypeStringToProto(value string) verificationv1.VerificationType {
	switch value {
	case models.VerificationTypeSelfieLiveness:
		return verificationv1.VerificationType_VERIFICATION_TYPE_SELFIE_LIVENESS
	case models.VerificationTypeGovernmentID:
		return verificationv1.VerificationType_VERIFICATION_TYPE_GOVERNMENT_ID
	default:
		return verificationv1.VerificationType_VERIFICATION_TYPE_UNSPECIFIED
	}
}

func providerStringToProto(value string) verificationv1.VerificationProvider {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case models.ProviderDigio:
		return verificationv1.VerificationProvider_VERIFICATION_PROVIDER_DIGIO
	case models.ProviderVihiAI:
		return verificationv1.VerificationProvider_VERIFICATION_PROVIDER_VIHI_AI
	}
	return verificationv1.VerificationProvider_VERIFICATION_PROVIDER_UNSPECIFIED
}

func methodFromAttempt(attempt *models.VerificationAttempt) verificationv1.VerificationMethod {
	if attempt == nil {
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_UNSPECIFIED
	}
	switch attempt.VerificationType {
	case models.VerificationTypeSelfieLiveness:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_SELFIE_PASSIVE_VIDEO
	case models.VerificationTypeGovernmentID:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_DIGILOCKER
	default:
		return verificationv1.VerificationMethod_VERIFICATION_METHOD_UNSPECIFIED
	}
}

func nullString(value sql.NullString) string {
	if value.Valid {
		return value.String
	}
	return ""
}

func nullFloat(value sql.NullFloat64) float64 {
	if value.Valid {
		return value.Float64
	}
	return 0
}

func nullTimeUnix(value sql.NullTime) int64 {
	if value.Valid && !value.Time.IsZero() {
		return value.Time.Unix()
	}
	return 0
}

func unixOrZero(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.Unix()
}

func nullUUIDString(value uuid.NullUUID) string {
	if value.Valid && value.UUID != uuid.Nil {
		return value.UUID.String()
	}
	return ""
}
