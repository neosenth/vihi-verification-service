package handler

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	verificationv1 "git.xsenth.com/neosenth/vihi-gen-go/verification/v1"
	"git.xsenth.com/neosenth/vihi-gen-go/verification/v1/verificationv1connect"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/middleware"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
	"github.com/google/uuid"
)

const (
	VerificationServiceName         = verificationv1connect.VerificationServiceName
	InternalVerificationServiceName = verificationv1connect.InternalVerificationServiceName
)

var (
	NewVerificationServiceHandler         = verificationv1connect.NewVerificationServiceHandler
	NewInternalVerificationServiceHandler = verificationv1connect.NewInternalVerificationServiceHandler
)

type VerificationHandler struct {
	verificationService *service.VerificationService
	cfg                 *config.Config
}

func NewVerificationHandler(verificationService *service.VerificationService, cfg *config.Config) *VerificationHandler {
	return &VerificationHandler{verificationService: verificationService, cfg: cfg}
}

var _ verificationv1connect.VerificationServiceHandler = (*VerificationHandler)(nil)

func (h *VerificationHandler) GetMyVerificationSummary(
	ctx context.Context,
	req *connect.Request[verificationv1.GetMyVerificationSummaryRequest],
) (*connect.Response[verificationv1.GetMyVerificationSummaryResponse], error) {
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	summary, err := h.verificationService.GetSummary(ctx, userID)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.GetMyVerificationSummaryResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *VerificationHandler) GetUserPublicVerification(
	ctx context.Context,
	req *connect.Request[verificationv1.GetUserPublicVerificationRequest],
) (*connect.Response[verificationv1.GetUserPublicVerificationResponse], error) {
	userID, err := parseUUID(req.Msg.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	public, err := h.verificationService.GetPublicVerification(ctx, userID)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.GetUserPublicVerificationResponse{
		Verification: publicToProto(public),
	}), nil
}

func (h *VerificationHandler) BatchGetUserPublicVerifications(
	ctx context.Context,
	req *connect.Request[verificationv1.BatchGetUserPublicVerificationsRequest],
) (*connect.Response[verificationv1.BatchGetUserPublicVerificationsResponse], error) {
	verifications, err := batchPublicVerifications(ctx, h.verificationService, req.Msg.GetUserIds())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&verificationv1.BatchGetUserPublicVerificationsResponse{
		Verifications: verifications,
	}), nil
}

func (h *VerificationHandler) EvaluateMyQuoteEligibility(
	ctx context.Context,
	req *connect.Request[verificationv1.EvaluateMyQuoteEligibilityRequest],
) (*connect.Response[verificationv1.EvaluateMyQuoteEligibilityResponse], error) {
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	summary, err := h.verificationService.GetSummary(ctx, userID)
	if err != nil {
		return nil, toConnectError(err)
	}
	decision, err := h.verificationService.EvaluateQuoteEligibility(ctx, service.QuoteEligibilityRequest{
		UserID:                    userID,
		CompletedProServicesCount: summary.CompletedProServicesCount,
		Action:                    quoteActionToString(req.Msg.GetAction()),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.EvaluateMyQuoteEligibilityResponse{
		Decision: decisionToProto(decision, req.Msg.GetAction(), h.cfg),
	}), nil
}

func (h *VerificationHandler) InitiateSelfieVerification(
	ctx context.Context,
	req *connect.Request[verificationv1.InitiateSelfieVerificationRequest],
) (*connect.Response[verificationv1.InitiateSelfieVerificationResponse], error) {
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	geo := req.Msg.GetGeoEvidence()
	consent := req.Msg.GetConsent()
	result, err := h.verificationService.InitiateSelfieVerification(ctx, service.InitiateSelfieRequest{
		UserID:            userID,
		ClientRequestID:   req.Msg.GetClientRequestId(),
		ConsentVersion:    consent.GetConsentVersion(),
		ConsentTextHash:   consent.GetConsentTextHash(),
		ConsentedAtUnix:   consent.GetConsentedAt(),
		ExplicitConsent:   consent.GetExplicitConsent(),
		DeviceID:          req.Msg.GetDeviceId(),
		GeoLatitude:       geo.GetLatitude(),
		GeoLongitude:      geo.GetLongitude(),
		GeoAccuracyMeters: geo.GetAccuracyMeters(),
		GeoCapturedAtUnix: geo.GetCapturedAt(),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.InitiateSelfieVerificationResponse{
		Attempt:     attemptToProto(result.Attempt, false),
		Constraints: result.Constraints,
		Uploads:     result.Uploads,
	}), nil
}

func (h *VerificationHandler) SubmitSelfieVerification(
	ctx context.Context,
	req *connect.Request[verificationv1.SubmitSelfieVerificationRequest],
) (*connect.Response[verificationv1.SubmitSelfieVerificationResponse], error) {
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	attempt, summary, submitErr := h.verificationService.SubmitSelfieVerification(ctx, service.SubmitSelfieRequest{
		UserID:                   userID,
		AttemptID:                attemptID,
		Artifacts:                req.Msg.GetArtifacts(),
		MLKitTelemetryJSON:       req.Msg.GetMlKitTelemetryJson(),
		ClientCaptureStartedAt:   req.Msg.GetClientCaptureStartedAt(),
		ClientCaptureCompletedAt: req.Msg.GetClientCaptureCompletedAt(),
	})
	if submitErr != nil {
		return nil, toConnectError(submitErr)
	}
	return connect.NewResponse(&verificationv1.SubmitSelfieVerificationResponse{
		Attempt: attemptToProto(attempt, false),
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *VerificationHandler) InitiateGovernmentIdVerification(
	ctx context.Context,
	req *connect.Request[verificationv1.InitiateGovernmentIdVerificationRequest],
) (*connect.Response[verificationv1.InitiateGovernmentIdVerificationResponse], error) {
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	if req.Msg.GetGovernmentIdType() != verificationv1.GovernmentIdType_GOVERNMENT_ID_TYPE_AADHAAR ||
		req.Msg.GetProvider() != verificationv1.VerificationProvider_VERIFICATION_PROVIDER_DIGIO ||
		req.Msg.GetMethod() != verificationv1.VerificationMethod_VERIFICATION_METHOD_DIGILOCKER {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("Aadhaar verification must use Digio DigiLocker"))
	}
	geo := req.Msg.GetGeoEvidence()
	consent := req.Msg.GetConsent()
	result, err := h.verificationService.InitiateGovernmentIDVerification(ctx, service.InitiateGovernmentIDRequest{
		UserID:            userID,
		ClientRequestID:   req.Msg.GetClientRequestId(),
		ReturnURL:         req.Msg.GetReturnUrl(),
		ConsentVersion:    consent.GetConsentVersion(),
		ConsentTextHash:   consent.GetConsentTextHash(),
		ConsentedAtUnix:   consent.GetConsentedAt(),
		ExplicitConsent:   consent.GetExplicitConsent(),
		DeviceID:          req.Msg.GetDeviceId(),
		GeoLatitude:       geo.GetLatitude(),
		GeoLongitude:      geo.GetLongitude(),
		GeoAccuracyMeters: geo.GetAccuracyMeters(),
		GeoCapturedAtUnix: geo.GetCapturedAt(),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.InitiateGovernmentIdVerificationResponse{
		Attempt:             attemptToProto(result.Attempt, false),
		GatewayUrl:          result.GatewayURL,
		GatewayUrlExpiresAt: result.GatewayURLExpiresAt,
	}), nil
}

func (h *VerificationHandler) RefreshVerificationAttempt(
	ctx context.Context,
	req *connect.Request[verificationv1.RefreshVerificationAttemptRequest],
) (*connect.Response[verificationv1.RefreshVerificationAttemptResponse], error) {
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	attempt, summary, refreshErr := h.verificationService.RefreshAttempt(ctx, attemptID)
	if refreshErr != nil {
		return nil, toConnectError(refreshErr)
	}
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil || attempt == nil || attempt.UserID != userID {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("verification attempt is not accessible"))
	}
	return connect.NewResponse(&verificationv1.RefreshVerificationAttemptResponse{
		Attempt: attemptToProto(attempt, false),
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *VerificationHandler) GetVerificationAttempt(
	ctx context.Context,
	req *connect.Request[verificationv1.GetVerificationAttemptRequest],
) (*connect.Response[verificationv1.GetVerificationAttemptResponse], error) {
	attempt, _, err := h.getOwnedAttemptAndSummary(ctx, req.Msg.GetAttemptId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&verificationv1.GetVerificationAttemptResponse{
		Attempt: attemptToProto(attempt, false),
	}), nil
}

func (h *VerificationHandler) getOwnedAttemptAndSummary(
	ctx context.Context,
	rawAttemptID string,
) (*models.VerificationAttempt, *models.UserVerificationSummary, error) {
	attemptID, err := parseUUID(rawAttemptID, "attempt_id")
	if err != nil {
		return nil, nil, err
	}
	attempt, getErr := h.verificationService.GetAttempt(ctx, attemptID)
	if getErr != nil {
		return nil, nil, toConnectError(getErr)
	}
	if attempt == nil {
		return nil, nil, connect.NewError(connect.CodeNotFound, errors.New("verification attempt not found"))
	}
	userID := middleware.MustGetUserID(ctx)
	if userID == uuid.Nil || attempt.UserID != userID {
		return nil, nil, connect.NewError(connect.CodePermissionDenied, errors.New("verification attempt is not accessible"))
	}
	summary, summaryErr := h.verificationService.GetSummary(ctx, userID)
	if summaryErr != nil {
		return nil, nil, toConnectError(summaryErr)
	}
	return attempt, summary, nil
}
