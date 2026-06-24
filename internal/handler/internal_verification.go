package handler

import (
	"context"
	"errors"
	"log"
	"math"
	"strings"

	"connectrpc.com/connect"
	commonv1 "git.xsenth.com/neosenth/vihi-gen-go/common/v1"
	verificationv1 "git.xsenth.com/neosenth/vihi-gen-go/verification/v1"
	"git.xsenth.com/neosenth/vihi-gen-go/verification/v1/verificationv1connect"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
	"github.com/google/uuid"
)

type InternalVerificationHandler struct {
	verificationService *service.VerificationService
	cfg                 *config.Config
}

func NewInternalVerificationHandler(verificationService *service.VerificationService, cfg *config.Config) *InternalVerificationHandler {
	return &InternalVerificationHandler{verificationService: verificationService, cfg: cfg}
}

var _ verificationv1connect.InternalVerificationServiceHandler = (*InternalVerificationHandler)(nil)

func (h *InternalVerificationHandler) GetUserVerificationSummary(
	ctx context.Context,
	req *connect.Request[verificationv1.GetUserVerificationSummaryRequest],
) (*connect.Response[verificationv1.GetUserVerificationSummaryResponse], error) {
	userID, err := parseUUID(req.Msg.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	summary, err := h.verificationService.GetSummary(ctx, userID)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.GetUserVerificationSummaryResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) EvaluateQuoteEligibility(
	ctx context.Context,
	req *connect.Request[verificationv1.EvaluateQuoteEligibilityRequest],
) (*connect.Response[verificationv1.EvaluateQuoteEligibilityResponse], error) {
	userID, err := parseUUID(req.Msg.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	decision, err := h.verificationService.EvaluateQuoteEligibility(ctx, service.QuoteEligibilityRequest{
		UserID:                    userID,
		CompletedProServicesCount: int(req.Msg.GetCompletedServicesAsProCount()),
		Action:                    quoteActionToString(req.Msg.GetAction()),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.EvaluateQuoteEligibilityResponse{
		Decision: decisionToProto(decision, req.Msg.GetAction(), h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) BatchGetUserPublicVerifications(
	ctx context.Context,
	req *connect.Request[verificationv1.InternalVerificationServiceBatchGetUserPublicVerificationsRequest],
) (*connect.Response[verificationv1.InternalVerificationServiceBatchGetUserPublicVerificationsResponse], error) {
	verifications, err := batchPublicVerifications(ctx, h.verificationService, req.Msg.GetUserIds())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&verificationv1.InternalVerificationServiceBatchGetUserPublicVerificationsResponse{
		Verifications: verifications,
	}), nil
}

func (h *InternalVerificationHandler) SetTestVerificationState(
	ctx context.Context,
	req *connect.Request[verificationv1.SetTestVerificationStateRequest],
) (*connect.Response[verificationv1.SetTestVerificationStateResponse], error) {
	if !h.cfg.Verification.EnableTestStateEndpoints {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("route not found"))
	}
	userID, err := parseUUID(req.Msg.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	summary, applyErr := h.verificationService.ApplyTestState(
		ctx,
		userID,
		protoStatusToModel(req.Msg.GetSelfieStatus()),
		protoStatusToModel(req.Msg.GetGovernmentIdStatus()),
		int(req.Msg.GetCompletedServicesAsProCount()),
	)
	if applyErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, applyErr)
	}
	return connect.NewResponse(&verificationv1.SetTestVerificationStateResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) ListVerificationAttemptsForReview(
	ctx context.Context,
	req *connect.Request[verificationv1.ListVerificationAttemptsForReviewRequest],
) (*connect.Response[verificationv1.ListVerificationAttemptsForReviewResponse], error) {
	var userID *uuid.UUID
	if strings.TrimSpace(req.Msg.GetUserId()) != "" {
		parsed, err := parseUUID(req.Msg.GetUserId(), "user_id")
		if err != nil {
			return nil, err
		}
		userID = &parsed
	}
	page, pageSize := reviewPagination(req.Msg.GetPagination())
	offset := int((page - 1) * pageSize)
	attempts, total, err := h.verificationService.AdminListAttemptsForReview(
		ctx,
		userID,
		verificationTypeToModel(req.Msg.GetVerificationType()),
		reviewStatusToAttemptStatus(req.Msg.GetStatus()),
		int(pageSize),
		offset,
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*verificationv1.VerificationAttempt, len(attempts))
	for i, attempt := range attempts {
		out[i] = attemptToProto(attempt, true)
	}
	totalPages := int32(math.Ceil(float64(total) / float64(pageSize)))
	return connect.NewResponse(&verificationv1.ListVerificationAttemptsForReviewResponse{
		Attempts: out,
		Pagination: &commonv1.PaginationResponse{
			Page:        page,
			PageSize:    pageSize,
			TotalItems:  total,
			TotalPages:  totalPages,
			HasNext:     page < totalPages,
			HasPrevious: page > 1,
		},
	}), nil
}

func (h *InternalVerificationHandler) GetVerificationAttemptForReview(
	ctx context.Context,
	req *connect.Request[verificationv1.GetVerificationAttemptForReviewRequest],
) (*connect.Response[verificationv1.GetVerificationAttemptForReviewResponse], error) {
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	inspection, err := h.verificationService.AdminInspectAttempt(ctx, attemptID, service.AdminActor{ServiceName: "admin-service", ActorID: "system"})
	if err != nil {
		return nil, toConnectError(err)
	}

	artifacts := make([]*verificationv1.VerificationArtifactDetail, 0, len(inspection.Artifacts))
	for _, artifact := range inspection.Artifacts {
		url, expiresAt, urlErr := h.verificationService.AdminArtifactDownloadURL(ctx, artifact)
		if urlErr != nil {
			log.Printf("review: presign artifact %s failed: %v", artifact.ID, urlErr)
		}
		var expiresUnix int64
		if !expiresAt.IsZero() {
			expiresUnix = expiresAt.Unix()
		}
		artifacts = append(artifacts, artifactDetailToProto(artifact, url, expiresUnix))
	}
	documents := make([]*verificationv1.VerificationIdentityDocument, 0, len(inspection.Documents))
	for _, doc := range inspection.Documents {
		documents = append(documents, identityDocumentToProto(doc))
	}
	events := make([]*verificationv1.VerificationProviderEvent, 0, len(inspection.ProviderEvents))
	for _, event := range inspection.ProviderEvents {
		events = append(events, providerEventToProto(event))
	}

	return connect.NewResponse(&verificationv1.GetVerificationAttemptForReviewResponse{
		Attempt:           attemptToProto(inspection.Attempt, true),
		Artifacts:         artifacts,
		IdentityDocuments: documents,
		ProviderEvents:    events,
		Summary:           summaryToProto(inspection.Summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) ApplyManualReviewDecision(
	ctx context.Context,
	req *connect.Request[verificationv1.ApplyManualReviewDecisionRequest],
) (*connect.Response[verificationv1.ApplyManualReviewDecisionResponse], error) {
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	attempt, summary, err := h.verificationService.AdminApplyManualReviewDecision(ctx, attemptID, req.Msg.GetApproved(), adminActorFromMutationContext(req.Msg.GetContext()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.ApplyManualReviewDecisionResponse{
		Attempt: attemptToProto(attempt, true),
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) RevokeUserVerification(
	ctx context.Context,
	req *connect.Request[verificationv1.RevokeUserVerificationRequest],
) (*connect.Response[verificationv1.RevokeUserVerificationResponse], error) {
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	summary, err := h.verificationService.AdminRevokeGovernmentID(ctx, attemptID, adminActorFromMutationContext(req.Msg.GetContext()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.RevokeUserVerificationResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) RevokeAllUserVerifications(
	ctx context.Context,
	req *connect.Request[verificationv1.RevokeAllUserVerificationsRequest],
) (*connect.Response[verificationv1.RevokeAllUserVerificationsResponse], error) {
	userID, err := parseUUID(req.Msg.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	summary, err := h.verificationService.AdminRevokeAllUserVerifications(ctx, userID, adminActorFromMutationContext(req.Msg.GetContext()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.RevokeAllUserVerificationsResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}

func (h *InternalVerificationHandler) OverrideDuplicateGovernmentIdBlock(
	ctx context.Context,
	req *connect.Request[verificationv1.OverrideDuplicateGovernmentIdBlockRequest],
) (*connect.Response[verificationv1.OverrideDuplicateGovernmentIdBlockResponse], error) {
	attemptID, err := parseUUID(req.Msg.GetAttemptId(), "attempt_id")
	if err != nil {
		return nil, err
	}
	attempt, _, err := h.verificationService.AdminApproveDuplicateGovernmentID(ctx, attemptID, adminActorFromMutationContext(req.Msg.GetContext()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&verificationv1.OverrideDuplicateGovernmentIdBlockResponse{
		Attempt: attemptToProto(attempt, true),
	}), nil
}

func reviewPagination(p *commonv1.PaginationRequest) (int32, int32) {
	page := int32(1)
	pageSize := int32(50)
	if p != nil {
		if p.Page > 0 {
			page = p.Page
		}
		if p.PageSize > 0 {
			pageSize = p.PageSize
		}
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func adminActorFromMutationContext(ctx *verificationv1.StaffMutationContext) service.AdminActor {
	if ctx == nil {
		return service.AdminActor{ServiceName: "admin-service"}
	}
	actorID := strings.TrimSpace(ctx.GetActorStaffId())
	if actorID == "" {
		actorID = strings.TrimSpace(ctx.GetActorUserId())
	}
	return service.AdminActor{
		ServiceName: "admin-service",
		ActorID:     actorID,
		Reason:      strings.TrimSpace(ctx.GetReason()),
	}
}

func verificationTypeToModel(t verificationv1.VerificationType) string {
	switch t {
	case verificationv1.VerificationType_VERIFICATION_TYPE_SELFIE_LIVENESS:
		return models.VerificationTypeSelfieLiveness
	case verificationv1.VerificationType_VERIFICATION_TYPE_GOVERNMENT_ID:
		return models.VerificationTypeGovernmentID
	default:
		return ""
	}
}

func reviewStatusToAttemptStatus(status verificationv1.VerificationStatus) string {
	switch status {
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_PENDING:
		return models.AttemptStatusAwaitingArtifact
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_PROCESSING:
		return models.AttemptStatusProcessing
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_VERIFIED:
		return models.AttemptStatusVerified
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_FAILED:
		return models.AttemptStatusRejected
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_EXPIRED:
		return models.AttemptStatusExpired
	case verificationv1.VerificationStatus_VERIFICATION_STATUS_REVOKED:
		return models.AttemptStatusCancelled
	default:
		return ""
	}
}
