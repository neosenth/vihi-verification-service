package handler

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	verificationv1 "git.xsenth.com/neosenth/vihi-gen-go/verification/v1"
	"git.xsenth.com/neosenth/vihi-gen-go/verification/v1/verificationv1connect"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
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
		UserID:                userID,
		CompletedProGigsCount: int(req.Msg.GetCompletedGigsAsProCount()),
		Action:                quoteActionToString(req.Msg.GetAction()),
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
		int(req.Msg.GetCompletedGigsAsProCount()),
	)
	if applyErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, applyErr)
	}
	return connect.NewResponse(&verificationv1.SetTestVerificationStateResponse{
		Summary: summaryToProto(summary, h.cfg),
	}), nil
}
