package middleware

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"git.xsenth.com/neosenth/vihi-gen-go/verification/v1/verificationv1connect"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"github.com/google/uuid"
)

type contextKey string

const userIDKey contextKey = "user_id"

const (
	HeaderUserID        = "X-User-ID"
	HeaderAuthenticated = "X-Authenticated"
	HeaderServiceName   = "X-Service-Name"
	HeaderServiceToken  = "X-Service-Token"
)

func NewAuthInterceptor(cfg *config.Config) connect.Interceptor {
	return &authInterceptor{cfg: cfg}
}

type authInterceptor struct {
	cfg *config.Config
}

func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		ctx, err := i.authenticate(ctx, req.Spec().Procedure, req.Header())
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		ctx, err := i.authenticate(ctx, conn.Spec().Procedure, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func (i *authInterceptor) authenticate(ctx context.Context, procedure string, header http.Header) (context.Context, error) {
	if strings.HasPrefix(procedure, "/"+verificationv1connect.InternalVerificationServiceName+"/") {
		if strings.TrimSpace(header.Get(HeaderServiceName)) == "" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("internal endpoint - service header required"))
		}
		if header.Get(HeaderUserID) != "" || header.Get(HeaderAuthenticated) != "" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("internal endpoint - cannot be accessed via gateway"))
		}
		expected := strings.TrimSpace(i.cfg.Service.InternalAPIToken)
		token := strings.TrimSpace(header.Get(HeaderServiceToken))
		if expected == "" || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("internal endpoint - invalid service token"))
		}
		return ctx, nil
	}

	userID := strings.TrimSpace(header.Get(HeaderUserID))
	authenticated := strings.TrimSpace(header.Get(HeaderAuthenticated))
	if userID == "" || authenticated != "true" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	uid, err := uuid.Parse(userID)
	if err != nil || uid == uuid.Nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid user id"))
	}
	return context.WithValue(ctx, userIDKey, uid), nil
}

func GetUserID(ctx context.Context) (uuid.UUID, bool) {
	userID, ok := ctx.Value(userIDKey).(uuid.UUID)
	return userID, ok
}

func MustGetUserID(ctx context.Context) uuid.UUID {
	userID, ok := GetUserID(ctx)
	if !ok {
		return uuid.Nil
	}
	return userID
}
