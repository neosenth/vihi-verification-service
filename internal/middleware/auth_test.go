package middleware

import (
	"context"
	"net/http"
	"testing"

	"git.xsenth.com/neosenth/vihi-gen-go/verification/v1/verificationv1connect"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
)

func TestInternalVerificationAuthAcceptsServiceIdentityWithoutToken(t *testing.T) {
	t.Parallel()

	interceptor := &authInterceptor{cfg: &config.Config{}}
	header := http.Header{}
	header.Set(HeaderServiceName, "vihi-admin-service")

	_, err := interceptor.authenticate(
		context.Background(),
		"/"+verificationv1connect.InternalVerificationServiceName+"/ListVerificationAttemptsForReview",
		header,
	)
	if err != nil {
		t.Fatalf("authenticate returned error: %v", err)
	}
}

func TestInternalVerificationAuthRejectsGatewayUserHeaders(t *testing.T) {
	t.Parallel()

	interceptor := &authInterceptor{cfg: &config.Config{}}
	header := http.Header{}
	header.Set(HeaderServiceName, "vihi-admin-service")
	header.Set(HeaderUserID, "00000000-0000-0000-0000-000000000001")
	header.Set(HeaderAuthenticated, "true")

	_, err := interceptor.authenticate(
		context.Background(),
		"/"+verificationv1connect.InternalVerificationServiceName+"/ListVerificationAttemptsForReview",
		header,
	)
	if err == nil {
		t.Fatalf("authenticate returned nil error")
	}
}
