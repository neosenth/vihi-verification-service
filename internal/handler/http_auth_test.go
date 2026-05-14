package handler

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
)

func TestRequireInternalAuthRequiresServiceIdentity(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Service: config.ServiceConfig{
				InternalAPIToken: "test-token-with-more-than-24-chars",
			},
		},
	}
	nextCalled := false
	next := h.requireInternalAuth(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/users/00000000-0000-0000-0000-000000000001/verification-summary", nil)
	req.Header.Set(internalTokenHeader, "test-token-with-more-than-24-chars")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
	if nextCalled {
		t.Fatalf("next handler should not be called")
	}
}

func TestRequireInternalAuthRejectsGatewayUserHeaders(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Service: config.ServiceConfig{
				InternalAPIToken: "test-token-with-more-than-24-chars",
			},
		},
	}
	nextCalled := false
	next := h.requireInternalAuth(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/users/00000000-0000-0000-0000-000000000001/verification-summary", nil)
	req.Header.Set(internalServiceHeader, "vihi-gig-service")
	req.Header.Set(internalTokenHeader, "test-token-with-more-than-24-chars")
	req.Header.Set(gatewayUserIDHeader, "00000000-0000-0000-0000-000000000001")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
	if nextCalled {
		t.Fatalf("next handler should not be called")
	}
}

func TestRequireInternalAuthAcceptsServiceToken(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Service: config.ServiceConfig{
				InternalAPIToken: "test-token-with-more-than-24-chars",
			},
		},
	}
	next := h.requireInternalAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/users/00000000-0000-0000-0000-000000000001/verification-summary", nil)
	req.Header.Set(internalServiceHeader, "vihi-gig-service")
	req.Header.Set(internalTokenHeader, "test-token-with-more-than-24-chars")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNoContent)
	}
}

func TestRequireAdminAuthzDisabledReturnsNotFound(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Verification: config.VerificationConfig{
				EnableAdminEndpoints: false,
				AdminServiceNames:    []string{"vihi-admin-service"},
			},
		},
	}
	nextCalled := false
	next := h.requireAdminAuthz(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001", nil)
	req.Header.Set(internalServiceHeader, "vihi-admin-service")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNotFound)
	}
	if nextCalled {
		t.Fatalf("next handler should not be called")
	}
}

func TestRequireAdminAuthzRequiresAllowedService(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Verification: config.VerificationConfig{
				EnableAdminEndpoints: true,
				AdminServiceNames:    []string{"vihi-admin-service"},
			},
		},
	}
	nextCalled := false
	next := h.requireAdminAuthz(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001", nil)
	req.Header.Set(internalServiceHeader, "vihi-gig-service")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusForbidden)
	}
	if nextCalled {
		t.Fatalf("next handler should not be called")
	}
}

func TestRequireAdminAuthzAcceptsAllowedService(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Verification: config.VerificationConfig{
				EnableAdminEndpoints: true,
				AdminServiceNames:    []string{"vihi-admin-service"},
			},
		},
	}
	next := h.requireAdminAuthz(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001", nil)
	req.Header.Set(internalServiceHeader, "vihi-admin-service")
	res := httptest.NewRecorder()

	next(res, req)

	if res.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNoContent)
	}
}

func TestReadAdminActionRequestRejectsOversizedBody(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001/revoke-government-id", strings.NewReader(strings.Repeat("a", adminActionBodyMaxBytes+1)))
	res := httptest.NewRecorder()

	_, ok := readAdminActionRequest(res, req)

	if ok {
		t.Fatalf("expected oversized body to be rejected")
	}
	if res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestReadAdminActionRequestRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001/revoke-government-id", strings.NewReader(`{"reason":"test","unexpected":true}`))
	res := httptest.NewRecorder()

	_, ok := readAdminActionRequest(res, req)

	if ok {
		t.Fatalf("expected body with unknown field to be rejected")
	}
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusBadRequest)
	}
}

func TestReadAdminActionRequestRejectsTrailingJSON(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/internal/v1/admin/verification/attempts/00000000-0000-0000-0000-000000000001/revoke-government-id", strings.NewReader(`{"reason":"test"} {"actor_id":"admin"}`))
	res := httptest.NewRecorder()

	_, ok := readAdminActionRequest(res, req)

	if ok {
		t.Fatalf("expected body with trailing JSON to be rejected")
	}
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusBadRequest)
	}
}

func TestVerifyDigioChecksumUsesRawPayload(t *testing.T) {
	t.Parallel()

	secret := "digio-webhook-secret"
	payload := []byte(`{"id":"WHN1","event":"DIGILOCKER_REQUEST"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	checksum := hex.EncodeToString(mac.Sum(nil))

	if !verifyDigioChecksum(secret, payload, checksum) {
		t.Fatalf("expected checksum to verify")
	}
	if verifyDigioChecksum(secret, []byte(`{"event":"DIGILOCKER_REQUEST","id":"WHN1"}`), checksum) {
		t.Fatalf("checksum must be bound to the raw payload bytes")
	}
}

func TestDigioWebhookKYCRequestIDFromDigiLockerPayload(t *testing.T) {
	t.Parallel()

	webhook, err := parseDigioWebhook([]byte(`{
		"id": "WHN1",
		"event": "digilocker_request.completed",
		"entities": ["DIGILOCKER_REQUEST"],
		"payload": {
			"DIGILOCKER_REQUEST": {
				"id": "RID123",
				"kyc_request_id": "KID123",
				"shared_documents": ["AADHAAR"]
			}
		}
	}`))
	if err != nil {
		t.Fatalf("parse webhook: %v", err)
	}
	if got := digioWebhookKYCRequestID(webhook); got != "KID123" {
		t.Fatalf("request id = %q, want KID123", got)
	}
}

func TestDigioWebhookSourceRejectsSpoofedForwardedIPFromPublicRemote(t *testing.T) {
	t.Parallel()

	h := &HTTPHandler{
		cfg: &config.Config{
			Digio: config.DigioConfig{
				WebhookIPAllowlist: []string{"35.154.20.28"},
			},
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/webhooks/digio", nil)
	req.RemoteAddr = "198.51.100.10:443"
	req.Header.Set("X-Forwarded-For", "35.154.20.28")

	if h.digioWebhookSourceAllowed(req) {
		t.Fatalf("forwarded IP should not be trusted from a public remote address")
	}
	req.RemoteAddr = "35.154.20.28:443"
	if !h.digioWebhookSourceAllowed(req) {
		t.Fatalf("direct Digio IP should be accepted")
	}
}
