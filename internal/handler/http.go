package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
	"github.com/google/uuid"
)

const (
	internalTokenHeader     = "X-Service-Token"
	internalServiceHeader   = "X-Service-Name"
	adminActorHeader        = "X-Admin-Actor-ID"
	adminReasonHeader       = "X-Admin-Reason"
	adminActionBodyMaxBytes = 16 << 10
	gatewayUserIDHeader     = "X-User-ID"
	gatewayAuthenticatedHdr = "X-Authenticated"
	bearerPrefix            = "Bearer "
)

type HTTPHandler struct {
	service *service.VerificationService
	cfg     *config.Config
}

type summaryResponse struct {
	UserID                   string `json:"user_id"`
	SelfieStatus             string `json:"selfie_status"`
	SelfieVerifiedAt         string `json:"selfie_verified_at,omitempty"`
	GovernmentIDStatus       string `json:"government_id_status"`
	GovernmentIDVerifiedAt   string `json:"government_id_verified_at,omitempty"`
	GovernmentIDDocumentType string `json:"government_id_document_type,omitempty"`
	CompletedProGigsCount    int    `json:"completed_pro_gigs_count"`
	GovernmentIDRequired     bool   `json:"government_id_required"`
	BadgeState               string `json:"badge_state"`
	UpdatedAt                string `json:"updated_at"`
}

type publicVerificationResponse struct {
	UserID                   string `json:"user_id"`
	SelfieVerified           bool   `json:"selfie_verified"`
	GovernmentIDVerified     bool   `json:"government_id_verified"`
	GovernmentIDDocumentType string `json:"government_id_document_type,omitempty"`
	BadgeState               string `json:"badge_state"`
}

type quoteEligibilityRequest struct {
	UserID                string `json:"user_id"`
	CompletedProGigsCount int    `json:"completed_pro_gigs_count"`
	Action                string `json:"action"`
}

type quoteEligibilityResponse struct {
	UserID                string `json:"user_id"`
	Allowed               bool   `json:"allowed"`
	RequiredVerification  string `json:"required_verification"`
	ReasonCode            string `json:"reason_code"`
	Message               string `json:"message"`
	SelfieStatus          string `json:"selfie_status"`
	GovernmentIDStatus    string `json:"government_id_status"`
	CompletedProGigsCount int    `json:"completed_pro_gigs_count"`
	GovernmentIDRequired  bool   `json:"government_id_required"`
	BadgeState            string `json:"badge_state"`
}

type testStateRequest struct {
	SelfieStatus          string `json:"selfie_status"`
	GovernmentIDStatus    string `json:"government_id_status"`
	CompletedProGigsCount int    `json:"completed_pro_gigs_count"`
}

type adminActionRequest struct {
	ActorID string `json:"actor_id,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type adminAttemptInspectionResponse struct {
	Attempt        adminAttemptResponse         `json:"attempt"`
	Summary        summaryResponse              `json:"summary"`
	Artifacts      []adminArtifactResponse      `json:"artifacts"`
	Documents      []adminIdentityDocResponse   `json:"documents"`
	ProviderEvents []adminProviderEventResponse `json:"provider_events"`
}

type adminAttemptActionResponse struct {
	Attempt *adminAttemptResponse `json:"attempt,omitempty"`
	Summary *summaryResponse      `json:"summary,omitempty"`
}

type adminAttemptResponse struct {
	ID                           string            `json:"id"`
	UserID                       string            `json:"user_id"`
	VerificationType             string            `json:"verification_type"`
	Provider                     string            `json:"provider"`
	ProviderFlow                 string            `json:"provider_flow"`
	Status                       string            `json:"status"`
	Reason                       string            `json:"reason,omitempty"`
	FailureCode                  string            `json:"failure_code,omitempty"`
	ProviderReferenceID          string            `json:"provider_reference_id,omitempty"`
	ProviderRequestID            string            `json:"provider_request_id,omitempty"`
	ProviderWorkflowID           string            `json:"provider_workflow_id,omitempty"`
	Score                        *float64          `json:"score,omitempty"`
	DocumentType                 string            `json:"document_type,omitempty"`
	SubjectIdentifierHMACPresent bool              `json:"subject_identifier_hmac_present"`
	ConsentVersion               string            `json:"consent_version"`
	DeviceID                     string            `json:"device_id,omitempty"`
	Geo                          *adminGeoResponse `json:"geo,omitempty"`
	Metadata                     map[string]any    `json:"metadata"`
	CreatedAt                    string            `json:"created_at"`
	UpdatedAt                    string            `json:"updated_at"`
	ExpiresAt                    string            `json:"expires_at,omitempty"`
	CompletedAt                  string            `json:"completed_at,omitempty"`
}

type adminGeoResponse struct {
	Latitude       float64 `json:"latitude"`
	Longitude      float64 `json:"longitude"`
	AccuracyMeters float64 `json:"accuracy_meters,omitempty"`
	CapturedAt     string  `json:"captured_at,omitempty"`
}

type adminArtifactResponse struct {
	ID              string            `json:"id"`
	ArtifactType    string            `json:"artifact_type"`
	StorageProvider string            `json:"storage_provider"`
	Bucket          string            `json:"bucket"`
	ObjectKey       string            `json:"object_key"`
	ContentType     string            `json:"content_type,omitempty"`
	ByteSize        int64             `json:"byte_size,omitempty"`
	SHA256Hex       string            `json:"sha256_hex,omitempty"`
	Geo             *adminGeoResponse `json:"geo,omitempty"`
	Metadata        map[string]any    `json:"metadata"`
	CreatedAt       string            `json:"created_at"`
	DeleteAfter     string            `json:"delete_after,omitempty"`
	DeletedAt       string            `json:"deleted_at,omitempty"`
}

type adminIdentityDocResponse struct {
	ID                    string         `json:"id"`
	UserID                string         `json:"user_id"`
	VerificationAttemptID string         `json:"verification_attempt_id"`
	DocumentType          string         `json:"document_type"`
	Provider              string         `json:"provider"`
	Status                string         `json:"status"`
	CountryCode           string         `json:"country_code"`
	Issuer                string         `json:"issuer"`
	MaskedIdentifier      string         `json:"masked_identifier,omitempty"`
	IdentifierHMACPresent bool           `json:"identifier_hmac_present"`
	DisplayName           string         `json:"display_name,omitempty"`
	VerifiedAt            string         `json:"verified_at"`
	ExpiresAt             string         `json:"expires_at,omitempty"`
	Metadata              map[string]any `json:"metadata"`
	CreatedAt             string         `json:"created_at"`
	UpdatedAt             string         `json:"updated_at"`
}

type adminProviderEventResponse struct {
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	EventID     string `json:"event_id"`
	AttemptID   string `json:"attempt_id,omitempty"`
	EventType   string `json:"event_type"`
	ReceivedAt  string `json:"received_at"`
	ProcessedAt string `json:"processed_at,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

type digioWebhookRequest struct {
	ID        string                     `json:"id"`
	CreatedAt int64                      `json:"created_at"`
	Event     string                     `json:"event"`
	Entities  []string                   `json:"entities"`
	Payload   map[string]json.RawMessage `json:"payload"`
}

type digioWebhookResponse struct {
	Status       string `json:"status"`
	EventID      string `json:"event_id,omitempty"`
	Duplicate    bool   `json:"duplicate,omitempty"`
	AttemptFound bool   `json:"attempt_found,omitempty"`
	Processed    bool   `json:"processed,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

func NewHTTPHandler(service *service.VerificationService, cfg *config.Config) *HTTPHandler {
	return &HTTPHandler{service: service, cfg: cfg}
}

func (h *HTTPHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("/webhooks/digio", h.handleDigioWebhook)
	mux.HandleFunc("/internal/v1/admin/verification/attempts/", h.requireInternalAuth(h.requireAdminAuthz(h.handleAdminAttemptRoutes)))
	mux.HandleFunc("/internal/v1/verification/quote-eligibility", h.requireInternalAuth(h.handleQuoteEligibility))
	mux.HandleFunc("/internal/v1/users/", h.requireInternalAuth(h.handleUserRoutes))
}

func (h *HTTPHandler) handleDigioWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if !h.digioWebhookSourceAllowed(r) {
		writeError(w, http.StatusForbidden, "forbidden", "webhook source is not allowed")
		return
	}
	rawBody, err := readLimitedBody(r.Body, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if !verifyDigioChecksum(h.cfg.Digio.WebhookSecret, rawBody, r.Header.Get("X-Digio-Checksum")) {
		writeError(w, http.StatusUnauthorized, "invalid_checksum", "webhook checksum is invalid")
		return
	}

	webhook, err := parseDigioWebhook(rawBody)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be a valid Digio webhook JSON payload")
		return
	}
	payloadJSON := "{}"
	if len(webhook.Payload) > 0 {
		if rawPayload, marshalErr := json.Marshal(webhook.Payload); marshalErr == nil {
			payloadJSON = string(rawPayload)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	result, err := h.service.HandleDigioWebhook(ctx, service.DigioWebhookInput{
		EventID:           webhook.ID,
		EventType:         webhook.Event,
		ProviderRequestID: digioWebhookKYCRequestID(webhook),
		PayloadJSON:       payloadJSON,
	})
	if err != nil {
		writeJSON(w, http.StatusOK, digioWebhookResponse{
			Status:  "accepted",
			EventID: webhook.ID,
			Warning: "webhook stored but processing did not complete",
		})
		return
	}
	writeJSON(w, http.StatusOK, digioWebhookResponse{
		Status:       "accepted",
		EventID:      result.EventID,
		Duplicate:    result.Duplicate,
		AttemptFound: result.AttemptFound,
		Processed:    result.Processed,
	})
}

func (h *HTTPHandler) handleQuoteEligibility(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var body quoteEligibilityRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	userID, err := uuid.Parse(strings.TrimSpace(body.UserID))
	if err != nil || userID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a valid UUID")
		return
	}
	decision, err := h.service.EvaluateQuoteEligibility(r.Context(), service.QuoteEligibilityRequest{
		UserID:                userID,
		CompletedProGigsCount: body.CompletedProGigsCount,
		Action:                body.Action,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to evaluate quote eligibility")
		return
	}
	writeJSON(w, http.StatusOK, quoteEligibilityResponse{
		UserID:                decision.UserID.String(),
		Allowed:               decision.Allowed,
		RequiredVerification:  decision.RequiredVerification,
		ReasonCode:            decision.ReasonCode,
		Message:               decision.Message,
		SelfieStatus:          decision.SelfieStatus,
		GovernmentIDStatus:    decision.GovernmentIDStatus,
		CompletedProGigsCount: decision.CompletedProGigsCount,
		GovernmentIDRequired:  decision.GovernmentIDRequired,
		BadgeState:            decision.BadgeState,
	})
}

func (h *HTTPHandler) handleUserRoutes(w http.ResponseWriter, r *http.Request) {
	userID, suffix, err := parseUserRoute(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	switch suffix {
	case "verification-summary":
		h.handleGetSummary(w, r, userID)
	case "public-verification":
		h.handleGetPublicVerification(w, r, userID)
	case "test-verification-state":
		h.handleApplyTestState(w, r, userID)
	default:
		writeError(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func (h *HTTPHandler) handleAdminAttemptRoutes(w http.ResponseWriter, r *http.Request) {
	attemptID, action, err := parseAdminAttemptRoute(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	switch action {
	case "":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		inspection, err := h.service.AdminInspectAttempt(r.Context(), attemptID, adminActorFromRequest(r, adminActionRequest{}))
		if err != nil {
			writeAdminServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, adminInspectionToResponse(inspection))
	case "refresh-provider":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		body, ok := readAdminActionRequest(w, r)
		if !ok {
			return
		}
		attempt, summary, err := h.service.AdminRefreshAttemptProvider(r.Context(), attemptID, adminActorFromRequest(r, body))
		if err != nil {
			writeAdminServiceError(w, err)
			return
		}
		attemptResp := adminAttemptToResponse(attempt)
		summaryResp := summaryToResponse(summary)
		writeJSON(w, http.StatusOK, adminAttemptActionResponse{Attempt: &attemptResp, Summary: &summaryResp})
	case "revoke-government-id":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		body, ok := readAdminActionRequest(w, r)
		if !ok {
			return
		}
		summary, err := h.service.AdminRevokeGovernmentID(r.Context(), attemptID, adminActorFromRequest(r, body))
		if err != nil {
			writeAdminServiceError(w, err)
			return
		}
		summaryResp := summaryToResponse(summary)
		writeJSON(w, http.StatusOK, adminAttemptActionResponse{Summary: &summaryResp})
	case "approve-duplicate-government-id":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		body, ok := readAdminActionRequest(w, r)
		if !ok {
			return
		}
		attempt, summary, err := h.service.AdminApproveDuplicateGovernmentID(r.Context(), attemptID, adminActorFromRequest(r, body))
		if err != nil {
			writeAdminServiceError(w, err)
			return
		}
		attemptResp := adminAttemptToResponse(attempt)
		summaryResp := summaryToResponse(summary)
		writeJSON(w, http.StatusOK, adminAttemptActionResponse{Attempt: &attemptResp, Summary: &summaryResp})
	default:
		writeError(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func (h *HTTPHandler) handleGetSummary(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	summary, err := h.service.GetSummary(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load summary")
		return
	}
	writeJSON(w, http.StatusOK, summaryToResponse(summary))
}

func (h *HTTPHandler) handleGetPublicVerification(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	public, err := h.service.GetPublicVerification(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load public verification")
		return
	}
	writeJSON(w, http.StatusOK, publicVerificationResponse{
		UserID:                   public.UserID.String(),
		SelfieVerified:           public.SelfieVerified,
		GovernmentIDVerified:     public.GovernmentIDVerified,
		GovernmentIDDocumentType: public.GovernmentIDDocumentType,
		BadgeState:               public.BadgeState,
	})
}

func (h *HTTPHandler) handleApplyTestState(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if !h.cfg.Verification.EnableTestStateEndpoints {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	var body testStateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	if strings.TrimSpace(body.SelfieStatus) == "" {
		body.SelfieStatus = models.SummaryStatusNotStarted
	}
	if strings.TrimSpace(body.GovernmentIDStatus) == "" {
		body.GovernmentIDStatus = models.SummaryStatusNotStarted
	}
	summary, err := h.service.ApplyTestState(
		r.Context(),
		userID,
		strings.TrimSpace(body.SelfieStatus),
		strings.TrimSpace(body.GovernmentIDStatus),
		body.CompletedProGigsCount,
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_test_state", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summaryToResponse(summary))
}

func (h *HTTPHandler) requireInternalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get(internalServiceHeader)) == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing service name")
			return
		}
		if strings.TrimSpace(r.Header.Get(gatewayUserIDHeader)) != "" ||
			strings.TrimSpace(r.Header.Get(gatewayAuthenticatedHdr)) != "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "gateway user headers are not accepted on internal endpoints")
			return
		}
		token := strings.TrimSpace(r.Header.Get(internalTokenHeader))
		if token == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(auth, bearerPrefix) {
				token = strings.TrimSpace(strings.TrimPrefix(auth, bearerPrefix))
			}
		}
		expected := strings.TrimSpace(h.cfg.Service.InternalAPIToken)
		if expected == "" || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid service token")
			return
		}
		next(w, r)
	}
}

func (h *HTTPHandler) requireAdminAuthz(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.cfg.Verification.EnableAdminEndpoints {
			writeError(w, http.StatusNotFound, "not_found", "route not found")
			return
		}
		if !h.adminServiceAllowed(r.Header.Get(internalServiceHeader)) {
			writeError(w, http.StatusForbidden, "forbidden", "service is not allowed to use verification admin endpoints")
			return
		}
		next(w, r)
	}
}

func (h *HTTPHandler) adminServiceAllowed(serviceName string) bool {
	normalized := strings.TrimSpace(serviceName)
	if normalized == "" {
		return false
	}
	for _, allowed := range h.cfg.Verification.AdminServiceNames {
		if strings.EqualFold(strings.TrimSpace(allowed), normalized) {
			return true
		}
	}
	return false
}

func parseUserRoute(path string) (uuid.UUID, string, error) {
	trimmed := strings.Trim(strings.TrimPrefix(path, "/internal/v1/users/"), "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return uuid.Nil, "", errors.New("invalid route")
	}
	userID, err := uuid.Parse(parts[0])
	if err != nil || userID == uuid.Nil {
		return uuid.Nil, "", errors.New("invalid user id")
	}
	return userID, parts[1], nil
}

func parseAdminAttemptRoute(path string) (uuid.UUID, string, error) {
	const prefix = "/internal/v1/admin/verification/attempts/"
	if !strings.HasPrefix(path, prefix) {
		return uuid.Nil, "", errors.New("invalid route")
	}
	trimmed := strings.Trim(strings.TrimPrefix(path, prefix), "/")
	if trimmed == "" {
		return uuid.Nil, "", errors.New("invalid route")
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > 2 {
		return uuid.Nil, "", errors.New("invalid route")
	}
	attemptID, err := uuid.Parse(parts[0])
	if err != nil || attemptID == uuid.Nil {
		return uuid.Nil, "", errors.New("invalid attempt id")
	}
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	return attemptID, action, nil
}

func readAdminActionRequest(w http.ResponseWriter, r *http.Request) (adminActionRequest, bool) {
	var body adminActionRequest
	if r.Body == nil {
		return body, true
	}
	rawBody, err := readLimitedBody(r.Body, adminActionBodyMaxBytes)
	if err != nil {
		status := http.StatusBadRequest
		code := "invalid_body"
		if strings.Contains(err.Error(), "too large") {
			status = http.StatusRequestEntityTooLarge
			code = "body_too_large"
		}
		writeError(w, status, code, err.Error())
		return body, false
	}
	if len(strings.TrimSpace(string(rawBody))) == 0 {
		return body, true
	}
	decoder := json.NewDecoder(bytes.NewReader(rawBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return body, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must contain a single JSON object")
		return body, false
	}
	return body, true
}

func adminActorFromRequest(r *http.Request, body adminActionRequest) service.AdminActor {
	actorID := strings.TrimSpace(body.ActorID)
	if actorID == "" {
		actorID = strings.TrimSpace(r.Header.Get(adminActorHeader))
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = strings.TrimSpace(r.Header.Get(adminReasonHeader))
	}
	clientIP := ""
	if ip := parseRequestRemoteIP(r); ip != nil {
		clientIP = ip.String()
	}
	return service.AdminActor{
		ServiceName: strings.TrimSpace(r.Header.Get(internalServiceHeader)),
		ActorID:     actorID,
		Reason:      reason,
		ClientIP:    clientIP,
		UserAgent:   r.UserAgent(),
	}
}

func writeAdminServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrVerificationAttemptNotFound):
		writeError(w, http.StatusNotFound, "not_found", "verification attempt not found")
	case errors.Is(err, service.ErrInvalidAdminAction):
		writeError(w, http.StatusBadRequest, "invalid_admin_action", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "admin action failed")
	}
}

func summaryToResponse(summary *models.UserVerificationSummary) summaryResponse {
	resp := summaryResponse{
		UserID:                summary.UserID.String(),
		SelfieStatus:          summary.SelfieStatus,
		GovernmentIDStatus:    summary.GovernmentIDStatus,
		CompletedProGigsCount: summary.CompletedProGigsCount,
		GovernmentIDRequired:  summary.GovernmentIDRequired,
		BadgeState:            summary.BadgeState,
		UpdatedAt:             summary.UpdatedAt.Format(timeFormatRFC3339Nano),
	}
	if summary.SelfieVerifiedAt.Valid {
		resp.SelfieVerifiedAt = summary.SelfieVerifiedAt.Time.Format(timeFormatRFC3339Nano)
	}
	if summary.GovernmentIDVerifiedAt.Valid {
		resp.GovernmentIDVerifiedAt = summary.GovernmentIDVerifiedAt.Time.Format(timeFormatRFC3339Nano)
	}
	if summary.GovernmentIDDocumentType.Valid {
		resp.GovernmentIDDocumentType = summary.GovernmentIDDocumentType.String
	}
	return resp
}

func adminInspectionToResponse(inspection *service.AdminAttemptInspection) adminAttemptInspectionResponse {
	artifacts := make([]adminArtifactResponse, 0, len(inspection.Artifacts))
	for _, artifact := range inspection.Artifacts {
		artifacts = append(artifacts, adminArtifactToResponse(artifact))
	}
	documents := make([]adminIdentityDocResponse, 0, len(inspection.Documents))
	for _, document := range inspection.Documents {
		documents = append(documents, adminIdentityDocToResponse(document))
	}
	events := make([]adminProviderEventResponse, 0, len(inspection.ProviderEvents))
	for _, event := range inspection.ProviderEvents {
		events = append(events, adminProviderEventToResponse(event))
	}
	return adminAttemptInspectionResponse{
		Attempt:        adminAttemptToResponse(inspection.Attempt),
		Summary:        summaryToResponse(inspection.Summary),
		Artifacts:      artifacts,
		Documents:      documents,
		ProviderEvents: events,
	}
}

func adminAttemptToResponse(attempt *models.VerificationAttempt) adminAttemptResponse {
	resp := adminAttemptResponse{
		ID:                           attempt.ID.String(),
		UserID:                       attempt.UserID.String(),
		VerificationType:             attempt.VerificationType,
		Provider:                     attempt.Provider,
		ProviderFlow:                 attempt.ProviderFlow,
		Status:                       attempt.Status,
		Reason:                       nullString(attempt.Reason),
		FailureCode:                  nullString(attempt.FailureCode),
		ProviderReferenceID:          nullString(attempt.ProviderReferenceID),
		ProviderRequestID:            nullString(attempt.ProviderRequestID),
		ProviderWorkflowID:           nullString(attempt.ProviderWorkflowID),
		Score:                        adminNullFloatPtr(attempt.Score),
		DocumentType:                 nullString(attempt.DocumentType),
		SubjectIdentifierHMACPresent: attempt.SubjectIdentifierHMAC.Valid && strings.TrimSpace(attempt.SubjectIdentifierHMAC.String) != "",
		ConsentVersion:               attempt.ConsentVersion,
		DeviceID:                     nullString(attempt.DeviceID),
		Geo:                          adminGeoFromAttempt(attempt),
		Metadata:                     parseMetadataObject(attempt.Metadata),
		CreatedAt:                    attempt.CreatedAt.Format(timeFormatRFC3339Nano),
		UpdatedAt:                    attempt.UpdatedAt.Format(timeFormatRFC3339Nano),
		ExpiresAt:                    nullTime(attempt.ExpiresAt),
		CompletedAt:                  nullTime(attempt.CompletedAt),
	}
	return resp
}

func adminArtifactToResponse(artifact models.VerificationArtifact) adminArtifactResponse {
	return adminArtifactResponse{
		ID:              artifact.ID.String(),
		ArtifactType:    artifact.ArtifactType,
		StorageProvider: artifact.StorageProvider,
		Bucket:          artifact.Bucket,
		ObjectKey:       artifact.ObjectKey,
		ContentType:     nullString(artifact.ContentType),
		ByteSize:        nullInt64(artifact.ByteSize),
		SHA256Hex:       nullString(artifact.SHA256Hex),
		Geo:             adminGeoFromArtifact(artifact),
		Metadata:        parseMetadataObject(artifact.Metadata),
		CreatedAt:       artifact.CreatedAt.Format(timeFormatRFC3339Nano),
		DeleteAfter:     nullTime(artifact.DeleteAfter),
		DeletedAt:       nullTime(artifact.DeletedAt),
	}
}

func adminIdentityDocToResponse(document models.IdentityDocument) adminIdentityDocResponse {
	return adminIdentityDocResponse{
		ID:                    document.ID.String(),
		UserID:                document.UserID.String(),
		VerificationAttemptID: document.VerificationAttemptID.String(),
		DocumentType:          document.DocumentType,
		Provider:              document.Provider,
		Status:                document.Status,
		CountryCode:           document.CountryCode,
		Issuer:                document.Issuer,
		MaskedIdentifier:      nullString(document.MaskedIdentifier),
		IdentifierHMACPresent: document.IdentifierHMAC.Valid && strings.TrimSpace(document.IdentifierHMAC.String) != "",
		DisplayName:           nullString(document.DisplayName),
		VerifiedAt:            document.VerifiedAt.Format(timeFormatRFC3339Nano),
		ExpiresAt:             nullTime(document.ExpiresAt),
		Metadata:              parseMetadataObject(document.Metadata),
		CreatedAt:             document.CreatedAt.Format(timeFormatRFC3339Nano),
		UpdatedAt:             document.UpdatedAt.Format(timeFormatRFC3339Nano),
	}
}

func adminProviderEventToResponse(event models.ProviderEvent) adminProviderEventResponse {
	attemptID := ""
	if event.AttemptID.Valid {
		attemptID = event.AttemptID.UUID.String()
	}
	return adminProviderEventResponse{
		ID:          event.ID.String(),
		Provider:    event.Provider,
		EventID:     event.EventID,
		AttemptID:   attemptID,
		EventType:   event.EventType,
		ReceivedAt:  event.ReceivedAt.Format(timeFormatRFC3339Nano),
		ProcessedAt: nullTime(event.ProcessedAt),
		Status:      event.Status,
		Error:       nullString(event.Error),
	}
}

func adminGeoFromAttempt(attempt *models.VerificationAttempt) *adminGeoResponse {
	if !attempt.GeoLat.Valid || !attempt.GeoLng.Valid {
		return nil
	}
	return &adminGeoResponse{
		Latitude:       attempt.GeoLat.Float64,
		Longitude:      attempt.GeoLng.Float64,
		AccuracyMeters: nullFloatValue(attempt.GeoAccuracyM),
		CapturedAt:     nullTime(attempt.GeoCapturedAt),
	}
}

func adminGeoFromArtifact(artifact models.VerificationArtifact) *adminGeoResponse {
	if !artifact.GeoLat.Valid || !artifact.GeoLng.Valid {
		return nil
	}
	return &adminGeoResponse{
		Latitude:       artifact.GeoLat.Float64,
		Longitude:      artifact.GeoLng.Float64,
		AccuracyMeters: nullFloatValue(artifact.GeoAccuracyM),
		CapturedAt:     nullTime(artifact.GeoCapturedAt),
	}
}

func parseMetadataObject(raw string) map[string]any {
	payload := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return map[string]any{}
	}
	return payload
}

func nullTime(value sql.NullTime) string {
	if value.Valid {
		return value.Time.Format(timeFormatRFC3339Nano)
	}
	return ""
}

func adminNullFloatPtr(value sql.NullFloat64) *float64 {
	if !value.Valid {
		return nil
	}
	out := value.Float64
	return &out
}

func nullFloatValue(value sql.NullFloat64) float64 {
	if value.Valid {
		return value.Float64
	}
	return 0
}

func nullInt64(value sql.NullInt64) int64 {
	if value.Valid {
		return value.Int64
	}
	return 0
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code string, message string) {
	writeJSON(w, status, map[string]string{
		"code":    code,
		"message": message,
	})
}

const timeFormatRFC3339Nano = "2006-01-02T15:04:05.999999999Z07:00"

func readLimitedBody(body io.ReadCloser, maxBytes int64) ([]byte, error) {
	defer body.Close()
	limited := io.LimitReader(body, maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, errors.New("request body is too large")
	}
	return raw, nil
}

func verifyDigioChecksum(secret string, rawPayload []byte, receivedChecksum string) bool {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(receivedChecksum))
	normalized = strings.TrimPrefix(normalized, "sha256=")
	normalized = strings.TrimSpace(normalized)
	if normalized == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(rawPayload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(normalized)) == 1
}

func parseDigioWebhook(raw []byte) (*digioWebhookRequest, error) {
	var webhook digioWebhookRequest
	if err := json.Unmarshal(raw, &webhook); err != nil {
		return nil, err
	}
	if strings.TrimSpace(webhook.ID) == "" || strings.TrimSpace(webhook.Event) == "" {
		return nil, errors.New("digio webhook id and event are required")
	}
	if webhook.Payload == nil {
		webhook.Payload = map[string]json.RawMessage{}
	}
	return &webhook, nil
}

func digioWebhookKYCRequestID(webhook *digioWebhookRequest) string {
	if webhook == nil {
		return ""
	}
	if requestID := digioPayloadString(webhook.Payload, "KYC_REQUEST", "id"); requestID != "" {
		return requestID
	}
	if requestID := digioPayloadString(webhook.Payload, "DIGILOCKER_REQUEST", "kyc_request_id"); requestID != "" {
		return requestID
	}
	if requestID := digioPayloadString(webhook.Payload, "DIGILOCKER_REQUEST", "kyc_request"); requestID != "" {
		return requestID
	}
	return ""
}

func digioPayloadString(payload map[string]json.RawMessage, entity string, key string) string {
	raw, ok := payload[entity]
	if !ok || len(raw) == 0 {
		return ""
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return ""
	}
	value, ok := object[key]
	if !ok {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

func (h *HTTPHandler) digioWebhookSourceAllowed(r *http.Request) bool {
	allowlist := h.cfg.Digio.WebhookIPAllowlist
	if len(allowlist) == 0 {
		return false
	}
	remoteIP := parseRequestRemoteIP(r)
	if ipInAllowlist(remoteIP, allowlist) {
		return true
	}
	if remoteIP == nil || !(remoteIP.IsLoopback() || remoteIP.IsPrivate() || remoteIP.IsLinkLocalUnicast()) {
		return false
	}
	for _, candidate := range forwardedIPs(r) {
		if ipInAllowlist(candidate, allowlist) {
			return true
		}
	}
	return false
}

func parseRequestRemoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return net.ParseIP(host)
}

func forwardedIPs(r *http.Request) []net.IP {
	values := []string{r.Header.Get("X-Real-IP")}
	values = append(values, strings.Split(r.Header.Get("X-Forwarded-For"), ",")...)
	ips := make([]net.IP, 0, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

func ipInAllowlist(ip net.IP, allowlist []string) bool {
	if ip == nil {
		return false
	}
	for _, allowed := range allowlist {
		parsed := net.ParseIP(strings.TrimSpace(allowed))
		if parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}
