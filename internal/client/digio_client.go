package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	digioCreateKYCPath = "/client/kyc/v2/request/with_template"
)

type DigioClient struct {
	baseURL         string
	frontendBaseURL string
	clientID        string
	clientSecret    string
	httpClient      *http.Client
}

type CreateDigiLockerKYCRequest struct {
	CustomerIdentifier string
	CustomerName       string
	TemplateName       string
	ReferenceID        string
	TransactionID      string
	ExpireInDays       int
	NotifyCustomer     bool
}

type DigioKYCResponse struct {
	ID                 string
	Status             string
	CustomerIdentifier string
	CustomerName       string
	ReferenceID        string
	TransactionID      string
	WorkflowName       string
	TemplateID         string
	AccessToken        DigioAccessToken
	Actions            []DigioKYCAction
	RawJSON            string
}

type DigioAccessToken struct {
	ID        string
	EntityID  string
	CreatedAt string
	ValidTill string
}

type DigioKYCAction struct {
	ID                 string
	StepRequestID      string
	ActionRef          string
	Type               string
	Status             string
	FileID             string
	SubFileID          string
	ExecutionRequestID string
	CompletedAt        string
	IDCardData         map[string]any
	IDCardDataResponse map[string]any
	ActionData         map[string]any
	ValidationResult   map[string]any
	Raw                map[string]any
}

type digioKYCResponseWire struct {
	ID                 string            `json:"id"`
	Status             string            `json:"status"`
	CustomerIdentifier string            `json:"customer_identifier"`
	CustomerName       string            `json:"customer_name"`
	ReferenceID        string            `json:"reference_id"`
	TransactionID      string            `json:"transaction_id"`
	WorkflowName       string            `json:"workflow_name"`
	TemplateID         string            `json:"template_id"`
	AccessToken        digioTokenWire    `json:"access_token"`
	Actions            []digioActionWire `json:"actions"`
}

type digioTokenWire struct {
	ID        string `json:"id"`
	EntityID  string `json:"entity_id"`
	CreatedAt string `json:"created_at"`
	ValidTill string `json:"valid_till"`
}

type digioActionWire struct {
	ID                 string         `json:"id"`
	StepRequestID      string         `json:"step_request_id"`
	ActionRef          string         `json:"action_ref"`
	Type               string         `json:"type"`
	Status             string         `json:"status"`
	FileID             string         `json:"file_id"`
	SubFileID          string         `json:"sub_file_id"`
	ExecutionRequestID string         `json:"execution_request_id"`
	CompletedAt        string         `json:"completed_at"`
	IDCardData         map[string]any `json:"id_card_data"`
	IDCardDataResponse map[string]any `json:"id_card_data_response"`
	ActionData         map[string]any `json:"action_data"`
	ValidationResult   map[string]any `json:"validation_result"`
}

func NewDigioClient(baseURL, frontendBaseURL, clientID, clientSecret string, timeout time.Duration) *DigioClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &DigioClient{
		baseURL:         strings.TrimRight(baseURL, "/"),
		frontendBaseURL: strings.TrimRight(frontendBaseURL, "/"),
		clientID:        strings.TrimSpace(clientID),
		clientSecret:    strings.TrimSpace(clientSecret),
		httpClient:      &http.Client{Timeout: timeout},
	}
}

func (c *DigioClient) CreateDigiLockerKYC(ctx context.Context, req CreateDigiLockerKYCRequest) (*DigioKYCResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("digio client is nil")
	}
	body := map[string]any{
		"customer_identifier":   strings.TrimSpace(req.CustomerIdentifier),
		"customer_name":         strings.TrimSpace(req.CustomerName),
		"template_name":         strings.TrimSpace(req.TemplateName),
		"notify_customer":       req.NotifyCustomer,
		"generate_access_token": true,
		"reference_id":          strings.TrimSpace(req.ReferenceID),
		"transaction_id":        strings.TrimSpace(req.TransactionID),
	}
	if req.ExpireInDays > 0 {
		body["expire_in_days"] = req.ExpireInDays
	}
	raw, err := c.doJSON(ctx, http.MethodPost, digioCreateKYCPath, body)
	if err != nil {
		return nil, fmt.Errorf("create digio kyc request: %w", err)
	}
	return parseDigioKYCResponse(raw)
}

func (c *DigioClient) GetKYCResponse(ctx context.Context, requestID string) (*DigioKYCResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("digio client is nil")
	}
	path := "/client/kyc/v2/" + url.PathEscape(strings.TrimSpace(requestID)) + "/response"
	raw, err := c.doJSON(ctx, http.MethodPost, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get digio kyc response: %w", err)
	}
	return parseDigioKYCResponse(raw)
}

func (c *DigioClient) GatewayURL(requestID, accessToken, customerIdentifier, redirectURL string) string {
	base := strings.TrimRight(c.frontendBaseURL, "/") + "/#/gateway/login/"
	gatewayURL := base +
		url.PathEscape(strings.TrimSpace(requestID)) + "/" +
		url.PathEscape(strings.TrimSpace(accessToken)) + "/" +
		url.PathEscape(strings.TrimSpace(customerIdentifier))
	if strings.TrimSpace(redirectURL) == "" {
		return gatewayURL
	}
	values := url.Values{}
	values.Set("redirect_url", strings.TrimSpace(redirectURL))
	return gatewayURL + "?" + values.Encode()
}

func (c *DigioClient) doJSON(ctx context.Context, method, path string, body map[string]any) ([]byte, error) {
	if strings.TrimSpace(c.clientID) == "" || strings.TrimSpace(c.clientSecret) == "" {
		return nil, fmt.Errorf("digio credentials are not configured")
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.clientID, c.clientSecret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("digio returned %d: %s", resp.StatusCode, trimForError(raw))
	}
	return raw, nil
}

func parseDigioKYCResponse(raw []byte) (*DigioKYCResponse, error) {
	var wire digioKYCResponseWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	var rawPayload map[string]any
	_ = json.Unmarshal(raw, &rawPayload)
	if wire.ID == "" {
		if requestDetails, ok := rawPayload["request_details"].(map[string]any); ok {
			wire.ID = stringField(requestDetails, "id")
			wire.Status = stringField(requestDetails, "status")
			wire.CustomerIdentifier = stringField(requestDetails, "customer_identifier")
			wire.CustomerName = stringField(requestDetails, "customer_name")
			wire.ReferenceID = stringField(requestDetails, "reference_id")
			wire.TransactionID = stringField(requestDetails, "transaction_id")
			if len(wire.Actions) == 0 {
				wire.Actions = actionsFromRaw(requestDetails["actions"])
			}
		}
	}
	if len(wire.Actions) == 0 {
		wire.Actions = actionsFromRaw(rawPayload["actions"])
	}
	actions := make([]DigioKYCAction, 0, len(wire.Actions))
	rawActionsPayload := rawPayload["actions"]
	if rawActionsPayload == nil {
		if requestDetails, ok := rawPayload["request_details"].(map[string]any); ok {
			rawActionsPayload = requestDetails["actions"]
		}
	}
	if rawActions, ok := rawActionsPayload.([]any); ok {
		for i, action := range wire.Actions {
			var rawAction map[string]any
			if i < len(rawActions) {
				rawAction, _ = rawActions[i].(map[string]any)
			}
			actions = append(actions, DigioKYCAction{
				ID:                 action.ID,
				StepRequestID:      action.StepRequestID,
				ActionRef:          action.ActionRef,
				Type:               action.Type,
				Status:             action.Status,
				FileID:             action.FileID,
				SubFileID:          action.SubFileID,
				ExecutionRequestID: action.ExecutionRequestID,
				CompletedAt:        action.CompletedAt,
				IDCardData:         action.IDCardData,
				IDCardDataResponse: action.IDCardDataResponse,
				ActionData:         action.ActionData,
				ValidationResult:   action.ValidationResult,
				Raw:                rawAction,
			})
		}
	} else {
		for _, action := range wire.Actions {
			actions = append(actions, DigioKYCAction{
				ID:                 action.ID,
				StepRequestID:      action.StepRequestID,
				ActionRef:          action.ActionRef,
				Type:               action.Type,
				Status:             action.Status,
				FileID:             action.FileID,
				SubFileID:          action.SubFileID,
				ExecutionRequestID: action.ExecutionRequestID,
				CompletedAt:        action.CompletedAt,
				IDCardData:         action.IDCardData,
				IDCardDataResponse: action.IDCardDataResponse,
				ActionData:         action.ActionData,
				ValidationResult:   action.ValidationResult,
			})
		}
	}
	return &DigioKYCResponse{
		ID:                 wire.ID,
		Status:             wire.Status,
		CustomerIdentifier: wire.CustomerIdentifier,
		CustomerName:       wire.CustomerName,
		ReferenceID:        wire.ReferenceID,
		TransactionID:      wire.TransactionID,
		WorkflowName:       wire.WorkflowName,
		TemplateID:         wire.TemplateID,
		AccessToken: DigioAccessToken{
			ID:        wire.AccessToken.ID,
			EntityID:  wire.AccessToken.EntityID,
			CreatedAt: wire.AccessToken.CreatedAt,
			ValidTill: wire.AccessToken.ValidTill,
		},
		Actions: actions,
		RawJSON: string(raw),
	}, nil
}

func stringField(payload map[string]any, key string) string {
	value, ok := payload[key]
	if !ok {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

func actionsFromRaw(value any) []digioActionWire {
	if value == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var actions []digioActionWire
	if err := json.Unmarshal(raw, &actions); err != nil {
		return nil
	}
	return actions
}

func trimForError(raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if len(text) > 512 {
		return text[:512]
	}
	return text
}
