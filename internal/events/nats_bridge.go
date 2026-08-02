package events

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/neosenth/vihi-verification-service/internal/config"
	"github.com/neosenth/vihi-verification-service/internal/models"
	"github.com/neosenth/vihi-verification-service/internal/service"
	"github.com/nats-io/nats.go"
)

const (
	cloudEventTypeAICompleted         = "ai.analysis.completed"
	cloudEventTypeAIFailed            = "ai.analysis.failed"
	cloudEventTypeSelfieStatusChanged = "vihi.verification.selfie.status_changed"
	cloudEventTypeGovIDStatusChanged  = "vihi.verification.government_id.status_changed"
	cloudEventSourceVerification      = "vihi-verification-service"
	verificationIdentityDeepLink      = "vihi://settings/identity-verification"
)

type NATSBridge struct {
	cfg     config.NATSConfig
	service *service.VerificationService
	nc      *nats.Conn
	js      nats.JetStreamContext
	sub     *nats.Subscription
}

type cloudEventEnvelope struct {
	SpecVersion string          `json:"specversion"`
	Type        string          `json:"type"`
	Source      string          `json:"source"`
	ID          string          `json:"id"`
	Time        string          `json:"time"`
	Data        json.RawMessage `json:"data"`
}

type aiAnalysisEventData struct {
	JobID   string `json:"job_id"`
	JobType string `json:"job_type"`
}

type selfieStatusChangedData struct {
	EventID             string `json:"event_id"`
	UserID              string `json:"user_id"`
	AttemptID           string `json:"attempt_id"`
	VerificationType    string `json:"verification_type"`
	Status              string `json:"status"`
	FailureCode         string `json:"failure_code,omitempty"`
	SelfieCooldownUntil int64  `json:"selfie_cooldown_until,omitempty"`
	DeepLink            string `json:"deep_link"`
	Route               string `json:"route"`
	OccurredAt          int64  `json:"occurred_at"`
}

type governmentIDStatusChangedData struct {
	EventID          string `json:"event_id"`
	UserID           string `json:"user_id"`
	AttemptID        string `json:"attempt_id"`
	VerificationType string `json:"verification_type"`
	DocumentType     string `json:"document_type"`
	Status           string `json:"status"`
	FailureCode      string `json:"failure_code,omitempty"`
	DeepLink         string `json:"deep_link"`
	Route            string `json:"route"`
	OccurredAt       int64  `json:"occurred_at"`
}

func NewNATSBridge(cfg config.NATSConfig, verificationService *service.VerificationService) *NATSBridge {
	return &NATSBridge{cfg: cfg, service: verificationService}
}

func (b *NATSBridge) Start(ctx context.Context) error {
	if b == nil || b.service == nil {
		return nil
	}
	if len(b.cfg.Servers) == 0 || strings.TrimSpace(strings.Join(b.cfg.Servers, ",")) == "" {
		log.Printf("[verification-events] NATS_SERVERS is not configured; async AI finalization events are disabled")
		return nil
	}
	natsOpts := []nats.Option{nats.Name("vihi-verification-service-events")}
	if token := strings.TrimSpace(b.cfg.AuthToken); token != "" {
		natsOpts = append(natsOpts, nats.Token(token))
	}
	nc, err := nats.Connect(strings.Join(b.cfg.Servers, ","), natsOpts...)
	if err != nil {
		return fmt.Errorf("connect NATS: %w", err)
	}
	js, err := nc.JetStream()
	if err != nil {
		nc.Close()
		return fmt.Errorf("create JetStream context: %w", err)
	}
	b.nc = nc
	b.js = js
	b.service.SetEventPublisher(b)

	subject := strings.TrimSpace(b.cfg.Subjects.AIEvents)
	stream, err := streamForSubject(subject)
	if err != nil {
		nc.Close()
		return err
	}
	sub, err := js.PullSubscribe(
		subject,
		deriveDurableName(b.cfg.Durable, subject),
		nats.BindStream(stream),
		nats.ManualAck(),
		nats.AckExplicit(),
		nats.AckWait(30*time.Second),
		nats.MaxDeliver(5),
	)
	if err != nil {
		nc.Close()
		return fmt.Errorf("subscribe AI analysis events: %w", err)
	}
	b.sub = sub
	go b.consumeAIEvents(ctx)
	return nil
}

func (b *NATSBridge) Stop() {
	if b == nil {
		return
	}
	if b.sub != nil {
		_ = b.sub.Drain()
	}
	if b.nc != nil {
		b.nc.Close()
	}
}

func (b *NATSBridge) PublishSelfieStatusChanged(ctx context.Context, event service.SelfieStatusChangedEvent) error {
	if b == nil || b.js == nil {
		return nil
	}
	occurredAt := event.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	cooldownUntil := int64(0)
	if event.SelfieCooldownUntil.Valid {
		cooldownUntil = event.SelfieCooldownUntil.Time.UTC().Unix()
	}
	payload, err := json.Marshal(cloudEventEnvelope{
		SpecVersion: "1.0",
		Type:        cloudEventTypeSelfieStatusChanged,
		Source:      cloudEventSourceVerification,
		ID:          event.EventID,
		Time:        occurredAt.UTC().Format(time.RFC3339),
		Data: mustMarshalRaw(selfieStatusChangedData{
			EventID:             event.EventID,
			UserID:              event.UserID.String(),
			AttemptID:           event.AttemptID.String(),
			VerificationType:    models.VerificationTypeSelfieLiveness,
			Status:              event.Status,
			FailureCode:         event.FailureCode,
			SelfieCooldownUntil: cooldownUntil,
			DeepLink:            verificationIdentityDeepLink,
			Route:               "identity_verification",
			OccurredAt:          occurredAt.UTC().Unix(),
		}),
	})
	if err != nil {
		return fmt.Errorf("marshal selfie status event: %w", err)
	}
	if _, err := b.js.Publish(
		strings.TrimSpace(b.cfg.Subjects.VerificationEvents),
		payload,
		nats.MsgId(event.EventID),
	); err != nil {
		return fmt.Errorf("publish selfie status event: %w", err)
	}
	return nil
}

func (b *NATSBridge) PublishGovernmentIDStatusChanged(ctx context.Context, event service.GovernmentIDStatusChangedEvent) error {
	if b == nil || b.js == nil {
		return nil
	}
	occurredAt := event.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	documentType := strings.TrimSpace(event.DocumentType)
	if documentType == "" {
		documentType = models.DocumentTypeAadhaar
	}
	payload, err := json.Marshal(cloudEventEnvelope{
		SpecVersion: "1.0",
		Type:        cloudEventTypeGovIDStatusChanged,
		Source:      cloudEventSourceVerification,
		ID:          event.EventID,
		Time:        occurredAt.UTC().Format(time.RFC3339),
		Data: mustMarshalRaw(governmentIDStatusChangedData{
			EventID:          event.EventID,
			UserID:           event.UserID.String(),
			AttemptID:        event.AttemptID.String(),
			VerificationType: models.VerificationTypeGovernmentID,
			DocumentType:     documentType,
			Status:           event.Status,
			FailureCode:      event.FailureCode,
			DeepLink:         verificationIdentityDeepLink,
			Route:            "identity_verification",
			OccurredAt:       occurredAt.UTC().Unix(),
		}),
	})
	if err != nil {
		return fmt.Errorf("marshal government ID status event: %w", err)
	}
	if _, err := b.js.Publish(
		strings.TrimSpace(b.cfg.Subjects.VerificationEvents),
		payload,
		nats.MsgId(event.EventID),
	); err != nil {
		return fmt.Errorf("publish government ID status event: %w", err)
	}
	return nil
}

func (b *NATSBridge) consumeAIEvents(ctx context.Context) {
	log.Printf("[verification-events] consuming subject=%s", b.cfg.Subjects.AIEvents)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		msgs, err := b.sub.Fetch(1, nats.MaxWait(2*time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err != nats.ErrTimeout {
				log.Printf("[verification-events] fetch failed: %v", err)
				time.Sleep(time.Second)
			}
			continue
		}
		for _, msg := range msgs {
			if err := b.handleAIEvent(ctx, msg.Data); err != nil {
				log.Printf("[verification-events] handle failed: %v", err)
				continue
			}
			if err := msg.Ack(); err != nil {
				log.Printf("[verification-events] ack failed: %v", err)
			}
		}
	}
}

func (b *NATSBridge) handleAIEvent(ctx context.Context, payload []byte) error {
	var ce cloudEventEnvelope
	if err := json.Unmarshal(payload, &ce); err != nil {
		return fmt.Errorf("unmarshal AI CloudEvent: %w", err)
	}
	if ce.Type != cloudEventTypeAICompleted && ce.Type != cloudEventTypeAIFailed {
		return nil
	}
	var data aiAnalysisEventData
	if err := json.Unmarshal(ce.Data, &data); err != nil {
		return fmt.Errorf("unmarshal AI event data: %w", err)
	}
	switch data.JobType {
	case models.VerificationTypeSelfieLiveness:
		_, _, err := b.service.FinalizeSelfieAnalysisJob(ctx, data.JobID)
		return err
	case "government_id_face_match":
		_, _, err := b.service.FinalizeGovernmentIDFaceMatchJob(ctx, data.JobID)
		return err
	default:
		return nil
	}
}

func streamForSubject(subject string) (string, error) {
	switch strings.TrimSpace(subject) {
	case "vihi.ai.analysis.events.v1", "vihi.ai.analysis.dlq.v1":
		return "AI_ANALYSIS", nil
	case "vihi.verification.events.v1":
		return "VERIFICATION_EVENTS", nil
	default:
		return "", fmt.Errorf("no stream mapping for subject %q", subject)
	}
}

func deriveDurableName(base string, subject string) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "verification-service"
	}
	suffix := strings.NewReplacer(".", "-", "_", "-").Replace(strings.TrimSpace(subject))
	return base + "-" + suffix
}

func mustMarshalRaw(value any) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}
