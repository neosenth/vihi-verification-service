package accountdeletion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/neosenth/vihi-verification-service/internal/storage"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/nats-io/nats.go"
)

const (
	eventTypePurgeRequested   = "vihi.user.account_deletion.purge_requested"
	eventTypeCleanupCompleted = "vihi.user.account_deletion.cleanup_completed"
	serviceName               = "verification"
	userEventsStream          = "USER_CHAT_EVENTS"
)

type Worker struct {
	db      *sqlx.DB
	storage *storage.Client
	servers []string
	token   string
	subject string
	durable string
	nc      *nats.Conn
	sub     *nats.Subscription
}

func NewWorker(db *sqlx.DB, storage *storage.Client, servers []string, token, subject string) *Worker {
	return &Worker{
		db:      db,
		storage: storage,
		servers: servers,
		token:   token,
		subject: subject,
		durable: "vihi-verification-service-account-deletion",
	}
}

func (w *Worker) Start(ctx context.Context) error {
	if w == nil || w.db == nil || len(w.servers) == 0 || strings.TrimSpace(w.subject) == "" {
		return nil
	}
	natsOpts := []nats.Option{nats.Name("vihi-verification-service-account-deletion")}
	if token := strings.TrimSpace(w.token); token != "" {
		natsOpts = append(natsOpts, nats.Token(token))
	}
	nc, err := nats.Connect(strings.Join(w.servers, ","), natsOpts...)
	if err != nil {
		return fmt.Errorf("connect nats: %w", err)
	}
	js, err := nc.JetStream()
	if err != nil {
		nc.Close()
		return fmt.Errorf("jetstream: %w", err)
	}
	sub, err := js.PullSubscribe(w.subject, w.durable, nats.BindStream(userEventsStream), nats.ManualAck())
	if err != nil {
		nc.Close()
		return fmt.Errorf("subscribe: %w", err)
	}
	w.nc = nc
	w.sub = sub
	go w.run(ctx, js)
	go func() {
		<-ctx.Done()
		w.Stop()
	}()
	return nil
}

func (w *Worker) Stop() {
	if w.sub != nil {
		_ = w.sub.Drain()
	}
	if w.nc != nil {
		w.nc.Close()
	}
}

func (w *Worker) run(ctx context.Context, js nats.JetStreamContext) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		fetchCtx, cancel := context.WithTimeout(ctx, time.Second)
		msgs, err := w.sub.Fetch(1, nats.Context(fetchCtx))
		cancel()
		if err != nil {
			if errors.Is(err, nats.ErrTimeout) || strings.Contains(err.Error(), "timeout") {
				continue
			}
			log.Printf("account deletion fetch failed: %v", err)
			time.Sleep(time.Second)
			continue
		}
		for _, msg := range msgs {
			done := make(chan struct{})
			go keepMessageInProgress(ctx, msg, done)
			err := w.handleMessage(ctx, js, msg)
			close(done)
			if err != nil {
				log.Printf("account deletion verification cleanup failed: %v", err)
				_ = msg.Nak()
				continue
			}
			_ = msg.Ack()
		}
	}
}

func keepMessageInProgress(ctx context.Context, msg *nats.Msg, done <-chan struct{}) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			_ = msg.InProgress()
		}
	}
}

type cloudEvent struct {
	SpecVersion string          `json:"specversion"`
	Type        string          `json:"type"`
	Source      string          `json:"source"`
	ID          string          `json:"id"`
	Time        time.Time       `json:"time"`
	Data        json.RawMessage `json:"data"`
}

type deletionPayload struct {
	UserID        string `json:"user_id"`
	DeletionJobID string `json:"deletion_job_id"`
}

func (w *Worker) handleMessage(ctx context.Context, js nats.JetStreamContext, msg *nats.Msg) error {
	var envelope cloudEvent
	if err := json.Unmarshal(msg.Data, &envelope); err != nil {
		return fmt.Errorf("unmarshal cloudevent: %w", err)
	}
	if envelope.Type != eventTypePurgeRequested {
		return nil
	}
	var payload deletionPayload
	if err := json.Unmarshal(envelope.Data, &payload); err != nil {
		return fmt.Errorf("unmarshal deletion payload: %w", err)
	}
	userID, err := uuid.Parse(payload.UserID)
	if err != nil {
		return fmt.Errorf("parse user_id: %w", err)
	}
	jobID, err := uuid.Parse(payload.DeletionJobID)
	if err != nil {
		return fmt.Errorf("parse deletion_job_id: %w", err)
	}
	if err := w.cleanupVerification(ctx, userID); err != nil {
		return err
	}
	return publishCleanupCompleted(ctx, js, w.subject, userID, jobID)
}

func (w *Worker) cleanupVerification(ctx context.Context, userID uuid.UUID) error {
	var objectKeys []string
	if err := w.db.SelectContext(ctx, &objectKeys, `
		SELECT object_key
		FROM verification_artifacts
		WHERE user_id = $1
	`, userID); err != nil {
		return err
	}
	if w.storage != nil {
		for _, key := range objectKeys {
			if strings.TrimSpace(key) == "" {
				continue
			}
			if err := w.storage.DeleteObject(ctx, key); err != nil {
				return fmt.Errorf("delete verification artifact %s: %w", key, err)
			}
		}
	}

	tx, err := w.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE verification_attempts
		SET status = 'cancelled',
		    reason = 'account_deleted',
		    failure_code = NULL,
		    provider_reference_id = NULL,
		    provider_request_id = NULL,
		    provider_workflow_id = NULL,
		    provider_url = NULL,
		    provider_url_expires_at = NULL,
		    score = NULL,
		    document_type = NULL,
		    subject_identifier_hmac = NULL,
		    client_ip = NULL,
		    user_agent = NULL,
		    device_id = NULL,
		    geo_lat = NULL,
		    geo_lng = NULL,
		    geo_accuracy_m = NULL,
		    geo_captured_at = NULL,
		    metadata = '{}'::jsonb,
		    analysis_job_id = NULL,
		    completed_at = COALESCE(completed_at, NOW())
		WHERE user_id = $1
	`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM verification_artifacts WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE identity_documents
		SET status = 'revoked',
		    masked_identifier = NULL,
		    identifier_hmac = NULL,
		    display_name = NULL,
		    metadata = '{}'::jsonb
		WHERE user_id = $1
	`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_verification_summaries WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE provider_events
		SET payload_json = '{}'::jsonb,
		    error = NULL
		WHERE attempt_id IN (SELECT id FROM verification_attempts WHERE user_id = $1)
	`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE verification_audit_logs
		SET payload_json = '{}'::jsonb,
		    client_ip = NULL,
		    user_agent = NULL
		WHERE user_id = $1 OR attempt_id IN (SELECT id FROM verification_attempts WHERE user_id = $1)
	`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func publishCleanupCompleted(ctx context.Context, js nats.JetStreamContext, subject string, userID, jobID uuid.UUID) error {
	eventID := uuid.NewString()
	aggregateKey := "account_deletion:" + jobID.String()
	data, err := json.Marshal(map[string]any{
		"event_id":        eventID,
		"aggregate_key":   aggregateKey,
		"user_id":         userID.String(),
		"deletion_job_id": jobID.String(),
		"service_name":    serviceName,
		"completed_at":    time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(cloudEvent{
		SpecVersion: "1.0",
		Type:        eventTypeCleanupCompleted,
		Source:      "/services/verification-service",
		ID:          eventID,
		Time:        time.Now().UTC(),
		Data:        data,
	})
	if err != nil {
		return err
	}
	_, err = js.PublishMsg(&nats.Msg{
		Subject: subject,
		Data:    body,
		Header: nats.Header{
			"X-Message-Key": []string{aggregateKey},
			"Nats-Msg-Id":   []string{eventID},
		},
	}, nats.Context(ctx))
	return err
}
