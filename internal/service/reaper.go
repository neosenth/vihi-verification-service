package service

import (
	"context"
	"database/sql"
	"log"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
)

// reaperAdvisoryLockKey is a fixed, service-unique key so only one replica reaps
// at a time (Postgres advisory locks are global per database).
const reaperAdvisoryLockKey int64 = 7665726966790001

const reapTimeoutFailureCode = "verification_timeout"

// ReapResult summarizes a single reaper pass.
type ReapResult struct {
	Scanned   int
	Recovered int // resolved to a real terminal state via reconcile
	TimedOut  int // force-failed after exceeding the deadline
}

// ReapStaleAttempts finds non-terminal verification attempts that are past their
// TTL or stuck in a provider/AI stage, gives each a final reconcile (to recover
// attempts whose completion event was lost), and force-fails the rest as timed
// out. Runs under a Postgres advisory lock so only one replica acts per tick.
func (s *VerificationService) ReapStaleAttempts(ctx context.Context) (*ReapResult, error) {
	result := &ReapResult{}
	_, err := s.repo.WithAdvisoryLock(ctx, reaperAdvisoryLockKey, func(ctx context.Context) error {
		now := time.Now().UTC()
		processingDeadline := now.Add(-s.cfg.Verification.StaleAttemptProcessingTimeout)
		attempts, err := s.repo.ListStaleAttempts(ctx, now, processingDeadline, s.cfg.Verification.StaleAttemptReaperBatchSize)
		if err != nil {
			return err
		}
		result.Scanned = len(attempts)
		for _, attempt := range attempts {
			recovered, timedOut := s.reapAttempt(ctx, attempt)
			if recovered {
				result.Recovered++
			}
			if timedOut {
				result.TimedOut++
			}
		}
		return nil
	})
	return result, err
}

// reapAttempt reconciles one stale attempt: first a best-effort refresh to pick
// up a completion whose event was lost, then a force-timeout if it is still
// non-terminal.
func (s *VerificationService) reapAttempt(ctx context.Context, attempt *models.VerificationAttempt) (recovered bool, timedOut bool) {
	// Step 1: a real reconcile resolves attempts whose AI/provider job actually
	// finished but whose completion event never arrived.
	if _, _, err := s.RefreshAttempt(ctx, attempt.ID); err != nil {
		log.Printf("reaper: refresh attempt %s failed: %v", attempt.ID, err)
	}
	current, err := s.GetAttempt(ctx, attempt.ID)
	if err != nil || current == nil {
		return false, false
	}
	if isTerminalAttemptStatus(current.Status) {
		return true, false
	}

	// Step 2: still stuck — force a terminal rejection so it stops blocking the
	// user and the queue.
	if err := s.timeoutRejectAttempt(ctx, current); err != nil {
		log.Printf("reaper: timeout-reject attempt %s failed: %v", current.ID, err)
		return false, false
	}
	log.Printf("reaper: timed out %s attempt %s (user %s, was %s)", current.VerificationType, current.ID, current.UserID, current.Status)
	return false, true
}

func (s *VerificationService) timeoutRejectAttempt(ctx context.Context, attempt *models.VerificationAttempt) error {
	const reason = "verification did not complete in time and was automatically failed"
	metadata := mergeAttemptMetadata(attempt.Metadata, map[string]any{
		"reaped_at":            time.Now().UTC().Format(time.RFC3339Nano),
		"reaped_from_status":   attempt.Status,
		"timeout_failure_code": reapTimeoutFailureCode,
	})

	switch attempt.VerificationType {
	case models.VerificationTypeGovernmentID:
		_, _, err := s.rejectGovernmentIDAttempt(ctx, attempt, metadata, reapTimeoutFailureCode, reason)
		return err
	case models.VerificationTypeSelfieLiveness:
		completed, err := s.repo.CompleteSelfieAttempt(
			ctx,
			attempt.ID,
			models.AttemptStatusRejected,
			0,
			sql.NullString{String: reapTimeoutFailureCode, Valid: true},
			sql.NullString{String: reason, Valid: true},
			metadata,
		)
		if err != nil {
			return err
		}
		// Plain rejected summary (no failure-window/cooldown increment — a timeout
		// is a system abandonment, not a failed liveness check).
		summary, err := s.repo.UpdateSelfieSummary(ctx, attempt.UserID, models.SummaryStatusRejected, attempt.ID, sql.NullTime{}, models.BadgeStateNone)
		if err != nil {
			return err
		}
		return s.publishSelfieStatusChanged(ctx, completed, summary, reapTimeoutFailureCode)
	default:
		// Unknown type: just mark the attempt rejected so it leaves the queue.
		return s.repo.UpdateAttemptStatus(ctx, attempt.ID, models.AttemptStatusRejected,
			sql.NullString{String: reapTimeoutFailureCode, Valid: true},
			sql.NullString{String: reason, Valid: true})
	}
}

func isTerminalAttemptStatus(status string) bool {
	switch status {
	case models.AttemptStatusVerified, models.AttemptStatusRejected, models.AttemptStatusExpired, models.AttemptStatusCancelled:
		return true
	default:
		return false
	}
}
