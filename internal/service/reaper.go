package service

import (
	"context"
	"database/sql"
	"log"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"github.com/google/uuid"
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

	// Atomic compare-and-set: only fail the attempt if it is STILL non-terminal.
	// If a provider/AI completion landed concurrently (the reaper's scan and this
	// write are not in the same transaction), this no-ops and the real verdict —
	// e.g. a successful verification — is preserved.
	completed, err := s.repo.RejectAttemptIfPending(ctx, attempt.ID, reapTimeoutFailureCode, reason, metadata)
	if err != nil {
		return err
	}
	if completed == nil {
		log.Printf("reaper: attempt %s already finalized concurrently, leaving result intact", attempt.ID)
		return nil
	}

	// The attempt is now rejected. Only downgrade the user's summary if it still
	// reflects THIS attempt and has not already moved on to a verified state —
	// never clobber a verified badge or a newer attempt's summary.
	summary, err := s.GetSummary(ctx, completed.UserID)
	if err != nil {
		return err
	}

	switch completed.VerificationType {
	case models.VerificationTypeGovernmentID:
		if !summaryOwnedBy(summary.GovernmentIDStatus, summary.GovernmentIDAttemptID, completed.ID) {
			return nil
		}
		updated, err := s.repo.UpdateGovernmentIDSummary(ctx, completed.UserID, models.SummaryStatusRejected, completed.ID,
			sql.NullString{String: models.DocumentTypeAadhaar, Valid: true}, sql.NullTime{})
		if err != nil {
			return err
		}
		return s.publishGovernmentIDStatusChanged(ctx, completed, updated, reapTimeoutFailureCode)
	case models.VerificationTypeSelfieLiveness:
		if !summaryOwnedBy(summary.SelfieStatus, summary.SelfieAttemptID, completed.ID) {
			return nil
		}
		// Plain rejected summary (no failure-window/cooldown increment — a timeout
		// is a system abandonment, not a failed liveness check).
		updated, err := s.repo.UpdateSelfieSummary(ctx, completed.UserID, models.SummaryStatusRejected, completed.ID, sql.NullTime{}, models.BadgeStateNone)
		if err != nil {
			return err
		}
		return s.publishSelfieStatusChanged(ctx, completed, updated, reapTimeoutFailureCode)
	default:
		return nil
	}
}

// summaryOwnedBy reports whether it is safe for the reaper to downgrade a
// verification-summary slot to rejected: the slot must not already be verified,
// and (if it references an attempt) it must reference this one. A summary that
// points at a different — e.g. newer or already-verified — attempt is left
// untouched.
func summaryOwnedBy(status string, slotAttemptID uuid.NullUUID, attemptID uuid.UUID) bool {
	if status == models.SummaryStatusVerified {
		return false
	}
	if slotAttemptID.Valid && slotAttemptID.UUID != attemptID {
		return false
	}
	return true
}

func isTerminalAttemptStatus(status string) bool {
	switch status {
	case models.AttemptStatusVerified, models.AttemptStatusRejected, models.AttemptStatusExpired, models.AttemptStatusCancelled:
		return true
	default:
		return false
	}
}
