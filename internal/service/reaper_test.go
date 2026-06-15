package service

import (
	"testing"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"github.com/google/uuid"
)

func TestSummaryOwnedBy(t *testing.T) {
	attempt := uuid.New()
	other := uuid.New()

	cases := []struct {
		name   string
		status string
		slot   uuid.NullUUID
		want   bool
	}{
		{"owned and pending", models.SummaryStatusPending, uuid.NullUUID{UUID: attempt, Valid: true}, true},
		{"owned but already verified", models.SummaryStatusVerified, uuid.NullUUID{UUID: attempt, Valid: true}, false},
		{"points at a different attempt", models.SummaryStatusPending, uuid.NullUUID{UUID: other, Valid: true}, false},
		{"verified by a different attempt", models.SummaryStatusVerified, uuid.NullUUID{UUID: other, Valid: true}, false},
		{"no slot referenced", models.SummaryStatusPending, uuid.NullUUID{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := summaryOwnedBy(tc.status, tc.slot, attempt); got != tc.want {
				t.Fatalf("summaryOwnedBy(%q, slot=%v) = %v, want %v", tc.status, tc.slot, got, tc.want)
			}
		})
	}
}
