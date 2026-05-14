package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

type ArtifactRetentionRequest struct {
	DryRun    bool
	BatchSize int
}

type ArtifactRetentionResult struct {
	DryRun   bool
	Scanned  int
	Deleted  int
	Failures []ArtifactRetentionFailure
}

type ArtifactRetentionFailure struct {
	ArtifactID string
	ObjectKey  string
	Error      string
}

func (s *VerificationService) RunArtifactRetentionOnce(ctx context.Context, req ArtifactRetentionRequest) (*ArtifactRetentionResult, error) {
	if req.BatchSize <= 0 {
		req.BatchSize = 100
	}
	if !req.DryRun && s.storage == nil {
		return nil, fmt.Errorf("artifact storage is not configured")
	}

	artifacts, err := s.repo.ListArtifactsDueForDeletion(ctx, req.BatchSize)
	if err != nil {
		return nil, err
	}
	result := &ArtifactRetentionResult{
		DryRun:  req.DryRun,
		Scanned: len(artifacts),
	}
	for _, artifact := range artifacts {
		if strings.TrimSpace(artifact.ObjectKey) == "" || artifact.ID == uuid.Nil {
			result.Failures = append(result.Failures, ArtifactRetentionFailure{
				ArtifactID: artifact.ID.String(),
				ObjectKey:  artifact.ObjectKey,
				Error:      "artifact row is missing id or object key",
			})
			continue
		}
		if req.DryRun {
			continue
		}
		if err := s.storage.DeleteObject(ctx, artifact.ObjectKey); err != nil {
			result.Failures = append(result.Failures, ArtifactRetentionFailure{
				ArtifactID: artifact.ID.String(),
				ObjectKey:  artifact.ObjectKey,
				Error:      err.Error(),
			})
			continue
		}
		if err := s.repo.MarkArtifactDeleted(ctx, artifact.ID); err != nil {
			result.Failures = append(result.Failures, ArtifactRetentionFailure{
				ArtifactID: artifact.ID.String(),
				ObjectKey:  artifact.ObjectKey,
				Error:      err.Error(),
			})
			continue
		}
		result.Deleted++
	}
	return result, nil
}
