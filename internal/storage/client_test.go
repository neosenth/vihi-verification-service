package storage

import (
	"testing"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
)

func TestValidateArtifactContentType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		artifact    string
		contentType string
		wantContent string
		wantExt     string
		wantErr     bool
	}{
		{
			name:        "selfie image jpeg",
			artifact:    models.ArtifactTypeSelfieImage,
			contentType: "image/jpeg",
			wantContent: "image/jpeg",
			wantExt:     ".jpg",
		},
		{
			name:        "selfie video rejects webm",
			artifact:    models.ArtifactTypeSelfieVideo,
			contentType: "video/webm",
			wantErr:     true,
		},
		{
			name:        "provider request json",
			artifact:    models.ArtifactTypeProviderRequest,
			contentType: "application/json; charset=utf-8",
			wantContent: "application/json",
			wantExt:     ".json",
		},
		{
			name:        "provider request rejects image",
			artifact:    models.ArtifactTypeProviderRequest,
			contentType: "image/png",
			wantErr:     true,
		},
		{
			name:        "digilocker document pdf",
			artifact:    models.ArtifactTypeDigiLockerDocument,
			contentType: "application/pdf",
			wantContent: "application/pdf",
			wantExt:     ".pdf",
		},
		{
			name:        "unknown artifact",
			artifact:    "avatar",
			contentType: "image/png",
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gotContent, gotExt, err := validateArtifactContentType(tt.artifact, tt.contentType)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotContent != tt.wantContent {
				t.Fatalf("content type = %q, want %q", gotContent, tt.wantContent)
			}
			if gotExt != tt.wantExt {
				t.Fatalf("extension = %q, want %q", gotExt, tt.wantExt)
			}
		})
	}
}

func TestArtifactKeyPrefix(t *testing.T) {
	t.Parallel()

	selfiePrefix, err := artifactKeyPrefix(models.ArtifactTypeSelfieVideo)
	if err != nil {
		t.Fatalf("selfie prefix error: %v", err)
	}
	if selfiePrefix != "verification/selfie" {
		t.Fatalf("selfie prefix = %q", selfiePrefix)
	}

	providerPrefix, err := artifactKeyPrefix(models.ArtifactTypeProviderResponse)
	if err != nil {
		t.Fatalf("provider prefix error: %v", err)
	}
	if providerPrefix != "verification/provider/digio" {
		t.Fatalf("provider prefix = %q", providerPrefix)
	}

	if _, err := artifactKeyPrefix("unsupported"); err == nil {
		t.Fatalf("expected unsupported artifact type error")
	}
}
