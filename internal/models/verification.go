package models

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
)

const (
	VerificationTypeSelfieLiveness = "selfie_liveness"
	VerificationTypeGovernmentID   = "government_id"

	ProviderDigio  = "digio"
	ProviderVihiAI = "vihi_ai"

	AttemptStatusCreated          = "created"
	AttemptStatusAwaitingArtifact = "awaiting_artifact"
	AttemptStatusProcessing       = "processing"
	AttemptStatusVerified         = "verified"
	AttemptStatusRejected         = "rejected"
	AttemptStatusExpired          = "expired"
	AttemptStatusCancelled        = "cancelled"

	SummaryStatusNotStarted = "not_started"
	SummaryStatusPending    = "pending"
	SummaryStatusVerified   = "verified"
	SummaryStatusRejected   = "rejected"
	SummaryStatusExpired    = "expired"

	ArtifactTypeSelfieImage            = "selfie_image"
	ArtifactTypeSelfieVideo            = "selfie_video"
	ArtifactTypeSelfieBestFrame        = "selfie_best_frame"
	ArtifactTypeProviderRequest        = "provider_request"
	ArtifactTypeProviderResponse       = "provider_response"
	ArtifactTypeLivenessAnalysisReport = "liveness_analysis_report"
	ArtifactTypeDigiLockerDocument     = "digilocker_document"
	ArtifactTypeAadhaarPortrait        = "aadhaar_portrait"

	DocumentTypeAadhaar = "aadhaar"

	BadgeStateNone         = "none"
	BadgeStateSelfie       = "selfie_verified"
	BadgeStateGovernmentID = "government_id_verified"
)

type VerificationAttempt struct {
	ID                    uuid.UUID       `db:"id"`
	UserID                uuid.UUID       `db:"user_id"`
	VerificationType      string          `db:"verification_type"`
	Provider              string          `db:"provider"`
	ProviderFlow          string          `db:"provider_flow"`
	Status                string          `db:"status"`
	Reason                sql.NullString  `db:"reason"`
	FailureCode           sql.NullString  `db:"failure_code"`
	ProviderReferenceID   sql.NullString  `db:"provider_reference_id"`
	ProviderRequestID     sql.NullString  `db:"provider_request_id"`
	ProviderWorkflowID    sql.NullString  `db:"provider_workflow_id"`
	ProviderURL           sql.NullString  `db:"provider_url"`
	ProviderURLExpiresAt  sql.NullTime    `db:"provider_url_expires_at"`
	AnalysisJobID         sql.NullString  `db:"analysis_job_id"`
	Score                 sql.NullFloat64 `db:"score"`
	DocumentType          sql.NullString  `db:"document_type"`
	SubjectIdentifierHMAC sql.NullString  `db:"subject_identifier_hmac"`
	ConsentVersion        string          `db:"consent_version"`
	ConsentTextHash       string          `db:"consent_text_hash"`
	ConsentedAt           time.Time       `db:"consented_at"`
	ClientIP              sql.NullString  `db:"client_ip"`
	UserAgent             sql.NullString  `db:"user_agent"`
	DeviceID              sql.NullString  `db:"device_id"`
	GeoLat                sql.NullFloat64 `db:"geo_lat"`
	GeoLng                sql.NullFloat64 `db:"geo_lng"`
	GeoAccuracyM          sql.NullFloat64 `db:"geo_accuracy_m"`
	GeoCapturedAt         sql.NullTime    `db:"geo_captured_at"`
	Metadata              string          `db:"metadata"`
	CreatedAt             time.Time       `db:"created_at"`
	UpdatedAt             time.Time       `db:"updated_at"`
	ExpiresAt             sql.NullTime    `db:"expires_at"`
	CompletedAt           sql.NullTime    `db:"completed_at"`
}

type VerificationArtifact struct {
	ID              uuid.UUID       `db:"id"`
	AttemptID       uuid.UUID       `db:"attempt_id"`
	UserID          uuid.UUID       `db:"user_id"`
	ArtifactType    string          `db:"artifact_type"`
	StorageProvider string          `db:"storage_provider"`
	Bucket          string          `db:"bucket"`
	ObjectKey       string          `db:"object_key"`
	ContentType     sql.NullString  `db:"content_type"`
	ByteSize        sql.NullInt64   `db:"byte_size"`
	SHA256Hex       sql.NullString  `db:"sha256_hex"`
	GeoLat          sql.NullFloat64 `db:"geo_lat"`
	GeoLng          sql.NullFloat64 `db:"geo_lng"`
	GeoAccuracyM    sql.NullFloat64 `db:"geo_accuracy_m"`
	GeoCapturedAt   sql.NullTime    `db:"geo_captured_at"`
	Metadata        string          `db:"metadata"`
	CreatedAt       time.Time       `db:"created_at"`
	DeleteAfter     sql.NullTime    `db:"delete_after"`
	DeletedAt       sql.NullTime    `db:"deleted_at"`
}

type IdentityDocument struct {
	ID                    uuid.UUID      `db:"id"`
	UserID                uuid.UUID      `db:"user_id"`
	VerificationAttemptID uuid.UUID      `db:"verification_attempt_id"`
	DocumentType          string         `db:"document_type"`
	Provider              string         `db:"provider"`
	Status                string         `db:"status"`
	CountryCode           string         `db:"country_code"`
	Issuer                string         `db:"issuer"`
	MaskedIdentifier      sql.NullString `db:"masked_identifier"`
	IdentifierHMAC        sql.NullString `db:"identifier_hmac"`
	DisplayName           sql.NullString `db:"display_name"`
	VerifiedAt            time.Time      `db:"verified_at"`
	ExpiresAt             sql.NullTime   `db:"expires_at"`
	Metadata              string         `db:"metadata"`
	CreatedAt             time.Time      `db:"created_at"`
	UpdatedAt             time.Time      `db:"updated_at"`
}

type UserVerificationSummary struct {
	UserID                    uuid.UUID      `db:"user_id"`
	SelfieStatus              string         `db:"selfie_status"`
	SelfieVerifiedAt          sql.NullTime   `db:"selfie_verified_at"`
	SelfieAttemptID           uuid.NullUUID  `db:"selfie_attempt_id"`
	GovernmentIDStatus        string         `db:"government_id_status"`
	GovernmentIDVerifiedAt    sql.NullTime   `db:"government_id_verified_at"`
	GovernmentIDAttemptID     uuid.NullUUID  `db:"government_id_attempt_id"`
	GovernmentIDDocumentType  sql.NullString `db:"government_id_document_type"`
	CompletedProServicesCount int            `db:"completed_pro_services_count"`
	GovernmentIDRequired      bool           `db:"government_id_required"`
	BadgeState                string         `db:"badge_state"`
	SelfieFailedAttemptCount  int            `db:"selfie_failed_attempt_count"`
	SelfieCooldownUntil       sql.NullTime   `db:"selfie_cooldown_until"`
	UpdatedAt                 time.Time      `db:"updated_at"`
}

type ProviderEvent struct {
	ID          uuid.UUID      `db:"id"`
	Provider    string         `db:"provider"`
	EventID     string         `db:"event_id"`
	AttemptID   uuid.NullUUID  `db:"attempt_id"`
	EventType   string         `db:"event_type"`
	PayloadJSON string         `db:"payload_json"`
	ReceivedAt  time.Time      `db:"received_at"`
	ProcessedAt sql.NullTime   `db:"processed_at"`
	Status      string         `db:"status"`
	Error       sql.NullString `db:"error"`
}

type VerificationAuditLog struct {
	ID          uuid.UUID      `db:"id"`
	UserID      uuid.NullUUID  `db:"user_id"`
	AttemptID   uuid.NullUUID  `db:"attempt_id"`
	ActorType   string         `db:"actor_type"`
	ActorID     sql.NullString `db:"actor_id"`
	EventType   string         `db:"event_type"`
	PayloadJSON string         `db:"payload_json"`
	ClientIP    sql.NullString `db:"client_ip"`
	UserAgent   sql.NullString `db:"user_agent"`
	CreatedAt   time.Time      `db:"created_at"`
}
