package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Service         ServiceConfig
	Database        DatabaseConfig
	ArtifactStorage ArtifactStorageConfig
	Digio           DigioConfig
	AI              AIConfig
	User            UserConfig
	Verification    VerificationConfig
	NATS            NATSConfig
}

type ServiceConfig struct {
	Name             string
	Host             string
	Port             int
	Environment      string
	LogLevel         string
	EnableReflection bool
}

type DatabaseConfig struct {
	Host            string
	Port            int
	User            string
	Password        string
	Database        string
	SSLMode         string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

type ArtifactStorageConfig struct {
	Endpoint        string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	UsePathStyle    bool
	UploadExpiry    time.Duration
}

type DigioConfig struct {
	BaseURL                string
	FrontendBaseURL        string
	Environment            string
	ClientID               string
	ClientSecret           string
	WebhookSecret          string
	WebhookIPAllowlist     []string
	DigiLockerTemplateName string
	LivenessMinScore       int
}

type AIConfig struct {
	BaseURL                            string
	Timeout                            time.Duration
	LivenessMinScore                   float64
	GovernmentIDFaceMatchMinSimilarity float64
}

type UserConfig struct {
	BaseURL string
	Timeout time.Duration
}

type VerificationConfig struct {
	HMACSecret                     string
	ConsentVersion                 string
	EnableTestStateEndpoints       bool
	EnableAdminEndpoints           bool
	AdminServiceNames              []string
	SelfieMaxAttemptsPerDay        int
	SelfieFailureCooldownThreshold int
	SelfieFailureCooldownDuration  time.Duration
	SelfiePhotoMaxBytes            int64
	SelfieVideoMaxBytes            int64
	SelfieVideoMinDuration         time.Duration
	SelfieVideoTargetDuration      time.Duration
	SelfieVideoMaxDuration         time.Duration
	SelfieArtifactRetention        time.Duration
	DigioArtifactRetention         time.Duration
	ArtifactRetentionJobEnabled    bool
	ArtifactRetentionDryRun        bool
	ArtifactRetentionInterval      time.Duration
	ArtifactRetentionBatchSize     int
	AttemptTTL                     time.Duration
	StaleAttemptReaperEnabled      bool
	StaleAttemptReaperInterval     time.Duration
	StaleAttemptProcessingTimeout  time.Duration
	StaleAttemptReaperBatchSize    int
}

type NATSConfig struct {
	Servers   []string
	AuthToken string
	Durable   string
	Subjects  NATSSubjects
}

type NATSSubjects struct {
	AIEvents           string
	VerificationEvents string
	UserEvents         string
}

func Load() (*Config, error) {
	digioEnvironment := getEnv("DIGIO_ENVIRONMENT", "sandbox")
	digioBackendBaseURL, digioFrontendBaseURL, digioWebhookIPAllowlist := digioEnvironmentDefaults(digioEnvironment)
	cfg := &Config{
		Service: ServiceConfig{
			Name:             getEnv("SERVICE_NAME", "vihi-verification-service"),
			Host:             getEnv("SERVICE_HOST", "0.0.0.0"),
			Port:             getEnvAsInt("SERVICE_PORT", 8022),
			Environment:      getEnv("ENVIRONMENT", "development"),
			LogLevel:         getEnv("LOG_LEVEL", "info"),
			EnableReflection: getEnvAsBool("SERVICE_ENABLE_REFLECTION", true),
		},
		Database: DatabaseConfig{
			Host:            getEnv("DB_HOST", "localhost"),
			Port:            getEnvAsInt("DB_PORT", 5432),
			User:            getEnv("DB_USER", "vihi"),
			Password:        getEnv("DB_PASSWORD", "vihi"),
			Database:        getEnv("DB_NAME", "vihi_verification_db"),
			SSLMode:         getEnv("DB_SSLMODE", "disable"),
			MaxOpenConns:    getEnvAsInt("DB_MAX_OPEN_CONNS", 25),
			MaxIdleConns:    getEnvAsInt("DB_MAX_IDLE_CONNS", 5),
			ConnMaxLifetime: getEnvAsDuration("DB_CONN_MAX_LIFETIME", 5*time.Minute),
		},
		ArtifactStorage: ArtifactStorageConfig{
			Endpoint:        getEnv("VERIFICATION_ARTIFACT_ENDPOINT", "http://localhost:9000"),
			Region:          getEnv("VERIFICATION_ARTIFACT_REGION", "auto"),
			AccessKeyID:     getEnv("VERIFICATION_ARTIFACT_ACCESS_KEY_ID", ""),
			SecretAccessKey: getEnv("VERIFICATION_ARTIFACT_SECRET_ACCESS_KEY", ""),
			Bucket:          getEnv("VERIFICATION_ARTIFACT_BUCKET", "vihi-verification-artifacts-dev"),
			UsePathStyle:    getEnvAsBool("VERIFICATION_ARTIFACT_USE_PATH_STYLE", true),
			UploadExpiry:    getEnvAsDuration("VERIFICATION_ARTIFACT_UPLOAD_EXPIRY", 15*time.Minute),
		},
		Digio: DigioConfig{
			BaseURL:                getEnv("DIGIO_BASE_URL", digioBackendBaseURL),
			FrontendBaseURL:        getEnv("DIGIO_FRONTEND_BASE_URL", digioFrontendBaseURL),
			Environment:            digioEnvironment,
			ClientID:               getEnv("DIGIO_CLIENT_ID", ""),
			ClientSecret:           getEnv("DIGIO_CLIENT_SECRET", ""),
			WebhookSecret:          getEnv("DIGIO_WEBHOOK_SECRET", ""),
			WebhookIPAllowlist:     getEnvAsList("DIGIO_WEBHOOK_IP_ALLOWLIST", digioWebhookIPAllowlist),
			DigiLockerTemplateName: getEnv("DIGIO_DIGILOCKER_TEMPLATE_NAME", "VIHI_DIGILOCKERAADHAAR"),
			LivenessMinScore:       getEnvAsInt("DIGIO_LIVENESS_MIN_SCORE", 75),
		},
		AI: AIConfig{
			BaseURL:                            getEnv("AI_SERVICE_URL", "http://localhost:8013"),
			Timeout:                            getEnvAsDuration("AI_SERVICE_TIMEOUT", 5*time.Second),
			LivenessMinScore:                   getEnvAsFloat64("VIHI_LIVENESS_MIN_SCORE", 0.80),
			GovernmentIDFaceMatchMinSimilarity: getEnvAsFloat64("FACE_MATCH_MIN_SIMILARITY", 90),
		},
		User: UserConfig{
			BaseURL: getEnv("USER_SERVICE_URL", "http://localhost:8001"),
			Timeout: getEnvAsDuration("USER_SERVICE_TIMEOUT", 5*time.Second),
		},
		Verification: VerificationConfig{
			HMACSecret:                     getEnv("VERIFICATION_HMAC_SECRET", ""),
			ConsentVersion:                 getEnv("VERIFICATION_CONSENT_VERSION", "identity-verification-v1"),
			EnableTestStateEndpoints:       getEnvAsBool("VERIFICATION_ENABLE_TEST_STATE_ENDPOINTS", false),
			EnableAdminEndpoints:           getEnvAsBool("VERIFICATION_ENABLE_ADMIN_ENDPOINTS", false),
			AdminServiceNames:              getEnvAsList("VERIFICATION_ADMIN_SERVICE_NAMES", "vihi-admin-service,vihi-ops-service"),
			SelfieMaxAttemptsPerDay:        getEnvAsInt("VERIFICATION_SELFIE_MAX_ATTEMPTS_PER_DAY", 5),
			SelfieFailureCooldownThreshold: getEnvAsInt("SELFIE_FAILURE_COOLDOWN_THRESHOLD", 3),
			SelfieFailureCooldownDuration:  getEnvAsDuration("SELFIE_FAILURE_COOLDOWN_DURATION", 30*time.Minute),
			SelfiePhotoMaxBytes:            getEnvAsInt64("VERIFICATION_SELFIE_PHOTO_MAX_BYTES", 8*1024*1024),
			SelfieVideoMaxBytes:            getEnvAsInt64("VERIFICATION_SELFIE_VIDEO_MAX_BYTES", 50*1024*1024),
			SelfieVideoMinDuration:         getEnvAsDuration("VERIFICATION_SELFIE_VIDEO_MIN_DURATION", 2*time.Second),
			SelfieVideoTargetDuration:      getEnvAsDuration("VERIFICATION_SELFIE_VIDEO_TARGET_DURATION", 5*time.Second),
			SelfieVideoMaxDuration:         getEnvAsDuration("VERIFICATION_SELFIE_VIDEO_MAX_DURATION", 12*time.Second),
			SelfieArtifactRetention:        getEnvAsDuration("VERIFICATION_SELFIE_ARTIFACT_RETENTION", 180*24*time.Hour),
			DigioArtifactRetention:         getEnvAsDuration("VERIFICATION_DIGIO_ARTIFACT_RETENTION", 90*24*time.Hour),
			ArtifactRetentionJobEnabled:    getEnvAsBool("VERIFICATION_ARTIFACT_RETENTION_JOB_ENABLED", false),
			ArtifactRetentionDryRun:        getEnvAsBool("VERIFICATION_ARTIFACT_RETENTION_DRY_RUN", true),
			ArtifactRetentionInterval:      getEnvAsDuration("VERIFICATION_ARTIFACT_RETENTION_INTERVAL", 24*time.Hour),
			ArtifactRetentionBatchSize:     getEnvAsInt("VERIFICATION_ARTIFACT_RETENTION_BATCH_SIZE", 100),
			AttemptTTL:                     getEnvAsDuration("VERIFICATION_ATTEMPT_TTL", 30*time.Minute),
			StaleAttemptReaperEnabled:      getEnvAsBool("VERIFICATION_STALE_ATTEMPT_REAPER_ENABLED", true),
			StaleAttemptReaperInterval:     getEnvAsDuration("VERIFICATION_STALE_ATTEMPT_REAPER_INTERVAL", 5*time.Minute),
			StaleAttemptProcessingTimeout:  getEnvAsDuration("VERIFICATION_STALE_ATTEMPT_PROCESSING_TIMEOUT", 30*time.Minute),
			StaleAttemptReaperBatchSize:    getEnvAsInt("VERIFICATION_STALE_ATTEMPT_REAPER_BATCH_SIZE", 100),
		},
		NATS: NATSConfig{
			Servers:   getEnvAsList("NATS_SERVERS", "nats://localhost:4222"),
			AuthToken: getEnv("NATS_AUTH_TOKEN", ""),
			Durable:   getEnv("NATS_DURABLE", "verification-service"),
			Subjects: NATSSubjects{
				AIEvents:           getEnv("NATS_SUBJECT_AI_EVENTS", "vihi.ai.analysis.events.v1"),
				VerificationEvents: getEnv("NATS_SUBJECT_VERIFICATION_EVENTS", "vihi.verification.events.v1"),
				UserEvents:         getEnv("NATS_SUBJECT_USER_EVENTS", "vihi.user.events.v1"),
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func digioEnvironmentDefaults(environment string) (backendBaseURL string, frontendBaseURL string, webhookIPAllowlist string) {
	if strings.EqualFold(strings.TrimSpace(environment), "production") {
		return "https://api.digio.in", "https://app.digio.in", "13.126.198.236,52.66.66.81"
	}
	return "https://ext.digio.in:444", "https://ext.digio.in", "35.154.20.28"
}

func (c *Config) Validate() error {
	if c.Service.Port <= 0 || c.Service.Port > 65535 {
		return fmt.Errorf("SERVICE_PORT must be a valid TCP port")
	}
	if strings.TrimSpace(c.Database.Host) == "" {
		return fmt.Errorf("DB_HOST is required")
	}
	if strings.TrimSpace(c.Database.Database) == "" {
		return fmt.Errorf("DB_NAME is required")
	}
	if err := validateAbsoluteURL("VERIFICATION_ARTIFACT_ENDPOINT", c.ArtifactStorage.Endpoint, c.Service.Environment); err != nil {
		return err
	}
	if strings.TrimSpace(c.ArtifactStorage.Region) == "" {
		return fmt.Errorf("VERIFICATION_ARTIFACT_REGION is required")
	}
	if strings.TrimSpace(c.ArtifactStorage.Bucket) == "" {
		return fmt.Errorf("VERIFICATION_ARTIFACT_BUCKET is required")
	}
	if strings.TrimSpace(c.ArtifactStorage.AccessKeyID) == "" {
		return fmt.Errorf("VERIFICATION_ARTIFACT_ACCESS_KEY_ID is required")
	}
	if strings.TrimSpace(c.ArtifactStorage.SecretAccessKey) == "" {
		return fmt.Errorf("VERIFICATION_ARTIFACT_SECRET_ACCESS_KEY is required")
	}
	if err := validateAbsoluteURL("DIGIO_BASE_URL", c.Digio.BaseURL, c.Service.Environment); err != nil {
		return err
	}
	if err := validateAbsoluteURL("DIGIO_FRONTEND_BASE_URL", c.Digio.FrontendBaseURL, c.Service.Environment); err != nil {
		return err
	}
	if c.Digio.Environment != "sandbox" && c.Digio.Environment != "production" {
		return fmt.Errorf("DIGIO_ENVIRONMENT must be sandbox or production")
	}
	if strings.TrimSpace(c.Digio.ClientID) == "" {
		return fmt.Errorf("DIGIO_CLIENT_ID is required")
	}
	if strings.TrimSpace(c.Digio.ClientSecret) == "" {
		return fmt.Errorf("DIGIO_CLIENT_SECRET is required")
	}
	if strings.TrimSpace(c.Digio.WebhookSecret) == "" {
		return fmt.Errorf("DIGIO_WEBHOOK_SECRET is required")
	}
	for _, rawIP := range c.Digio.WebhookIPAllowlist {
		if net.ParseIP(rawIP) == nil {
			return fmt.Errorf("DIGIO_WEBHOOK_IP_ALLOWLIST contains invalid IP %q", rawIP)
		}
	}
	if c.Digio.DigiLockerTemplateName != "VIHI_DIGILOCKERAADHAAR" {
		return fmt.Errorf("DIGIO_DIGILOCKER_TEMPLATE_NAME must be VIHI_DIGILOCKERAADHAAR")
	}
	if c.Digio.LivenessMinScore < 1 || c.Digio.LivenessMinScore > 100 {
		return fmt.Errorf("DIGIO_LIVENESS_MIN_SCORE must be between 1 and 100")
	}
	if err := validateAbsoluteURL("AI_SERVICE_URL", c.AI.BaseURL, c.Service.Environment); err != nil {
		return err
	}
	if c.AI.Timeout <= 0 {
		return fmt.Errorf("AI_SERVICE_TIMEOUT must be positive")
	}
	if c.AI.LivenessMinScore <= 0 || c.AI.LivenessMinScore > 1 {
		return fmt.Errorf("VIHI_LIVENESS_MIN_SCORE must be between 0 and 1")
	}
	if c.AI.GovernmentIDFaceMatchMinSimilarity <= 0 || c.AI.GovernmentIDFaceMatchMinSimilarity > 100 {
		return fmt.Errorf("FACE_MATCH_MIN_SIMILARITY must be between 0 and 100")
	}
	if err := validateAbsoluteURL("USER_SERVICE_URL", c.User.BaseURL, c.Service.Environment); err != nil {
		return err
	}
	if c.User.Timeout <= 0 {
		return fmt.Errorf("USER_SERVICE_TIMEOUT must be positive")
	}
	if len(strings.TrimSpace(c.Verification.HMACSecret)) < 32 {
		return fmt.Errorf("VERIFICATION_HMAC_SECRET must be at least 32 characters")
	}
	if strings.EqualFold(c.Service.Environment, "production") && c.Verification.EnableTestStateEndpoints {
		return fmt.Errorf("VERIFICATION_ENABLE_TEST_STATE_ENDPOINTS must be false in production")
	}
	if c.Verification.EnableAdminEndpoints && len(c.Verification.AdminServiceNames) == 0 {
		return fmt.Errorf("VERIFICATION_ADMIN_SERVICE_NAMES is required when admin endpoints are enabled")
	}
	if c.Verification.SelfieMaxAttemptsPerDay < 1 {
		return fmt.Errorf("VERIFICATION_SELFIE_MAX_ATTEMPTS_PER_DAY must be at least 1")
	}
	if c.Verification.SelfieFailureCooldownThreshold < 1 {
		return fmt.Errorf("SELFIE_FAILURE_COOLDOWN_THRESHOLD must be at least 1")
	}
	if c.Verification.SelfieFailureCooldownDuration <= 0 {
		return fmt.Errorf("SELFIE_FAILURE_COOLDOWN_DURATION must be positive")
	}
	if c.Verification.SelfiePhotoMaxBytes <= 0 || c.Verification.SelfieVideoMaxBytes <= 0 {
		return fmt.Errorf("selfie upload size limits must be positive")
	}
	if c.Verification.SelfieVideoMinDuration <= 0 || c.Verification.SelfieVideoMaxDuration < c.Verification.SelfieVideoMinDuration {
		return fmt.Errorf("selfie video duration limits are invalid")
	}
	if c.Verification.SelfieVideoTargetDuration < c.Verification.SelfieVideoMinDuration ||
		c.Verification.SelfieVideoTargetDuration > c.Verification.SelfieVideoMaxDuration {
		return fmt.Errorf("VERIFICATION_SELFIE_VIDEO_TARGET_DURATION must be within selfie video duration limits")
	}
	if c.Verification.ArtifactRetentionJobEnabled && c.Verification.ArtifactRetentionInterval < time.Minute {
		return fmt.Errorf("VERIFICATION_ARTIFACT_RETENTION_INTERVAL must be at least 1m")
	}
	if c.Verification.ArtifactRetentionBatchSize < 1 || c.Verification.ArtifactRetentionBatchSize > 1000 {
		return fmt.Errorf("VERIFICATION_ARTIFACT_RETENTION_BATCH_SIZE must be between 1 and 1000")
	}
	if c.Verification.AttemptTTL < time.Minute {
		return fmt.Errorf("VERIFICATION_ATTEMPT_TTL must be at least 1m")
	}
	return nil
}

func (c DatabaseConfig) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		c.Host, c.Port, c.User, c.Password, c.Database, c.SSLMode,
	)
}

func validateAbsoluteURL(envKey, rawURL, environment string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%s is required", envKey)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("%s must be a valid absolute URL", envKey)
	}
	// A loopback upstream is a misconfiguration only when each service is its
	// own pod — there, localhost means "this pod" and the call never leaves it.
	// It is the correct value when the services share one process space, which
	// is how the packed Cloud Run image runs. Key off actually being in
	// Kubernetes rather than off ENVIRONMENT, matching feed/interaction/link/
	// notification/video.
	if _, inCluster := os.LookupEnv("KUBERNETES_SERVICE_HOST"); inCluster && isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("%s cannot use a loopback host when running in Kubernetes", envKey)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if parsed, err := strconv.Atoi(value); err == nil {
			return parsed
		}
	}
	return defaultValue
}

func getEnvAsInt64(key string, defaultValue int64) int64 {
	if value := os.Getenv(key); value != "" {
		if parsed, err := strconv.ParseInt(value, 10, 64); err == nil {
			return parsed
		}
	}
	return defaultValue
}

func getEnvAsFloat64(key string, defaultValue float64) float64 {
	if value := os.Getenv(key); value != "" {
		if parsed, err := strconv.ParseFloat(value, 64); err == nil {
			return parsed
		}
	}
	return defaultValue
}

func getEnvAsBool(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		if parsed, err := strconv.ParseBool(value); err == nil {
			return parsed
		}
	}
	return defaultValue
}

func getEnvAsList(key string, defaultValue string) []string {
	raw := getEnv(key, defaultValue)
	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			values = append(values, trimmed)
		}
	}
	return values
}

func getEnvAsDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil {
			return parsed
		}
	}
	return defaultValue
}
