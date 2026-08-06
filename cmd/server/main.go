package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpcreflect"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
	"github.com/neosenth/vihi-verification-service/internal/accountdeletion"
	aiclient "github.com/neosenth/vihi-verification-service/internal/client"
	"github.com/neosenth/vihi-verification-service/internal/config"
	"github.com/neosenth/vihi-verification-service/internal/events"
	"github.com/neosenth/vihi-verification-service/internal/handler"
	"github.com/neosenth/vihi-verification-service/internal/middleware"
	"github.com/neosenth/vihi-verification-service/internal/repository"
	"github.com/neosenth/vihi-verification-service/internal/service"
	"github.com/neosenth/vihi-verification-service/internal/storage"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func main() {
	log.Println("Starting vihi-verification-service...")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	log.Printf("Environment: %s", cfg.Service.Environment)

	db, err := connectDB(cfg.Database)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()
	log.Println("Connected to PostgreSQL")

	artifactStore, err := storage.NewClient(storage.ClientConfig{
		Endpoint:        cfg.ArtifactStorage.Endpoint,
		Region:          cfg.ArtifactStorage.Region,
		AccessKeyID:     cfg.ArtifactStorage.AccessKeyID,
		SecretAccessKey: cfg.ArtifactStorage.SecretAccessKey,
		Bucket:          cfg.ArtifactStorage.Bucket,
		UsePathStyle:    cfg.ArtifactStorage.UsePathStyle,
		UploadExpiry:    cfg.ArtifactStorage.UploadExpiry,
	})
	if err != nil {
		log.Fatalf("Failed to initialize artifact storage: %v", err)
	}

	verificationRepo := repository.NewVerificationRepository(db)
	aiClient := aiclient.NewAIClient(cfg.AI.BaseURL, cfg.AI.Timeout)
	digioClient := aiclient.NewDigioClient(cfg.Digio.BaseURL, cfg.Digio.FrontendBaseURL, cfg.Digio.ClientID, cfg.Digio.ClientSecret, 15*time.Second)
	userClient := aiclient.NewUserClient(cfg.User.BaseURL, cfg.User.Timeout)
	verificationService := service.NewVerificationService(verificationRepo, cfg, artifactStore, aiClient, digioClient, userClient)
	appCtx, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	eventBridge := events.NewNATSBridge(cfg.NATS, verificationService)
	if err := eventBridge.Start(appCtx); err != nil {
		log.Fatalf("Failed to start verification event bridge: %v", err)
	}
	defer eventBridge.Stop()
	if cfg.Verification.ArtifactRetentionJobEnabled {
		go runArtifactRetentionLoop(appCtx, verificationService, cfg)
	}
	if cfg.Verification.StaleAttemptReaperEnabled {
		go runStaleAttemptReaperLoop(appCtx, verificationService, cfg)
	}
	deletionWorker := accountdeletion.NewWorker(db, artifactStore, cfg.NATS.Servers, cfg.NATS.AuthToken, cfg.NATS.Subjects.UserEvents)
	if err := deletionWorker.Start(appCtx); err != nil {
		log.Printf("Account deletion worker disabled: %v", err)
	} else {
		defer deletionWorker.Stop()
		log.Println("Account deletion worker started")
	}

	mux := http.NewServeMux()
	interceptors := connect.WithInterceptors(middleware.NewAuthInterceptor(cfg))
	verificationHandler := handler.NewVerificationHandler(verificationService, cfg)
	internalVerificationHandler := handler.NewInternalVerificationHandler(verificationService, cfg)
	verificationPath, verificationHTTPHandler := handler.NewVerificationServiceHandler(verificationHandler, interceptors)
	internalVerificationPath, internalVerificationHTTPHandler := handler.NewInternalVerificationServiceHandler(internalVerificationHandler, interceptors)
	mux.Handle(verificationPath, verificationHTTPHandler)
	mux.Handle(internalVerificationPath, internalVerificationHTTPHandler)
	if cfg.Service.EnableReflection {
		reflector := grpcreflect.NewStaticReflector(
			handler.VerificationServiceName,
			handler.InternalVerificationServiceName,
		)
		mux.Handle(grpcreflect.NewHandlerV1(reflector))
		mux.Handle(grpcreflect.NewHandlerV1Alpha(reflector))
	}
	handler.NewHTTPHandler(verificationService, cfg).Register(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		checks := []readinessCheck{
			readyCheck("database", pingReady(r.Context(), db.PingContext)),
		}
		writeReadiness(w, checks)
	})

	addr := fmt.Sprintf("%s:%d", cfg.Service.Host, cfg.Service.Port)
	server := &http.Server{
		Addr:         addr,
		Handler:      h2c.NewHandler(mux, &http2.Server{}),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	go func() {
		log.Printf("Server listening on %s", addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")
	stopWorkers()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("Server forced to shutdown: %v", err)
	}
	log.Println("Server stopped")
}

func runArtifactRetentionLoop(ctx context.Context, verificationService *service.VerificationService, cfg *config.Config) {
	runOnce := func() {
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		result, err := verificationService.RunArtifactRetentionOnce(runCtx, service.ArtifactRetentionRequest{
			DryRun:    cfg.Verification.ArtifactRetentionDryRun,
			BatchSize: cfg.Verification.ArtifactRetentionBatchSize,
		})
		if err != nil {
			log.Printf("artifact retention job failed: %v", err)
			return
		}
		log.Printf(
			"artifact retention job completed dry_run=%t scanned=%d deleted=%d failures=%d",
			result.DryRun,
			result.Scanned,
			result.Deleted,
			len(result.Failures),
		)
		for _, failure := range result.Failures {
			log.Printf("artifact retention delete failed artifact_id=%s object_key=%s error=%s", failure.ArtifactID, failure.ObjectKey, failure.Error)
		}
	}

	// No pass at startup: it would query Postgres on every cold start, including
	// the ones caused by bots hitting the marketing site, and on scale-to-zero
	// that wakes the database before any user has asked for anything. The work
	// is not time-critical -- it only moves already-expired rows to a terminal
	// state, so a late pass is delayed, not lost. See LAZY_DB_PLAN.md.
	ticker := time.NewTicker(cfg.Verification.ArtifactRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

// maxStaleAttemptReaperInterval caps the reaper's adaptive backoff when it keeps
// finding nothing to reap.
//
// The ceiling MUST exceed the ~15-minute Cloud Run container lifetime. At 10
// minutes the first tick landed while the instance was still alive -- measured
// 2026-08-07: boot 21:58:39, Postgres woken 22:08:45, exactly +10m -- which
// wakes the database for another ~20 minutes on a container that a bot started.
// Above the container's life the tick is only ever reached when real traffic is
// keeping the instance alive, which is the only time this work matters.
const maxStaleAttemptReaperInterval = 60 * time.Minute

func runStaleAttemptReaperLoop(ctx context.Context, verificationService *service.VerificationService, cfg *config.Config) {
	// Returns how many stale attempts the pass scanned so the loop can tell
	// "found work" from "found nothing".
	runOnce := func() int {
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		result, err := verificationService.ReapStaleAttempts(runCtx)
		if err != nil {
			log.Printf("stale-attempt reaper failed: %v", err)
			return 0
		}
		if result.Scanned > 0 {
			log.Printf("stale-attempt reaper completed scanned=%d recovered=%d timed_out=%d", result.Scanned, result.Recovered, result.TimedOut)
		}
		return result.Scanned
	}

	// No pass at startup: it would query Postgres on every cold start, including
	// the ones caused by bots hitting the marketing site, and on scale-to-zero
	// that wakes the database before any user has asked for anything. The work
	// is not time-critical -- it only moves already-expired rows to a terminal
	// state, so a late pass is delayed, not lost. See LAZY_DB_PLAN.md.

	// Adaptive polling, not a fixed ticker. Every pass takes a Postgres advisory
	// lock and scans verification_attempts; on a scale-to-zero deployment that
	// recurring traffic keeps the managed Postgres awake permanently, and it is
	// billed by compute-time. So back off toward the ceiling while there is
	// nothing stale and snap back to the configured interval the moment a pass
	// finds work.
	//
	// The advisory lock is taken and released inside each pass (it is not a lease
	// that has to be renewed), so backing off cannot drop it. Nothing else
	// depends on the reaper being prompt: it only converts already-expired
	// attempts to a terminal state, and a late conversion is delayed, not lost.
	// Start at the ceiling, not the configured interval: with no startup pass
	// the first query should be as far out as possible, and a ~15-minute
	// container never reaches it unless real traffic keeps it alive.
	delay := maxStaleAttemptReaperInterval
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if runOnce() > 0 {
				delay = cfg.Verification.StaleAttemptReaperInterval
			} else if delay < maxStaleAttemptReaperInterval {
				delay *= 2
				if delay > maxStaleAttemptReaperInterval {
					delay = maxStaleAttemptReaperInterval
				}
			}
			timer.Reset(delay)
		}
	}
}

func connectDB(cfg config.DatabaseConfig) (*sqlx.DB, error) {
	// Open, not Connect: sqlx.Connect dials immediately, and on scale-to-zero that
	// means every bot that cold-starts the container wakes Postgres before anyone
	// has asked for data. database/sql pools lazily, so the first real query
	// dials. Connectivity is still proven before traffic shifts -- the
	// vihi-migrate job runs against this same database on every deploy.
	// See LAZY_DB_PLAN.md.
	db, err := sqlx.Open("postgres", cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	return db, nil
}

type readinessCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type readinessResponse struct {
	Status string           `json:"status"`
	Checks []readinessCheck `json:"checks"`
}

func readyCheck(name string, fn func() error) readinessCheck {
	if err := fn(); err != nil {
		return readinessCheck{Name: name, Status: "fail", Detail: err.Error()}
	}
	return readinessCheck{Name: name, Status: "ok"}
}

func pingReady(ctx context.Context, fn func(context.Context) error) func() error {
	return func() error {
		readyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return fn(readyCtx)
	}
}

func writeReadiness(w http.ResponseWriter, checks []readinessCheck) {
	status := http.StatusOK
	body := readinessResponse{Status: "ok", Checks: checks}
	for _, check := range checks {
		if check.Status != "ok" {
			status = http.StatusServiceUnavailable
			body.Status = "fail"
			break
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
