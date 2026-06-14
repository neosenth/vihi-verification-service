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
	"git.xsenth.com/neosenth/vihi-verification-service/internal/accountdeletion"
	aiclient "git.xsenth.com/neosenth/vihi-verification-service/internal/client"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/events"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/handler"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/middleware"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/repository"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/service"
	"git.xsenth.com/neosenth/vihi-verification-service/internal/storage"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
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

	runOnce()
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

func runStaleAttemptReaperLoop(ctx context.Context, verificationService *service.VerificationService, cfg *config.Config) {
	runOnce := func() {
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		result, err := verificationService.ReapStaleAttempts(runCtx)
		if err != nil {
			log.Printf("stale-attempt reaper failed: %v", err)
			return
		}
		if result.Scanned > 0 {
			log.Printf("stale-attempt reaper completed scanned=%d recovered=%d timed_out=%d", result.Scanned, result.Recovered, result.TimedOut)
		}
	}

	runOnce()
	ticker := time.NewTicker(cfg.Verification.StaleAttemptReaperInterval)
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

func connectDB(cfg config.DatabaseConfig) (*sqlx.DB, error) {
	db, err := sqlx.Connect("postgres", cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("ping database: %w", err)
	}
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
