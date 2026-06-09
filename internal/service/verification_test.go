package service

import (
	"encoding/json"
	"testing"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/config"
)

func TestValidateSelfieTelemetryAcceptsNativeParallelPayload(t *testing.T) {
	service := testVerificationService()
	now := time.Now().UTC().Unix()
	req := SubmitSelfieRequest{
		MLKitTelemetryJSON:       mustMarshalTelemetry(t, testNativeTelemetryPayload("parallel_mlkit", true, "", 4, 10)),
		ClientCaptureStartedAt:   now - 10,
		ClientCaptureCompletedAt: now,
	}

	if err := service.validateSelfieTelemetry(req); err != nil {
		t.Fatalf("validateSelfieTelemetry returned error: %v", err)
	}
}

func TestValidateSelfieTelemetryAcceptsNativePrecheckOnlyPayload(t *testing.T) {
	service := testVerificationService()
	now := time.Now().UTC().Unix()
	req := SubmitSelfieRequest{
		MLKitTelemetryJSON: mustMarshalTelemetry(
			t,
			testNativeTelemetryPayload(
				"precheck_only_backend_validation",
				false,
				"Parallel ML Kit analysis is not supported on this device.",
				4,
				0,
			),
		),
		ClientCaptureStartedAt:   now - 10,
		ClientCaptureCompletedAt: now,
	}

	if err := service.validateSelfieTelemetry(req); err != nil {
		t.Fatalf("validateSelfieTelemetry returned error: %v", err)
	}
}

func TestValidateSelfieTelemetryRejectsParallelWithoutRecordingSamples(t *testing.T) {
	service := testVerificationService()
	now := time.Now().UTC().Unix()
	req := SubmitSelfieRequest{
		MLKitTelemetryJSON:       mustMarshalTelemetry(t, testNativeTelemetryPayload("parallel_mlkit", true, "", 4, 0)),
		ClientCaptureStartedAt:   now - 10,
		ClientCaptureCompletedAt: now,
	}

	if err := service.validateSelfieTelemetry(req); err == nil {
		t.Fatal("validateSelfieTelemetry returned nil error")
	}
}

func TestValidateSelfieTelemetryAcceptsCloseVisibleRecordingFrames(t *testing.T) {
	service := testVerificationService()
	now := time.Now().UTC().Unix()
	payload := testNativeTelemetryPayload("parallel_mlkit", true, "", 4, 10)
	payload.Recording.Summary.AcceptableFrameRatio = 0
	for i := range payload.Recording.Samples {
		payload.Recording.Samples[i].Acceptable = false
		payload.Recording.Samples[i].FaceWidthRatio = 1.05
		payload.Recording.Samples[i].CenterOffsetX = 0.16
		payload.Recording.Samples[i].CenterOffsetY = 0.12
		payload.Recording.Samples[i].Yaw = 28
	}
	req := SubmitSelfieRequest{
		MLKitTelemetryJSON:       mustMarshalTelemetry(t, payload),
		ClientCaptureStartedAt:   now - 10,
		ClientCaptureCompletedAt: now,
	}

	if err := service.validateSelfieTelemetry(req); err != nil {
		t.Fatalf("validateSelfieTelemetry returned error: %v", err)
	}
}

func TestSelfieCaptureConstraintsUseConfiguredTargetDuration(t *testing.T) {
	service := testVerificationService()

	constraints := service.selfieCaptureConstraints()

	if constraints.TargetVideoDurationMs != int32(5*time.Second/time.Millisecond) {
		t.Fatalf("TargetVideoDurationMs = %d, want 5000", constraints.TargetVideoDurationMs)
	}
	if constraints.MinVideoDurationMs != int32(2*time.Second/time.Millisecond) {
		t.Fatalf("MinVideoDurationMs = %d, want 2000", constraints.MinVideoDurationMs)
	}
	if constraints.MaxVideoDurationMs != int32(12*time.Second/time.Millisecond) {
		t.Fatalf("MaxVideoDurationMs = %d, want 12000", constraints.MaxVideoDurationMs)
	}
}

func TestDigioPhoneCustomerIdentifierNormalizesIndianNumbers(t *testing.T) {
	tests := []struct {
		name  string
		phone string
		want  string
	}{
		{name: "e164", phone: "+917524819444", want: "7524819444"},
		{name: "spaced e164", phone: "+91 75248 19444", want: "7524819444"},
		{name: "local national", phone: "7524819444", want: "7524819444"},
		{name: "leading zero", phone: "07524819444", want: "7524819444"},
		{name: "country code without plus", phone: "917524819444", want: "7524819444"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := digioPhoneCustomerIdentifier(tt.phone); got != tt.want {
				t.Fatalf("digioPhoneCustomerIdentifier(%q) = %q, want %q", tt.phone, got, tt.want)
			}
		})
	}
}

func TestDigioPhoneCustomerIdentifierKeepsUnknownFormat(t *testing.T) {
	phone := "+66123456789"
	if got := digioPhoneCustomerIdentifier(phone); got != phone {
		t.Fatalf("digioPhoneCustomerIdentifier(%q) = %q, want original", phone, got)
	}
}

func testVerificationService() *VerificationService {
	return &VerificationService{
		cfg: &config.Config{
			Verification: config.VerificationConfig{
				SelfieVideoMinDuration:    2 * time.Second,
				SelfieVideoTargetDuration: 5 * time.Second,
				SelfieVideoMaxDuration:    12 * time.Second,
			},
		},
	}
}

func testNativeTelemetryPayload(mode string, parallelSupported bool, fallbackReason string, precheckSamples int, recordingSamples int) selfieTelemetryPayload {
	return selfieTelemetryPayload{
		CaptureProfileVersion:  selfieCaptureProfileVersion,
		LivenessMode:           selfieLivenessMode,
		CaptureMode:            mode,
		CaptureQualityProfile:  "720p_24fps_analysis_480p_10fps",
		ParallelMLKitSupported: parallelSupported,
		FallbackReason:         fallbackReason,
		Precheck: selfieTelemetrySection{
			SampleCount: precheckSamples,
			Summary: selfieTelemetrySummary{
				SampleCount:          precheckSamples,
				OneFaceRatio:         1,
				AcceptableFrameRatio: 1,
				BlinkCount:           1,
				PassiveMotionScore:   0.2,
			},
			Samples: testSelfieFrames(precheckSamples),
		},
		Recording: selfieTelemetrySection{
			SampleCount: recordingSamples,
			Summary: selfieTelemetrySummary{
				SampleCount:          recordingSamples,
				OneFaceRatio:         1,
				AcceptableFrameRatio: 1,
				BlinkCount:           1,
				PassiveMotionScore:   0.2,
			},
			Samples: testSelfieFrames(recordingSamples),
		},
	}
}

func testSelfieFrames(count int) []selfieTelemetryFrame {
	frames := make([]selfieTelemetryFrame, 0, count)
	for i := range count {
		frames = append(frames, selfieTelemetryFrame{
			TMS:            int64(i * 120),
			FaceCount:      1,
			Acceptable:     true,
			FaceWidthRatio: 0.45,
			CenterOffsetX:  0.02,
			CenterOffsetY:  0.02,
			Yaw:            float64(i%3) - 1,
			Pitch:          1,
			Roll:           0.5,
		})
	}
	return frames
}

func mustMarshalTelemetry(t *testing.T, payload selfieTelemetryPayload) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	return string(raw)
}
