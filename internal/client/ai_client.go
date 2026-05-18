package client

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	aiv1 "git.xsenth.com/neosenth/vihi-gen-go/ai/v1"
	"git.xsenth.com/neosenth/vihi-gen-go/ai/v1/aiv1connect"
)

const (
	aiServiceNameHeader  = "X-Service-Name"
	aiServiceTokenHeader = "X-Service-Token"
	aiServiceCallerName  = "vihi-verification-service"
)

type CreateSelfieLivenessAnalysisJobRequest struct {
	AttemptID                string
	UserID                   string
	Bucket                   string
	ObjectKey                string
	VideoSHA256              string
	MLKitTelemetryJSON       string
	LocationLatitude         float64
	LocationLongitude        float64
	ClientCaptureStartedAt   int64
	ClientCaptureCompletedAt int64
	ClientRequestID          string
	ForceRerun               bool
	LivenessMode             string
	CaptureProfileVersion    string
}

type CreateGovernmentIDFaceMatchJobRequest struct {
	AttemptID                 string
	UserID                    string
	SelfieArtifactID          string
	AadhaarPortraitArtifactID string
	SelfieBucket              string
	SelfieObjectKey           string
	AadhaarPortraitBucket     string
	AadhaarPortraitObjectKey  string
	Provider                  string
	MinSimilarity             float64
	MetadataJSON              string
	ClientRequestID           string
	ForceRerun                bool
}

type SelfieLivenessAnalysisJob struct {
	ID                string
	Status            string
	Decision          string
	Score             float64
	FaceCount         int
	LivenessCompleted bool
	FailureCode       string
	FailureReasons    []string
	ErrorMessage      string
}

type GovernmentIDFaceMatchJob struct {
	ID                    string
	Status                string
	Decision              string
	Similarity            float64
	SelfieFaceCount       int
	AadhaarFaceCount      int
	SelfieFaceConfidence  float64
	AadhaarFaceConfidence float64
	FailureCode           string
	FailureReasons        []string
	ErrorMessage          string
}

type AIClient struct {
	token  string
	client aiv1connect.InternalAIServiceClient
}

func NewAIClient(baseURL string, token string, timeout time.Duration) *AIClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	httpClient := &http.Client{Timeout: timeout}
	return &AIClient{
		token:  token,
		client: aiv1connect.NewInternalAIServiceClient(httpClient, strings.TrimRight(baseURL, "/")),
	}
}

func (c *AIClient) CreateSelfieLivenessAnalysisJob(ctx context.Context, req CreateSelfieLivenessAnalysisJobRequest) (*SelfieLivenessAnalysisJob, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	connectReq := connect.NewRequest(&aiv1.CreateSelfieLivenessAnalysisJobRequest{
		AttemptId:                req.AttemptID,
		UserId:                   req.UserID,
		S3Bucket:                 req.Bucket,
		S3Key:                    req.ObjectKey,
		VideoSha256:              req.VideoSHA256,
		MlKitTelemetryJson:       req.MLKitTelemetryJSON,
		LocationLatitude:         req.LocationLatitude,
		LocationLongitude:        req.LocationLongitude,
		ClientCaptureStartedAt:   req.ClientCaptureStartedAt,
		ClientCaptureCompletedAt: req.ClientCaptureCompletedAt,
		ClientRequestId:          req.ClientRequestID,
		ForceRerun:               req.ForceRerun,
		LivenessMode:             req.LivenessMode,
		CaptureProfileVersion:    req.CaptureProfileVersion,
	})
	c.addHeaders(connectReq)
	resp, err := c.client.CreateSelfieLivenessAnalysisJob(ctx, connectReq)
	if err != nil {
		return nil, fmt.Errorf("create selfie liveness analysis job: %w", err)
	}
	return selfieAnalysisJobFromProto(resp.Msg.GetJob()), nil
}

func (c *AIClient) GetSelfieLivenessAnalysisJob(ctx context.Context, jobID string) (*SelfieLivenessAnalysisJob, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	connectReq := connect.NewRequest(&aiv1.GetSelfieLivenessAnalysisJobRequest{JobId: jobID})
	c.addHeaders(connectReq)
	resp, err := c.client.GetSelfieLivenessAnalysisJob(ctx, connectReq)
	if err != nil {
		return nil, fmt.Errorf("get selfie liveness analysis job: %w", err)
	}
	return selfieAnalysisJobFromProto(resp.Msg.GetJob()), nil
}

func (c *AIClient) CreateGovernmentIDFaceMatchJob(ctx context.Context, req CreateGovernmentIDFaceMatchJobRequest) (*GovernmentIDFaceMatchJob, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	connectReq := connect.NewRequest(&aiv1.CreateGovernmentIdFaceMatchJobRequest{
		AttemptId:                 req.AttemptID,
		UserId:                    req.UserID,
		SelfieArtifactId:          req.SelfieArtifactID,
		AadhaarPortraitArtifactId: req.AadhaarPortraitArtifactID,
		SelfieS3Bucket:            req.SelfieBucket,
		SelfieS3Key:               req.SelfieObjectKey,
		AadhaarPortraitS3Bucket:   req.AadhaarPortraitBucket,
		AadhaarPortraitS3Key:      req.AadhaarPortraitObjectKey,
		Provider:                  req.Provider,
		MinSimilarity:             req.MinSimilarity,
		MetadataJson:              req.MetadataJSON,
		ClientRequestId:           req.ClientRequestID,
		ForceRerun:                req.ForceRerun,
	})
	c.addHeaders(connectReq)
	resp, err := c.client.CreateGovernmentIdFaceMatchJob(ctx, connectReq)
	if err != nil {
		return nil, fmt.Errorf("create government ID face match job: %w", err)
	}
	return governmentIDFaceMatchJobFromProto(resp.Msg.GetJob()), nil
}

func (c *AIClient) GetGovernmentIDFaceMatchJob(ctx context.Context, jobID string) (*GovernmentIDFaceMatchJob, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	connectReq := connect.NewRequest(&aiv1.GetGovernmentIdFaceMatchJobRequest{JobId: jobID})
	c.addHeaders(connectReq)
	resp, err := c.client.GetGovernmentIdFaceMatchJob(ctx, connectReq)
	if err != nil {
		return nil, fmt.Errorf("get government ID face match job: %w", err)
	}
	return governmentIDFaceMatchJobFromProto(resp.Msg.GetJob()), nil
}

func (c *AIClient) addHeaders(req interface{ Header() http.Header }) {
	req.Header().Set(aiServiceNameHeader, aiServiceCallerName)
	req.Header().Set(aiServiceTokenHeader, c.token)
}

func selfieAnalysisJobFromProto(job *aiv1.SelfieLivenessAnalysisJob) *SelfieLivenessAnalysisJob {
	if job == nil {
		return nil
	}
	out := &SelfieLivenessAnalysisJob{
		ID:           job.GetId(),
		Status:       selfieJobStatusToString(job.GetStatus()),
		ErrorMessage: job.GetErrorMessage(),
	}
	result := job.GetResult()
	if result != nil {
		out.Decision = selfieDecisionToString(result.GetDecision())
		out.Score = float64(result.GetScore())
		out.FaceCount = int(result.GetFaceCount())
		out.LivenessCompleted = result.GetLivenessCompleted()
		out.FailureCode = result.GetFailureCode()
		out.FailureReasons = append([]string(nil), result.GetFailureReasons()...)
	}
	return out
}

func governmentIDFaceMatchJobFromProto(job *aiv1.GovernmentIdFaceMatchJob) *GovernmentIDFaceMatchJob {
	if job == nil {
		return nil
	}
	out := &GovernmentIDFaceMatchJob{
		ID:           job.GetId(),
		Status:       governmentIDFaceMatchStatusToString(job.GetStatus()),
		ErrorMessage: job.GetErrorMessage(),
	}
	result := job.GetResult()
	if result != nil {
		out.Decision = governmentIDFaceMatchDecisionToString(result.GetDecision())
		out.Similarity = result.GetSimilarity()
		out.SelfieFaceCount = int(result.GetSelfieFaceCount())
		out.AadhaarFaceCount = int(result.GetAadhaarFaceCount())
		out.SelfieFaceConfidence = result.GetSelfieFaceConfidence()
		out.AadhaarFaceConfidence = result.GetAadhaarFaceConfidence()
		out.FailureCode = result.GetFailureCode()
		out.FailureReasons = append([]string(nil), result.GetFailureReasons()...)
	}
	return out
}

func selfieJobStatusToString(status aiv1.SelfieLivenessAnalysisJobStatus) string {
	switch status {
	case aiv1.SelfieLivenessAnalysisJobStatus_SELFIE_LIVENESS_ANALYSIS_JOB_STATUS_QUEUED:
		return "queued"
	case aiv1.SelfieLivenessAnalysisJobStatus_SELFIE_LIVENESS_ANALYSIS_JOB_STATUS_PROCESSING:
		return "processing"
	case aiv1.SelfieLivenessAnalysisJobStatus_SELFIE_LIVENESS_ANALYSIS_JOB_STATUS_SUCCEEDED:
		return "succeeded"
	case aiv1.SelfieLivenessAnalysisJobStatus_SELFIE_LIVENESS_ANALYSIS_JOB_STATUS_FAILED:
		return "failed"
	case aiv1.SelfieLivenessAnalysisJobStatus_SELFIE_LIVENESS_ANALYSIS_JOB_STATUS_CANCELLED:
		return "cancelled"
	default:
		return "unspecified"
	}
}

func selfieDecisionToString(decision aiv1.SelfieLivenessAnalysisDecision) string {
	switch decision {
	case aiv1.SelfieLivenessAnalysisDecision_SELFIE_LIVENESS_ANALYSIS_DECISION_PASS:
		return "pass"
	case aiv1.SelfieLivenessAnalysisDecision_SELFIE_LIVENESS_ANALYSIS_DECISION_FAIL:
		return "fail"
	default:
		return ""
	}
}

func governmentIDFaceMatchStatusToString(status aiv1.GovernmentIdFaceMatchJobStatus) string {
	switch status {
	case aiv1.GovernmentIdFaceMatchJobStatus_GOVERNMENT_ID_FACE_MATCH_JOB_STATUS_QUEUED:
		return "queued"
	case aiv1.GovernmentIdFaceMatchJobStatus_GOVERNMENT_ID_FACE_MATCH_JOB_STATUS_PROCESSING:
		return "processing"
	case aiv1.GovernmentIdFaceMatchJobStatus_GOVERNMENT_ID_FACE_MATCH_JOB_STATUS_SUCCEEDED:
		return "succeeded"
	case aiv1.GovernmentIdFaceMatchJobStatus_GOVERNMENT_ID_FACE_MATCH_JOB_STATUS_FAILED:
		return "failed"
	case aiv1.GovernmentIdFaceMatchJobStatus_GOVERNMENT_ID_FACE_MATCH_JOB_STATUS_CANCELLED:
		return "cancelled"
	default:
		return "unspecified"
	}
}

func governmentIDFaceMatchDecisionToString(decision aiv1.GovernmentIdFaceMatchDecision) string {
	switch decision {
	case aiv1.GovernmentIdFaceMatchDecision_GOVERNMENT_ID_FACE_MATCH_DECISION_PASS:
		return "pass"
	case aiv1.GovernmentIdFaceMatchDecision_GOVERNMENT_ID_FACE_MATCH_DECISION_FAIL:
		return "fail"
	default:
		return ""
	}
}
