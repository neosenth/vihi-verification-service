package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"git.xsenth.com/neosenth/vihi-verification-service/internal/models"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
)

type ClientConfig struct {
	Endpoint        string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	UsePathStyle    bool
	UploadExpiry    time.Duration
}

type Client struct {
	s3Client      *awss3.Client
	presignClient *awss3.PresignClient
	bucket        string
	uploadExpiry  time.Duration
}

type PresignedUploadResult struct {
	UploadURL string
	Headers   map[string]string
	ExpiresAt time.Time
	ObjectKey string
	Bucket    string
	UploadID  string
}

func NewClient(cfg ClientConfig) (*Client, error) {
	region := cfg.Region
	if region == "" {
		region = "auto"
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(
		context.Background(),
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			cfg.AccessKeyID, cfg.SecretAccessKey, "",
		)),
	)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	s3Client := awss3.NewFromConfig(awsCfg, func(o *awss3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
		o.UsePathStyle = cfg.UsePathStyle
	})

	expiry := cfg.UploadExpiry
	if expiry <= 0 {
		expiry = 15 * time.Minute
	}
	return &Client{
		s3Client:      s3Client,
		presignClient: awss3.NewPresignClient(s3Client),
		bucket:        cfg.Bucket,
		uploadExpiry:  expiry,
	}, nil
}

func (c *Client) GenerateVerificationUploadURL(
	ctx context.Context,
	attemptID uuid.UUID,
	artifactType string,
	contentType string,
	_ string,
) (*PresignedUploadResult, error) {
	normalizedType := strings.ToLower(strings.TrimSpace(artifactType))
	if normalizedType == "" {
		return nil, fmt.Errorf("artifact type is required")
	}
	if attemptID == uuid.Nil {
		return nil, fmt.Errorf("attempt id is required")
	}
	normalizedContentType, extension, err := validateArtifactContentType(normalizedType, contentType)
	if err != nil {
		return nil, err
	}
	prefix, err := artifactKeyPrefix(normalizedType)
	if err != nil {
		return nil, err
	}

	uploadID := uuid.New().String()
	now := time.Now().UTC()
	objectKey := fmt.Sprintf(
		"%s/%d/%02d/%s/%s-%s%s",
		prefix,
		now.Year(),
		now.Month(),
		attemptID.String(),
		normalizedType,
		uploadID,
		extension,
	)

	presigned, err := c.presignClient.PresignPutObject(
		ctx,
		&awss3.PutObjectInput{
			Bucket:      aws.String(c.bucket),
			Key:         aws.String(objectKey),
			ContentType: aws.String(normalizedContentType),
		},
		awss3.WithPresignExpires(c.uploadExpiry),
	)
	if err != nil {
		return nil, fmt.Errorf("generate presigned upload url: %w", err)
	}

	headers := map[string]string{"Content-Type": normalizedContentType}
	for key, values := range presigned.SignedHeader {
		if len(values) > 0 {
			headers[key] = values[0]
		}
	}

	return &PresignedUploadResult{
		UploadURL: presigned.URL,
		Headers:   headers,
		ExpiresAt: now.Add(c.uploadExpiry),
		ObjectKey: objectKey,
		Bucket:    c.bucket,
		UploadID:  uploadID,
	}, nil
}

// PresignGetObject returns a short-lived presigned GET URL for an object so the
// admin console can render verification artifacts (selfie media, Aadhaar
// portrait, provider documents) directly, without exposing storage credentials.
// bucket falls back to the client's configured bucket when empty.
func (c *Client) PresignGetObject(ctx context.Context, bucket, key string, expiry time.Duration) (string, time.Time, error) {
	if strings.TrimSpace(key) == "" {
		return "", time.Time{}, fmt.Errorf("object key is required")
	}
	if strings.TrimSpace(bucket) == "" {
		bucket = c.bucket
	}
	if expiry <= 0 {
		expiry = 15 * time.Minute
	}
	presigned, err := c.presignClient.PresignGetObject(
		ctx,
		&awss3.GetObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		},
		awss3.WithPresignExpires(expiry),
	)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generate presigned download url: %w", err)
	}
	return presigned.URL, time.Now().UTC().Add(expiry), nil
}

func (c *Client) HeadObject(ctx context.Context, key string) (*awss3.HeadObjectOutput, error) {
	return c.s3Client.HeadObject(ctx, &awss3.HeadObjectInput{
		Bucket: aws.String(c.bucket),
		Key:    aws.String(key),
	})
}

func (c *Client) DeleteObject(ctx context.Context, key string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("object key is required")
	}
	_, err := c.s3Client.DeleteObject(ctx, &awss3.DeleteObjectInput{
		Bucket: aws.String(c.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("delete object: %w", err)
	}
	return nil
}

func (c *Client) PutVerificationArtifact(
	ctx context.Context,
	attemptID uuid.UUID,
	artifactType string,
	contentType string,
	body []byte,
) (*models.VerificationArtifact, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("artifact body is required")
	}
	normalizedType := strings.ToLower(strings.TrimSpace(artifactType))
	normalizedContentType, extension, err := validateArtifactContentType(normalizedType, contentType)
	if err != nil {
		return nil, err
	}
	prefix, err := artifactKeyPrefix(normalizedType)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	objectKey := fmt.Sprintf(
		"%s/%d/%02d/%s/%s-%s%s",
		prefix,
		now.Year(),
		now.Month(),
		attemptID.String(),
		normalizedType,
		uuid.New().String(),
		extension,
	)
	_, err = c.s3Client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:        aws.String(c.bucket),
		Key:           aws.String(objectKey),
		Body:          bytes.NewReader(body),
		ContentLength: aws.Int64(int64(len(body))),
		ContentType:   aws.String(normalizedContentType),
	})
	if err != nil {
		return nil, fmt.Errorf("put verification artifact: %w", err)
	}
	hash := sha256.Sum256(body)
	return &models.VerificationArtifact{
		ArtifactType:    normalizedType,
		StorageProvider: "cloudflare_r2",
		Bucket:          c.bucket,
		ObjectKey:       objectKey,
		ContentType:     sql.NullString{String: normalizedContentType, Valid: true},
		ByteSize:        sql.NullInt64{Int64: int64(len(body)), Valid: true},
		SHA256Hex:       sql.NullString{String: hex.EncodeToString(hash[:]), Valid: true},
	}, nil
}

func (c *Client) SHA256Hex(ctx context.Context, key string, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 {
		return "", 0, fmt.Errorf("max bytes must be positive")
	}
	out, err := c.s3Client.GetObject(ctx, &awss3.GetObjectInput{
		Bucket: aws.String(c.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return "", 0, fmt.Errorf("get object: %w", err)
	}
	defer out.Body.Close()

	hasher := sha256.New()
	limited := &io.LimitedReader{R: out.Body, N: maxBytes + 1}
	n, err := io.Copy(hasher, limited)
	if err != nil {
		return "", n, fmt.Errorf("hash object: %w", err)
	}
	if n > maxBytes {
		return "", n, fmt.Errorf("object exceeds maximum size")
	}
	return hex.EncodeToString(hasher.Sum(nil)), n, nil
}

func (c *Client) Bucket() string {
	return c.bucket
}

func artifactKeyPrefix(artifactType string) (string, error) {
	switch artifactType {
	case models.ArtifactTypeSelfieImage,
		models.ArtifactTypeSelfieVideo,
		models.ArtifactTypeSelfieBestFrame,
		models.ArtifactTypeLivenessAnalysisReport:
		return "verification/selfie", nil
	case models.ArtifactTypeProviderRequest,
		models.ArtifactTypeProviderResponse,
		models.ArtifactTypeDigiLockerDocument,
		models.ArtifactTypeAadhaarPortrait:
		return "verification/provider/digio", nil
	default:
		return "", fmt.Errorf("unsupported artifact type %q", artifactType)
	}
}

func validateArtifactContentType(artifactType, rawContentType string) (contentType string, extension string, err error) {
	normalized := strings.ToLower(strings.TrimSpace(strings.Split(rawContentType, ";")[0]))
	if normalized == "" {
		return "", "", fmt.Errorf("content type is required")
	}
	allowed := allowedArtifactContentTypes(artifactType)
	if len(allowed) == 0 {
		return "", "", fmt.Errorf("unsupported artifact type %q", artifactType)
	}
	if ext, ok := allowed[normalized]; ok {
		return normalized, ext, nil
	}
	return "", "", fmt.Errorf("content type %q is not allowed for artifact type %q", normalized, artifactType)
}

func allowedArtifactContentTypes(artifactType string) map[string]string {
	switch artifactType {
	case models.ArtifactTypeSelfieImage, models.ArtifactTypeSelfieBestFrame:
		return map[string]string{
			"image/jpeg": ".jpg",
			"image/png":  ".png",
		}
	case models.ArtifactTypeSelfieVideo:
		return map[string]string{
			"video/mp4":       ".mp4",
			"video/quicktime": ".mov",
		}
	case models.ArtifactTypeProviderRequest, models.ArtifactTypeProviderResponse, models.ArtifactTypeLivenessAnalysisReport:
		return map[string]string{
			"application/json": ".json",
		}
	case models.ArtifactTypeDigiLockerDocument:
		return map[string]string{
			"application/pdf":  ".pdf",
			"application/json": ".json",
			"image/jpeg":       ".jpg",
			"image/png":        ".png",
		}
	case models.ArtifactTypeAadhaarPortrait:
		return map[string]string{
			"image/jpeg": ".jpg",
			"image/png":  ".png",
		}
	default:
		return nil
	}
}
