package client

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	userv1 "git.xsenth.com/neosenth/vihi-gen-go/user/v1"
	"git.xsenth.com/neosenth/vihi-gen-go/user/v1/userv1connect"
	"github.com/google/uuid"
)

const verificationServiceName = "verification-service"

type UserClient struct {
	client userv1connect.InternalUserServiceClient
}

type UserContact struct {
	ID          uuid.UUID
	Username    string
	DisplayName string
	Email       string
	Phone       string
}

func NewUserClient(baseURL string, timeout time.Duration) *UserClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	httpClient := &http.Client{Timeout: timeout}
	return &UserClient{
		client: userv1connect.NewInternalUserServiceClient(httpClient, baseURL, connect.WithGRPC()),
	}
}

func (c *UserClient) GetUserContact(ctx context.Context, userID uuid.UUID) (*UserContact, error) {
	if c == nil {
		return nil, fmt.Errorf("user client is nil")
	}
	req := connect.NewRequest(&userv1.GetUserRequest{Id: userID.String()})
	req.Header().Set("X-Service-Name", verificationServiceName)
	resp, err := c.client.GetUser(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("user service GetUser: %w", err)
	}
	if resp.Msg.User == nil {
		return nil, fmt.Errorf("user service GetUser: user not found")
	}
	return userContactFromProto(resp.Msg.User), nil
}

func userContactFromProto(user *userv1.InternalUser) *UserContact {
	displayName := strings.TrimSpace(user.FirstName + " " + user.LastName)
	if displayName == "" {
		displayName = strings.TrimSpace(user.Username)
	}
	id, _ := uuid.Parse(strings.TrimSpace(user.Id))
	return &UserContact{
		ID:          id,
		Username:    strings.TrimSpace(user.Username),
		DisplayName: displayName,
		Email:       strings.TrimSpace(user.Email),
		Phone:       strings.TrimSpace(user.Phone),
	}
}
