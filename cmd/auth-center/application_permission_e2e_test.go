package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	account "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/account_management"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_permission_management"
	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	idpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/identity"
	review "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/reviewer_permission"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"iwut-auth-center/internal/config"
)

func runApplicationPermissionFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn,
	subject *authpb.UserRegistrationResult, device *ecdsa.PrivateKey, ctx context.Context, token string,
	serviceKey *rsa.PrivateKey, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	client := pb.NewApplicationPermissionManagementServiceClient(conn)
	query := &pb.GetApplicationPermissionsRequest{SubjectAuthId: subject.AuthId}
	if _, err := client.GetApplicationPermissions(t.Context(), query); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	accounts := account.NewAccountManagementServiceClient(conn)
	state, err := accounts.GetUserAccountStatus(ctx, &account.GetUserAccountStatusRequest{SubjectAuthId: subject.AuthId})
	if err != nil {
		t.Fatal(err)
	}
	pause, err := accounts.ManageUserAccountStatus(ctx, &account.ManageUserAccountStatusRequest{
		SubjectAuthId: subject.AuthId, Action: account.AccountStatusAction_ACCOUNT_STATUS_ACTION_DISABLE,
		ExpectedAccountRevision: proto.Int64(state.AccountRevision), Reason: "prepare roles while disabled",
	})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := client.GetApplicationPermissions(ctx, query)
	if err != nil || initial.AccountStatus != statuspb.AccountStatus_ACCOUNT_STATUS_DISABLED || len(initial.Permissions) != 5 {
		t.Fatal(initial, err)
	}
	legacy := review.NewReviewerPermissionServiceClient(conn)
	if _, err := legacy.GetApplicationReviewPermissions(ctx, &review.GetApplicationReviewPermissionsRequest{SubjectAuthId: subject.AuthId}); status.Code(err) != codes.NotFound {
		t.Fatal(err)
	}
	httpClient, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]))
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	typedHTTP := pb.NewApplicationPermissionManagementServiceHTTPClient(httpClient)
	headers := http.Header{"X-Iwut-Identity": []string{token}}
	granted, err := typedHTTP.ManageApplicationPermission(t.Context(), &pb.ManageApplicationPermissionRequest{
		SubjectAuthId: subject.AuthId, Permission: "app.profile.review",
		Action:                     pb.ApplicationPermissionAction_APPLICATION_PERMISSION_ACTION_GRANT,
		ExpectedPermissionRevision: proto.Int64(initial.PermissionRevision), Reason: "grant profile review",
	}, khttp.Header(&headers))
	if err != nil || !granted.Granted || granted.Effective || granted.PermissionRevision != initial.PermissionRevision+1 {
		t.Fatal(granted, err)
	}
	version, err := legacy.ManageReviewerPermission(ctx, &review.ManageReviewerPermissionRequest{
		SubjectAuthId: subject.AuthId, Action: review.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT,
		ExpectedRevision: proto.Int64(granted.PermissionRevision), Reason: "grant version review",
	})
	if err != nil || !version.Reviewer || version.PermissionRevision != granted.PermissionRevision+1 {
		t.Fatal(version, err)
	}
	revoke, err := client.ManageApplicationPermission(ctx, &pb.ManageApplicationPermissionRequest{
		SubjectAuthId: subject.AuthId, Permission: "app.application.restore",
		Action:                     pb.ApplicationPermissionAction_APPLICATION_PERMISSION_ACTION_REVOKE,
		ExpectedPermissionRevision: proto.Int64(version.PermissionRevision), Reason: "remove application restore",
	})
	if err != nil || revoke.Granted || revoke.Effective || revoke.PermissionRevision != version.PermissionRevision+1 {
		t.Fatal(revoke, err)
	}
	for _, fixture := range []struct {
		suffix, body string
		expected     int
	}{
		{"", `{"subjectAuthId":"` + subject.AuthId + `"}`, 200},
		{"", `{"subjectAuthId":null}`, 400},
		{"", `{"subjectAuthId":"x","subjectAuthId":"y"}`, 400},
		{"", `{"subjectAuthId":"x","permission":"extra"}`, 400},
		{"?subject=x", `{"subjectAuthId":"x"}`, 400},
		{"", `{"subjectAuthId":"` + strings.Repeat("x", 16*1024) + `"}`, 413},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://"+env[config.HTTPAddrEnv]+"/v1/application-permissions:get"+fixture.suffix, strings.NewReader(fixture.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-iwut-identity", token)
		req.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != fixture.expected || response.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal(response.StatusCode, err)
		}
		if fixture.expected == 200 {
			var observed struct {
				PermissionRevision string
				Permissions        []map[string]json.RawMessage
			}
			if err := json.Unmarshal(body, &observed); err != nil || observed.PermissionRevision == "" || len(observed.Permissions) != 5 {
				t.Fatal(err)
			}
			for _, row := range observed.Permissions {
				if string(row["effective"]) != "false" || string(row["grantBlockers"]) != "[]" {
					t.Fatal(row)
				}
			}
		}
	}
	if _, err := accounts.ManageUserAccountStatus(ctx, &account.ManageUserAccountStatusRequest{
		SubjectAuthId: subject.AuthId, Action: account.AccountStatusAction_ACCOUNT_STATUS_ACTION_RESTORE,
		ExpectedAccountRevision: proto.Int64(pause.AccountRevision), Reason: "resume app authority",
	}); err != nil {
		t.Fatal(err)
	}
	oldCredentials := metadata.AppendToOutgoingContext(serviceCallContext(t, t.Context(), serviceKey, "gateway", "app-center-2026-01", "iwut-auth-center"),
		"x-iwut-session", subject.Session.SessionToken)
	if _, err := idpb.NewUserIdentityServiceClient(conn).IssueUserIdentityFromSession(oldCredentials, &idpb.IssueUserIdentityFromSessionRequest{Audience: "iwut-app-center"}); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	renewed := proto.Clone(subject).(*authpb.UserRegistrationResult)
	renewed.Session = loginUser(t, authpb.NewAuthenticationServiceClient(conn), device, subject.CredentialId)
	claims := identityPayload(t, issue(renewed, "iwut-app-center"))
	if actual, ok := claims["permissions"].([]any); !ok || !slices.Equal(actual, []any{"app.profile.review", "app.version.review"}) {
		t.Fatal("after recovery, signed permissions differ from retained grants")
	}
}
