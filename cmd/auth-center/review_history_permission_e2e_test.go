package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/review_history_permission_management"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"iwut-auth-center/internal/config"
	d "iwut-auth-center/internal/reviewhistorypermission/domain"
)

func runReviewHistoryPermissionFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, admin context.Context, token string,
	target *authpb.UserRegistrationResult, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	client := pb.NewReviewHistoryPermissionManagementServiceClient(conn)
	subjectToken := issue(target, "iwut-auth-center")
	subject := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", subjectToken))
	get := &pb.GetReviewHistoryPermissionsRequest{SubjectAuthId: target.AuthId}
	ownRequest := &pb.GetOwnReviewWorkspacePermissionsRequest{}
	if _, err := client.GetReviewHistoryPermissions(subject, get); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if own, err := client.GetOwnReviewWorkspacePermissions(admin, ownRequest); err != nil || len(own.EffectivePermissions) != 0 {
		t.Fatal(own, err)
	}
	before, err := client.GetReviewHistoryPermissions(admin, get)
	if err != nil || len(before.Permissions) != 1 || before.Permissions[0].Permission != d.ProfileHistoryRead || before.Permissions[0].Granted {
		t.Fatal(before, err)
	}
	httpTransport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]))
	if err != nil {
		t.Fatal(err)
	}
	defer httpTransport.Close()
	httpClient := pb.NewReviewHistoryPermissionManagementServiceHTTPClient(httpTransport)
	adminHeader := http.Header{"X-Iwut-Identity": []string{token}}
	subjectHeader := http.Header{"X-Iwut-Identity": []string{subjectToken}}
	command := &pb.ManageReviewHistoryPermissionRequest{
		SubjectAuthId: target.AuthId, Permission: d.ProfileHistoryRead, Reason: "profile history read duty",
		Action: pb.ReviewHistoryPermissionAction_REVIEW_HISTORY_PERMISSION_ACTION_GRANT, ExpectedPermissionRevision: proto.Int64(before.PermissionRevision),
	}
	changed, err := httpClient.ManageReviewHistoryPermission(t.Context(), command, khttp.Header(&adminHeader))
	if err != nil || !changed.Granted || !changed.Effective || changed.PermissionRevision != before.PermissionRevision+1 {
		t.Fatal(changed, err)
	}
	own, err := httpClient.GetOwnReviewWorkspacePermissions(t.Context(), ownRequest, khttp.Header(&subjectHeader))
	if err != nil || own.SubjectAuthId != target.AuthId || own.PermissionRevision != changed.PermissionRevision ||
		!slices.Equal(own.EffectivePermissions, []string{d.ProfileHistoryRead}) {
		t.Fatal(own, err)
	}
	appPermissions := identityPayload(t, issue(target, "iwut-app-center"))["permissions"].([]any)
	authPermissions := identityPayload(t, issue(target, "iwut-auth-center"))["permissions"].([]any)
	if !slices.Contains(appPermissions, any(d.ProfileHistoryRead)) || slices.Contains(appPermissions, any("app.profile.review")) || slices.Contains(authPermissions, any(d.ProfileHistoryRead)) {
		t.Fatal("incorrect history-only projection", appPermissions, authPermissions)
	}
	command.Action = pb.ReviewHistoryPermissionAction_REVIEW_HISTORY_PERMISSION_ACTION_REVOKE
	command.ExpectedPermissionRevision = proto.Int64(changed.PermissionRevision)
	revoked, err := client.ManageReviewHistoryPermission(admin, command)
	if err != nil || revoked.Granted || revoked.Effective || revoked.PermissionRevision != own.PermissionRevision+1 {
		t.Fatal(revoked, err)
	}
	if claims := identityPayload(t, issue(target, "iwut-app-center"))["permissions"].([]any); slices.Contains(claims, any(d.ProfileHistoryRead)) {
		t.Fatal("new identity retained revoked history permission")
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+env[config.HTTPAddrEnv]+"/v1/users/me/review-workspace-permissions", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("x-iwut-identity", subjectToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	var effective struct {
		SubjectAuthID        string   `json:"subjectAuthId"`
		PermissionRevision   string   `json:"permissionRevision"`
		EffectivePermissions []string `json:"effectivePermissions"`
	}
	if err != nil || response.StatusCode != 200 || response.Header.Get("Cache-Control") != "private, no-store" ||
		json.Unmarshal(body, &effective) != nil || effective.SubjectAuthID != target.AuthId ||
		effective.PermissionRevision == "" || effective.EffectivePermissions == nil || len(effective.EffectivePermissions) != 0 {
		t.Fatal("strict empty own projection", response.StatusCode, err)
	}
}
