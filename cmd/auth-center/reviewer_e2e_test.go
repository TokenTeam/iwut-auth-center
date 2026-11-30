package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	accountpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/account_management"
	applicationoperationspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_operations_permission"
	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	emailpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/email_binding"
	identitypb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/identity"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/reviewer_permission"
	scriptpermissionpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_permission"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"io"
	"iwut-auth-center/internal/config"
	"iwut-auth-center/internal/testutil/smtpcapture"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func runReviewerFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, serviceKey *rsa.PrivateKey, keyFile string, capture *smtpcapture.Server) {
	t.Helper()
	issuer := identitypb.NewUserIdentityServiceClient(conn)
	review := pb.NewReviewerPermissionServiceClient(conn)
	register := func(label string) (*authpb.UserRegistrationResult, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		token := sha256.Sum256([]byte(label))
		u, _ := registerUser(t, conn, key, token[:])
		return u, key
	}
	admin, _ := register("reviewer-admin")
	subject, _ := register("reviewer-subject")
	operator, operatorKey := register("application-operator")
	bindEmail := func(user *authpb.UserRegistrationResult, email string) {
		addAndSwitchLoginEmail(t, conn, user.Session.SessionToken, email)
	}
	bindEmail(admin, "administrator@example.test")
	bindEmail(operator, "application-operator@example.test")
	issue := func(user *authpb.UserRegistrationResult, aud string) string {
		ctx := metadata.AppendToOutgoingContext(serviceCallContext(t, t.Context(), serviceKey, "gateway", "app-center-2026-01", "iwut-auth-center"), "x-iwut-session", user.Session.SessionToken)
		result, err := issuer.IssueUserIdentityFromSession(ctx, &identitypb.IssueUserIdentityFromSessionRequest{Audience: aud})
		if err != nil {
			t.Fatal(err)
		}
		return result.IdentityJws
	}
	userctx := func(token string) context.Context {
		return metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", token))
	}
	ordinary := issue(admin, "iwut-auth-center")
	own := applicationoperationspb.NewApplicationOperationsPermissionServiceClient(conn)
	beforeScriptBootstrap, err := scriptpermissionpb.NewScriptPermissionServiceClient(conn).GetOwnScriptPermissions(userctx(ordinary), &scriptpermissionpb.GetOwnScriptPermissionsRequest{})
	if err != nil || len(beforeScriptBootstrap.GetPermissions()) != 4 {
		t.Fatal("own script read depended on administrator initialization", beforeScriptBootstrap, err)
	}
	for _, item := range beforeScriptBootstrap.Permissions {
		if item.Granted || item.Effective {
			t.Fatal(beforeScriptBootstrap)
		}
	}
	beforeBootstrap, err := own.GetOwnApplicationOperationsPermissions(userctx(ordinary), &applicationoperationspb.GetOwnApplicationOperationsPermissionsRequest{})
	if err != nil || beforeBootstrap.SubjectAuthId != admin.AuthId || beforeBootstrap.PermissionRevision != 1 || len(beforeBootstrap.EffectivePermissions) != 0 {
		t.Fatal("ordinary own read required administrator initialization", beforeBootstrap, err)
	}
	if _, err := review.GetReviewerPermission(userctx(ordinary), &pb.GetReviewerPermissionRequest{SubjectAuthId: subject.AuthId}); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if _, err := review.GetReviewerPermission(t.Context(), &pb.GetReviewerPermissionRequest{SubjectAuthId: subject.AuthId}); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	t.Setenv(config.MongoURIEnv, env[config.MongoURIEnv])
	t.Setenv(config.MongoDatabaseEnv, env[config.MongoDatabaseEnv])
	t.Setenv("AUTH_EMAIL_RECOVERY_READY", "true")
	t.Setenv("AUTH_EMAIL_LOGIN_ENABLED", "true")
	var output bytes.Buffer
	if err := bootstrapPlatformAdmin([]string{"--auth-id", admin.AuthId}, &output); err != nil {
		t.Fatal(err)
	}
	var result struct{ Applied bool }
	if json.Unmarshal(output.Bytes(), &result) != nil || !result.Applied {
		t.Fatal(output.String())
	}
	token := issue(admin, "iwut-auth-center")
	adminctx := userctx(token)
	// Administrator capability does not imply App reviewer capability.
	if p := identityPayload(t, issue(admin, "iwut-app-center")); len(p["permissions"].([]any)) != 0 {
		t.Fatal(p)
	}
	request := &pb.ManageReviewerPermissionRequest{SubjectAuthId: subject.AuthId, Action: pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT, ExpectedRevision: proto.Int64(1), Reason: "  onboarding  "}
	granted, err := review.ManageReviewerPermission(adminctx, request)
	if err != nil || !granted.Reviewer || granted.PermissionRevision != 2 {
		t.Fatal(granted, err)
	}
	oldToken := issue(subject, "iwut-app-center")
	if p := identityPayload(t, oldToken); len(p["permissions"].([]any)) != 1 || p["permissions"].([]any)[0] != "app.version.review" {
		t.Fatal(p)
	}
	client := &http.Client{}
	defer client.CloseIdleConnections()
	path := "http://" + env[config.HTTPAddrEnv] + "/v1/users/" + subject.AuthId + "/reviewer-permission"
	send := func(method, body, identity string, want int) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if identity != "" {
			req.Header.Set("x-iwut-identity", identity)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("HTTP %d want %d: %s", res.StatusCode, want, data)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("cache")
		}
	}
	send("GET", "", token, 200)
	send("GET", "", ordinary, 403)
	send("PUT", `{"action":2,"expectedRevision":"2","reason":"done","unknown":true}`, token, 400)
	send("PUT", `{"action":2,"expectedRevision":"2","reason":"done","reason":"duplicate"}`, token, 400)
	send("PUT", `{"action":2,"expectedRevision":"2","reason":"done"}`, token, 200)
	if p := identityPayload(t, issue(subject, "iwut-app-center")); len(p["permissions"].([]any)) != 0 {
		t.Fatal(p)
	}
	if p := identityPayload(t, oldToken); len(p["permissions"].([]any)) != 1 {
		t.Fatal("old signed token changed")
	}
	current, err := review.GetReviewerPermission(adminctx, &pb.GetReviewerPermissionRequest{SubjectAuthId: subject.AuthId})
	if err != nil || current.Reviewer || current.PermissionRevision != 3 {
		t.Fatal(current, err)
	}
	runApplicationReviewFlow(t, env, conn, serviceKey, keyFile, subject, adminctx, token, issue)
	runAccountManagementFlow(t, env, conn, admin, issue, bindEmail)
	runApplicationOperationsPermissionFlow(t, env, conn, operator, adminctx, token, issue)
	if env[config.ApplicationPermissionManagementEnabledEnv] == "true" {
		runApplicationPermissionFlow(t, env, conn, operator, operatorKey, adminctx, token, serviceKey, issue)
	}
	if env[config.ReviewHistoryPermissionEnabledEnv] == "true" {
		runReviewHistoryPermissionFlow(t, env, conn, adminctx, token, subject, issue)
	}
	runPlatformAdministratorFlow(t, env, conn, admin, subject, issue, bindEmail)
	// A modified payload cannot manufacture management authority.
	pieces := strings.Split(ordinary, ".")
	pieces[1] = strings.Split(token, ".")[1]
	if _, err = review.GetReviewerPermission(userctx(strings.Join(pieces, ".")), &pb.GetReviewerPermissionRequest{SubjectAuthId: subject.AuthId}); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
}

func runApplicationOperationsPermissionFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, subject *authpb.UserRegistrationResult, adminctx context.Context, adminToken string, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	binding, err := emailpb.NewEmailBindingServiceClient(conn).GetOwnEmailBinding(sessionCallContext(t.Context(), subject.Session.SessionToken), &emailpb.GetOwnEmailBindingRequest{})
	if err != nil || binding.ActiveEmail == nil || binding.ActiveEmail.Email == "" || binding.ActiveEmail.VerifiedAtUnixMs <= 0 {
		t.Fatal("verified-email-first registration prerequisite missing", binding, err)
	}
	client := applicationoperationspb.NewApplicationOperationsPermissionServiceClient(conn)
	query := &applicationoperationspb.GetApplicationOperationsPermissionsRequest{SubjectAuthId: subject.AuthId}
	if _, err := client.GetApplicationOperationsPermissions(t.Context(), query); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	ordinaryContext := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-auth-center")))
	own, err := client.GetOwnApplicationOperationsPermissions(ordinaryContext, &applicationoperationspb.GetOwnApplicationOperationsPermissionsRequest{})
	if err != nil || own.SubjectAuthId != subject.AuthId || own.PermissionRevision != 1 || len(own.EffectivePermissions) != 0 {
		t.Fatal(own, err)
	}
	if _, err := client.GetApplicationOperationsPermissions(ordinaryContext, query); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	appContext := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-app-center")))
	if _, err := client.GetApplicationOperationsPermissions(appContext, query); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	initial, err := client.GetApplicationOperationsPermissions(adminctx, query)
	if err != nil || initial.PermissionRevision != 1 || initial.AccountStatus != applicationoperationspb.ApplicationOperationsAccountStatus_APPLICATION_OPERATIONS_ACCOUNT_STATUS_ACTIVE || len(initial.Permissions) != 3 || len(initial.GrantBlockers) != 0 {
		t.Fatal(initial, err)
	}
	transport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]), khttp.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	httpClient := applicationoperationspb.NewApplicationOperationsPermissionServiceHTTPClient(transport)
	headers := http.Header{"X-Iwut-Identity": []string{adminToken}}
	granted, err := httpClient.ManageApplicationOperationsPermission(t.Context(), &applicationoperationspb.ManageApplicationOperationsPermissionRequest{
		SubjectAuthId:              subject.AuthId,
		Permission:                 applicationoperationspbPermissionSuspend,
		Action:                     applicationoperationspb.ApplicationOperationsPermissionAction_APPLICATION_OPERATIONS_PERMISSION_ACTION_GRANT,
		ExpectedPermissionRevision: proto.Int64(1),
		Reason:                     "application suspension duty",
	}, khttp.Header(&headers))
	if err != nil || granted.PermissionRevision != 2 || !granted.Permissions[2].Granted || !granted.Permissions[2].Effective || granted.Permissions[0].Granted {
		t.Fatal(granted, err)
	}
	own, err = client.GetOwnApplicationOperationsPermissions(ordinaryContext, &applicationoperationspb.GetOwnApplicationOperationsPermissionsRequest{})
	if err != nil || own.PermissionRevision != 2 || !slices.Equal(own.EffectivePermissions, []string{applicationoperationspbPermissionSuspend}) {
		t.Fatal("same identity did not observe current grant", own, err)
	}
	appIdentity := identityPayload(t, issue(subject, "iwut-app-center"))
	if permissions := appIdentity["permissions"].([]any); len(permissions) != 1 || permissions[0] != applicationoperationspbPermissionSuspend {
		t.Fatal(appIdentity)
	}
	if permissions := identityPayload(t, issue(subject, "iwut-auth-center"))["permissions"].([]any); len(permissions) != 0 {
		t.Fatal(permissions)
	}
	accounts := accountpb.NewAccountManagementServiceClient(conn)
	disabled, err := accounts.ManageUserAccountStatus(adminctx, &accountpb.ManageUserAccountStatusRequest{SubjectAuthId: subject.AuthId, Action: accountpb.AccountStatusAction_ACCOUNT_STATUS_ACTION_DISABLE, ExpectedAccountRevision: proto.Int64(1), Reason: "operations permission eligibility check"})
	if err != nil || disabled.AccountRevision != 2 || disabled.AccountStatus != accountpb.AccountStatus_ACCOUNT_STATUS_DISABLED {
		t.Fatal(disabled, err)
	}
	if _, err = client.GetOwnApplicationOperationsPermissions(ordinaryContext, &applicationoperationspb.GetOwnApplicationOperationsPermissionsRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatal("disabled own read became success or empty set", err)
	}
	blocked, err := client.GetApplicationOperationsPermissions(adminctx, query)
	if err != nil || blocked.PermissionRevision != 2 || !blocked.Permissions[2].Granted || blocked.Permissions[2].Effective || len(blocked.GrantBlockers) != 0 {
		t.Fatal("disabled account was treated as missing email or retained effective operation authority", blocked, err)
	}
	prepared, err := client.ManageApplicationOperationsPermission(adminctx, &applicationoperationspb.ManageApplicationOperationsPermissionRequest{SubjectAuthId: subject.AuthId, Permission: "app.application.restore", Action: applicationoperationspb.ApplicationOperationsPermissionAction_APPLICATION_OPERATIONS_PERMISSION_ACTION_GRANT, ExpectedPermissionRevision: proto.Int64(2), Reason: "prepare disabled account"})
	if err != nil || prepared.PermissionRevision != 3 || !prepared.Permissions[0].Granted || prepared.Permissions[0].Effective {
		t.Fatal(prepared, err)
	}
	revoked, err := client.ManageApplicationOperationsPermission(adminctx, &applicationoperationspb.ManageApplicationOperationsPermissionRequest{
		SubjectAuthId:              subject.AuthId,
		Permission:                 applicationoperationspbPermissionSuspend,
		Action:                     applicationoperationspb.ApplicationOperationsPermissionAction_APPLICATION_OPERATIONS_PERMISSION_ACTION_REVOKE,
		ExpectedPermissionRevision: proto.Int64(3),
		Reason:                     "application suspension duty ended",
	})
	if err != nil || revoked.PermissionRevision != 4 || revoked.Permissions[2].Granted {
		t.Fatal(revoked, err)
	}
	if _, err = accounts.ManageUserAccountStatus(adminctx, &accountpb.ManageUserAccountStatusRequest{SubjectAuthId: subject.AuthId, Action: accountpb.AccountStatusAction_ACCOUNT_STATUS_ACTION_RESTORE, ExpectedAccountRevision: proto.Int64(2), Reason: "operations eligibility check complete"}); err != nil {
		t.Fatal(err)
	}
	// Run the same real Wire composition with recovery readiness off. Existing
	// verified email remains present; only the deployment blocker is reported.
	closedEnvironment := make(map[string]string, len(env))
	for key, value := range env {
		closedEnvironment[key] = value
	}
	closedEnvironment[config.HTTPAddrEnv], closedEnvironment[config.GRPCAddrEnv] = reserveAddress(t), reserveAddress(t)
	closedEnvironment["AUTH_EMAIL_RECOVERY_READY"] = "false"
	configuration, err := config.Load(func(key string) (string, bool) { value, exists := closedEnvironment[key]; return value, exists })
	if err != nil {
		t.Fatal(err)
	}
	closedApp, closedCleanup, err := wireApp(configuration)
	if err != nil {
		t.Fatal(err)
	}
	closedConnection, stop := startUserApp(t, closedApp, closedCleanup, configuration.GRPCAddr)
	defer stop()
	closedClient := applicationoperationspb.NewApplicationOperationsPermissionServiceClient(closedConnection)
	blocked, err = closedClient.GetApplicationOperationsPermissions(adminctx, query)
	if err != nil || blocked.PermissionRevision != 4 || !slices.Equal(blocked.GrantBlockers, []applicationoperationspb.ApplicationOperationsGrantBlocker{applicationoperationspb.ApplicationOperationsGrantBlocker_APPLICATION_OPERATIONS_GRANT_BLOCKER_EMAIL_RECOVERY_UNAVAILABLE}) {
		t.Fatal("recovery deployment closure was mistaken for missing verified email", blocked, err)
	}
	if _, err = closedClient.ManageApplicationOperationsPermission(adminctx, &applicationoperationspb.ManageApplicationOperationsPermissionRequest{SubjectAuthId: subject.AuthId, Permission: applicationoperationspbPermissionSuspend, Action: applicationoperationspb.ApplicationOperationsPermissionAction_APPLICATION_OPERATIONS_PERMISSION_ACTION_GRANT, ExpectedPermissionRevision: proto.Int64(4), Reason: "blocked recovery grant"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("recovery-disabled deployment granted operation authority", err)
	}
	unchanged, err := client.GetApplicationOperationsPermissions(adminctx, query)
	if err != nil || unchanged.PermissionRevision != 4 || len(unchanged.GrantBlockers) != 0 || unchanged.Permissions[2].Granted {
		t.Fatal("failed recovery grant changed original ready state", unchanged, err)
	}
}

const applicationoperationspbPermissionSuspend = "app.application.suspend"

// Cross-service acceptance uses Auth's real signer and the sibling App's real
// verifier and review handlers. Missing review IDs deliberately stop at 404
// after the capability gate, without manufacturing an App review fixture.
func runApplicationReviewFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, serviceKey *rsa.PrivateKey, keyFile string, subject *authpb.UserRegistrationResult, adminctx context.Context, adminToken string, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	_, appURL, _ := startActualApp(t, env[config.MongoURIEnv], keyFile, env[config.GRPCAddrEnv], serviceKey)
	client := pb.NewReviewerPermissionServiceClient(conn)
	transport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]), khttp.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	httpClient := pb.NewReviewerPermissionServiceHTTPClient(transport)
	authHeader := func() khttp.CallOption {
		headers := http.Header{"X-Iwut-Identity": []string{adminToken}}
		return khttp.Header(&headers)
	}
	const profile, version = "app.profile.review", "app.version.review"
	query := &pb.GetApplicationReviewPermissionsRequest{SubjectAuthId: subject.AuthId}
	check := func(wantProfile, wantVersion bool, revision int64) {
		t.Helper()
		result, err := httpClient.GetApplicationReviewPermissions(t.Context(), query, authHeader())
		if err != nil || result.SubjectAuthId != subject.AuthId || result.PermissionRevision != revision || len(result.Permissions) != 2 {
			t.Fatal("generated combined query", result, err)
		}
		if result.Permissions[0].Permission != profile || result.Permissions[0].Granted != wantProfile || result.Permissions[1].Permission != version || result.Permissions[1].Granted != wantVersion {
			t.Fatal(result)
		}
		old, err := httpClient.GetReviewerPermission(t.Context(), &pb.GetReviewerPermissionRequest{SubjectAuthId: subject.AuthId}, authHeader())
		if err != nil || old.Reviewer != wantVersion || old.PermissionRevision != revision {
			t.Fatal("generated legacy query", old, err)
		}
		token := issue(subject, "iwut-app-center")
		wanted := []any{}
		if wantProfile {
			wanted = append(wanted, profile)
		}
		if wantVersion {
			wanted = append(wanted, version)
		}
		payload := identityPayload(t, token)
		if !slices.Equal(payload["permissions"].([]any), wanted) || payload["developer_status"] != nil {
			t.Fatal(payload)
		}
		if payload := identityPayload(t, issue(subject, "iwut-auth-center")); len(payload["permissions"].([]any)) != 0 {
			t.Fatal(payload)
		}
		appID, _ := uuid.NewV7()
		revisionID, _ := uuid.NewV7()
		reviewID, _ := uuid.NewV7()
		for _, tc := range []struct {
			path, body string
			allowed    bool
		}{
			{fmt.Sprintf("/v1/applications/%s/profile-revisions/%s/reviews/%s/decision", appID, revisionID, reviewID), `{"outcome":"REJECT","expectedProfileRevisionRevision":"1","expectedPolicyVersion":"app-profile-review-v1","reason":"capability boundary test"}`, wantProfile},
			{fmt.Sprintf("/v1/applications/%s/versions/%s/reviews/%s/decision", appID, revisionID, reviewID), `{"outcome":"REJECT","expectedPolicyVersion":"app-version-review-v2","reason":"capability boundary test"}`, wantVersion},
		} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, appURL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("x-iwut-identity", token)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, _ := io.ReadAll(res.Body)
			res.Body.Close()
			want := 403
			if tc.allowed {
				want = 404
			}
			if res.StatusCode != want {
				t.Fatalf("actual App %s: %d want %d: %s", tc.path, res.StatusCode, want, data)
			}
		}
	}
	check(false, false, 3)

	// Strict decoding must remain identical on the new route. None of these
	// malformed calls may mutate revision 3 or select an implicit permission.
	base := "http://" + env[config.HTTPAddrEnv] + "/v1/users/" + subject.AuthId
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/application-review-permissions?permission=app.profile.review", ""},
		{"GET", "/application-review-permissions", `{}`},
		{"PUT", "/application-review-permissions/" + profile, `{"action":1,"reason":"missing revision"}`},
		{"PUT", "/application-review-permissions/" + profile, `{"action":1,"expectedRevision":"3","reason":"x","unknown":true}`},
		{"PUT", "/application-review-permissions/" + profile, `{"action":1,"expectedRevision":"3","reason":"x","reason":"duplicate"}`},
		{"PUT", "/reviewer-permission", `{"action":1,"expectedRevision":"3","reason":"x","permission":"app.profile.review"}`},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, base+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-iwut-identity", adminToken)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 400 || !bytes.Contains(data, []byte("INVALID_REVIEWER_PERMISSION_INPUT")) {
			t.Fatal(tc.path, response.StatusCode, string(data))
		}
	}
	unknown := &pb.ManageApplicationReviewPermissionRequest{SubjectAuthId: subject.AuthId, Permission: profile, Action: pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT, ExpectedRevision: proto.Int64(3), Reason: "unknown"}
	unknown.ProtoReflect().SetUnknown([]byte{0x32, 1, 'x'})
	if _, err := client.ManageApplicationReviewPermission(adminctx, unknown); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	for _, bad := range []string{"", " app.profile.review", "app.*", "APP.PROFILE.REVIEW", "auth.reviewer.manage", "openid"} {
		_, err := client.ManageApplicationReviewPermission(adminctx, &pb.ManageApplicationReviewPermissionRequest{SubjectAuthId: subject.AuthId, Permission: bad, Action: pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT, ExpectedRevision: proto.Int64(3), Reason: "invalid target"})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatal(bad, err)
		}
	}
	if _, err := client.GetApplicationReviewPermissions(t.Context(), query); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	ordinary := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-auth-center")))
	if _, err := client.GetApplicationReviewPermissions(ordinary, query); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	request := &pb.ManageApplicationReviewPermissionRequest{SubjectAuthId: subject.AuthId, Permission: profile, Action: pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT, ExpectedRevision: proto.Int64(3), Reason: "profile reviewer"}
	result, err := httpClient.ManageApplicationReviewPermission(t.Context(), request, authHeader())
	if err != nil || result.PermissionRevision != 4 {
		t.Fatal("generated explicit grant", result, err)
	}
	check(true, false, 4)
	if _, err := client.ManageApplicationReviewPermission(adminctx, request); status.Code(err) != codes.Aborted {
		t.Fatal(err)
	}
	// Legacy GRANT/REVOKE must preserve the independent profile permission.
	old := &pb.ManageReviewerPermissionRequest{SubjectAuthId: subject.AuthId, Action: pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT, ExpectedRevision: proto.Int64(4), Reason: "version reviewer"}
	if _, err := client.ManageReviewerPermission(adminctx, old); err != nil {
		t.Fatal(err)
	}
	check(true, true, 5)
	old.Action = pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_REVOKE
	old.ExpectedRevision = proto.Int64(5)
	if _, err := client.ManageReviewerPermission(adminctx, old); err != nil {
		t.Fatal(err)
	}
	check(true, false, 6)
	old.Action = pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT
	old.ExpectedRevision = proto.Int64(6)
	if _, err := client.ManageReviewerPermission(adminctx, old); err != nil {
		t.Fatal(err)
	}
	request.Action = pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_REVOKE
	request.ExpectedRevision = proto.Int64(7)
	if _, err := client.ManageApplicationReviewPermission(adminctx, request); err != nil {
		t.Fatal(err)
	}
	check(false, true, 8)
	request.Permission = version
	request.ExpectedRevision = proto.Int64(8)
	if _, err := client.ManageApplicationReviewPermission(adminctx, request); err != nil {
		t.Fatal(err)
	}
	check(false, false, 9)
	runScriptPermissionFlow(t, env, conn, appURL, subject, adminctx, adminToken, issue)
	runManagedUserSearchAndApplicationSearchFlow(t, env, conn, appURL, subject, adminctx, adminToken, issue)
	runManagedUserDirectoryFlow(t, env, conn, subject, adminctx, adminToken, issue)
	t.Log("Actual Auth grants and signer -> actual App verifier and both review handlers: independent permissions, legacy compatibility, revocation")
}
