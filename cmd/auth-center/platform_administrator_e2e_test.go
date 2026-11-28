package main

import (
	"bytes"
	"encoding/json"
	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/platform_administrator"
	reviewpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/reviewer_permission"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"io"
	"iwut-auth-center/internal/config"
	"net/http"
	"strings"
	"testing"
	"time"
)

func runPlatformAdministratorFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, admin, subject *authpb.UserRegistrationResult, issue func(*authpb.UserRegistrationResult, string) string, bind func(*authpb.UserRegistrationResult, string)) {
	client := pb.NewPlatformAdministratorServiceClient(conn)
	oldToken := issue(admin, "iwut-auth-center")
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", oldToken))
	query := &pb.GetPlatformAdministratorRequest{SubjectAuthId: subject.AuthId}
	for _, tc := range []struct {
		token string
		want  codes.Code
	}{{"", codes.Unauthenticated}, {issue(subject, "iwut-auth-center"), codes.PermissionDenied}, {issue(admin, "iwut-app-center"), codes.Unauthenticated}} {
		c := t.Context()
		if tc.token != "" {
			c = metadata.NewOutgoingContext(c, metadata.Pairs("x-iwut-identity", tc.token))
		}
		_, err := client.GetPlatformAdministrator(c, query)
		if status.Code(err) != tc.want {
			t.Fatal(err, tc.want)
		}
	}
	observed, err := client.GetPlatformAdministrator(ctx, query)
	if err != nil || observed.Membership != pb.Membership_NONE || len(observed.GrantBlockers) != 0 {
		t.Fatal(observed, err)
	}
	grant := &pb.ManagePlatformAdministratorRequest{SubjectAuthId: subject.AuthId, Action: pb.Action_GRANT, ExpectedPermissionRevision: proto.Int64(observed.PermissionRevision), Reason: "  platform onboarding  "}
	bind(subject, "second-admin@example.test")
	httpTransport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]), khttp.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer httpTransport.Close()
	httpClient := pb.NewPlatformAdministratorServiceHTTPClient(httpTransport)
	authHeader := func() khttp.CallOption {
		headers := http.Header{"X-Iwut-Identity": []string{oldToken}}
		return khttp.Header(&headers)
	}
	granted, err := httpClient.ManagePlatformAdministrator(t.Context(), grant, authHeader())
	if err != nil || !granted.Effective || granted.PermissionRevision != observed.PermissionRevision+1 {
		t.Fatal(granted, err)
	}
	list, err := httpClient.ListPlatformAdministrators(t.Context(), &pb.ListPlatformAdministratorsRequest{PageSize: proto.Int32(1)}, authHeader())
	if err != nil || len(list.Items) != 1 || list.NextAfterAuthId == "" {
		t.Fatal(list, err)
	}
	list, err = client.ListPlatformAdministrators(ctx, &pb.ListPlatformAdministratorsRequest{AfterAuthId: list.NextAfterAuthId})
	if err != nil || len(list.Items) != 1 || list.NextAfterAuthId != "" {
		t.Fatal(list, err)
	}
	for _, body := range []string{`{"pageSize":0}`, `{"pageSize":1,"pageSize":2}`, `{"unknown":1}`} {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", "http://"+env[config.HTTPAddrEnv]+"/v1/platform-administrators:list", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-iwut-identity", oldToken)
		response, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 400 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal(response.StatusCode, string(data))
		}
	}
	if env[config.PlatformAdministratorRosterEnabledEnv] == "true" {
		roster := pb.NewPlatformAdministratorRosterServiceClient(conn)
		httpRoster := pb.NewPlatformAdministratorRosterServiceHTTPClient(httpTransport)
		first, err := httpRoster.ListPlatformAdministratorRoster(t.Context(),
			&pb.ListPlatformAdministratorsRequest{PageSize: proto.Int32(1)}, authHeader())
		if err != nil || len(first.GetItems()) != 1 || first.NextAfterAuthId != first.Items[0].SubjectAuthId {
			t.Fatal(first, err)
		}
		second, err := roster.ListPlatformAdministratorRoster(ctx,
			&pb.ListPlatformAdministratorsRequest{AfterAuthId: first.NextAfterAuthId})
		if err != nil || len(second.GetItems()) != 1 || second.NextAfterAuthId != "" {
			t.Fatal(second, err)
		}
		for _, row := range []*pb.PlatformAdministratorRosterItem{first.Items[0], second.Items[0]} {
			if !row.Effective || (row.SubjectAuthId == admin.AuthId && row.DeveloperHandle != nil) ||
				(row.SubjectAuthId == subject.AuthId && row.GetDeveloperHandle().GetValue() != "test-123_lab") {
				t.Fatal(row)
			}
		}
		ordinary := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(admin, "iwut-app-center")))
		if _, err := roster.ListPlatformAdministratorRoster(ordinary, &pb.ListPlatformAdministratorsRequest{}); status.Code(err) != codes.Unauthenticated {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			body   string
			status int
		}{
			{`{}`, 200},
			{`{"pageSize":0}`, 400},
			{`{"pageSize":1,"pageSize":2}`, 400},
			{`{"unknown":1}`, 400},
			{`{"afterAuthId":"` + strings.Repeat("a", 16*1024) + `"}`, 413},
		} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
				"http://"+env[config.HTTPAddrEnv]+"/v1/platform-administrators:roster", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("x-iwut-identity", oldToken)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != tc.status || res.Header.Get("Cache-Control") != "private, no-store" {
				t.Fatal(res.StatusCode, string(data), err)
			}
			if tc.status != 200 {
				continue
			}
			var body struct{ Items []map[string]any }
			if err := json.Unmarshal(data, &body); err != nil || len(body.Items) != 2 {
				t.Fatal(string(data), err)
			}
			for _, row := range body.Items {
				handle, present := row["developerHandle"]
				if len(row) != 4 || !present || row["accountStatus"] != "ACTIVE" || row["effective"] != true ||
					(row["subjectAuthId"] == admin.AuthId && handle != nil) ||
					(row["subjectAuthId"] == subject.AuthId && handle != "test-123_lab") {
					t.Fatal(row)
				}
			}
		}
		t.Log("UC021 roster: generated HTTP/native clients, explicit null, strict four-field projection and unchanged legacy List/Get/Manage")
	}
	if env[config.PersonnelGovernanceEnabledEnv] == "true" {
		runPersonnelGovernanceFlow(t, env, conn, ctx, httpTransport, authHeader(), oldToken, admin.AuthId, subject.AuthId, issue(admin, "iwut-app-center"))
	}
	self, err := client.GetPlatformAdministrator(ctx, &pb.GetPlatformAdministratorRequest{SubjectAuthId: admin.AuthId})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := client.ManagePlatformAdministrator(ctx, &pb.ManagePlatformAdministratorRequest{SubjectAuthId: admin.AuthId, Action: pb.Action_REVOKE, ExpectedPermissionRevision: proto.Int64(self.PermissionRevision), Reason: "handover"})
	if err != nil || revoked.Effective || revoked.Membership != pb.Membership_NONE {
		t.Fatal(revoked, err)
	}
	for _, call := range []func() error{func() error { _, e := client.GetPlatformAdministrator(ctx, query); return e }, func() error { _, e := client.ManagePlatformAdministrator(ctx, grant); return e }, func() error {
		_, e := reviewpb.NewReviewerPermissionServiceClient(conn).GetApplicationReviewPermissions(ctx, &reviewpb.GetApplicationReviewPermissionsRequest{SubjectAuthId: subject.AuthId})
		return e
	}} {
		if e := call(); status.Code(e) != codes.PermissionDenied {
			t.Fatal("revoked old JWS", e)
		}
	}
	if env[config.PlatformAdministratorRosterEnabledEnv] == "true" {
		roster := pb.NewPlatformAdministratorRosterServiceClient(conn)
		if _, err := roster.ListPlatformAdministratorRoster(ctx, &pb.ListPlatformAdministratorsRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Fatal("revoked old JWS listed roster", err)
		}
	}
	if env[config.PersonnelGovernanceEnabledEnv] == "true" {
		requireRevokedPersonnelGovernance(t, conn, ctx)
	}
	fresh := identityPayload(t, issue(admin, "iwut-auth-center"))
	if len(fresh["permissions"].([]any)) != 0 {
		t.Fatal(fresh)
	}
	if p := identityPayload(t, issue(subject, "iwut-auth-center")); len(p["permissions"].([]any)) != 4 {
		t.Fatal(p)
	}
	if p := identityPayload(t, issue(subject, "iwut-app-center")); len(p["permissions"].([]any)) != 0 {
		t.Fatal(p)
	}
	secondCtx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-auth-center")))
	if _, e := client.ManagePlatformAdministrator(secondCtx, &pb.ManagePlatformAdministratorRequest{SubjectAuthId: subject.AuthId, Action: pb.Action_REVOKE, ExpectedPermissionRevision: proto.Int64(granted.PermissionRevision), Reason: "last"}); status.Code(e) != codes.FailedPrecondition {
		t.Fatal(e)
	}
	var output bytes.Buffer
	if e := bootstrapPlatformAdmin([]string{"--auth-id", admin.AuthId}, &output); e != nil {
		t.Fatal(e)
	}
	var result struct {
		Applied bool
		EventID string
	}
	if json.Unmarshal(output.Bytes(), &result) != nil || result.Applied || result.EventID == "" {
		t.Fatal(output.String())
	}
	if p := identityPayload(t, issue(admin, "iwut-auth-center")); len(p["permissions"].([]any)) != 0 {
		t.Fatal("bootstrap resurrected", p)
	}
}
