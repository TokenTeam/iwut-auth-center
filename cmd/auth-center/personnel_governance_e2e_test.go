package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"iwut-auth-center/internal/config"
)

const personnelRosterSource = pb.PersonnelGovernanceSource_PERSONNEL_GOVERNANCE_SOURCE_ADMIN_ROSTER
const personnelSearchSource = pb.PersonnelGovernanceSource_PERSONNEL_GOVERNANCE_SOURCE_SEARCH

func runPersonnelGovernanceFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, ctx context.Context,
	httpTransport *khttp.Client, authHeader khttp.CallOption, authToken, adminID, subjectID, wrongAudience string) {
	t.Helper()
	client := pb.NewPersonnelGovernanceQueryServiceClient(conn)
	httpClient := pb.NewPersonnelGovernanceQueryServiceHTTPClient(httpTransport)
	roster, err := httpClient.ListPersonnel(t.Context(), &pb.ListPersonnelRequest{Source: personnelRosterSource}, authHeader)
	if err != nil || len(roster.GetItems()) != 2 || roster.GetObservedAt() == nil || roster.NextPageToken != "" {
		t.Fatal(roster, err)
	}
	for _, row := range roster.Items {
		if row.MatchType != nil || !row.GetPlatformAdministrator().GetGranted() || !row.GetPlatformAdministrator().GetEffective() ||
			row.ApplicationReview == nil || row.ApplicationOperations == nil || row.Script == nil ||
			(row.AuthId == adminID && (row.DeveloperHandle != nil || row.DeveloperStatus != nil)) ||
			(row.AuthId == subjectID && (row.GetDeveloperHandle().GetValue() != "test-123_lab" || row.GetDeveloperStatus().GetValue() != "APPROVED")) {
			t.Fatal(row)
		}
	}
	search, err := client.ListPersonnel(ctx, &pb.ListPersonnelRequest{Source: personnelSearchSource, Query: proto.String("123_lab")})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range search.Items {
		if row.AuthId == subjectID {
			if found || row.GetMatchType() != pb.ManagedUserDirectoryMatchType_MANAGED_USER_DIRECTORY_MATCH_TYPE_DEVELOPER_HANDLE_CONTAINS {
				t.Fatal(search)
			}
			found = true
		}
	}
	if !found {
		t.Fatal(search)
	}
	bad := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", wrongAudience))
	if _, err := client.ListPersonnel(bad, &pb.ListPersonnelRequest{Source: personnelRosterSource}); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	if _, err := client.ListPersonnel(ctx, &pb.ListPersonnelRequest{Source: personnelRosterSource, Query: proto.String("")}); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	for _, test := range []struct {
		query, body string
		status      int
	}{
		{"", `{"source":1}`, 200},
		{"", `{"source":2,"query":"123_lab"}`, 200},
		{"", `{"source":2,"query":"unmatchedzzzz9999"}`, 200},
		{"?source=1", `{"source":1}`, 400},
		{"", `{"source":1,"query":null}`, 400},
		{"", `{"source":1,"query":""}`, 400},
		{"", `{"source":1,"pageSize":3,"page_size":4}`, 400},
		{"", `{"source":1,"source":2}`, 400},
		{"", `{"source":1,"unexpected":1}`, 400},
		{"", `{"source":2,"query":"` + strings.Repeat("x", 16*1024) + `"}`, 413},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://"+env[config.HTTPAddrEnv]+"/v1/personnel-governance:query"+test.query, strings.NewReader(test.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-iwut-identity", authToken)
		req.Header.Set("Content-Type", "application/json")
		reply, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(reply.Body)
		reply.Body.Close()
		if err != nil || reply.StatusCode != test.status || reply.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal(reply.StatusCode, string(body), err)
		}
		if test.status != 200 {
			continue
		}
		var page struct {
			Items         []map[string]json.RawMessage
			NextPageToken *string
			ObservedAt    *string
		}
		if err := json.Unmarshal(body, &page); err != nil || page.Items == nil || page.NextPageToken == nil || page.ObservedAt == nil {
			t.Fatal(string(body), err)
		}
		if strings.Contains(test.body, "unmatchedzzzz9999") && len(page.Items) != 0 {
			t.Fatal(string(body))
		}
		for _, row := range page.Items {
			_, hasMatch := row["matchType"]
			if hasMatch != strings.Contains(test.body, `"source":2`) {
				t.Fatal(row)
			}
			var id string
			if err := json.Unmarshal(row["authId"], &id); err != nil {
				t.Fatal(row, err)
			}
			if id == adminID && (string(row["developerHandle"]) != "null" || string(row["developerStatus"]) != "null") {
				t.Fatal(row)
			}
			for _, group := range []string{"applicationReview", "applicationOperations", "script"} {
				var counts map[string]uint32
				if err := json.Unmarshal(row[group], &counts); err != nil || len(counts) != 2 {
					t.Fatal(row, err)
				}
			}
		}
	}
}

func requireRevokedPersonnelGovernance(t *testing.T, conn *grpc.ClientConn, ctx context.Context) {
	t.Helper()
	client := pb.NewPersonnelGovernanceQueryServiceClient(conn)
	if _, err := client.ListPersonnel(ctx, &pb.ListPersonnelRequest{Source: personnelRosterSource}); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
}
