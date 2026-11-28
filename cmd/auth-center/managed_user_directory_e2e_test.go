package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	devpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_application"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"iwut-auth-center/internal/config"
)

func runManagedUserDirectoryFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, subject *authpb.UserRegistrationResult, adminctx context.Context, adminToken string, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	if env[config.ManagedUserDirectoryEnabledEnv] != "true" {
		return
	}
	client := pb.NewManagedUserDirectoryServiceClient(conn)
	q := &pb.SearchDirectoryRequest{Query: subject.AuthId}
	ordinary := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-auth-center")))
	if _, err := client.SearchDirectory(ordinary, q); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if _, err := client.SearchDirectory(t.Context(), q); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	if _, err := client.SearchDirectory(adminctx, &pb.SearchDirectoryRequest{Query: subject.AuthId, PageSize: 2}); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	dupe := &pb.SearchDirectoryRequest{Query: subject.AuthId}
	dupe.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "another"))
	if _, err := client.SearchDirectory(adminctx, dupe); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}

	httpCall := func(body, suffix string, want int) []byte {
		t.Helper()
		url := "http://" + env[config.HTTPAddrEnv] + "/v1/managed-users:search-directory" + suffix
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Iwut-Identity", adminToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		response, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || res.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("HTTP %d: %s (%v)", res.StatusCode, response, err)
		}
		return response
	}
	result := httpCall(`{"query":"`+subject.AuthId+`"}`, "", 200)
	var body struct{ Items []map[string]any }
	if err := json.Unmarshal(result, &body); err != nil || len(body.Items) != 1 {
		t.Fatal(string(result), err)
	}
	item := body.Items[0]
	if len(item) != 5 || item["developerHandle"] != nil || item["developerStatus"] != nil ||
		item["matchType"] != "MANAGED_USER_DIRECTORY_MATCH_TYPE_AUTH_ID_EXACT" {
		t.Fatal(item)
	}
	httpCall(`{"query":"abc","query":"abcd"}`, "", 400)
	httpCall(`{"query":"abc","pageToken":null}`, "", 400)
	httpCall(`{"query":"abc"}`, "?query=abc", 400)
	httpCall(`{"query":"`+strings.Repeat("q", 16*1024)+`"}`, "", 413)

	devClient := devpb.NewDeveloperApplicationServiceClient(conn)
	handle, err := devClient.ApplyForDeveloper(sessionCallContext(t.Context(), subject.GetSession().GetSessionToken()),
		&devpb.ApplyForDeveloperRequest{DeveloperHandle: "Test-123_Lab"})
	if err != nil || handle.GetDeveloperHandle() != "test-123_lab" {
		t.Fatal(handle, err)
	}
	out, err := client.SearchDirectory(adminctx, &pb.SearchDirectoryRequest{Query: "-123_L"})
	if err != nil || len(out.GetItems()) != 1 || out.Items[0].AuthId != subject.AuthId ||
		out.Items[0].GetDeveloperHandle().GetValue() != "test-123_lab" ||
		out.Items[0].MatchType != pb.ManagedUserDirectoryMatchType_MANAGED_USER_DIRECTORY_MATCH_TYPE_DEVELOPER_HANDLE_CONTAINS {
		t.Fatal(out, err)
	}
	for attempt := 0; attempt < 61; attempt++ {
		_, err := client.SearchDirectory(adminctx, q)
		if status.Code(err) == codes.ResourceExhausted {
			response := httpCall(`{"query":"`+subject.AuthId+`"}`, "", 429)
			if !strings.Contains(string(response), "MANAGED_USER_SEARCH_RATE_LIMITED") {
				t.Fatal(string(response))
			}
			old := pb.NewManagedUserSearchServiceClient(conn)
			if _, err := old.SearchUsers(adminctx, &pb.SearchUsersRequest{Selector: &pb.SearchUsersRequest_AuthId{AuthId: subject.AuthId}}); err != nil {
				t.Fatal("directory exhausted legacy quota", err)
			}
			t.Log("UC039 directory: production Wire, real Mongo migration, HTTP nullable projection, native substring on freshly claimed handle, and independent quota")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("directory quota not enforced")
}
