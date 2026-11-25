package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	authpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"iwut-auth-center/internal/config"
)

func runManagedUserLookupFlow(t *testing.T, env map[string]string, conn *grpc.ClientConn, subject *authpb.UserRegistrationResult, adminctx context.Context, adminToken string, issue func(*authpb.UserRegistrationResult, string) string) {
	t.Helper()
	if env[config.ManagedUserLookupEnabledEnv] != "true" {
		return
	}
	client := pb.NewManagedUserLookupServiceClient(conn)
	exact := &pb.LookupUsersRequest{Selector: &pb.LookupUsersRequest_AuthId{AuthId: subject.AuthId}, MatchMode: pb.ManagedUserLookupMatchMode_MANAGED_USER_LOOKUP_MATCH_MODE_EXACT}
	ordinary := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-auth-center")))
	if _, e := client.LookupUsers(ordinary, exact); status.Code(e) != codes.PermissionDenied {
		t.Fatal("ordinary candidate access", e)
	}
	if _, e := client.LookupUsers(t.Context(), exact); status.Code(e) != codes.Unauthenticated {
		t.Fatal(e)
	}
	if _, e := client.LookupUsers(metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", issue(subject, "iwut-app-center"))), exact); status.Code(e) != codes.Unauthenticated {
		t.Fatal("wrong audience", e)
	}
	out, err := client.LookupUsers(adminctx, exact)
	if err != nil || len(out.GetItems()) != 1 || out.Items[0].AuthId != subject.AuthId || out.Items[0].DeveloperHandle != nil || out.Items[0].DeveloperStatus != nil || out.AsOf.CheckValid() != nil || out.NextPageToken != "" {
		t.Fatal(out, err)
	}
	transport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+env[config.HTTPAddrEnv]), khttp.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	httpClient := pb.NewManagedUserLookupServiceHTTPClient(transport)
	header := http.Header{"X-Iwut-Identity": []string{adminToken}}
	if out, e := httpClient.LookupUsers(t.Context(), exact, khttp.Header(&header)); e != nil || len(out.GetItems()) != 1 || out.Items[0].DeveloperHandle != nil {
		t.Fatal(out, e)
	}
	prefix := proto.Clone(exact).(*pb.LookupUsersRequest)
	prefix.MatchMode = pb.ManagedUserLookupMatchMode_MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX
	prefix.PageSize = 1
	page, e := client.LookupUsers(adminctx, prefix)
	if e != nil || len(page.GetItems()) != 1 || page.NextPageToken == "" {
		t.Fatal(page, e)
	}
	prefix.PageToken = page.NextPageToken
	end, e := client.LookupUsers(adminctx, prefix)
	if e != nil || len(end.GetItems()) != 0 || end.NextPageToken != "" {
		t.Fatal("prefetched/end continuation", end, e)
	}
	prefix.PageSize = 2
	if _, e := client.LookupUsers(adminctx, prefix); status.Code(e) != codes.InvalidArgument {
		t.Fatal("page size replay", e)
	}
	bad := proto.Clone(exact).(*pb.LookupUsersRequest)
	bad.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 2, protowire.BytesType), "other_handle"))
	if _, e := client.LookupUsers(adminctx, bad); status.Code(e) != codes.InvalidArgument {
		t.Fatal("duplicate selector", e)
	}
	for _, input := range []struct {
		path, body string
		code       int
	}{
		{"/v1/managed-users:lookup", `{"authId":"` + subject.AuthId + `","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_EXACT"}`, 200},
		{"/v1/managed-users:lookup", `{"developerHandle":"unknown_handle","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_EXACT"}`, 200},
		{"/v1/managed-users:lookup", `{"authId":"abc","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_EXACT","pageSize":1}`, 400},
		{"/v1/managed-users:lookup", `{"authId":"ab","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX"}`, 400},
		{"/v1/managed-users:lookup", `{"authId":"abc","developerHandle":null,"matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX"}`, 400},
		{"/v1/managed-users:lookup", `{"authId":"abc","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX","matchMode":"MANAGED_USER_LOOKUP_MATCH_MODE_EXACT"}`, 400},
		{"/v1/managed-users:lookup?purpose=app", `{}`, 400},
		{"/v1/managed-users:lookup", `{"authId":"` + strings.Repeat("x", 16384) + `","matchMode":1}`, 413},
	} {
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env[config.HTTPAddrEnv]+input.path, strings.NewReader(input.body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Iwut-Identity", adminToken)
		response, e := http.DefaultClient.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != input.code || response.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal(response.StatusCode, string(body), response.Header)
		}
		if input.code == 200 {
			var value map[string]any
			if json.Unmarshal(body, &value) != nil {
				t.Fatal(string(body))
			}
			items, ok := value["items"].([]any)
			if !ok {
				t.Fatal(value)
			}
			if len(items) == 1 {
				item := items[0].(map[string]any)
				if len(item) != 4 || item["developerHandle"] != nil || item["developerStatus"] != nil || item["accountStatus"] != "ACCOUNT_STATUS_ACTIVE" {
					t.Fatal(value)
				}
			}
		}
	}
	// Exhaust only the new method's budget, then exercise the unchanged legacy
	// read through the same identity. HTTP/native RPC must share the new budget.
	limited := false
	// Allow one wall-clock minute boundary while exercising the real limiter.
	for i := 0; i < 121; i++ {
		_, e := client.LookupUsers(adminctx, exact)
		if status.Code(e) == codes.ResourceExhausted {
			limited = true
			hasRetry := false
			for _, v := range status.Convert(e).Details() {
				if _, ok := v.(*errdetails.RetryInfo); ok {
					hasRetry = true
				}
			}
			if !hasRetry {
				t.Fatal("missing retry detail", e)
			}
			break
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	if !limited {
		t.Fatal("new quota not enforced")
	}
	if out, e := pb.NewManagedUserSearchServiceClient(conn).SearchUsers(adminctx, &pb.SearchUsersRequest{Selector: &pb.SearchUsersRequest_AuthId{AuthId: subject.AuthId}}); e != nil || len(out.GetItems()) != 1 {
		t.Fatal("new traffic consumed old quota", out, e)
	}
	t.Log("UC039 lookup: production Wire, generated HTTP/native clients, nullable JSON, bounded continuation, strict selectors and independent new quota")
}
