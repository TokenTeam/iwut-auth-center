package transport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
	d "iwut-auth-center/internal/manageduserlookup/domain"
)

func TestManagedUserLookupStrictSelectorsModesAndLegacyIsolation(t *testing.T) {
	mode := `"MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX"`
	for _, body := range []string{
		`{"authId":"abc","matchMode":` + mode + `}`,
		`{"developer_handle":"Abc","match_mode":` + mode + `,"page_size":20}`,
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/managed-users:lookup", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if e := authHTTPDecoder(16*1024)(r, &pb.LookupUsersRequest{}); e != nil {
			t.Fatal(body, e)
		}
		legacy := httptest.NewRequest(http.MethodPost, "/v1/managed-users:search", strings.NewReader(body))
		legacy.Header.Set("Content-Type", "application/json")
		if e := authHTTPDecoder(16*1024)(legacy, &pb.SearchUsersRequest{}); e == nil {
			t.Fatal("new request accepted by old interface", body)
		}
	}
	for _, body := range []string{
		`{}`, `{"authId":null,"matchMode":` + mode + `}`,
		`{"authId":"abc","developerHandle":null,"matchMode":` + mode + `}`,
		`{"authId":"abc","auth_id":"abc","matchMode":` + mode + `}`,
		`{"authId":"abc","matchMode":` + mode + `,"match_mode":` + mode + `}`,
		`{"authId":"abc","matchMode":` + mode + `,"matchMode":` + mode + `}`,
		`{"authId":"abc","matchMode":` + mode + `,"pageToken":null}`,
		`{"email":"u@example.test","matchMode":` + mode + `}`,
		`{"authId":"abc","matchMode":` + mode + `,"purpose":"app"}`,
		`{"authId":"abc","matchMode":` + mode + `} {}`,
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/managed-users:lookup", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		e := authHTTPDecoder(16*1024)(r, &pb.LookupUsersRequest{})
		if e == nil {
			t.Fatal("malformed new input accepted", body)
		}
		w := httptest.NewRecorder()
		authHTTPErrorEncoder(w, r, e)
		if w.Code != 400 || w.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(w.Body.String(), d.ErrInvalid.Error()) {
			t.Fatal(w.Code, w.Body.String(), w.Header())
		}
	}
	valid, _ := proto.Marshal(&pb.LookupUsersRequest{Selector: &pb.LookupUsersRequest_AuthId{AuthId: "abc"}, MatchMode: pb.ManagedUserLookupMatchMode_MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX, PageSize: 20})
	if !managedUserLookupWire(valid, &pb.LookupUsersRequest{}) {
		t.Fatal("valid wire rejected")
	}
	for _, extra := range [][]byte{
		protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "other"),
		protowire.AppendString(protowire.AppendTag(nil, 2, protowire.BytesType), "handle"),
		protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), 1),
		protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 50),
		protowire.AppendString(protowire.AppendTag(nil, 6, protowire.BytesType), "unknown"),
	} {
		bad := append(append([]byte(nil), valid...), extra...)
		if managedUserLookupWire(bad, &pb.LookupUsersRequest{}) {
			t.Fatal("duplicate/unknown wire accepted")
		}
		request := &pb.LookupUsersRequest{}
		if e := NewProfileStrictCodec().Unmarshal(bad, request); e != nil || len(request.ProtoReflect().GetUnknown()) == 0 || request.Selector != nil {
			t.Fatal(request, e)
		}
	}
}

func TestManagedUserLookupActualProtoJSONPresenceAndRetry(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/v1/managed-users:lookup", nil)
	for _, handle := range []*wrapperspb.StringValue{nil, wrapperspb.String("test_dev")} {
		response := &pb.LookupUsersResponse{Items: []*pb.ManagedUserLookupItem{{AuthId: "user", DeveloperHandle: handle, AccountStatus: statuspb.AccountStatus_ACCOUNT_STATUS_ACTIVE}}}
		w := httptest.NewRecorder()
		if e := authHTTPResponseEncoder(w, request, response); e != nil {
			t.Fatal(e)
		}
		var out map[string]any
		if json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal(w.Body.String())
		}
		item := out["items"].([]any)[0].(map[string]any)
		if len(item) != 4 || item["developerStatus"] != nil || item["accountStatus"] != "ACCOUNT_STATUS_ACTIVE" || out["nextPageToken"] != "" {
			t.Fatal(out)
		}
		if value, ok := item["developerHandle"]; !ok || (handle == nil && value != nil) || (handle != nil && value != "test_dev") {
			t.Fatal(item)
		}
	}
	w := httptest.NewRecorder()
	e := managedUserLookupError(&d.RateError{RetryAfter: 23 * time.Second})
	authHTTPErrorEncoder(w, request, e)
	if w.Code != 429 || w.Header().Get("Retry-After") != "23" || status.Code(e) != codes.ResourceExhausted {
		t.Fatal(w.Code, w.Header(), e)
	}
}
