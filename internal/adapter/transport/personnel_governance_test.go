package transport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPersonnelGovernanceHTTPExplicitDisabledAndZero(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/v1/personnel-governance:query", nil)
	reply := httptest.NewRecorder()
	input := &pb.ListPersonnelResponse{
		Items: []*pb.PersonnelGovernanceItem{{
			AuthId: "target", AccountStatus: statuspb.AccountStatus_ACCOUNT_STATUS_DISABLED,
			PlatformAdministrator: &pb.PersonnelPlatformAdministratorSummary{Granted: true},
			ApplicationReview:     &pb.PersonnelPermissionCount{GrantedCount: 1},
			ApplicationOperations: &pb.PersonnelPermissionCount{}, Script: &pb.PersonnelPermissionCount{},
		}},
		ObservedAt: timestamppb.Now(),
	}
	if err := authHTTPResponseEncoder(reply, request, input); err != nil {
		t.Fatal(err)
	}
	var page struct{ Items []map[string]json.RawMessage }
	if err := json.Unmarshal(reply.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Fatal(reply.Body.String(), err)
	}
	item := page.Items[0]
	if _, match := item["matchType"]; match || len(item) != 8 ||
		string(item["developerHandle"]) != "null" || string(item["developerStatus"]) != "null" ||
		reply.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal(reply.Body.String())
	}
	var admin, review, ops map[string]json.RawMessage
	for _, group := range []struct {
		field string
		value *map[string]json.RawMessage
	}{{"platformAdministrator", &admin}, {"applicationReview", &review}, {"applicationOperations", &ops}} {
		if err := json.Unmarshal(item[group.field], group.value); err != nil {
			t.Fatal(err)
		}
	}
	if string(admin["granted"]) != "true" || string(admin["effective"]) != "false" ||
		string(review["grantedCount"]) != "1" || string(review["effectiveCount"]) != "0" ||
		string(ops["grantedCount"]) != "0" || string(ops["effectiveCount"]) != "0" {
		t.Fatal(reply.Body.String())
	}
}
