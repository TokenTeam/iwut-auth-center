package transport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/platform_administrator"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPlatformAdministratorRosterHTTPDisabledAndNullablePresence(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/platform-administrators:roster", nil)
	w := httptest.NewRecorder()
	response := &pb.PlatformAdministratorRosterPage{
		Items: []*pb.PlatformAdministratorRosterItem{
			{SubjectAuthId: "disabled", AccountStatus: pb.AccountStatus_DISABLED},
		},
		ObservedAt: timestamppb.Now(),
	}
	if err := authHTTPResponseEncoder(w, req, response); err != nil {
		t.Fatal(err)
	}
	var page struct{ Items []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Fatal(w.Body.String(), err)
	}
	row := page.Items[0]
	if handle, ok := row["developerHandle"]; !ok || handle != nil || row["effective"] != false ||
		row["accountStatus"] != "DISABLED" || row["subjectAuthId"] != "disabled" || len(row) != 4 ||
		w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal(row, w.Header())
	}
}
