package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/profile_review_actor_handle"
	"go.mongodb.org/mongo-driver/v2/bson"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	mongoadapter "iwut-auth-center/internal/adapter/mongo"
	"iwut-auth-center/internal/adapter/transport"
	"iwut-auth-center/internal/config"
)

func TestE2E_ProfileReviewActorHandlesProductionWire(t *testing.T) {
	uri := os.Getenv(mongoIntegrationURIEnv)
	if uri == "" {
		t.Skipf("set %s or run scripts/test-mongo-integration.sh", mongoIntegrationURIEnv)
	}
	databaseName := fmt.Sprintf("iwut_auth_review_actor_%d", time.Now().UnixNano())
	mongoClient, err := mongoadapter.NewClient(uri)
	if err != nil {
		t.Fatal(err)
	}
	db, err := mongoadapter.NewDatabase(mongoClient, databaseName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = db.Drop(ctx)
		_ = mongoClient.Disconnect(ctx)
	})
	if err := mongoadapter.EnsureDeveloperApplicationSchema(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	const actorID = "Exact-Actor"
	for collection, doc := range map[string]any{
		mongoadapter.PrincipalCollection:                 bson.M{"authId": actorID, "principalType": "USER", "accountStatus": "DISABLED", "accountRevision": int64(2), "developerStatus": "SUSPENDED", "developerRevision": int64(2)},
		mongoadapter.DeveloperHandleCollection:           bson.M{"authId": actorID, "developerHandle": "review_actor", "eventId": "review-fixture-event", "claimedAt": now},
		mongoadapter.DeveloperApplicationAuditCollection: bson.M{"actorAuthId": actorID, "subjectAuthId": actorID, "eventId": "review-fixture-event", "developerHandle": "review_actor", "action": "CLAIM_DEVELOPER_HANDLE", "beforeStatus": "APPROVED", "afterStatus": "APPROVED", "result": "APPROVED", "occurredAt": now, "emailBindingRevision": int64(1)},
	} {
		if _, err := db.Collection(collection).InsertOne(t.Context(), doc); err != nil {
			t.Fatal(err)
		}
	}
	key, originalRegistry := testServiceCallerRegistry(t)
	registryBytes, err := base64.StdEncoding.DecodeString(originalRegistry)
	if err != nil {
		t.Fatal(err)
	}
	var registry map[string]map[string]any
	if err := json.Unmarshal(registryBytes, &registry); err != nil {
		t.Fatal(err)
	}
	registry["iwut-app-center"] = map[string]any{"status": "ACTIVE", "keys": registry["app-center"]["keys"]}
	registry["app-center"]["permissions"] = []string{transport.PermissionReviewActorHandleRead}
	registryWithAppPermission := func(allowed bool) string {
		t.Helper()
		permissions := []string{transport.PermissionDeveloperStatusRead}
		if allowed {
			permissions = append(permissions, transport.PermissionReviewActorHandleRead)
		}
		registry["iwut-app-center"]["permissions"] = permissions
		payload, err := json.Marshal(registry)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(payload)
	}
	for _, tc := range []struct {
		name    string
		flag    string
		allowed bool
		code    codes.Code
	}{
		{name: "default off despite registered permission", allowed: true, code: codes.Unimplemented},
		{name: "exact App without permission", flag: "true", code: codes.PermissionDenied},
		{name: "App with exact permission", flag: "true", allowed: true, code: codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpAddress, grpcAddress := reserveAddress(t), reserveAddress(t)
			env := map[string]string{
				config.HTTPAddrEnv: httpAddress, config.GRPCAddrEnv: grpcAddress,
				config.MongoURIEnv: uri, config.MongoDatabaseEnv: databaseName,
				config.ServiceCallersEnv: registryWithAppPermission(tc.allowed),
			}
			if tc.flag != "" {
				env[config.ReviewActorHandlesEnabledEnv] = tc.flag
			}
			configuration, err := config.Load(func(k string) (string, bool) { value, exists := env[k]; return value, exists })
			if err != nil {
				t.Fatal(err)
			}
			app, cleanup, err := wireApp(configuration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)
			var runErr error
			done := make(chan struct{})
			go func() {
				runErr = app.Run()
				close(done)
			}()
			t.Cleanup(func() {
				if err := app.Stop(); err != nil {
					t.Error(err)
				}
				select {
				case <-done:
					if runErr != nil && !errors.Is(runErr, context.Canceled) {
						t.Error(runErr)
					}
				case <-time.After(10 * time.Second):
					t.Error("Auth did not stop")
				}
			})
			connection := dialGRPC(t, grpcAddress, done, &runErr)
			defer connection.Close()
			client := pb.NewProfileReviewActorHandleDirectoryClient(connection)
			appCtx := serviceCallContext(t, t.Context(), key, "iwut-app-center", "app-center-2026-01", "iwut-auth-center")
			request := &pb.BatchGetProfileReviewActorHandlesRequest{AuthIds: []string{"unknown", actorID, strings.ToLower(actorID)}}
			response, err := client.BatchGetProfileReviewActorHandles(appCtx, request)
			if status.Code(err) != tc.code {
				t.Fatalf("got %v, want %v", err, tc.code)
			}
			if tc.code != codes.OK {
				return
			}
			entries := response.GetEntries()
			if len(entries) != 3 || entries[0].AuthId != "unknown" || entries[0].DeveloperHandle != nil || entries[1].AuthId != actorID || entries[1].GetDeveloperHandle() != "review_actor" || entries[2].AuthId != strings.ToLower(actorID) || entries[2].DeveloperHandle != nil {
				t.Fatal("incorrect order or optional handle projection", entries)
			}
			wrongCaller := serviceCallContext(t, t.Context(), key, "app-center", "app-center-2026-01", "iwut-auth-center")
			wrongAudience := serviceCallContext(t, t.Context(), key, "iwut-app-center", "app-center-2026-01", "iwut-app-center")
			header, _ := metadata.FromOutgoingContext(appCtx)
			double := metadata.AppendToOutgoingContext(appCtx, "authorization", header.Get("authorization")[0])
			for _, rejection := range []struct {
				ctx  context.Context
				code codes.Code
			}{{t.Context(), codes.Unauthenticated}, {wrongCaller, codes.PermissionDenied}, {wrongAudience, codes.Unauthenticated}, {double, codes.Unauthenticated}} {
				if _, err := client.BatchGetProfileReviewActorHandles(rejection.ctx, request); status.Code(err) != rejection.code {
					t.Fatalf("got %v, want %v", err, rejection.code)
				}
			}
			unknown := &pb.BatchGetProfileReviewActorHandlesRequest{AuthIds: []string{actorID}}
			unknown.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 30, protowire.VarintType), 1))
			for _, invalid := range []*pb.BatchGetProfileReviewActorHandlesRequest{{}, unknown, {AuthIds: []string{actorID, actorID}}, {AuthIds: []string{strings.Repeat("a", 257)}}, {AuthIds: make([]string, 101)}} {
				if _, err := client.BatchGetProfileReviewActorHandles(appCtx, invalid); status.Code(err) != codes.InvalidArgument {
					t.Fatal("invalid batch accepted", err)
				}
			}
			if _, err := client.BatchGetProfileReviewActorHandles(appCtx, &pb.BatchGetProfileReviewActorHandlesRequest{AuthIds: []string{strings.Repeat("a", 32<<10)}}); status.Code(err) != codes.ResourceExhausted {
				t.Fatal("oversize batch accepted", err)
			}
			httpRequest, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+httpAddress+pb.ProfileReviewActorHandleDirectory_BatchGetProfileReviewActorHandles_FullMethodName, nil)
			if err != nil {
				t.Fatal(err)
			}
			httpRequest.Header.Set("Authorization", header.Get("authorization")[0])
			httpResponse, err := http.DefaultClient.Do(httpRequest)
			if err != nil {
				t.Fatal(err)
			}
			httpResponse.Body.Close()
			if httpResponse.StatusCode != http.StatusNotFound {
				t.Fatal("unexpected HTTP exposure", httpResponse.StatusCode)
			}
		})
	}
}
