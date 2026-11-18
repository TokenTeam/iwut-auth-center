package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	identitypb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/identity"
	grantpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/oauth_grant"
	catalogpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_catalog"
	managementpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_management"
	scriptpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope"
	sourcepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope_source"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	ma "iwut-auth-center/internal/adapter/mongo"
	"iwut-auth-center/internal/adapter/transport"
	"iwut-auth-center/internal/config"
	od "iwut-auth-center/internal/oauth/domain"
)

func TestScriptScopeSource_ProductionWire(t *testing.T) {
	if os.Getenv(mongoIntegrationURIEnv) == "" {
		t.Skip("run make test-mongo")
	}
	dir := t.TempDir()
	write := func(name string, value []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeJSON := func(name string, value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, data)
	}
	private := func(name string) (*rsa.PrivateKey, string) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key, write(name, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	}
	identityKey, _ := private("identity.pem")
	der, _ := x509.MarshalPKIXPublicKey(&identityKey.PublicKey)
	publicFile := write("identity-public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keyMap, _ := json.Marshal(map[string]string{"source-wire": publicFile})
	serviceKey, rawCallers := testServiceCallerRegistry(t)
	raw, _ := base64.StdEncoding.DecodeString(rawCallers)
	var callers map[string]map[string]any
	if err := json.Unmarshal(raw, &callers); err != nil {
		t.Fatal(err)
	}
	keys := callers["app-center"]["keys"]
	callers["iwut-app-center"] = map[string]any{"status": "ACTIVE", "keys": keys, "permissions": []string{transport.PermissionScriptScopeSourceApply, transport.PermissionScriptScopeSourceRead, transport.PermissionScopeCatalogRead}}
	callers["source-wire-gateway"] = map[string]any{"status": "ACTIVE", "keys": keys, "permissions": []string{transport.PermissionIdentityIssue}, "identityAudiences": []string{"iwut-auth-center"}}
	raw, _ = json.Marshal(callers)
	_, oidcFile := private("oidc.pem")
	_, delegationFile := private("delegation.pem")
	serviceFile := write("service.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(serviceKey)}))
	oauthFile := writeJSON("oauth.json", config.OAuth{ResourceScopesReady: true, Issuer: "https://auth.example.test/oidc", PortalOrigin: "https://auth.example.test", PortalLoginURL: "https://auth.example.test/login", SectorSuffix: "sectors.example.test", CatalogFile: writeJSON("providers.json", []od.Scope{{Name: "openid", Label: "Login", Description: "Identify account", Kind: "PROTOCOL", Enabled: true}, {Name: "email", Label: "Email", Description: "Read email", Kind: "PROTOCOL", Enabled: true}}), AppTarget: reserveAddress(t), AppPlaintextLoopback: true, ServiceKeyID: "source-service", ServiceKeyFile: serviceFile, OIDCKeyID: "source-oidc", OIDCKeyFile: oidcFile, DelegationKeyID: "source-delegation", DelegationKeyFile: delegationFile})
	fixture := newPasswordWireFixture(t, map[string]string{config.ServiceCallersEnv: base64.StdEncoding.EncodeToString(raw), "AUTH_CENTER_OAUTH_CONFIG_FILE": oauthFile, config.ScopeManagementEnabledEnv: "true", config.ScriptScopeSourceEnabledEnv: "true", config.IdentityIssuanceEnabledEnv: "true", "AUTH_PLATFORM_ADMIN_ENDPOINTS_ENABLED": "true", "AUTH_USER_IDENTITY_ISSUER": "source-wire", "AUTH_USER_IDENTITY_PUBLIC_KEYS_JSON": string(keyMap), "AUTH_USER_IDENTITY_SIGNING_KID": "source-wire", "AUTH_USER_IDENTITY_PRIVATE_KEY_PEM_B64": base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(identityKey)}))})
	device, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	user, _ := registerUser(t, fixture.conn, device, make([]byte, 32))
	auth, err := ma.NewAuthenticationRepository(fixture.db, 100, 5)
	if err != nil {
		t.Fatal(err)
	}
	admins, err := ma.NewPlatformAdministratorRepository(auth, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admins.Bootstrap(t.Context(), user.AuthId); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypb.NewUserIdentityServiceClient(fixture.conn).IssueUserIdentityFromSession(metadata.AppendToOutgoingContext(serviceCallContext(t, t.Context(), serviceKey, "source-wire-gateway", "app-center-2026-01", "iwut-auth-center"), "x-iwut-session", user.Session.SessionToken), &identitypb.IssueUserIdentityFromSessionRequest{Audience: "iwut-auth-center"})
	if err != nil {
		t.Fatal(err)
	}
	adminContext := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-identity", identity.IdentityJws))
	sourceContext := serviceCallContext(t, t.Context(), serviceKey, "iwut-app-center", "app-center-2026-01", "iwut-auth-center")
	history := grantpb.NewOAuthGrantServiceClient(fixture.conn)
	if _, err := history.ListOwnScriptBindings(sourceContext, &grantpb.ListOwnScriptBindingsRequest{GrantId: uuid.NewString()}); status.Code(err) != codes.Unauthenticated {
		t.Fatal("source service acquired personal consent history", err)
	}
	sessionContext := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-iwut-session", user.Session.SessionToken))
	if _, err := history.ListOwnScriptBindings(sessionContext, &grantpb.ListOwnScriptBindingsRequest{GrantId: uuid.NewString()}); status.Code(err) != codes.NotFound {
		t.Fatal("personal history route/session mapping", err)
	}
	if _, err := history.ListOwnScriptBindings(sessionContext, &grantpb.ListOwnScriptBindingsRequest{GrantId: uuid.NewString(), PageSize: proto.Int32(0)}); status.Code(err) != codes.InvalidArgument {
		t.Fatal("explicit zero history budget accepted", err)
	}
	source := sourcepb.NewScriptScopeSourceServiceClient(fixture.conn)
	resourceRef := func(id string) *scriptpb.ResourceRef {
		return &scriptpb.ResourceRef{Resource: &scriptpb.ResourceRef_ScriptResource{ScriptResource: &scriptpb.ScriptResourceRef{ResourceId: id}}}
	}
	names := make([]string, 0, 35)
	var first *sourcepb.ApplyScopeSourceStateRequest
	for i := 0; i < 35; i++ {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		name := "script." + id.String()
		request := &sourcepb.ApplyScopeSourceStateRequest{OperationId: uuid.NewString(), Item: &sourcepb.ApplyScopeSourceStateRequest_ResourceState{ResourceState: &sourcepb.ResourceSourceState{ScopeName: name, ResourceRef: resourceRef(id.String()), SourceRevision: 1, DisplayName: "Approved source", Description: "Script exact content", SourceRequestable: proto.Bool(true), SourceAvailable: proto.Bool(false)}}}
		if i == 0 {
			first = request
		}
		if result, err := source.ApplyScopeSourceState(sourceContext, request); err != nil || result.Outcome != sourcepb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_APPLIED {
			t.Fatalf("register %d = %v,%v", i, result, err)
		}
		names = append(names, name)
	}
	if replay, err := source.ApplyScopeSourceState(sourceContext, first); err != nil || replay.ResultRevision != 1 {
		t.Fatal("lost response retry", replay, err)
	}
	if receipt, err := source.GetScopeSourceOperation(sourceContext, &sourcepb.GetScopeSourceOperationRequest{OperationId: first.OperationId}); err != nil || receipt.RequestedSourceRevision != 1 {
		t.Fatal("receipt query", receipt, err)
	}
	catalog := catalogpb.NewScopeCatalogClient(fixture.conn)
	batch, err := catalog.BatchGetScopeDefinitions(sourceContext, &catalogpb.BatchGetScopeDefinitionsRequest{Names: names[:32]})
	if err != nil || len(batch.Results) != 32 || !batch.Results[0].GetFound().Requestable || batch.Results[0].GetFound().Available {
		t.Fatal("bounded batch after total >32", batch, err)
	}
	if _, err := catalog.GetScopeCatalogSnapshot(sourceContext, &catalogpb.GetScopeCatalogSnapshotRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatal("legacy complete snapshot truncated", err)
	}
	management := managementpb.NewScopeManagementServiceClient(fixture.conn)
	item, err := management.GetManagedScope(adminContext, &managementpb.GetManagedScopeRequest{Name: names[0]})
	if err != nil || item.Revision != 1 || !item.Requestable || item.Available {
		t.Fatal("single item read", item, err)
	}
	disable := &managementpb.ChangeManagedScopeRequest{OperationId: uuid.NewString(), ExpectedRevision: proto.Int64(item.Revision), Reason: "Wire platform suspension", Change: &managementpb.ScopeChange{Change: &managementpb.ScopeChange_SetEnabled{SetEnabled: &managementpb.SetScopeEnabled{Name: names[0], Enabled: proto.Bool(false)}}}}
	if _, err := management.ChangeManagedScope(adminContext, disable); err != nil {
		t.Fatal("single item admin CAS", err)
	}
	update := proto.Clone(first).(*sourcepb.ApplyScopeSourceStateRequest)
	update.OperationId = uuid.NewString()
	update.GetResourceState().SourceRevision = 3
	update.GetResourceState().SourceAvailable = proto.Bool(true)
	if _, err := source.ApplyScopeSourceState(sourceContext, update); err != nil {
		t.Fatal("source after platform disabled", err)
	}
	older := proto.Clone(update).(*sourcepb.ApplyScopeSourceStateRequest)
	older.OperationId = uuid.NewString()
	older.GetResourceState().SourceRevision = 2
	if result, err := source.ApplyScopeSourceState(sourceContext, older); err != nil || result.Outcome != sourcepb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_SUPERSEDED || result.SourceRevision != 3 {
		t.Fatal("old source overwrote new", result, err)
	}
	version, _ := uuid.NewV7()
	digest := sha256.Sum256([]byte("{}"))
	content := &sourcepb.ApplyScopeSourceStateRequest{OperationId: uuid.NewString(), Item: &sourcepb.ApplyScopeSourceStateRequest_ContentRegistration{ContentRegistration: &sourcepb.ScriptContentRegistration{ScopeName: names[0], ResourceRef: first.GetResourceState().ResourceRef, ContentFormat: "json", Digest: hex.EncodeToString(digest[:]), SourceRevision: 1, ByteLength: 2, Provenance: &sourcepb.ApprovedContentProvenance{FirstApprovedVersionId: version.String(), ApprovedReviewId: uuid.NewString(), ApprovedDecisionId: uuid.NewString()}}}}
	if _, err := source.ApplyScopeSourceState(sourceContext, content); err != nil {
		t.Fatal("independent historical content registration", err)
	}
	httpTransport, err := khttp.NewClient(t.Context(), khttp.WithEndpoint("http://"+fixture.env[config.HTTPAddrEnv]))
	if err != nil {
		t.Fatal(err)
	}
	defer httpTransport.Close()
	headers := http.Header{"X-Iwut-Identity": []string{identity.IdentityJws}}
	item, err = managementpb.NewScopeManagementServiceHTTPClient(httpTransport).GetManagedScope(t.Context(), &managementpb.GetManagedScopeRequest{Name: names[0]}, khttp.Header(&headers))
	if err != nil || item.PlatformEnabled || item.Requestable || item.Available || item.Source.SourceRevision != 3 {
		t.Fatal("source reset platform suspension or HTTP mismatch", item, err)
	}
	historyRequest, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+fixture.env[config.HTTPAddrEnv]+"/v1/users/me/application-grants/"+uuid.NewString()+":listScriptBindings", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	historyRequest.Header.Set("Content-Type", "application/json")
	historyRequest.Header.Set("X-Iwut-Session", user.Session.SessionToken)
	historyResponse, err := http.DefaultClient.Do(historyRequest)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, historyResponse.Body)
	closeErr := historyResponse.Body.Close()
	if readErr != nil || closeErr != nil || historyResponse.StatusCode != http.StatusNotFound || historyResponse.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("history HTTP Session route", historyResponse.StatusCode, readErr, closeErr)
	}
	fixture.stop()
	fixture.env[config.ScriptScopeSourceEnabledEnv] = "false"
	restartedConfig, err := config.Load(func(key string) (string, bool) { value, ok := fixture.env[key]; return value, ok })
	if err != nil {
		t.Fatal(err)
	}
	restarted, cleanup, err := wireApp(restartedConfig)
	if err != nil {
		t.Fatal("restart after directory >32", err)
	}
	restartedConnection, stop := startUserApp(t, restarted, cleanup, fixture.env[config.GRPCAddrEnv])
	defer stop()
	if _, err := sourcepb.NewScriptScopeSourceServiceClient(restartedConnection).ApplyScopeSourceState(sourceContext, first); status.Code(err) != codes.Unimplemented {
		t.Fatal("source write registered after feature off", err)
	}
	if _, err := managementpb.NewScopeManagementServiceClient(restartedConnection).GetManagedScope(adminContext, &managementpb.GetManagedScopeRequest{Name: names[0]}); err != nil {
		t.Fatal("persisted item management unavailable after source off", err)
	}
	t.Log("real Wire/Mongo generated source+batch, admin HTTP/gRPC, bounded personal history, >32 restart, lost receipt replay, superseded source and independent platform suspension passed")
}
