package transport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	catalogpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_catalog"
	managementpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_management"
	sourcepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope_source"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"iwut-auth-center/internal/config"
	management "iwut-auth-center/internal/scopemanagement/domain"
	itemport "iwut-auth-center/internal/scopemanagement/port"
)

type scopeItemsTransportRepository struct {
	itemport.ItemRepository
	rows          []management.Item
	batchCalls    int
	sourceCommand management.SourceCommand
	adminCommand  management.AdminCommand
	page          management.Page
}

func (r *scopeItemsTransportRepository) Batch(context.Context, []string) ([]management.Item, error) {
	r.batchCalls++
	return r.rows, nil
}
func (r *scopeItemsTransportRepository) ApplySource(_ context.Context, c management.SourceCommand) (management.SourceOperation, error) {
	r.sourceCommand = c
	return management.SourceOperation{OperationID: c.OperationID, RequestDigest: c.RequestDigest(), SourceServiceID: c.ServiceID, AggregateKey: c.AggregateKey(), RequestedSourceRevision: c.Resource.SourceRevision, RequestedTargetDigest: c.TargetDigest(), Outcome: "APPLIED", SourceRevision: c.Resource.SourceRevision, TargetDigest: c.TargetDigest(), ResultRevision: 1, CommittedAt: time.Now()}, nil
}
func (r *scopeItemsTransportRepository) Change(_ context.Context, c management.AdminCommand) (management.AdminOperation, error) {
	r.adminCommand = c
	return management.AdminOperation{OperationID: c.OperationID, ActorAuthID: c.ActorAuthID, Name: "email", Outcome: "APPLIED", ResultRevision: 1}, nil
}
func (r *scopeItemsTransportRepository) List(context.Context, string, management.PageQuery) (management.Page, error) {
	return r.page, nil
}

func TestScopeItemBatchExplicitMissingAndCorruption(t *testing.T) {
	row := management.Item{Definition: management.Definition{Name: "email", Label: "Email", Description: "Read email", Kind: "PROTOCOL"}, Revision: 2, UpdatedAt: time.Now(), PlatformEnabled: false}
	repo := &scopeItemsTransportRepository{rows: []management.Item{row}}
	service := &ScopeCatalogService{Items: repo}
	out, err := service.BatchGetScopeDefinitions(t.Context(), &catalogpb.BatchGetScopeDefinitionsRequest{Names: []string{"missing", "email"}})
	if err != nil || len(out.Results) != 2 || out.Results[0].Name != "email" || out.Results[0].GetFound() == nil || out.Results[0].GetFound().Requestable || out.Results[0].GetFound().Revision != 2 || out.Results[1].GetNotFound() == nil {
		t.Fatalf("batch=%v err=%v", out, err)
	}
	if _, err := service.BatchGetScopeDefinitions(t.Context(), &catalogpb.BatchGetScopeDefinitionsRequest{Names: []string{"email", "email"}}); status.Code(err) != codes.InvalidArgument || repo.batchCalls != 1 {
		t.Fatal("duplicate names reached repository", err)
	}
	repo.rows = append(repo.rows, row)
	if _, err := service.BatchGetScopeDefinitions(t.Context(), &catalogpb.BatchGetScopeDefinitionsRequest{Names: []string{"email"}}); status.Code(err) != codes.Unavailable {
		t.Fatal("duplicate authority returned success", err)
	}
	repo.rows = []management.Item{row}
	repo.rows[0].Revision = 0
	if _, err := service.BatchGetScopeDefinitions(t.Context(), &catalogpb.BatchGetScopeDefinitionsRequest{Names: []string{"email"}}); status.Code(err) != codes.Unavailable {
		t.Fatal("damaged authority hidden", err)
	}
}

func sourceResourceRequest() *sourcepb.ApplyScopeSourceStateRequest {
	id := "0194a000-0000-7000-8000-000000000003"
	return &sourcepb.ApplyScopeSourceStateRequest{OperationId: "11111111-1111-4111-8111-111111111111", Item: &sourcepb.ApplyScopeSourceStateRequest_ResourceState{ResourceState: &sourcepb.ResourceSourceState{ScopeName: management.ScriptName(id), ResourceRef: scriptResourceRef(id), SourceRevision: 8, DisplayName: "Script", Description: "User-selected content", SourceRequestable: proto.Bool(true), SourceAvailable: proto.Bool(false)}}}
}

func TestScriptSourcePresenceAndExactOwnership(t *testing.T) {
	repo := &scopeItemsTransportRepository{}
	s := &ScriptScopeSourceService{Repository: repo, Limiter: scopeManagementLimiterStub(true)}
	ctx := context.WithValue(t.Context(), serviceIdentityContextKey{}, ServiceIdentity{ServiceID: management.AppServiceID, permissions: map[string]struct{}{PermissionScriptScopeSourceApply: {}}})
	out, err := s.ApplyScopeSourceState(ctx, sourceResourceRequest())
	if err != nil || out.Outcome != sourcepb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_APPLIED || out.SourceRevision != 8 || repo.sourceCommand.ServiceID != management.AppServiceID || repo.sourceCommand.Resource.SourceAvailable {
		t.Fatalf("source=%v command=%+v err=%v", out, repo.sourceCommand, err)
	}
	for _, mutate := range []func(*sourcepb.ApplyScopeSourceStateRequest){
		func(v *sourcepb.ApplyScopeSourceStateRequest) { v.GetResourceState().SourceAvailable = nil },
		func(v *sourcepb.ApplyScopeSourceStateRequest) { v.GetResourceState().ResourceRef = nil },
		func(v *sourcepb.ApplyScopeSourceStateRequest) {
			v.GetResourceState().ProtoReflect().SetUnknown([]byte{0x78, 1})
		},
		func(v *sourcepb.ApplyScopeSourceStateRequest) { v.Item = nil },
	} {
		r := sourceResourceRequest()
		mutate(r)
		if _, err := s.ApplyScopeSourceState(ctx, r); status.Code(err) != codes.InvalidArgument {
			t.Fatal("invalid source accepted", err)
		}
	}
	other := context.WithValue(t.Context(), serviceIdentityContextKey{}, ServiceIdentity{ServiceID: "other-service", permissions: map[string]struct{}{PermissionScriptScopeSourceApply: {}}})
	if _, err := s.ApplyScopeSourceState(other, sourceResourceRequest()); status.Code(err) != codes.PermissionDenied {
		t.Fatal("other service acquired source ownership", err)
	}
	wire, err := proto.Marshal(sourceResourceRequest())
	if err != nil {
		t.Fatal(err)
	}
	wire = protowire.AppendBytes(protowire.AppendTag(wire, 3, protowire.BytesType), nil)
	decoded := &sourcepb.ApplyScopeSourceStateRequest{}
	if err := NewProfileStrictCodec().Unmarshal(wire, decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyScopeSourceState(ctx, decoded); status.Code(err) != codes.InvalidArgument {
		t.Fatal("duplicate oneof wire accepted", err)
	}
}

func TestScopeItemAdminPresenceAndCursorBinding(t *testing.T) {
	repo := &scopeItemsTransportRepository{page: management.Page{Next: "email"}}
	s := &ScopeManagementService{Items: repo, ItemLimiter: scopeManagementLimiterStub(true)}
	ctx := context.WithValue(t.Context(), userIdentityContextKey{}, "admin")
	request := &managementpb.ChangeManagedScopeRequest{OperationId: "11111111-1111-4111-8111-111111111111", ExpectedRevision: proto.Int64(0), Reason: "create", Change: &managementpb.ScopeChange{Change: &managementpb.ScopeChange_Register{Register: &managementpb.RegisterScope{Definition: &managementpb.RegisterScopeDefinition{Name: "email", Enabled: proto.Bool(false)}}}}}
	if _, err := s.ChangeManagedScope(ctx, request); err != nil || repo.adminCommand.ExpectedRevision != 0 || repo.adminCommand.ActorAuthID != "admin" {
		t.Fatal("explicit zero create lost", err)
	}
	request.ExpectedRevision = nil
	if _, err := s.ChangeManagedScope(ctx, request); status.Code(err) != codes.InvalidArgument {
		t.Fatal("missing revision accepted", err)
	}
	page, err := s.ListManagedScopes(ctx, &managementpb.ListManagedScopesRequest{})
	if err != nil || page.NextCursor == "" {
		t.Fatal(page, err)
	}
	other := context.WithValue(t.Context(), userIdentityContextKey{}, "other-admin")
	if _, err := s.ListManagedScopes(other, &managementpb.ListManagedScopesRequest{Cursor: page.NextCursor}); status.Code(err) != codes.InvalidArgument {
		t.Fatal("cursor moved to another actor", err)
	}
}

func TestScriptSourceGeneratedNativeClientAndNoHTTPRoute(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewServiceIdentityVerifier(config.Config{ServiceIdentityMaxTTL: time.Minute, ServiceIdentityClockSkew: time.Second, ServiceCallers: []config.ServiceCallerRegistration{{ServiceID: management.AppServiceID, Status: "ACTIVE", PublicKeyPEMByKID: map[string][]byte{"source": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}, Permissions: []string{PermissionScriptScopeSourceApply, PermissionScriptScopeSourceRead, PermissionScopeCatalogRead}}}})
	if err != nil {
		t.Fatal(err)
	}
	repo := &scopeItemsTransportRepository{}
	configuration := ServerConfig{GRPCAddr: "127.0.0.1:0", ScriptScopeSource: &ScriptScopeSourceService{Repository: repo, Limiter: scopeManagementLimiterStub(true)}, ScopeItems: repo, UserEndpoints: &UserEndpoints{Authentication: &AuthenticationService{}, Profile: &UserProfileServer{}, MaxAuthenticationMessageBytes: 16384}}
	server := newGRPCServer(configuration, verifier, NewScopeCatalogService(nil), NewDeveloperStatusService(nil), NewSystemPrincipalService(nil))
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Server.Serve(listener) }()
	t.Cleanup(server.Server.Stop)
	conn, err := grpc.NewClient("passthrough:///source", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := sourcepb.NewScriptScopeSourceServiceClient(conn)
	if _, err := client.ApplyScopeSourceState(t.Context(), sourceResourceRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatal("anonymous source write", err)
	}
	now := time.Now()
	token := signServiceIdentity(t, key, "source", map[string]any{"iss": management.AppServiceID, "sub": management.AppServiceID, "aud": "iwut-auth-center", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(30 * time.Second).Unix(), "jti": "source-test"})
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+token))
	out, err := client.ApplyScopeSourceState(ctx, sourceResourceRequest())
	if err != nil || out.SourceRevision != 8 || out.RequestedTargetDigest != repo.sourceCommand.TargetDigest() {
		t.Fatal("native source receipt", out, err)
	}
	if _, err := client.ApplyScopeSourceState(metadata.AppendToOutgoingContext(ctx, "x-iwut-session", strings.Repeat("a", 43)), sourceResourceRequest()); status.Code(err) != codes.PermissionDenied {
		t.Fatal("mixed user carrier accepted", err)
	}
	httpServer := newHTTPServer(ServerConfig{HTTPAddr: "127.0.0.1:0", ScriptScopeSource: configuration.ScriptScopeSource}, verifier)
	response := httptest.NewRecorder()
	httpServer.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/script-scope-source:apply", strings.NewReader(`{}`)))
	if response.Code != http.StatusNotFound {
		t.Fatal("source acquired HTTP route", response.Code)
	}
}
