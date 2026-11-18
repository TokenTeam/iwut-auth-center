package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"time"

	catalogpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_catalog"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_management"
	scriptpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	od "iwut-auth-center/internal/oauth/domain"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

func scriptResourceID(ref *scriptpb.ResourceRef) string {
	if ref == nil {
		return ""
	}
	branch, ok := ref.Resource.(*scriptpb.ResourceRef_ScriptResource)
	if !ok || branch.ScriptResource == nil {
		return ""
	}
	return branch.ScriptResource.ResourceId
}

func scriptResourceRef(id string) *scriptpb.ResourceRef {
	return &scriptpb.ResourceRef{Resource: &scriptpb.ResourceRef_ScriptResource{ScriptResource: &scriptpb.ScriptResourceRef{ResourceId: id}}}
}

func scopeSourceProto(s *d.SourceState) *scriptpb.ScopeSource {
	if s == nil {
		return nil
	}
	return &scriptpb.ScopeSource{ServiceId: s.ServiceID, SourceRevision: s.Revision, TargetDigest: s.TargetDigest, DisplayName: s.DisplayName, Description: s.Description, SourceRequestable: s.Requestable, SourceAvailable: s.Available}
}

func scopeItemProto(v d.Item) *scriptpb.ScopeItemDefinition {
	out := &scriptpb.ScopeItemDefinition{Name: v.Definition.Name, Revision: v.Revision, UpdatedAt: timestamppb.New(v.UpdatedAt), Requestable: v.Requestable(), Available: v.Available(), PlatformEnabled: v.PlatformEnabled, Source: scopeSourceProto(v.Source)}
	if v.Source != nil {
		out.ResourceRef = scriptResourceRef(v.Source.ResourceID)
	}
	return out
}

func (s *ScopeCatalogService) BatchGetScopeDefinitions(ctx context.Context, req *catalogpb.BatchGetScopeDefinitionsRequest) (*catalogpb.BatchGetScopeDefinitionsResponse, error) {
	if !validScopeManagementMessage(req) || len(req.Names) == 0 || !od.ValidScopes(req.Names) {
		return nil, transportStatus(codes.InvalidArgument, "ERROR_REASON_INVALID_SCOPE_CATALOG_REQUEST", "invalid scope names")
	}
	if s.Items == nil {
		return nil, transportStatus(codes.Unavailable, ReasonScopeCatalogUnavailable, "scope catalog is unavailable")
	}
	rows, err := s.Items.Batch(ctx, req.Names)
	if err != nil {
		return nil, transportStatus(codes.Unavailable, ReasonScopeCatalogUnavailable, "scope catalog is unavailable")
	}
	names := append([]string(nil), req.Names...)
	sort.Strings(names)
	byName := make(map[string]d.Item, len(rows))
	for _, row := range rows {
		if !row.Valid() || !od.Contains(names, row.Definition.Name) {
			return nil, transportStatus(codes.Unavailable, ReasonScopeCatalogUnavailable, "scope catalog is unavailable")
		}
		if _, duplicate := byName[row.Definition.Name]; duplicate {
			return nil, transportStatus(codes.Unavailable, ReasonScopeCatalogUnavailable, "scope catalog is unavailable")
		}
		byName[row.Definition.Name] = row
	}
	out := &catalogpb.BatchGetScopeDefinitionsResponse{ObservedAt: timestamppb.Now(), Results: make([]*catalogpb.ScopeDefinitionResult, 0, len(names))}
	for _, name := range names {
		result := &catalogpb.ScopeDefinitionResult{Name: name}
		if row, found := byName[name]; found {
			result.Result = &catalogpb.ScopeDefinitionResult_Found{Found: scopeItemProto(row)}
		} else {
			result.Result = &catalogpb.ScopeDefinitionResult_NotFound{NotFound: &catalogpb.ScopeDefinitionNotFound{}}
		}
		out.Results = append(out.Results, result)
	}
	if proto.Size(out) > 512*1024 {
		return nil, transportStatus(codes.ResourceExhausted, "ERROR_REASON_SCOPE_CATALOG_RESPONSE_TOO_LARGE", "scope response is too large")
	}
	return out, nil
}

func (s *ScopeManagementService) itemActor(ctx context.Context, req proto.Message, write bool) (string, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return "", err
	}
	if !validScopeManagementMessage(req) {
		return "", scopeManagementInputError(req)
	}
	if s.Items == nil || s.ItemLimiter == nil {
		return "", scopeManagementError(d.ErrUnavailable)
	}
	allowed := false
	if write {
		allowed = s.ItemLimiter.AllowComplete(actor, time.Now())
	} else {
		allowed = s.ItemLimiter.AllowBegin(actor, time.Now())
	}
	if !allowed {
		return "", scopeManagementError(d.ErrRate)
	}
	return actor, nil
}

func managedScopeItemProto(v d.Item) *pb.ManagedScopeItem {
	d := v.Definition
	out := &pb.ManagedScopeItem{Definition: &pb.ScopeDefinition{Name: d.Name, Label: d.Label, Description: d.Description, Kind: d.Kind, Audience: d.Audience, ProfileField: d.ProfileField, ProfileValueType: d.ProfileValueType, Enabled: v.Available()}, Revision: v.Revision, UpdatedAt: timestamppb.New(v.UpdatedAt), Source: scopeSourceProto(v.Source), Requestable: v.Requestable(), Available: v.Available(), PlatformEnabled: v.PlatformEnabled}
	if v.Source != nil {
		out.ResourceRef = scriptResourceRef(v.Source.ResourceID)
	}
	return out
}

func (s *ScopeManagementService) GetManagedScope(ctx context.Context, req *pb.GetManagedScopeRequest) (*pb.ManagedScopeItem, error) {
	actor, err := s.itemActor(ctx, req, false)
	if err != nil {
		return nil, err
	}
	v, err := s.Items.Get(ctx, actor, req.Name)
	if err != nil {
		return nil, scopeManagementError(err)
	}
	return managedScopeItemProto(v), nil
}

type scopePageCursor struct {
	Purpose, Actor, Source, After string
}

func (s *ScopeManagementService) ListManagedScopes(ctx context.Context, req *pb.ListManagedScopesRequest) (*pb.ListManagedScopesResponse, error) {
	actor, err := s.itemActor(ctx, req, false)
	if err != nil {
		return nil, err
	}
	limit := int(req.GetPageSize())
	if req.PageSize == nil {
		limit = 50
	}
	if limit < 1 || limit > 100 {
		return nil, scopeManagementError(d.ErrInvalid)
	}
	query := d.PageQuery{SourceServiceID: req.GetSourceServiceId(), Limit: limit}
	if req.Cursor != "" {
		data, err := base64.RawURLEncoding.DecodeString(req.Cursor)
		var cursor scopePageCursor
		if err != nil || len(data) > 1024 || json.Unmarshal(data, &cursor) != nil || cursor.Purpose != "scope-management-items-v1" || cursor.Actor != actor || cursor.Source != query.SourceServiceID || cursor.After == "" {
			return nil, scopeManagementError(d.ErrInvalid)
		}
		query.After = cursor.After
	}
	page, err := s.Items.List(ctx, actor, query)
	if err != nil {
		return nil, scopeManagementError(err)
	}
	out := &pb.ListManagedScopesResponse{Items: make([]*pb.ManagedScopeItem, 0, len(page.Items))}
	for _, v := range page.Items {
		out.Items = append(out.Items, managedScopeItemProto(v))
	}
	if page.Next != "" {
		data, _ := json.Marshal(scopePageCursor{Purpose: "scope-management-items-v1", Actor: actor, Source: query.SourceServiceID, After: page.Next})
		out.NextCursor = base64.RawURLEncoding.EncodeToString(data)
	}
	if proto.Size(out) > 512*1024 {
		return nil, transportStatus(codes.ResourceExhausted, "SCOPE_MANAGEMENT_RESPONSE_TOO_LARGE", "scope response is too large")
	}
	return out, nil
}

func parseScopeChange(change *pb.ScopeChange) (d.Change, bool) {
	if change == nil {
		return d.Change{}, false
	}
	switch branch := change.Change.(type) {
	case *pb.ScopeChange_Register:
		if branch.Register == nil || branch.Register.Definition == nil || branch.Register.Definition.Enabled == nil {
			return d.Change{}, false
		}
		v := branch.Register.Definition
		return d.Change{Kind: "REGISTER", Definition: d.Definition{Name: v.Name, Label: v.Label, Description: v.Description, Kind: v.Kind, Audience: v.Audience, ProfileField: v.ProfileField, Enabled: v.GetEnabled()}, Contract: branch.Register.Contract, ProviderEvidence: branch.Register.ProviderEvidence}, true
	case *pb.ScopeChange_CorrectText:
		if branch.CorrectText != nil {
			return d.Change{Kind: "CORRECT_TEXT", Name: branch.CorrectText.Name, Label: branch.CorrectText.Label, Description: branch.CorrectText.Description}, true
		}
	case *pb.ScopeChange_SetEnabled:
		if branch.SetEnabled != nil && branch.SetEnabled.Enabled != nil {
			return d.Change{Kind: "SET_ENABLED", Name: branch.SetEnabled.Name, Enabled: branch.SetEnabled.GetEnabled()}, true
		}
	}
	return d.Change{}, false
}

func (s *ScopeManagementService) ChangeManagedScope(ctx context.Context, req *pb.ChangeManagedScopeRequest) (*pb.ScopeCatalogOperation, error) {
	actor, err := s.itemActor(ctx, req, true)
	if err != nil {
		return nil, err
	}
	change, valid := parseScopeChange(req.Change)
	if !valid || req.ExpectedRevision == nil {
		return nil, scopeManagementError(d.ErrInvalid)
	}
	result, err := s.Items.Change(ctx, d.AdminCommand{ActorAuthID: actor, OperationID: req.OperationId, ExpectedRevision: req.GetExpectedRevision(), Reason: req.Reason, Change: change})
	if err != nil {
		return nil, scopeManagementError(err)
	}
	return scopeItemOperationProto(result), nil
}

func scopeItemOperationProto(v d.AdminOperation) *pb.ScopeCatalogOperation {
	return &pb.ScopeCatalogOperation{OperationId: v.OperationID, RequestDigest: v.RequestDigest, ActorAuthId: v.ActorAuthID, ScopeName: v.Name, Reason: v.Reason, Outcome: v.Outcome, BaseRevision: v.BaseRevision, ResultRevision: v.ResultRevision, ResultGeneratedAt: timestamppb.New(v.Item.UpdatedAt), OccurredAt: timestamppb.New(v.OccurredAt)}
}

func (s *ScopeManagementService) GetManagedScopeOperation(ctx context.Context, req *pb.GetScopeCatalogOperationRequest) (*pb.ScopeCatalogOperation, error) {
	actor, err := s.itemActor(ctx, req, false)
	if err != nil {
		return nil, err
	}
	v, err := s.Items.Operation(ctx, actor, req.OperationId)
	if err != nil {
		return nil, scopeManagementError(err)
	}
	return scopeItemOperationProto(v), nil
}
