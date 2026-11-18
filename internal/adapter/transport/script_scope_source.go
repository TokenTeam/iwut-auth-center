package transport

import (
	"context"
	"errors"
	"time"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope_source"
	kt "github.com/go-kratos/kratos/v2/transport"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	d "iwut-auth-center/internal/scopemanagement/domain"
	managementport "iwut-auth-center/internal/scopemanagement/port"
)

const scriptScopeSourceMessageLimit = 8 * 1024

type ScriptScopeSourceService struct {
	pb.UnimplementedScriptScopeSourceServiceServer
	Repository managementport.ItemRepository
	Limiter    managementport.Limiter
}

func (s *ScriptScopeSourceService) caller(ctx context.Context, message proto.Message, write bool) (string, error) {
	caller, ok := serviceIdentityFromContext(ctx)
	permission := PermissionScriptScopeSourceRead
	if write {
		permission = PermissionScriptScopeSourceApply
	}
	if !ok || caller.ServiceID != d.AppServiceID || !caller.HasPermission(permission) {
		return "", scopeSourceError(d.ErrSourceForbidden)
	}
	if tr, exists := kt.FromServerContext(ctx); exists {
		for _, header := range []string{"x-iwut-session", "x-iwut-identity", "x-iwut-access-token", "cookie"} {
			if len(tr.RequestHeader().Values(header)) > 0 {
				return "", scopeSourceError(d.ErrSourceForbidden)
			}
		}
	}
	if !validScopeManagementMessage(message) || proto.Size(message) > scriptScopeSourceMessageLimit {
		return "", scopeSourceError(d.ErrSourceInvalid)
	}
	if s.Repository == nil || s.Limiter == nil {
		return "", scopeSourceError(d.ErrSourceUnavailable)
	}
	allowed := false
	if write {
		allowed = s.Limiter.AllowComplete(caller.ServiceID, time.Now())
	} else {
		allowed = s.Limiter.AllowBegin(caller.ServiceID, time.Now())
	}
	if !allowed {
		return "", transportStatus(codes.ResourceExhausted, "ERROR_REASON_SCRIPT_SCOPE_SOURCE_RATE_LIMITED", "source rate limit exceeded")
	}
	return caller.ServiceID, nil
}

func (s *ScriptScopeSourceService) ApplyScopeSourceState(ctx context.Context, req *pb.ApplyScopeSourceStateRequest) (*pb.ScopeSourceOperation, error) {
	caller, err := s.caller(ctx, req, true)
	if err != nil {
		return nil, err
	}
	command := d.SourceCommand{ServiceID: caller, OperationID: req.OperationId}
	switch branch := req.Item.(type) {
	case *pb.ApplyScopeSourceStateRequest_ResourceState:
		v := branch.ResourceState
		if v == nil || v.SourceRequestable == nil || v.SourceAvailable == nil {
			return nil, scopeSourceError(d.ErrSourceInvalid)
		}
		command.Resource = &d.ResourceState{ScopeName: v.ScopeName, ResourceID: scriptResourceID(v.ResourceRef), SourceRevision: v.SourceRevision, DisplayName: v.DisplayName, Description: v.Description, SourceRequestable: v.GetSourceRequestable(), SourceAvailable: v.GetSourceAvailable()}
	case *pb.ApplyScopeSourceStateRequest_ContentRegistration:
		v := branch.ContentRegistration
		if v == nil || v.Provenance == nil {
			return nil, scopeSourceError(d.ErrSourceInvalid)
		}
		command.Content = &d.ContentRegistration{ScopeName: v.ScopeName, ResourceID: scriptResourceID(v.ResourceRef), ContentFormat: v.ContentFormat, Digest: v.Digest, SourceRevision: v.SourceRevision, ByteLength: v.ByteLength, FirstApprovedVersionID: v.Provenance.FirstApprovedVersionId, ApprovedReviewID: v.Provenance.ApprovedReviewId, ApprovedDecisionID: v.Provenance.ApprovedDecisionId}
	default:
		return nil, scopeSourceError(d.ErrSourceInvalid)
	}
	if !command.Valid() {
		return nil, scopeSourceError(d.ErrSourceInvalid)
	}
	out, err := s.Repository.ApplySource(ctx, command)
	if err != nil {
		return nil, scopeSourceError(err)
	}
	return scopeSourceOperationProto(out), nil
}

func (s *ScriptScopeSourceService) GetScopeSourceOperation(ctx context.Context, req *pb.GetScopeSourceOperationRequest) (*pb.ScopeSourceOperation, error) {
	caller, err := s.caller(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if !d.ValidOperationID(req.OperationId) {
		return nil, scopeSourceError(d.ErrSourceInvalid)
	}
	out, err := s.Repository.SourceOperation(ctx, caller, req.OperationId)
	if err != nil {
		return nil, scopeSourceError(err)
	}
	return scopeSourceOperationProto(out), nil
}

func scopeSourceOperationProto(v d.SourceOperation) *pb.ScopeSourceOperation {
	var outcome pb.ScopeSourceOutcome
	switch v.Outcome {
	case "APPLIED":
		outcome = pb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_APPLIED
	case "NO_CHANGE":
		outcome = pb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_NO_CHANGE
	case "SUPERSEDED":
		outcome = pb.ScopeSourceOutcome_SCOPE_SOURCE_OUTCOME_SUPERSEDED
	}
	return &pb.ScopeSourceOperation{OperationId: v.OperationID, RequestDigest: v.RequestDigest, SourceServiceId: v.SourceServiceID, CommittedAt: timestamppb.New(v.CommittedAt), AggregateKey: v.AggregateKey, RequestedSourceRevision: v.RequestedSourceRevision, RequestedTargetDigest: v.RequestedTargetDigest, Outcome: outcome, SourceRevision: v.SourceRevision, TargetDigest: v.TargetDigest, ResultRevision: v.ResultRevision}
}

func scopeSourceError(err error) error {
	code, reason := codes.Unavailable, d.ErrSourceUnavailable.Error()
	for _, entry := range []struct {
		err  error
		code codes.Code
	}{{d.ErrSourceInvalid, codes.InvalidArgument}, {d.ErrSourceForbidden, codes.PermissionDenied}, {d.ErrSourceConflict, codes.AlreadyExists}, {d.ErrSourceRevisionExhausted, codes.FailedPrecondition}, {d.ErrSourceDependency, codes.FailedPrecondition}, {d.ErrSourceNotFound, codes.NotFound}} {
		if errors.Is(err, entry.err) {
			code, reason = entry.code, entry.err.Error()
			break
		}
	}
	return transportStatus(code, "ERROR_REASON_"+reason, "script source request failed")
}
