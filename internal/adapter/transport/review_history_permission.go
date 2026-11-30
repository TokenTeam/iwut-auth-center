package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/review_history_permission_management"
	"google.golang.org/grpc/codes"

	d "iwut-auth-center/internal/reviewhistorypermission/domain"
)

const reviewHistoryPermissionTooLarge = "REVIEW_HISTORY_PERMISSION_REQUEST_TOO_LARGE"

func ownReviewWorkspacePermissionMethod(operation string) bool {
	return operation == pb.ReviewHistoryPermissionManagementService_GetOwnReviewWorkspacePermissions_FullMethodName
}

func reviewHistoryPermissionMethod(operation string) bool {
	return ownReviewWorkspacePermissionMethod(operation) ||
		operation == pb.ReviewHistoryPermissionManagementService_GetReviewHistoryPermissions_FullMethodName ||
		operation == pb.ReviewHistoryPermissionManagementService_ManageReviewHistoryPermission_FullMethodName
}

func reviewHistoryPermissionHTTPPath(path string) bool {
	return path == "/v1/review-history-permissions:get" || path == "/v1/review-history-permissions:manage" ||
		path == "/v1/users/me/review-workspace-permissions"
}

type reviewHistoryPermissionRepository interface {
	Get(context.Context, string, string) (d.State, error)
	Manage(context.Context, d.Command) (d.State, error)
	GetOwn(context.Context, string) (d.Own, error)
}

type ReviewHistoryPermissionService struct {
	pb.UnimplementedReviewHistoryPermissionManagementServiceServer
	repository reviewHistoryPermissionRepository
	limiter    applicationPermissionLimiter
}

func NewReviewHistoryPermissionService(repository reviewHistoryPermissionRepository, limiter applicationPermissionLimiter) *ReviewHistoryPermissionService {
	return &ReviewHistoryPermissionService{repository: repository, limiter: limiter}
}

func (s *ReviewHistoryPermissionService) GetReviewHistoryPermissions(ctx context.Context, request *pb.GetReviewHistoryPermissionsRequest) (*pb.ReviewHistoryPermissions, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewHistoryPermissionStatus(d.ErrInvalid)
	}
	if !s.limiter.AllowBegin(actor, time.Now()) {
		return nil, reviewHistoryPermissionStatus(d.ErrRate)
	}
	state, err := s.repository.Get(ctx, actor, request.SubjectAuthId)
	if err != nil {
		return nil, reviewHistoryPermissionStatus(err)
	}
	return &pb.ReviewHistoryPermissions{
		SubjectAuthId: state.AuthID, AccountStatus: applicationPermissionAccountStatus(state.AccountStatus),
		PermissionRevision: state.Revision, Permissions: []*pb.ReviewHistoryPermissionState{
			{Permission: d.ProfileHistoryRead, Granted: state.Granted, Effective: state.Effective},
		},
	}, nil
}

func (s *ReviewHistoryPermissionService) ManageReviewHistoryPermission(ctx context.Context, request *pb.ManageReviewHistoryPermissionRequest) (*pb.ReviewHistoryPermissionChanged, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 || request.ExpectedPermissionRevision == nil {
		return nil, reviewHistoryPermissionStatus(d.ErrInvalid)
	}
	var action string
	switch request.Action {
	case pb.ReviewHistoryPermissionAction_REVIEW_HISTORY_PERMISSION_ACTION_GRANT:
		action = "GRANT"
	case pb.ReviewHistoryPermissionAction_REVIEW_HISTORY_PERMISSION_ACTION_REVOKE:
		action = "REVOKE"
	default:
		return nil, reviewHistoryPermissionStatus(d.ErrInvalid)
	}
	if !s.limiter.AllowComplete(actor, time.Now()) {
		return nil, reviewHistoryPermissionStatus(d.ErrRate)
	}
	state, err := s.repository.Manage(ctx, d.Command{
		ActorAuthID: actor, SubjectAuthID: request.SubjectAuthId, Permission: request.Permission,
		Action: action, Reason: strings.TrimSpace(request.Reason), ExpectedRevision: request.GetExpectedPermissionRevision(),
	})
	if err != nil {
		return nil, reviewHistoryPermissionStatus(err)
	}
	return &pb.ReviewHistoryPermissionChanged{
		SubjectAuthId: state.AuthID, AccountStatus: applicationPermissionAccountStatus(state.AccountStatus),
		Permission: d.ProfileHistoryRead, PermissionRevision: state.Revision, Granted: state.Granted, Effective: state.Effective,
	}, nil
}

func (s *ReviewHistoryPermissionService) GetOwnReviewWorkspacePermissions(ctx context.Context, request *pb.GetOwnReviewWorkspacePermissionsRequest) (*pb.OwnReviewWorkspacePermissions, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewHistoryPermissionStatus(d.ErrInvalid)
	}
	if !s.limiter.AllowBegin(actor, time.Now()) {
		return nil, reviewHistoryPermissionStatus(d.ErrRate)
	}
	own, err := s.repository.GetOwn(ctx, actor)
	if err != nil {
		return nil, reviewHistoryPermissionStatus(err)
	}
	return &pb.OwnReviewWorkspacePermissions{
		SubjectAuthId: own.AuthID, PermissionRevision: own.Revision, EffectivePermissions: own.EffectivePermissions,
	}, nil
}

func reviewHistoryPermissionStatus(err error) error {
	code, reason := codes.Unavailable, d.ErrUnavailable.Error()
	for _, item := range []struct {
		err  error
		code codes.Code
	}{
		{d.ErrInvalid, codes.InvalidArgument}, {d.ErrIdentity, codes.Unauthenticated}, {d.ErrForbidden, codes.PermissionDenied},
		{d.ErrSubject, codes.NotFound}, {d.ErrConflict, codes.Aborted}, {d.ErrExhausted, codes.FailedPrecondition}, {d.ErrRate, codes.ResourceExhausted},
	} {
		if errors.Is(err, item.err) {
			code, reason = item.code, item.err.Error()
			break
		}
	}
	if errors.Is(err, context.Canceled) {
		code = codes.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	return transportStatus(code, reason, "review history permission request failed")
}

func reviewHistoryPermissionJSON(data []byte, request any) bool {
	switch request.(type) {
	case *pb.GetReviewHistoryPermissionsRequest, *pb.ManageReviewHistoryPermissionRequest:
	default:
		return true
	}
	var fields map[string]json.RawMessage
	if !utf8.Valid(data) || json.Unmarshal(data, &fields) != nil || fields == nil {
		return false
	}
	for _, field := range fields {
		if bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
			return false
		}
	}
	return true
}
