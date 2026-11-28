package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_permission_management"
	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	d "iwut-auth-center/internal/applicationpermission/domain"
)

const applicationPermissionTooLarge = "APPLICATION_PERMISSION_REQUEST_TOO_LARGE"

func applicationPermissionMethod(operation string) bool {
	return operation == pb.ApplicationPermissionManagementService_GetApplicationPermissions_FullMethodName ||
		operation == pb.ApplicationPermissionManagementService_ManageApplicationPermission_FullMethodName
}

func applicationPermissionHTTPPath(path string) bool {
	return path == "/v1/application-permissions:get" || path == "/v1/application-permissions:manage"
}

type applicationPermissionRepository interface {
	Get(context.Context, string, string) (d.State, error)
	Manage(context.Context, d.Command) (d.Changed, error)
}

type applicationPermissionLimiter interface {
	AllowBegin(string, time.Time) bool
	AllowComplete(string, time.Time) bool
}

type ApplicationPermissionService struct {
	pb.UnimplementedApplicationPermissionManagementServiceServer
	repository applicationPermissionRepository
	limiter    applicationPermissionLimiter
}

func NewApplicationPermissionService(repository applicationPermissionRepository, limiter applicationPermissionLimiter) *ApplicationPermissionService {
	return &ApplicationPermissionService{repository: repository, limiter: limiter}
}

func (s *ApplicationPermissionService) GetApplicationPermissions(ctx context.Context, request *pb.GetApplicationPermissionsRequest) (*pb.ApplicationPermissions, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 {
		return nil, applicationPermissionStatus(d.ErrInvalid)
	}
	if !s.limiter.AllowBegin(actor, time.Now()) {
		return nil, applicationPermissionStatus(d.ErrRate)
	}
	state, err := s.repository.Get(ctx, actor, request.SubjectAuthId)
	if err != nil {
		return nil, applicationPermissionStatus(err)
	}
	result := &pb.ApplicationPermissions{
		SubjectAuthId: state.AuthID, AccountStatus: applicationPermissionAccountStatus(state.AccountStatus),
		PermissionRevision: state.Revision, Permissions: make([]*pb.ApplicationPermissionState, 0, len(state.Permissions)),
	}
	for _, permission := range state.Permissions {
		result.Permissions = append(result.Permissions, &pb.ApplicationPermissionState{
			Permission: permission.Permission, Granted: permission.Granted, Effective: permission.Effective,
			GrantBlockers: permission.GrantBlockers,
		})
	}
	return result, nil
}

func (s *ApplicationPermissionService) ManageApplicationPermission(ctx context.Context, request *pb.ManageApplicationPermissionRequest) (*pb.ApplicationPermissionChanged, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 || request.ExpectedPermissionRevision == nil {
		return nil, applicationPermissionStatus(d.ErrInvalid)
	}
	var action string
	switch request.Action {
	case pb.ApplicationPermissionAction_APPLICATION_PERMISSION_ACTION_GRANT:
		action = "GRANT"
	case pb.ApplicationPermissionAction_APPLICATION_PERMISSION_ACTION_REVOKE:
		action = "REVOKE"
	default:
		return nil, applicationPermissionStatus(d.ErrInvalid)
	}
	if !s.limiter.AllowComplete(actor, time.Now()) {
		return nil, applicationPermissionStatus(d.ErrRate)
	}
	change, err := s.repository.Manage(ctx, d.Command{
		ActorAuthID: actor, SubjectAuthID: request.SubjectAuthId, Permission: request.Permission,
		Action: action, ExpectedRevision: request.GetExpectedPermissionRevision(), Reason: strings.TrimSpace(request.Reason),
	})
	if err != nil {
		return nil, applicationPermissionStatus(err)
	}
	return &pb.ApplicationPermissionChanged{
		SubjectAuthId: change.AuthID, Permission: change.Permission, PermissionRevision: change.Revision,
		AccountStatus: applicationPermissionAccountStatus(change.AccountStatus), Granted: change.Granted, Effective: change.Effective,
	}, nil
}

func applicationPermissionAccountStatus(value string) statuspb.AccountStatus {
	return statuspb.AccountStatus(statuspb.AccountStatus_value["ACCOUNT_STATUS_"+value])
}

func applicationPermissionStatus(err error) error {
	code, reason := codes.Unavailable, d.ErrUnavailable.Error()
	for _, item := range []struct {
		err  error
		code codes.Code
	}{
		{d.ErrInvalid, codes.InvalidArgument}, {d.ErrIdentity, codes.Unauthenticated}, {d.ErrForbidden, codes.PermissionDenied},
		{d.ErrSubject, codes.NotFound}, {d.ErrConflict, codes.Aborted}, {d.ErrGrantBlocked, codes.FailedPrecondition},
		{d.ErrExhausted, codes.FailedPrecondition}, {d.ErrRate, codes.ResourceExhausted},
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
	const message = "application permission request failed"
	var blocked *d.Blocked
	if errors.As(err, &blocked) {
		reply, err := status.New(code, message).WithDetails(&errdetails.ErrorInfo{Reason: reason, Metadata: map[string]string{"blocker": blocked.Blocker}})
		if err == nil {
			return reply.Err()
		}
	}
	if code == codes.ResourceExhausted {
		reply, err := status.New(code, message).WithDetails(
			&errdetails.ErrorInfo{Reason: reason, Metadata: map[string]string{"retryAfterSeconds": "60"}},
			&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Minute)})
		if err == nil {
			return reply.Err()
		}
	}
	return transportStatus(code, reason, message)
}

func applicationPermissionJSON(data []byte, request any) bool {
	switch request.(type) {
	case *pb.GetApplicationPermissionsRequest, *pb.ManageApplicationPermissionRequest:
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
	// The strict ProtoJSON decoder rejects unknown and repeated fields.
	return true
}
