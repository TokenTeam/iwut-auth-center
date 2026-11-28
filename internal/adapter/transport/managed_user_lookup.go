package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	"github.com/go-kratos/kratos/v2/middleware"
	kt "github.com/go-kratos/kratos/v2/transport"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	account "iwut-auth-center/internal/account/domain"
	d "iwut-auth-center/internal/manageduserlookup/domain"
	"iwut-auth-center/internal/manageduserlookup/usecase"
)

func managedUserLookupMethod(operation string) bool {
	return operation == pb.ManagedUserLookupService_LookupUsers_FullMethodName
}
func managedUserLookupHTTPPath(path string) bool { return path == "/v1/managed-users:lookup" }

type ManagedUserLookupService struct {
	pb.UnimplementedManagedUserLookupServiceServer
	service *usecase.Service
}

func NewManagedUserLookupService(service *usecase.Service) *ManagedUserLookupService {
	return &ManagedUserLookupService{service: service}
}
func (s *ManagedUserLookupService) LookupUsers(ctx context.Context, req *pb.LookupUsersRequest) (*pb.LookupUsersResponse, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	q := d.Query{}
	if req != nil && len(req.ProtoReflect().GetUnknown()) == 0 {
		switch selector := req.Selector.(type) {
		case *pb.LookupUsersRequest_AuthId:
			q.Kind, q.Value = "authId", selector.AuthId
		case *pb.LookupUsersRequest_DeveloperHandle:
			q.Kind, q.Value = "developerHandle", selector.DeveloperHandle
		}
		switch req.MatchMode {
		case pb.ManagedUserLookupMatchMode_MANAGED_USER_LOOKUP_MATCH_MODE_EXACT:
			q.Mode = d.Exact
		case pb.ManagedUserLookupMatchMode_MANAGED_USER_LOOKUP_MATCH_MODE_PREFIX:
			q.Mode = d.Prefix
		}
		q.PageSize, q.PageToken = req.PageSize, req.PageToken
	}
	result, err := s.service.Lookup(ctx, actor, q)
	if err != nil {
		return nil, managedUserLookupError(err)
	}
	out := &pb.LookupUsersResponse{Items: []*pb.ManagedUserLookupItem{}, NextPageToken: result.NextPageToken, AsOf: timestamppb.New(result.AsOf)}
	for _, item := range result.Items {
		state := statuspb.AccountStatus_ACCOUNT_STATUS_ACTIVE
		if item.AccountStatus == "DISABLED" {
			state = statuspb.AccountStatus_ACCOUNT_STATUS_DISABLED
		}
		v := &pb.ManagedUserLookupItem{AuthId: item.AuthID, AccountStatus: state}
		if item.DeveloperHandle != "" {
			v.DeveloperHandle = wrapperspb.String(item.DeveloperHandle)
		}
		if item.DeveloperStatus != "" {
			v.DeveloperStatus = wrapperspb.String(item.DeveloperStatus)
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func managedUserLookupError(err error) error {
	if errors.Is(err, d.ErrRate) {
		retry := time.Minute
		var limited *d.RateError
		if errors.As(err, &limited) {
			retry = limited.RetryAfter
		}
		if retry <= 0 || retry > time.Minute {
			retry = time.Minute
		}
		seconds := int64((retry + time.Second - 1) / time.Second)
		s, _ := status.New(codes.ResourceExhausted, "managed user lookup rate limited").WithDetails(&errdetails.ErrorInfo{Reason: d.ErrRate.Error(), Metadata: map[string]string{"retryAfterSeconds": strconv.FormatInt(seconds, 10)}}, &errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(seconds) * time.Second)})
		return s.Err()
	}
	for _, known := range []error{d.ErrInvalid, d.ErrCursor} {
		if errors.Is(err, known) {
			return transportStatus(codes.InvalidArgument, known.Error(), "invalid managed user lookup request")
		}
	}
	code, reason := codes.Unavailable, d.ErrUnavailable.Error()
	for _, v := range []struct {
		err  error
		code codes.Code
	}{{d.ErrIdentity, codes.Unauthenticated}, {d.ErrForbidden, codes.PermissionDenied}, {d.ErrLarge, codes.ResourceExhausted}} {
		if errors.Is(err, v.err) {
			code, reason = v.code, v.err.Error()
			break
		}
	}
	if errors.Is(err, context.Canceled) {
		code = codes.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	return transportStatus(code, reason, "managed user lookup failed")
}

func managedUserLookupIdentity(v *UserIdentityVerifier) middleware.Middleware {
	return managedUserGovernanceIdentity(v, managedUserLookupMethod, "auth.account.manage")
}

func managedUserGovernanceIdentity(v *UserIdentityVerifier, matches func(string) bool, permission string) middleware.Middleware {
	return func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			tr, ok := kt.FromServerContext(ctx)
			if !ok || !matches(tr.Operation()) {
				return nil, managedUserLookupError(d.ErrIdentity)
			}
			tr.ReplyHeader().Set("Cache-Control", "private, no-store")
			values := tr.RequestHeader().Values(UserIdentityHeader)
			if len(values) == 0 {
				return nil, transportStatus(codes.Unauthenticated, "USER_IDENTITY_REQUIRED", "user identity required")
			}
			if len(values) != 1 {
				return nil, managedUserLookupError(d.ErrIdentity)
			}
			identity, err := v.verifyIdentity(values[0])
			if err != nil {
				return nil, managedUserLookupError(d.ErrIdentity)
			}
			if !slices.Contains(identity.Permissions, permission) {
				return nil, managedUserLookupError(d.ErrForbidden)
			}
			message, ok := req.(proto.Message)
			if !ok || proto.Size(message) > 16*1024 {
				return nil, managedUserLookupError(d.ErrLarge)
			}
			return next(context.WithValue(account.WithIdentity(ctx, identity.AuthID, identity.AccountRevision), userIdentityContextKey{}, identity.AuthID), req)
		}
	}
}

func managedUserLookupWire(data []byte, request any) bool {
	if _, ok := request.(*pb.LookupUsersRequest); !ok {
		return true
	}
	if len(data) > 16*1024 {
		return false
	}
	seen := map[protowire.Number]bool{}
	selectors := 0
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 || field < 1 || field > 5 || seen[field] {
			return false
		}
		seen[field] = true
		data = data[n:]
		if field == 1 || field == 2 {
			selectors++
		}
		if field == 1 || field == 2 || field == 5 {
			if kind != protowire.BytesType {
				return false
			}
			value, size := protowire.ConsumeBytes(data)
			if size < 0 || !utf8.Valid(value) {
				return false
			}
			data = data[size:]
		} else {
			if kind != protowire.VarintType {
				return false
			}
			_, size := protowire.ConsumeVarint(data)
			if size < 0 {
				return false
			}
			data = data[size:]
		}
	}
	return selectors == 1 && seen[3]
}

func managedUserLookupJSON(data []byte, request any) bool {
	if _, ok := request.(*pb.LookupUsersRequest); !ok {
		return true
	}
	if !utf8.Valid(data) {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return false
	}
	seen := map[string]bool{}
	selectors := 0
	for key, value := range fields {
		switch key {
		case "authId", "auth_id":
			key = "authId"
			selectors++
		case "developerHandle", "developer_handle":
			key = "developerHandle"
			selectors++
		case "matchMode", "match_mode":
			key = "matchMode"
		case "pageSize", "page_size":
			key = "pageSize"
		case "pageToken", "page_token":
			key = "pageToken"
		default:
			return false
		}
		if seen[key] || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
		seen[key] = true
	}
	// ProtoJSON performs the remaining type, enum, duplicate-key and trailing
	// input checks. Its nullable-oneof behavior cannot silently erase a branch.
	return selectors == 1 && seen["matchMode"]
}
