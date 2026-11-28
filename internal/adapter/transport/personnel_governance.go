package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"unicode/utf8"

	statuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	directory "iwut-auth-center/internal/manageduserdirectory/domain"
	d "iwut-auth-center/internal/personnelgovernance/domain"
)

const personnelInvalidRequest = "INVALID_PERSONNEL_GOVERNANCE_REQUEST"
const personnelInvalidPageToken = "INVALID_PERSONNEL_GOVERNANCE_PAGE_TOKEN"

func personnelGovernanceMethod(operation string) bool {
	return operation == pb.PersonnelGovernanceQueryService_ListPersonnel_FullMethodName
}

func personnelGovernanceHTTPPath(path string) bool { return path == "/v1/personnel-governance:query" }

type personnelGovernanceReader interface {
	ListPersonnel(context.Context, string, d.Request) (d.Page, error)
}

type PersonnelGovernanceService struct {
	pb.UnimplementedPersonnelGovernanceQueryServiceServer
	reader personnelGovernanceReader
}

func NewPersonnelGovernanceService(reader personnelGovernanceReader) *PersonnelGovernanceService {
	return &PersonnelGovernanceService{reader: reader}
}

func (s *PersonnelGovernanceService) ListPersonnel(ctx context.Context, request *pb.ListPersonnelRequest) (*pb.ListPersonnelResponse, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	q := d.Request{}
	if request != nil && len(request.ProtoReflect().GetUnknown()) == 0 {
		q = d.Request{
			Query: request.Query, PageSize: request.PageSize, PageToken: request.PageToken,
		}
		switch request.Source {
		case pb.PersonnelGovernanceSource_PERSONNEL_GOVERNANCE_SOURCE_ADMIN_ROSTER:
			q.Source = d.AdminRoster
		case pb.PersonnelGovernanceSource_PERSONNEL_GOVERNANCE_SOURCE_SEARCH:
			q.Source = d.Search
		}
	}
	result, err := s.reader.ListPersonnel(ctx, actor, q)
	if err != nil {
		switch {
		case errors.Is(err, directory.ErrInvalid):
			return nil, transportStatus(codes.InvalidArgument, personnelInvalidRequest, "invalid personnel governance request")
		case errors.Is(err, directory.ErrCursor):
			return nil, transportStatus(codes.InvalidArgument, personnelInvalidPageToken, "invalid personnel governance page token")
		default:
			return nil, managedUserLookupError(err)
		}
	}
	response := &pb.ListPersonnelResponse{
		Items:         make([]*pb.PersonnelGovernanceItem, 0, len(result.Items)),
		NextPageToken: result.NextPageToken,
		ObservedAt:    timestamppb.New(result.ObservedAt),
	}
	for _, item := range result.Items {
		accountStatus := statuspb.AccountStatus_ACCOUNT_STATUS_ACTIVE
		if item.AccountStatus == "DISABLED" {
			accountStatus = statuspb.AccountStatus_ACCOUNT_STATUS_DISABLED
		}
		row := &pb.PersonnelGovernanceItem{
			AuthId: item.AuthID, AccountStatus: accountStatus,
			PlatformAdministrator: &pb.PersonnelPlatformAdministratorSummary{
				Granted: item.PlatformAdministratorGranted, Effective: item.PlatformAdministratorEffective,
			},
			ApplicationReview:     personnelPermissionCount(item.ApplicationReview),
			ApplicationOperations: personnelPermissionCount(item.ApplicationOperations),
			Script:                personnelPermissionCount(item.Script),
		}
		if item.DeveloperHandle != "" {
			row.DeveloperHandle = wrapperspb.String(item.DeveloperHandle)
		}
		if item.DeveloperStatus != "" {
			row.DeveloperStatus = wrapperspb.String(item.DeveloperStatus)
		}
		if item.Match != 0 {
			row.MatchType = pb.ManagedUserDirectoryMatchType(item.Match).Enum()
		}
		response.Items = append(response.Items, row)
	}
	return response, nil
}

func personnelPermissionCount(count d.Counts) *pb.PersonnelPermissionCount {
	return &pb.PersonnelPermissionCount{GrantedCount: count.Granted, EffectiveCount: count.Effective}
}

func personnelGovernanceWire(data []byte, request any) bool {
	if _, ok := request.(*pb.ListPersonnelRequest); !ok {
		return true
	}
	if len(data) > 16*1024 {
		return false
	}
	var seen [5]bool
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 || field < 1 || field > 4 || seen[field] {
			return false
		}
		seen[field] = true
		data = data[n:]
		if field == 1 || field == 3 {
			if kind != protowire.VarintType {
				return false
			}
			value, length := protowire.ConsumeVarint(data)
			if length < 0 || value > math.MaxInt32 {
				return false
			}
			data = data[length:]
		} else {
			if kind != protowire.BytesType {
				return false
			}
			value, length := protowire.ConsumeBytes(data)
			if length < 0 || !utf8.Valid(value) {
				return false
			}
			data = data[length:]
		}
	}
	return seen[1]
}

func personnelGovernanceJSON(data []byte, request any) bool {
	if _, ok := request.(*pb.ListPersonnelRequest); !ok {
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
	for key, value := range fields {
		switch key {
		case "source", "query":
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
	return seen["source"]
}
