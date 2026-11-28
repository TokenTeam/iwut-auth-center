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

	d "iwut-auth-center/internal/manageduserdirectory/domain"
)

func managedUserDirectoryMethod(operation string) bool {
	return operation == pb.ManagedUserDirectoryService_SearchDirectory_FullMethodName
}
func managedUserDirectoryHTTPPath(path string) bool {
	return path == "/v1/managed-users:search-directory"
}

type managedUserDirectoryReader interface {
	SearchDirectory(context.Context, string, d.Request) (d.Result, error)
}

type ManagedUserDirectoryService struct {
	pb.UnimplementedManagedUserDirectoryServiceServer
	reader managedUserDirectoryReader
}

func NewManagedUserDirectoryService(reader managedUserDirectoryReader) *ManagedUserDirectoryService {
	return &ManagedUserDirectoryService{reader: reader}
}

func (s *ManagedUserDirectoryService) SearchDirectory(ctx context.Context, request *pb.SearchDirectoryRequest) (*pb.SearchDirectoryResponse, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	q := d.Request{}
	if request != nil && len(request.ProtoReflect().GetUnknown()) == 0 {
		q = d.Request{Query: request.Query, PageSize: request.PageSize, PageToken: request.PageToken}
	}
	result, err := s.reader.SearchDirectory(ctx, actor, q)
	if err != nil {
		for _, known := range []error{d.ErrInvalid, d.ErrCursor} {
			if errors.Is(err, known) {
				return nil, transportStatus(codes.InvalidArgument, known.Error(), "invalid managed user directory request")
			}
		}
		return nil, managedUserLookupError(err)
	}
	response := &pb.SearchDirectoryResponse{
		Items:         make([]*pb.ManagedUserDirectoryItem, 0, len(result.Items)),
		NextPageToken: result.NextPageToken, AsOf: timestamppb.New(result.AsOf),
	}
	for _, item := range result.Items {
		status := statuspb.AccountStatus_ACCOUNT_STATUS_ACTIVE
		if item.AccountStatus == "DISABLED" {
			status = statuspb.AccountStatus_ACCOUNT_STATUS_DISABLED
		}
		row := &pb.ManagedUserDirectoryItem{AuthId: item.AuthID, AccountStatus: status, MatchType: pb.ManagedUserDirectoryMatchType(item.Match)}
		if item.DeveloperHandle != "" {
			row.DeveloperHandle = wrapperspb.String(item.DeveloperHandle)
		}
		if item.DeveloperStatus != "" {
			row.DeveloperStatus = wrapperspb.String(item.DeveloperStatus)
		}
		response.Items = append(response.Items, row)
	}
	return response, nil
}

func managedUserDirectoryWire(data []byte, request any) bool {
	if _, ok := request.(*pb.SearchDirectoryRequest); !ok {
		return true
	}
	if len(data) > 16*1024 {
		return false
	}
	var seen [4]bool
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 || field < 1 || field > 3 || seen[field] {
			return false
		}
		seen[field] = true
		data = data[n:]
		if field == 2 {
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

func managedUserDirectoryJSON(data []byte, request any) bool {
	if _, ok := request.(*pb.SearchDirectoryRequest); !ok {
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
		case "query":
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
	// The common ProtoJSON decoder also rejects duplicate JSON object keys.
	return seen["query"]
}
