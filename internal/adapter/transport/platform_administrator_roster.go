package transport

import (
	"context"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/platform_administrator"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	d "iwut-auth-center/internal/administrator/domain"
	"iwut-auth-center/internal/administrator/usecase"
)

func isPlatformAdministratorRosterOperation(op string) bool {
	return op == pb.PlatformAdministratorRosterService_ListPlatformAdministratorRoster_FullMethodName
}

func isPlatformAdministratorRosterPath(path string) bool {
	return path == "/v1/platform-administrators:roster"
}

type PlatformAdministratorRosterService struct {
	pb.UnimplementedPlatformAdministratorRosterServiceServer
	service *usecase.Service
}

func NewPlatformAdministratorRosterService(service *usecase.Service) *PlatformAdministratorRosterService {
	return &PlatformAdministratorRosterService{service: service}
}

func (s *PlatformAdministratorRosterService) ListPlatformAdministratorRoster(ctx context.Context, request *pb.ListPlatformAdministratorsRequest) (*pb.PlatformAdministratorRosterPage, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 {
		return nil, platformAdministratorError(d.ErrInvalid)
	}
	size := 20
	if request.PageSize != nil {
		size = int(request.GetPageSize())
	}
	page, err := s.service.ListRoster(ctx, actor, request.AfterAuthId, size)
	if err != nil {
		return nil, platformAdministratorError(err)
	}
	result := &pb.PlatformAdministratorRosterPage{
		Items:           make([]*pb.PlatformAdministratorRosterItem, 0, len(page.Items)),
		NextAfterAuthId: page.NextAfterAuthID,
		ObservedAt:      timestamppb.New(page.ObservedAt),
	}
	for _, item := range page.Items {
		row := &pb.PlatformAdministratorRosterItem{
			SubjectAuthId: item.AuthID,
			AccountStatus: pb.AccountStatus(pb.AccountStatus_value[item.AccountStatus]),
			Effective:     item.Effective,
		}
		if item.DeveloperHandle != "" {
			row.DeveloperHandle = wrapperspb.String(item.DeveloperHandle)
		}
		result.Items = append(result.Items, row)
	}
	return result, nil
}
