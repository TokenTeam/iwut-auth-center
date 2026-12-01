package transport

import (
	"context"
	"sync"
	"time"

	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/profile_review_actor_handle"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	developer "iwut-auth-center/internal/developer/domain"
)

const (
	profileReviewActorAppServiceID = "iwut-app-center"
	profileReviewActorForbidden    = "ERROR_REASON_PROFILE_REVIEW_ACTOR_HANDLE_FORBIDDEN"
	profileReviewActorMaxBytes     = 32 * 1024
)

type profileReviewActorHandleRepository interface {
	BatchGetProfileReviewActorHandles(context.Context, []string) ([]developer.ProfileReviewActorHandle, error)
}

type ProfileReviewActorHandleService struct {
	pb.UnimplementedProfileReviewActorHandleDirectoryServer
	repository profileReviewActorHandleRepository
	limiter    profileReviewActorHandleLimiter
}

func NewProfileReviewActorHandleService(repository profileReviewActorHandleRepository) *ProfileReviewActorHandleService {
	return &ProfileReviewActorHandleService{repository: repository}
}

func (s *ProfileReviewActorHandleService) BatchGetProfileReviewActorHandles(ctx context.Context, request *pb.BatchGetProfileReviewActorHandlesRequest) (*pb.BatchGetProfileReviewActorHandlesResponse, error) {
	caller, ok := serviceIdentityFromContext(ctx)
	if !ok {
		return nil, serviceIdentityError(errServiceIdentityRequired, pb.ProfileReviewActorHandleDirectory_BatchGetProfileReviewActorHandles_FullMethodName)
	}
	if caller.ServiceID != profileReviewActorAppServiceID || !caller.HasPermission(PermissionReviewActorHandleRead) {
		return nil, serviceIdentityError(errServicePermissionDenied, pb.ProfileReviewActorHandleDirectory_BatchGetProfileReviewActorHandles_FullMethodName)
	}
	if proto.Size(request) > profileReviewActorMaxBytes {
		return nil, transportStatus(codes.ResourceExhausted, "ERROR_REASON_PROFILE_REVIEW_ACTOR_HANDLE_REQUEST_TOO_LARGE", "actor handle batch is too large")
	}
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 || !developer.ValidProfileReviewActorIDs(request.GetAuthIds()) {
		return nil, transportStatus(codes.InvalidArgument, "ERROR_REASON_INVALID_PROFILE_REVIEW_ACTOR_HANDLE_REQUEST", "invalid actor handle batch")
	}
	if !s.limiter.allow(time.Now(), len(request.GetAuthIds())) {
		return nil, transportStatus(codes.ResourceExhausted, "ERROR_REASON_PROFILE_REVIEW_ACTOR_HANDLE_RATE_LIMITED", "actor handle batch budget exceeded")
	}
	entries, err := s.repository.BatchGetProfileReviewActorHandles(ctx, request.GetAuthIds())
	if err != nil {
		if ctx.Err() != nil {
			return nil, toTransportError(ctx.Err())
		}
		return nil, transportStatus(codes.Unavailable, "ERROR_REASON_PROFILE_REVIEW_ACTOR_HANDLE_UNAVAILABLE", "actor handle directory is unavailable")
	}
	response := &pb.BatchGetProfileReviewActorHandlesResponse{Entries: make([]*pb.ProfileReviewActorHandle, 0, len(entries))}
	for _, entry := range entries {
		row := &pb.ProfileReviewActorHandle{AuthId: entry.AuthID}
		if entry.DeveloperHandle != "" {
			row.DeveloperHandle = proto.String(entry.DeveloperHandle)
		}
		response.Entries = append(response.Entries, row)
	}
	return response, nil
}

// A single fixed caller has two independent token budgets. A batch consumes
// both budgets together or neither, with no per-target limiter state.
type profileReviewActorHandleLimiter struct {
	mu         sync.Mutex
	last       time.Time
	requests   float64
	identities float64
}

func (l *profileReviewActorHandleLimiter) allow(now time.Time, identities int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	const requestBurst, identityBurst = 20, 400
	if l.last.IsZero() {
		l.requests, l.identities = requestBurst, identityBurst
		l.last = now
	} else if now.After(l.last) {
		seconds := now.Sub(l.last).Seconds()
		l.requests = min(requestBurst, l.requests+seconds*2)
		l.identities = min(identityBurst, l.identities+seconds*50)
		l.last = now
	}
	if l.requests < 1 || l.identities < float64(identities) {
		return false
	}
	l.requests--
	l.identities -= float64(identities)
	return true
}
