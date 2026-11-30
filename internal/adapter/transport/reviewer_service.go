package transport

import (
	"context"
	"errors"
	pb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/reviewer_permission"
	"github.com/go-kratos/kratos/v2/middleware"
	kt "github.com/go-kratos/kratos/v2/transport"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	academicyear "iwut-auth-center/internal/academicyear/domain"
	account "iwut-auth-center/internal/account/domain"
	admin "iwut-auth-center/internal/administrator/domain"
	applicationoperations "iwut-auth-center/internal/applicationoperations/domain"
	applicationpermission "iwut-auth-center/internal/applicationpermission/domain"
	developer "iwut-auth-center/internal/developer/domain"
	"iwut-auth-center/internal/reviewer/domain"
	"iwut-auth-center/internal/reviewer/usecase"
	reviewhistory "iwut-auth-center/internal/reviewhistorypermission/domain"
	scopemanagement "iwut-auth-center/internal/scopemanagement/domain"
	scriptpermission "iwut-auth-center/internal/scriptpermission/domain"
	"slices"
)

func isReviewerOperation(op string) bool {
	return op == pb.ReviewerPermissionService_ManageReviewerPermission_FullMethodName || op == pb.ReviewerPermissionService_GetReviewerPermission_FullMethodName ||
		op == pb.ReviewerPermissionService_ManageApplicationReviewPermission_FullMethodName ||
		op == pb.ReviewerPermissionService_GetApplicationReviewPermissions_FullMethodName
}

// Reuses the verifier without weakening profile's independent identity boundary.
func UserCapabilityIdentityMiddleware(v *UserIdentityVerifier) middleware.Middleware {
	return func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			tr, ok := kt.FromServerContext(ctx)
			if !ok {
				return nil, reviewerError(domain.ErrForbidden)
			}
			scriptMethod := scriptPermissionMethod(tr.Operation())
			applicationPermission := applicationPermissionMethod(tr.Operation())
			reviewHistoryPermission := reviewHistoryPermissionMethod(tr.Operation())
			if ownApplicationOperationsPermissionMethod(tr.Operation()) || scriptMethod || isPlatformAdministratorRosterOperation(tr.Operation()) || applicationPermission || reviewHistoryPermission {
				tr.ReplyHeader().Set("Cache-Control", "private, no-store")
			}
			if managedUserDirectoryMethod(tr.Operation()) {
				return managedUserGovernanceIdentity(v, managedUserDirectoryMethod, "auth.account.manage")(next)(ctx, req)
			}
			if personnelGovernanceMethod(tr.Operation()) {
				return managedUserGovernanceIdentity(v, personnelGovernanceMethod, admin.Manager)(next)(ctx, req)
			}
			if managedUserLookupMethod(tr.Operation()) {
				return managedUserLookupIdentity(v)(next)(ctx, req)
			}
			if managedUserSearchMethod(tr.Operation()) {
				return managedUserSearchIdentity(v)(next)(ctx, req)
			}
			if accountManagementMethod(tr.Operation()) {
				return accountManagementIdentity(v)(next)(ctx, req)
			}
			if !isReviewerOperation(tr.Operation()) && !isPlatformAdministratorOperation(tr.Operation()) && !academicYearPolicyMethod(tr.Operation()) && !scopeManagementMethod(tr.Operation()) && !isDeveloperManagementOperation(tr.Operation()) && !applicationOperationsPermissionMethod(tr.Operation()) && !scriptMethod && !applicationPermission && !reviewHistoryPermission {
				return UserProfileIdentityMiddleware(v)(next)(ctx, req)
			}
			values := tr.RequestHeader().Values(UserIdentityHeader)
			if len(values) == 0 {
				return nil, transportStatus(codes.Unauthenticated, "USER_IDENTITY_REQUIRED", "user identity required")
			}
			if len(values) != 1 {
				return nil, transportStatus(codes.Unauthenticated, "INVALID_USER_IDENTITY", "invalid user identity")
			}
			identity, err := v.verifyIdentity(values[0])
			if err != nil {

				return nil, transportStatus(codes.Unauthenticated, "INVALID_USER_IDENTITY", "invalid user identity")
			}
			required := domain.Manager
			if isPlatformAdministratorOperation(tr.Operation()) || academicYearPolicyMethod(tr.Operation()) || scopeManagementMethod(tr.Operation()) || applicationOperationsPermissionMethod(tr.Operation()) || scriptMethod || applicationPermission || reviewHistoryPermission {
				required = admin.Manager
			}
			if isDeveloperManagementOperation(tr.Operation()) {
				required = developer.DeveloperManager
			}
			// Only the exact own-read operations are ordinary USER access. Never
			// relax the target Get/Manage methods or the service as a whole.
			if !ownApplicationOperationsPermissionMethod(tr.Operation()) && !ownScriptPermissionMethod(tr.Operation()) && !ownReviewWorkspacePermissionMethod(tr.Operation()) && !slices.Contains(identity.Permissions, required) {
				if reviewHistoryPermission {
					return nil, reviewHistoryPermissionStatus(reviewhistory.ErrForbidden)
				}
				if applicationPermission {
					return nil, applicationPermissionStatus(applicationpermission.ErrForbidden)
				}
				if scriptMethod {
					return nil, scriptPermissionStatus(scriptpermission.ErrForbidden)
				}
				if scopeManagementMethod(tr.Operation()) {
					return nil, scopeManagementError(scopemanagement.ErrForbidden)
				}
				if isDeveloperManagementOperation(tr.Operation()) {
					return nil, developerManagementError(developer.ErrManagementForbidden)
				}
				if applicationOperationsPermissionMethod(tr.Operation()) {
					return nil, applicationOperationsPermissionError(applicationoperations.ErrForbidden)
				}
				if isPlatformAdministratorOperation(tr.Operation()) {
					return nil, platformAdministratorError(admin.ErrForbidden)
				}
				if academicYearPolicyMethod(tr.Operation()) {
					return nil, academicYearPolicyError(academicyear.ErrForbidden)
				}
				return nil, reviewerError(domain.ErrForbidden)
			}
			limit := 16 * 1024
			if scopeManagementMethod(tr.Operation()) {
				limit = scopeManagementMessageLimit
			}
			if msg, ok := req.(proto.Message); !ok || proto.Size(msg) > limit {
				if reviewHistoryPermission {
					return nil, transportStatus(codes.ResourceExhausted, reviewHistoryPermissionTooLarge, "request is too large")
				}
				if applicationPermission {
					return nil, transportStatus(codes.ResourceExhausted, applicationPermissionTooLarge, "request is too large")
				}
				if scopeManagementMethod(tr.Operation()) {
					return nil, transportStatus(codes.ResourceExhausted, "SCOPE_MANAGEMENT_REQUEST_TOO_LARGE", "request is too large")
				}
				return nil, transportStatus(codes.ResourceExhausted, "AUTHENTICATION_INPUT_TOO_LARGE", "request is too large")
			}
			return next(context.WithValue(account.WithIdentity(ctx, identity.AuthID, identity.AccountRevision), userIdentityContextKey{}, identity.AuthID), req)
		}
	}
}

type ReviewerPermissionService struct {
	pb.UnimplementedReviewerPermissionServiceServer
	service *usecase.Service
}

func NewReviewerPermissionService(s *usecase.Service) *ReviewerPermissionService {
	return &ReviewerPermissionService{service: s}
}
func (s *ReviewerPermissionService) ManageReviewerPermission(ctx context.Context, r *pb.ManageReviewerPermissionRequest) (*pb.ReviewerPermission, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil || r.ExpectedRevision == nil || len(r.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewerError(domain.ErrInvalid)
	}
	action := ""
	switch r.Action {
	case pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT:
		action = "GRANT"
	case pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_REVOKE:
		action = "REVOKE"
	}
	result, err := s.service.Manage(ctx, domain.Command{ActorAuthID: actor, SubjectAuthID: r.SubjectAuthId, Permission: domain.Reviewer, Action: action, Reason: r.Reason, ExpectedRevision: r.GetExpectedRevision()})
	if err != nil {
		return nil, reviewerError(err)
	}
	return reviewerResponse(result), nil
}
func (s *ReviewerPermissionService) GetReviewerPermission(ctx context.Context, r *pb.GetReviewerPermissionRequest) (*pb.ReviewerPermission, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil || len(r.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewerError(domain.ErrInvalid)
	}
	result, err := s.service.Get(ctx, actor, r.SubjectAuthId)
	if err != nil {
		return nil, reviewerError(err)
	}
	return reviewerResponse(result), nil
}
func reviewerResponse(s domain.State) *pb.ReviewerPermission {
	return &pb.ReviewerPermission{SubjectAuthId: s.AuthID, Reviewer: s.Has(domain.Reviewer), PermissionRevision: s.Revision}
}
func reviewerError(err error) error {
	code := codes.Unavailable
	reason := domain.ErrUnavailable.Error()
	for _, entry := range []struct {
		err  error
		code codes.Code
	}{{domain.ErrIdentity, codes.Unauthenticated}, {domain.ErrInvalid, codes.InvalidArgument}, {domain.ErrForbidden, codes.PermissionDenied}, {domain.ErrSubject, codes.NotFound}, {domain.ErrConflict, codes.Aborted}, {domain.ErrExhausted, codes.Aborted}} {
		if errors.Is(err, entry.err) {
			code = entry.code
			reason = entry.err.Error()
			break
		}
	}
	if errors.Is(err, context.Canceled) {
		code = codes.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	return transportStatus(code, reason, "reviewer permission request failed")
}

func (s *ReviewerPermissionService) ManageApplicationReviewPermission(ctx context.Context, r *pb.ManageApplicationReviewPermissionRequest) (*pb.ApplicationReviewPermissions, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil || r.ExpectedRevision == nil || len(r.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewerError(domain.ErrInvalid)
	}
	action := ""
	switch r.Action {
	case pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_GRANT:
		action = "GRANT"
	case pb.ReviewerPermissionAction_REVIEWER_PERMISSION_ACTION_REVOKE:
		action = "REVOKE"
	}
	result, err := s.service.Manage(ctx, domain.Command{ActorAuthID: actor, SubjectAuthID: r.SubjectAuthId, Permission: r.Permission, Action: action, Reason: r.Reason, ExpectedRevision: r.GetExpectedRevision()})
	if err != nil {
		return nil, reviewerError(err)
	}
	return applicationReviewResponse(result), nil
}
func (s *ReviewerPermissionService) GetApplicationReviewPermissions(ctx context.Context, r *pb.GetApplicationReviewPermissionsRequest) (*pb.ApplicationReviewPermissions, error) {
	actor, err := profileAuthID(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil || len(r.ProtoReflect().GetUnknown()) != 0 {
		return nil, reviewerError(domain.ErrInvalid)
	}
	result, err := s.service.Get(ctx, actor, r.SubjectAuthId)
	if err != nil {
		return nil, reviewerError(err)
	}
	return applicationReviewResponse(result), nil
}
func applicationReviewResponse(s domain.State) *pb.ApplicationReviewPermissions {
	return &pb.ApplicationReviewPermissions{SubjectAuthId: s.AuthID, PermissionRevision: s.Revision, Permissions: []*pb.ApplicationReviewPermission{
		{Permission: domain.ProfileReviewer, Granted: s.Has(domain.ProfileReviewer)},
		{Permission: domain.Reviewer, Granted: s.Has(domain.Reviewer)},
	}}
}
