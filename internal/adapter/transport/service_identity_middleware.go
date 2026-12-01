package transport

import (
	"context"
	"errors"
	applicationclosurepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_closure"
	identityv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/identity"
	"strings"

	"github.com/go-kratos/kratos/v2/middleware"
	kratostransport "github.com/go-kratos/kratos/v2/transport"
	"google.golang.org/grpc/codes"

	developerstatusv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	reviewactorpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/profile_review_actor_handle"
	scopecatalogv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_catalog"
	systemprincipalv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/system_principal"
)

type serviceIdentityContextKey struct{}

func serviceIdentityFromContext(ctx context.Context) (ServiceIdentity, bool) {
	identity, ok := ctx.Value(serviceIdentityContextKey{}).(ServiceIdentity)
	return identity, ok
}

func serviceIdentityMiddleware(verifier *ServiceIdentityVerifier) middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, request any) (any, error) {
			transporter, ok := kratostransport.FromServerContext(ctx)
			if !ok {
				return nil, serviceIdentityError(errServiceIdentityRequired, "")
			}
			operation := transporter.Operation()
			if strings.HasPrefix(operation, "/grpc.health.v1.Health/") || strings.HasPrefix(operation, "/grpc.reflection.") {
				return handler(ctx, request)
			}
			requiredPermission, protected := permissionForOperation(operation)
			if !protected {
				return nil, transportStatus(codes.PermissionDenied, ReasonServicePermissionDenied, "service operation is forbidden")
			}
			values := transporter.RequestHeader().Values(ServiceAuthorizationHeader)
			if len(values) == 0 || (len(values) == 1 && strings.TrimSpace(values[0]) == "") {
				return nil, serviceIdentityError(errServiceIdentityRequired, operation)
			}
			if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
				return nil, serviceIdentityError(errServiceIdentityInvalid, operation)
			}
			token := strings.TrimPrefix(values[0], "Bearer ")
			if token == "" || strings.TrimSpace(token) != token {
				return nil, serviceIdentityError(errServiceIdentityInvalid, operation)
			}
			identity, err := verifier.Verify(token)
			if err != nil {
				return nil, serviceIdentityError(err, operation)
			}
			if !identity.HasPermission(requiredPermission) {
				return nil, serviceIdentityError(errServicePermissionDenied, operation)
			}
			return handler(context.WithValue(ctx, serviceIdentityContextKey{}, identity), request)
		}
	}
}

func permissionForOperation(operation string) (string, bool) {
	switch operation {
	case applicationclosurepb.ApplicationClosureService_ApplyApplicationClosure_FullMethodName:
		return PermissionApplicationClosureApply, true
	case applicationclosurepb.ApplicationClosureService_GetApplicationClosureStatus_FullMethodName:
		return PermissionApplicationClosureRead, true
	case "/auth_center.v1.account_owner_exit.AccountOwnerExitDecisionService/GetAccountOwnerExitDecision":
		return PermissionOwnerExitRead, true
	case "/auth_center.v1.oauth_delegation.OAuthDelegationService/IssueDelegationContext":
		return PermissionOAuthDelegationIssue, true
	case "/auth_center.v1.oauth_delegation.OAuthDelegationService/IssueScriptExecutionContext":
		return PermissionScriptExecutionIssue, true
	case "/auth_center.v1.script_scope_source.ScriptScopeSourceService/ApplyScopeSourceState":
		return PermissionScriptScopeSourceApply, true
	case "/auth_center.v1.script_scope_source.ScriptScopeSourceService/GetScopeSourceOperation":
		return PermissionScriptScopeSourceRead, true
	case identityv1.UserIdentityService_IssueUserIdentityFromSession_FullMethodName:
		return PermissionIdentityIssue, true
	case scopecatalogv1.ScopeCatalog_GetScopeCatalogSnapshot_FullMethodName,
		"/auth_center.v1.scope_catalog.ScopeCatalog/BatchGetScopeDefinitions":
		return PermissionScopeCatalogRead, true
	case developerstatusv1.DeveloperStatusDirectory_BatchGetDeveloperStatuses_FullMethodName:
		return PermissionDeveloperStatusRead, true
	case reviewactorpb.ProfileReviewActorHandleDirectory_BatchGetProfileReviewActorHandles_FullMethodName:
		return PermissionReviewActorHandleRead, true
	case systemprincipalv1.SystemPrincipalDirectory_ResolveSystemPrincipal_FullMethodName:
		return PermissionSystemPrincipalResolve, true
	default:
		return "", false
	}
}

func serviceIdentityError(err error, operation string) error {
	if errors.Is(err, errServiceIdentityRequired) {
		return transportStatus(codes.Unauthenticated, ReasonServiceIdentityRequired, "service identity is required")
	}
	if errors.Is(err, errServicePermissionDenied) {
		reason := ReasonServicePermissionDenied
		switch operation {
		case identityv1.UserIdentityService_IssueUserIdentityFromSession_FullMethodName:
			reason = ReasonIdentityIssuanceForbidden
		case scopecatalogv1.ScopeCatalog_GetScopeCatalogSnapshot_FullMethodName,
			"/auth_center.v1.scope_catalog.ScopeCatalog/BatchGetScopeDefinitions":
			reason = ReasonScopeCatalogReadForbidden
		case "/auth_center.v1.script_scope_source.ScriptScopeSourceService/ApplyScopeSourceState",
			"/auth_center.v1.script_scope_source.ScriptScopeSourceService/GetScopeSourceOperation":
			reason = "ERROR_REASON_SCRIPT_SCOPE_SOURCE_FORBIDDEN"
		case developerstatusv1.DeveloperStatusDirectory_BatchGetDeveloperStatuses_FullMethodName:
			reason = ReasonDeveloperStatusReadForbidden
		case reviewactorpb.ProfileReviewActorHandleDirectory_BatchGetProfileReviewActorHandles_FullMethodName:
			reason = profileReviewActorForbidden
		case systemprincipalv1.SystemPrincipalDirectory_ResolveSystemPrincipal_FullMethodName:
			reason = ReasonSystemPrincipalReadForbidden
		case applicationclosurepb.ApplicationClosureService_ApplyApplicationClosure_FullMethodName,
			applicationclosurepb.ApplicationClosureService_GetApplicationClosureStatus_FullMethodName:
			reason = "ERROR_REASON_APPLICATION_CLOSURE_PERMISSION_DENIED"
		}
		return transportStatus(codes.PermissionDenied, reason, "service is not allowed to call this operation")
	}
	return transportStatus(codes.Unauthenticated, ReasonInvalidServiceIdentity, "service identity is invalid")
}
