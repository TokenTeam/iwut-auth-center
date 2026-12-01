package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	passwordloginpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/password_login"
	passwordpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/password_management"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	credentialpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/credential_management"
	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/middleware"
	kt "github.com/go-kratos/kratos/v2/transport"
	kgrpc "github.com/go-kratos/kratos/v2/transport/grpc"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	academicyearpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/academic_year_policy"
	closurepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/account_closure"
	accountpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/account_management"
	ownerpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/account_owner_exit"
	closurereauthpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_close_reauth"
	applicationclosurepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_closure"
	applicationoperationspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_operations_permission"
	applicationpermissionpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_permission_management"
	applicationuserstoragepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/application_user_storage"
	authv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/authentication"
	campuspb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/campus_certification"
	developerapplicationpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_application"
	developermanagementpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_management"
	developerstatusv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_status"
	withdrawalpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/developer_withdrawal"
	emailv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/email_binding"
	emailloginv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/email_login"
	identityv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/identity"
	managedusersearchpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/managed_user_search"
	dp "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/oauth_delegation"
	gp "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/oauth_grant"
	adminpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/platform_administrator"
	reviewactorpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/profile_review_actor_handle"
	reviewhistorypb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/review_history_permission_management"
	reviewerpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/reviewer_permission"
	scopecatalogv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_catalog"
	scopemanagementpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/scope_management"
	scriptpermissionpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_permission"
	scriptssourcepb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/script_scope_source"
	sessionmanagementpb "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/session_management"
	systemprincipalv1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/system_principal"
	profilev1 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v1/user_profile"
	emailaccountv3 "github.com/TokenTeam/iwut-api-proto/gen/go/auth_center/v3/email_account"
	profiledomain "iwut-auth-center/internal/profile/domain"
	itemport "iwut-auth-center/internal/scopemanagement/port"
)

type ServerConfig struct {
	ApplicationClosure           *ApplicationClosureService
	ApplicationCloseReauth       *ApplicationCloseReauthService
	AccountClosure               *AccountClosureService
	OwnerExitDecision            *OwnerExitDecisionService
	DeveloperWithdrawal          *DeveloperWithdrawalService
	OAuthGrant                   *OAuthGrantService
	OAuthDelegation              *OAuthDelegationService
	ScriptScopeSource            *ScriptScopeSourceService
	ProfileReviewActorHandles    *ProfileReviewActorHandleService
	ScopeItems                   itemport.ItemRepository
	OAuth                        *OAuthHTTP
	Background                   kt.Server
	HTTPAddr                     string
	GRPCAddr                     string
	UserEndpoints                *UserEndpoints
	ObservabilityMiddleware      middleware.Middleware
	DirectHTTPMiddleware         func(operation string, next http.Handler) http.Handler
	HTTPNotFoundHandler          http.Handler
	HTTPMethodNotAllowedHandler  http.Handler
	ReadinessCheck               func(context.Context) error
	ReadinessTimeout             time.Duration
	RegisterObservableOperations func(kind string, operations []string)
}

// UserEndpoints is an optional, fully validated runtime assembled before listening.
type UserEndpoints struct {
	ScopeManagement               *ScopeManagementService
	PasswordManagement            *PasswordManagementService
	PasswordLogin                 *PasswordLoginService
	CredentialManagement          *CredentialManagementService
	SessionManagement             *SessionManagementService
	DeveloperManagement           *DeveloperManagementService
	PlatformAdministrator         *PlatformAdministratorService
	PlatformAdministratorRoster   *PlatformAdministratorRosterService
	AcademicYearPolicy            *AcademicYearPolicyService
	ApplicationOperations         *ApplicationOperationsPermissionService
	ApplicationPermission         *ApplicationPermissionService
	ReviewHistoryPermission       *ReviewHistoryPermissionService
	ScriptPermission              *ScriptPermissionService
	ManagedUserSearch             *ManagedUserSearchService
	ManagedUserLookup             *ManagedUserLookupService
	ManagedUserDirectory          *ManagedUserDirectoryService
	PersonnelGovernance           *PersonnelGovernanceService
	ApplicationUserStorage        *ApplicationUserStorageService
	AccountManagement             *AccountManagementService
	DeveloperApplication          *DeveloperApplicationService
	EmailBinding                  *EmailBindingService
	EmailAccount                  *EmailAccountService
	EmailLogin                    *EmailLoginService
	CampusCertification           *CampusCertificationService
	Reviewer                      *ReviewerPermissionService
	IdentityIssuance              *UserIdentityService
	Authentication                *AuthenticationService
	Profile                       *UserProfileServer
	ProfileIdentity               middleware.Middleware
	SessionIdentity               middleware.Middleware
	MaxAuthenticationMessageBytes int
}

// ServicePrefix belongs to Gateway routing, never to Proto HTTP annotations.
const ServicePrefix = "/auth-center"

type Servers struct {
	HTTP       *khttp.Server
	GRPC       *kgrpc.Server
	Background kt.Server
}

// NewServers validates the shared runtime before assembling both transports.
func NewServers(
	configuration ServerConfig,
	verifier *ServiceIdentityVerifier,
	service *ScopeCatalogService,
	developerStatusService *DeveloperStatusService,
	systemPrincipalService *SystemPrincipalService,
) (*Servers, error) {
	if strings.TrimSpace(configuration.HTTPAddr) == "" {
		return nil, errors.New("HTTP address is required")
	}
	if configuration.GRPCAddr == "" {
		return nil, errors.New("gRPC address is required")
	}
	if service == nil {
		return nil, errors.New("scope catalog service is required")
	}
	if developerStatusService == nil {
		return nil, errors.New("developer status service is required")
	}
	if verifier == nil {
		return nil, errors.New("service identity verifier is required")
	}
	if systemPrincipalService == nil {
		return nil, errors.New("system principal service is required")
	}
	if endpoints := configuration.UserEndpoints; endpoints != nil {
		if endpoints.Authentication == nil || endpoints.Profile == nil || endpoints.ProfileIdentity == nil || endpoints.SessionIdentity == nil || endpoints.MaxAuthenticationMessageBytes <= 0 {
			return nil, errors.New("complete user endpoint runtime is required")
		}
	}

	httpServer := newHTTPServer(configuration, verifier)
	grpcServer := newGRPCServer(configuration, verifier, service, developerStatusService, systemPrincipalService)
	registerObservableOperations(configuration.RegisterObservableOperations, httpServer, grpcServer)
	return &Servers{HTTP: httpServer, GRPC: grpcServer, Background: configuration.Background}, nil
}

// Covers the bounded password executor queue (2s), App proof coordination (5s)
// and final fenced transactions. Caller deadlines may still be shorter. Never
// inherit Kratos' 1s default for password-bearing commands.
const authRequestTimeout = 15 * time.Second

func newGRPCServer(
	configuration ServerConfig,
	verifier *ServiceIdentityVerifier,
	service *ScopeCatalogService,
	developerStatusService *DeveloperStatusService,
	systemPrincipalService *SystemPrincipalService,
) *kgrpc.Server {
	options := []kgrpc.ServerOption{kgrpc.Address(configuration.GRPCAddr), kgrpc.Timeout(authRequestTimeout)}
	serverMiddleware := make([]middleware.Middleware, 0, 2)
	if configuration.ObservabilityMiddleware != nil {
		serverMiddleware = append(serverMiddleware, configuration.ObservabilityMiddleware)
	}
	if endpoints := configuration.UserEndpoints; endpoints != nil {
		serverMiddleware = append(serverMiddleware, userEndpointAuthenticationMiddleware(verifier, endpoints.ProfileIdentity, endpoints.SessionIdentity, true, endpoints.MaxAuthenticationMessageBytes))
		options = append(options,
			kgrpc.Options(grpc.ForceServerCodec(NewProfileStrictCodec(endpoints.MaxAuthenticationMessageBytes)), grpc.MaxRecvMsgSize(max(profiledomain.MaxMessageBytes, endpoints.MaxAuthenticationMessageBytes))),
		)
	} else {
		serverMiddleware = append(serverMiddleware, userEndpointAuthenticationMiddleware(verifier, nil, nil, false))
	}
	options = append(options, kgrpc.Middleware(serverMiddleware...))
	server := kgrpc.NewServer(options...)
	if configuration.ApplicationClosure != nil {
		applicationclosurepb.RegisterApplicationClosureServiceServer(server, configuration.ApplicationClosure)
	}
	if configuration.ApplicationCloseReauth != nil {
		closurereauthpb.RegisterApplicationCloseReauthServiceServer(server, configuration.ApplicationCloseReauth)
	}
	if configuration.AccountClosure != nil {
		closurepb.RegisterAccountClosureServiceServer(server, configuration.AccountClosure)
	}
	if configuration.OwnerExitDecision != nil {
		ownerpb.RegisterAccountOwnerExitDecisionServiceServer(server, configuration.OwnerExitDecision)
	}
	if configuration.DeveloperWithdrawal != nil {
		withdrawalpb.RegisterDeveloperWithdrawalServiceServer(server, configuration.DeveloperWithdrawal)
	}
	if configuration.OAuthGrant != nil {
		gp.RegisterOAuthGrantServiceServer(server, configuration.OAuthGrant)
	}
	if configuration.OAuthDelegation != nil {
		dp.RegisterOAuthDelegationServiceServer(server, configuration.OAuthDelegation)
	}
	if configuration.ScriptScopeSource != nil {
		scriptssourcepb.RegisterScriptScopeSourceServiceServer(server, configuration.ScriptScopeSource)
	}
	emailService := NewEmailBindingService(nil)
	if endpoints := configuration.UserEndpoints; endpoints != nil && endpoints.EmailBinding != nil {
		emailService = endpoints.EmailBinding
	}
	emailv1.RegisterEmailBindingServiceServer(server, emailService)
	emailAccount := NewEmailAccountService(nil)
	if e := configuration.UserEndpoints; e != nil && e.EmailAccount != nil {
		emailAccount = e.EmailAccount
	}
	emailaccountv3.RegisterEmailAccountServiceServer(server, emailAccount)
	loginService := NewEmailLoginService(nil, 16*1024)
	if endpoints := configuration.UserEndpoints; endpoints != nil && endpoints.EmailLogin != nil {
		loginService = endpoints.EmailLogin
	}
	emailloginv1.RegisterEmailLoginServiceServer(server, loginService)
	campusService := NewCampusCertificationService(nil)
	if endpoints := configuration.UserEndpoints; endpoints != nil && endpoints.CampusCertification != nil {
		campusService = endpoints.CampusCertification
	}
	campuspb.RegisterCampusCertificationServiceServer(server, campusService)
	if endpoints := configuration.UserEndpoints; endpoints != nil {
		if endpoints.PasswordManagement != nil {
			passwordpb.RegisterPasswordManagementServiceServer(server, endpoints.PasswordManagement)
		}
		if endpoints.PasswordLogin != nil {
			passwordloginpb.RegisterPasswordLoginServiceServer(server, endpoints.PasswordLogin)
		}
		if endpoints.SessionManagement != nil {
			// Credential management uses its own no-touch authentication, not the
			// ordinary Session middleware that updates LRU.
			sessionmanagementpb.RegisterSessionManagementServiceServer(server, endpoints.SessionManagement)
		}
		if endpoints.CredentialManagement != nil {
			credentialpb.RegisterCredentialManagementServiceServer(server, endpoints.CredentialManagement)
		}
		if endpoints.DeveloperApplication != nil {
			developerapplicationpb.RegisterDeveloperApplicationServiceServer(server, endpoints.DeveloperApplication)
		}
		if endpoints.PlatformAdministrator != nil {
			adminpb.RegisterPlatformAdministratorServiceServer(server, endpoints.PlatformAdministrator)
		}
		if endpoints.PlatformAdministratorRoster != nil {
			adminpb.RegisterPlatformAdministratorRosterServiceServer(server, endpoints.PlatformAdministratorRoster)
		}
		if endpoints.AcademicYearPolicy != nil {
			academicyearpb.RegisterAcademicYearPolicyServiceServer(server, endpoints.AcademicYearPolicy)
		}
		if endpoints.ScopeManagement != nil {
			scopemanagementpb.RegisterScopeManagementServiceServer(server, endpoints.ScopeManagement)
		}
		if endpoints.ApplicationOperations != nil {
			applicationoperationspb.RegisterApplicationOperationsPermissionServiceServer(server, endpoints.ApplicationOperations)
		}
		if endpoints.ApplicationPermission != nil {
			applicationpermissionpb.RegisterApplicationPermissionManagementServiceServer(server, endpoints.ApplicationPermission)
		}
		if endpoints.ReviewHistoryPermission != nil {
			reviewhistorypb.RegisterReviewHistoryPermissionManagementServiceServer(server, endpoints.ReviewHistoryPermission)
		}
		if endpoints.ScriptPermission != nil {
			scriptpermissionpb.RegisterScriptPermissionServiceServer(server, endpoints.ScriptPermission)
		}
		if endpoints.ManagedUserSearch != nil {
			managedusersearchpb.RegisterManagedUserSearchServiceServer(server, endpoints.ManagedUserSearch)
		}
		if endpoints.ManagedUserLookup != nil {
			managedusersearchpb.RegisterManagedUserLookupServiceServer(server, endpoints.ManagedUserLookup)
		}
		if endpoints.ManagedUserDirectory != nil {
			managedusersearchpb.RegisterManagedUserDirectoryServiceServer(server, endpoints.ManagedUserDirectory)
		}
		if endpoints.PersonnelGovernance != nil {
			managedusersearchpb.RegisterPersonnelGovernanceQueryServiceServer(server, endpoints.PersonnelGovernance)
		}
		if endpoints.ApplicationUserStorage != nil {
			applicationuserstoragepb.RegisterApplicationUserStorageServiceServer(server, endpoints.ApplicationUserStorage)
		}
		if endpoints.AccountManagement != nil {
			accountpb.RegisterAccountManagementServiceServer(server, endpoints.AccountManagement)
		}
		if endpoints.DeveloperManagement != nil {
			developermanagementpb.RegisterDeveloperManagementServiceServer(server, endpoints.DeveloperManagement)
		}
		authv1.RegisterAuthenticationServiceServer(server, endpoints.Authentication)
		profilev1.RegisterUserProfileServiceServer(server, endpoints.Profile)
		if endpoints.Reviewer != nil {
			reviewerpb.RegisterReviewerPermissionServiceServer(server, endpoints.Reviewer)
		}
		if endpoints.IdentityIssuance != nil {
			identityv1.RegisterUserIdentityServiceServer(server, endpoints.IdentityIssuance)
		}
	}
	catalogService := *service
	catalogService.Items = configuration.ScopeItems
	scopecatalogv1.RegisterScopeCatalogServer(server, &catalogService)
	developerstatusv1.RegisterDeveloperStatusDirectoryServer(server, developerStatusService)
	if configuration.ProfileReviewActorHandles != nil {
		reviewactorpb.RegisterProfileReviewActorHandleDirectoryServer(server, configuration.ProfileReviewActorHandles)
	}
	systemprincipalv1.RegisterSystemPrincipalDirectoryServer(server, systemPrincipalService)
	return server
}

// Only user entry points get HTTP bindings. Internal service methods (including
// Session-to-JWS issuance) deliberately have no HTTP registration.
func newHTTPServer(configuration ServerConfig, verifier *ServiceIdentityVerifier) *khttp.Server {
	notFoundHandler := configuration.HTTPNotFoundHandler
	if notFoundHandler == nil {
		notFoundHandler = http.NotFoundHandler()
	}
	methodNotAllowedHandler := configuration.HTTPMethodNotAllowedHandler
	if methodNotAllowedHandler == nil {
		methodNotAllowedHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		})
	}
	options := []khttp.ServerOption{
		khttp.Address(configuration.HTTPAddr),
		khttp.Timeout(authRequestTimeout),
		khttp.Filter(func(next http.Handler) http.Handler {
			ordinary := authHTTPFilter(next)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if configuration.OAuth != nil && configuration.OAuth.Handles(r) {
					handler := http.Handler(configuration.OAuth)
					if configuration.DirectHTTPMiddleware != nil {
						handler = configuration.DirectHTTPMiddleware(configuration.OAuth.ObservableOperation(r), handler)
					}
					handler.ServeHTTP(w, r)
					return
				}
				ordinary.ServeHTTP(w, r)
			})
		}),
		khttp.ResponseEncoder(authHTTPResponseEncoder),
		khttp.ErrorEncoder(authHTTPErrorEncoder),
		khttp.NotFoundHandler(notFoundHandler),
		khttp.MethodNotAllowedHandler(methodNotAllowedHandler),
	}
	endpoints := configuration.UserEndpoints
	httpMiddleware := make([]middleware.Middleware, 0, 2)
	if configuration.ObservabilityMiddleware != nil {
		httpMiddleware = append(httpMiddleware, configuration.ObservabilityMiddleware)
	}
	if endpoints != nil {
		httpMiddleware = append(httpMiddleware, userEndpointAuthenticationMiddleware(verifier, endpoints.ProfileIdentity, endpoints.SessionIdentity, true, endpoints.MaxAuthenticationMessageBytes))
		options = append(options,
			khttp.RequestDecoder(authHTTPDecoder(endpoints.MaxAuthenticationMessageBytes)),
		)
	}
	if len(httpMiddleware) != 0 {
		options = append(options, khttp.Middleware(httpMiddleware...))
	}
	server := khttp.NewServer(options...)
	registerHTTPHealth(server, configuration.ReadinessCheck, configuration.ReadinessTimeout, configuration.DirectHTTPMiddleware)
	if configuration.ApplicationCloseReauth != nil {
		closurereauthpb.RegisterApplicationCloseReauthServiceHTTPServer(server, configuration.ApplicationCloseReauth)
	}
	if configuration.AccountClosure != nil {
		closurepb.RegisterAccountClosureServiceHTTPServer(server, configuration.AccountClosure)
	}
	if configuration.DeveloperWithdrawal != nil {
		withdrawalpb.RegisterDeveloperWithdrawalServiceHTTPServer(server, configuration.DeveloperWithdrawal)
	}
	if configuration.OAuthGrant != nil {
		gp.RegisterOAuthGrantServiceHTTPServer(server, configuration.OAuthGrant)
	}
	if endpoints != nil {
		if endpoints.CampusCertification != nil {
			// The v3 service has an exact DIRECT allowlist, not a package wildcard.
			campuspb.RegisterCampusCertificationServiceHTTPServer(server, endpoints.CampusCertification)
		}
		if endpoints.PasswordManagement != nil {
			passwordpb.RegisterPasswordManagementServiceHTTPServer(server, endpoints.PasswordManagement)
		}
		if endpoints.PasswordLogin != nil {
			passwordloginpb.RegisterPasswordLoginServiceHTTPServer(server, endpoints.PasswordLogin)
		}
		if endpoints.EmailAccount != nil {
			emailaccountv3.RegisterEmailAccountServiceHTTPServer(server, endpoints.EmailAccount)
		}
		if endpoints.EmailLogin != nil {
			emailloginv1.RegisterEmailLoginServiceHTTPServer(server, endpoints.EmailLogin)
		}
		if endpoints.EmailBinding != nil {
			emailv1.RegisterEmailBindingServiceHTTPServer(server, endpoints.EmailBinding)
		}
		if endpoints.SessionManagement != nil {
			sessionmanagementpb.RegisterSessionManagementServiceHTTPServer(server, endpoints.SessionManagement)
		}
		if endpoints.CredentialManagement != nil {
			credentialpb.RegisterCredentialManagementServiceHTTPServer(server, endpoints.CredentialManagement)
		}
		if endpoints.DeveloperApplication != nil {
			developerapplicationpb.RegisterDeveloperApplicationServiceHTTPServer(server, endpoints.DeveloperApplication)
		}
		if endpoints.PlatformAdministrator != nil {
			adminpb.RegisterPlatformAdministratorServiceHTTPServer(server, endpoints.PlatformAdministrator)
		}
		if endpoints.PlatformAdministratorRoster != nil {
			adminpb.RegisterPlatformAdministratorRosterServiceHTTPServer(server, endpoints.PlatformAdministratorRoster)
		}
		if endpoints.AcademicYearPolicy != nil {
			academicyearpb.RegisterAcademicYearPolicyServiceHTTPServer(server, endpoints.AcademicYearPolicy)
		}
		if endpoints.ScopeManagement != nil {
			scopemanagementpb.RegisterScopeManagementServiceHTTPServer(server, endpoints.ScopeManagement)
		}
		if endpoints.ApplicationOperations != nil {
			applicationoperationspb.RegisterApplicationOperationsPermissionServiceHTTPServer(server, endpoints.ApplicationOperations)
		}
		if endpoints.ApplicationPermission != nil {
			applicationpermissionpb.RegisterApplicationPermissionManagementServiceHTTPServer(server, endpoints.ApplicationPermission)
		}
		if endpoints.ReviewHistoryPermission != nil {
			reviewhistorypb.RegisterReviewHistoryPermissionManagementServiceHTTPServer(server, endpoints.ReviewHistoryPermission)
		}
		if endpoints.ScriptPermission != nil {
			scriptpermissionpb.RegisterScriptPermissionServiceHTTPServer(server, endpoints.ScriptPermission)
		}
		if endpoints.ManagedUserSearch != nil {
			managedusersearchpb.RegisterManagedUserSearchServiceHTTPServer(server, endpoints.ManagedUserSearch)
		}
		if endpoints.ManagedUserLookup != nil {
			managedusersearchpb.RegisterManagedUserLookupServiceHTTPServer(server, endpoints.ManagedUserLookup)
		}
		if endpoints.ManagedUserDirectory != nil {
			managedusersearchpb.RegisterManagedUserDirectoryServiceHTTPServer(server, endpoints.ManagedUserDirectory)
		}
		if endpoints.PersonnelGovernance != nil {
			managedusersearchpb.RegisterPersonnelGovernanceQueryServiceHTTPServer(server, endpoints.PersonnelGovernance)
		}
		if endpoints.ApplicationUserStorage != nil {
			applicationuserstoragepb.RegisterApplicationUserStorageServiceHTTPServer(server, endpoints.ApplicationUserStorage)
		}
		if endpoints.AccountManagement != nil {
			accountpb.RegisterAccountManagementServiceHTTPServer(server, endpoints.AccountManagement)
		}
		if endpoints.DeveloperManagement != nil {
			developermanagementpb.RegisterDeveloperManagementServiceHTTPServer(server, endpoints.DeveloperManagement)
		}
		authv1.RegisterAuthenticationServiceHTTPServer(server, endpoints.Authentication)
		profilev1.RegisterUserProfileServiceHTTPServer(server, endpoints.Profile)
		if endpoints.Reviewer != nil {
			reviewerpb.RegisterReviewerPermissionServiceHTTPServer(server, endpoints.Reviewer)
		}
	}
	return server
}

// None of these commands accept query fields. Prevent generated query binding
// from overwriting JSON, and never allow credentials to be supplied in a URL.
func authHTTPFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/v1/users/me/application-operation-capabilities" || scriptPermissionHTTPPath(r.URL.Path) || managedUserSearchHTTPPath(r.URL.Path) || managedUserLookupHTTPPath(r.URL.Path) || managedUserDirectoryHTTPPath(r.URL.Path) || isPlatformAdministratorRosterPath(r.URL.Path) || personnelGovernanceHTTPPath(r.URL.Path) || applicationPermissionHTTPPath(r.URL.Path) || reviewHistoryPermissionHTTPPath(r.URL.Path) {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			authHTTPErrorEncoder(w, r, invalidHTTPInput(r))
			return
		}
		if r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
			authHTTPErrorEncoder(w, r, kerrors.New(415, "UNSUPPORTED_CONTENT_ENCODING", "content encoding is unsupported"))
			return
		}
		// GET and DELETE have no request body, including chunked bodies.
		if r.Method == http.MethodGet || r.Method == http.MethodDelete {
			if r.Body != nil {
				data, err := io.ReadAll(io.LimitReader(r.Body, 1))
				if err != nil || len(data) != 0 {
					authHTTPErrorEncoder(w, r, invalidHTTPInput(r))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func authHTTPDecoder(authenticationLimit int) khttp.DecodeRequestFunc {
	return func(r *http.Request, value any) error {
		limit := authenticationLimit
		if credentialManagementRequest(value) != nil || passwordRequest(value) != nil {
			limit = min(limit, 16384)
		}
		switch value.(type) {
		case *sessionmanagementpb.ListOwnSessionsRequest, *sessionmanagementpb.RevokeOwnSessionsRequest:
			limit = sessionManagementLimit
		case *closurepb.BeginAccountClosureRequest, *closurepb.PrepareAccountClosureRequest, *closurepb.ConfirmAccountClosureRequest, *closurepb.CancelAccountClosureRequest, *closurepb.GetAccountClosureRequest:
			limit = closureMessageLimit
		case *withdrawalpb.PrepareDeveloperWithdrawalRequest, *withdrawalpb.ConfirmDeveloperWithdrawalRequest, *withdrawalpb.CancelDeveloperWithdrawalRequest, *withdrawalpb.GetDeveloperWithdrawalRequest:
			limit = 16 * 1024
		case *developermanagementpb.ManageDeveloperStatusRequest, *developermanagementpb.GetManagedDeveloperStatusRequest:
			limit = min(limit, 16*1024)
		case *adminpb.ManagePlatformAdministratorRequest, *adminpb.GetPlatformAdministratorRequest, *adminpb.ListPlatformAdministratorsRequest:
			limit = min(limit, 16*1024)
		case *academicyearpb.GetAcademicYearScheduleRequest, *academicyearpb.UpdateNextAcademicYearRolloverRequest:
			limit = min(limit, 16*1024)
		case *applicationoperationspb.ManageApplicationOperationsPermissionRequest, *applicationoperationspb.GetApplicationOperationsPermissionsRequest:
			limit = min(limit, 16*1024)
		case *managedusersearchpb.SearchUsersRequest, *managedusersearchpb.LookupUsersRequest, *managedusersearchpb.SearchDirectoryRequest:
			limit = min(limit, 16*1024)
		case *managedusersearchpb.ListPersonnelRequest, *applicationpermissionpb.GetApplicationPermissionsRequest, *applicationpermissionpb.ManageApplicationPermissionRequest, *reviewhistorypb.GetReviewHistoryPermissionsRequest, *reviewhistorypb.ManageReviewHistoryPermissionRequest:
			limit = 16 * 1024
		case *scriptpermissionpb.GetScriptPermissionsRequest, *scriptpermissionpb.ManageScriptPermissionRequest:
			limit = min(limit, 16*1024)
		case *accountpb.ManageUserAccountStatusRequest, *accountpb.GetUserAccountStatusRequest:
			limit = 16 * 1024
		}
		if _, ok := value.(*profilev1.EditOwnProfileRequest); ok {
			limit = profiledomain.MaxMessageBytes
		}
		if scopeManagementRequest(value) != nil {
			limit = scopeManagementMessageLimit
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			return kerrors.New(415, "UNSUPPORTED_CONTENT_TYPE", "application/json is required")
		}
		if r.Body == nil {
			return invalidHTTPInput(r)
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
		if len(data) > limit {
			return oversizedHTTPInput(r)
		}
		if err != nil {
			return invalidHTTPInput(r)
		}
		if _, ok := value.(*profilev1.EditOwnProfileRequest); ok {
			if err := validateProfileJSON(data); err != nil {
				return err
			}
		}
		if err := validateEmailAccountJSON(data, value); err != nil {
			return err
		}
		if !managedUserDirectoryJSON(data, value) || !personnelGovernanceJSON(data, value) || !applicationPermissionJSON(data, value) || !reviewHistoryPermissionJSON(data, value) {
			return invalidHTTPInput(r)
		}
		if !managedUserLookupJSON(data, value) {
			return invalidHTTPInput(r)
		}
		if !managedUserSearchJSON(data, value) {
			return invalidHTTPInput(r)
		}
		if !passwordJSON(data, value) {
			return invalidHTTPInput(r)
		}
		if !dangerProofJSON(data, value) {
			return invalidDangerProofInput(value)
		}
		if err := validateSessionManagementJSON(data, value); err != nil {
			return err
		}
		if err := validateCredentialManagementJSON(data, value); err != nil {
			return err
		}
		if err := validateScopeManagementJSON(data, value); err != nil {
			return err
		}
		message, ok := value.(proto.Message)
		if !ok {
			return invalidHTTPInput(r)
		}
		// ProtoJSON rejects unknown fields, duplicate fields and conflicting oneof
		// branches. Do not use Kratos' permissive global JSON codec for input.
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(data, message); err != nil {
			return invalidHTTPInput(r)
		}
		return nil
	}
}

func invalidHTTPInput(r *http.Request) error {
	reason := "INVALID_LOGIN_INPUT"
	switch {
	case passwordManagementHTTPPath(r.URL.Path), passwordLoginHTTPPath(r.URL.Path):
		reason = "INVALID_PASSWORD_REQUEST"
	case credentialManagementHTTPPath(r.URL.Path):
		reason = "INVALID_CREDENTIAL_MANAGEMENT_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/application-close-reauth"):
		reason = "ERROR_REASON_INVALID_APPLICATION_CLOSE_REAUTH_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/users/me/campus-certification"):
		reason = "INVALID_CAMPUS_CERTIFICATION_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/users/me/sessions:"):
		reason = "INVALID_SESSION_MANAGEMENT_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/account-closures:"):
		reason = "ACCOUNT_CLOSURE_INVALID_REQUEST"
	case r.URL.Path == "/v1/developers:manage-status" || r.URL.Path == "/v1/developers:get-managed-status":
		reason = "INVALID_DEVELOPER_MANAGEMENT_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/users/me/developer-withdrawal:"):
		reason = "INVALID_DEVELOPER_WITHDRAWAL_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/platform-administrators:"):
		reason = "INVALID_PLATFORM_ADMIN_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/academic-year-policy/"):
		reason = "INVALID_ACADEMIC_YEAR_POLICY_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/scope-catalog"):
		reason = "INVALID_SCOPE_MANAGEMENT_REQUEST"
	case managedUserDirectoryHTTPPath(r.URL.Path):
		reason = "INVALID_MANAGED_USER_DIRECTORY_REQUEST"
	case personnelGovernanceHTTPPath(r.URL.Path):
		reason = personnelInvalidRequest
	case applicationPermissionHTTPPath(r.URL.Path):
		reason = "INVALID_APPLICATION_PERMISSION_REQUEST"
	case reviewHistoryPermissionHTTPPath(r.URL.Path):
		reason = "INVALID_REVIEW_HISTORY_PERMISSION_REQUEST"
	case managedUserLookupHTTPPath(r.URL.Path):
		reason = "INVALID_MANAGED_USER_LOOKUP_REQUEST"
	case managedUserSearchHTTPPath(r.URL.Path):
		reason = "INVALID_MANAGED_USER_SEARCH_REQUEST"
	case scriptPermissionHTTPPath(r.URL.Path):
		reason = "INVALID_SCRIPT_PERMISSION_REQUEST"
	case strings.Contains(r.URL.Path, "/application-operation-permissions"), r.URL.Path == "/v1/users/me/application-operation-capabilities":
		reason = "INVALID_APPLICATION_OPERATIONS_PERMISSION_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/users/me/application-grants"):
		reason = "OAUTH_INVALID_REQUEST"
	case developerApplicationHTTPPath(r.URL.Path):
		reason = "INVALID_DEVELOPER_APPLICATION_REQUEST"
	case strings.HasPrefix(r.URL.Path, "/v1/email-logins"):
		reason = "INVALID_EMAIL_LOGIN_REQUEST"
	case emailAccountHTTPPath(r.URL.Path), emailHTTPPath(r.URL.Path):
		reason = "INVALID_EMAIL_REQUEST"
	case strings.HasSuffix(r.URL.Path, "/reviewer-permission"), strings.Contains(r.URL.Path, "/application-review-permissions"):
		reason = "INVALID_REVIEWER_PERMISSION_INPUT"
	case strings.HasPrefix(r.URL.Path, "/v1/registrations"):
		reason = "INVALID_REGISTRATION_INPUT"
	case r.URL.Path == "/v1/users/me/profile" || r.URL.Path == "/v1/user-profile-schema":
		reason = "INVALID_USER_PROFILE_EDIT"
	case r.URL.Path == "/v1/sessions/current":
		reason = ReasonInvalidSessionToken
	case strings.HasPrefix(r.URL.Path, "/v1/users/me/credentials/"):
		reason = "INVALID_CREDENTIAL_ID"
	}
	if r.URL.Path == "/v1/user-accounts:get-status" || r.URL.Path == "/v1/user-accounts:manage-status" {
		reason = "INVALID_ACCOUNT_STATUS_REQUEST"
	}
	return kerrors.BadRequest(reason, "invalid request")
}

func oversizedHTTPInput(r *http.Request) error {
	if passwordManagementHTTPPath(r.URL.Path) || passwordLoginHTTPPath(r.URL.Path) {
		return transportStatus(codes.ResourceExhausted, "PASSWORD_REQUEST_TOO_LARGE", "password request is too large")
	}
	if credentialManagementHTTPPath(r.URL.Path) {
		return credentialManagementTooLarge()
	}
	if strings.HasPrefix(r.URL.Path, "/v1/users/me/sessions:") {
		return invalidHTTPInput(r)
	}
	reason := "AUTHENTICATION_INPUT_TOO_LARGE"
	if applicationPermissionHTTPPath(r.URL.Path) {
		reason = applicationPermissionTooLarge
	}
	if reviewHistoryPermissionHTTPPath(r.URL.Path) {
		reason = reviewHistoryPermissionTooLarge
	}
	if managedUserSearchHTTPPath(r.URL.Path) || managedUserLookupHTTPPath(r.URL.Path) || managedUserDirectoryHTTPPath(r.URL.Path) || personnelGovernanceHTTPPath(r.URL.Path) {
		reason = "MANAGED_USER_SEARCH_REQUEST_TOO_LARGE"
	}
	if strings.HasPrefix(r.URL.Path, "/v1/scope-catalog") {
		reason = "SCOPE_MANAGEMENT_REQUEST_TOO_LARGE"
	}
	if strings.HasPrefix(r.URL.Path, "/v1/users/me/campus-certification") {
		reason = "CAMPUS_CERTIFICATION_REQUEST_TOO_LARGE"
	}
	if strings.HasPrefix(r.URL.Path, "/v1/users/me/developer-withdrawal:") {
		reason = "DEVELOPER_WITHDRAWAL_REQUEST_TOO_LARGE"
	}
	if developerApplicationHTTPPath(r.URL.Path) {
		reason = "DEVELOPER_APPLICATION_REQUEST_TOO_LARGE"
	}
	if emailAccountHTTPPath(r.URL.Path) || emailHTTPPath(r.URL.Path) {
		reason = "EMAIL_REQUEST_TOO_LARGE"
	}
	if strings.HasPrefix(r.URL.Path, "/v1/email-logins") {
		reason = "EMAIL_LOGIN_REQUEST_TOO_LARGE"
	}
	if strings.HasPrefix(r.URL.Path, "/v1/registrations") {
		reason = "REGISTRATION_INPUT_TOO_LARGE"
	}
	if r.URL.Path == "/v1/users/me/profile" {
		reason = profiledomain.ErrLimit.Error()
	}
	return kerrors.New(http.StatusRequestEntityTooLarge, reason, "request is too large")
}

func authHTTPResponseEncoder(w http.ResponseWriter, r *http.Request, value any) error {
	w.Header().Set("Cache-Control", "no-store")
	switch value.(type) {
	case *applicationoperationspb.OwnApplicationOperationsPermissions, *scriptpermissionpb.ScriptPermissions, *managedusersearchpb.SearchUsersResponse, *managedusersearchpb.LookupUsersResponse, *managedusersearchpb.SearchDirectoryResponse, *adminpb.PlatformAdministratorRosterPage, *managedusersearchpb.ListPersonnelResponse, *applicationpermissionpb.ApplicationPermissions, *applicationpermissionpb.ApplicationPermissionChanged, *reviewhistorypb.ReviewHistoryPermissions, *reviewhistorypb.ReviewHistoryPermissionChanged, *reviewhistorypb.OwnReviewWorkspacePermissions:
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "application/json")
		data, err := (protojson.MarshalOptions{EmitUnpopulated: true}).Marshal(value.(proto.Message))
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	switch value.(type) {
	case *authv1.UserRegistrationResult, *authv1.SessionEstablished, *emailloginv1.EmailLoginResult:
		w.WriteHeader(http.StatusCreated)
	}
	return khttp.DefaultResponseEncoder(w, r, value)
}

func authHTTPErrorEncoder(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/v1/users/me/application-operation-capabilities" || scriptPermissionHTTPPath(r.URL.Path) || managedUserSearchHTTPPath(r.URL.Path) || managedUserLookupHTTPPath(r.URL.Path) || managedUserDirectoryHTTPPath(r.URL.Path) || isPlatformAdministratorRosterPath(r.URL.Path) || personnelGovernanceHTTPPath(r.URL.Path) || applicationPermissionHTTPPath(r.URL.Path) || reviewHistoryPermissionHTTPPath(r.URL.Path) {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	converted := kerrors.FromError(err)
	// RESOURCE_EXHAUSTED covers both rate limiting (429) and payload limits
	// (413); the UC's stable reason determines which HTTP status applies.
	switch converted.Reason {
	case "SCRIPT_PERMISSION_GRANT_BLOCKED", "APPLICATION_PERMISSION_GRANT_BLOCKED":
		converted.Code = http.StatusConflict
	case applicationPermissionTooLarge, reviewHistoryPermissionTooLarge, "MANAGED_USER_SEARCH_REQUEST_TOO_LARGE", "SCOPE_MANAGEMENT_REQUEST_TOO_LARGE", "PASSWORD_REQUEST_TOO_LARGE", "CREDENTIAL_MANAGEMENT_REQUEST_TOO_LARGE", "DEVELOPER_WITHDRAWAL_REQUEST_TOO_LARGE", "DEVELOPER_APPLICATION_REQUEST_TOO_LARGE", "EMAIL_LOGIN_REQUEST_TOO_LARGE", "EMAIL_REQUEST_TOO_LARGE", "REGISTRATION_INPUT_TOO_LARGE", "AUTHENTICATION_INPUT_TOO_LARGE", profiledomain.ErrLimit.Error():
		converted.Code = http.StatusRequestEntityTooLarge
	case "SCOPE_CHANGE_BLOCKED", "SCOPE_CATALOG_REVISION_EXHAUSTED", "DEVELOPER_RESTORE_BLOCKED", "DEVELOPER_REVISION_EXHAUSTED", "ACCOUNT_REVISION_EXHAUSTED", "PLATFORM_ADMIN_GRANT_BLOCKED", "APPLICATION_OPERATIONS_PERMISSION_GRANT_BLOCKED", "LAST_PLATFORM_ADMIN_REQUIRED", "PERMISSION_REVISION_EXHAUSTED", "ACADEMIC_YEAR_ROLLOVER_NOT_FUTURE", "ACADEMIC_YEAR_POLICY_REVISION_EXHAUSTED", "ACADEMIC_YEAR_RANGE_EXHAUSTED":
		converted.Code = http.StatusConflict
	case "DEVELOPER_HANDLE_CHANGE_NOT_ALLOWED", "DEVELOPER_EMAIL_REQUIRED", "EMAIL_FLOW_MISMATCH", profiledomain.ErrExhausted.Error():
		converted.Code = http.StatusConflict
	case "CODEC":
		converted = kerrors.FromError(invalidHTTPInput(r))
	}
	if retry := converted.Metadata["retryAfterSeconds"]; retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	khttp.DefaultErrorEncoder(w, r, converted)
}

// ProtoJSON ordinarily treats null lists/fields as absent. UC005 explicitly
// rejects null edit structure, so preserve that distinction before decoding.
func validateProfileJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return profileError(profiledomain.ErrInvalidEdit)
	}
	revision, ok := fields["expectedRevision"]
	if !ok {
		revision, ok = fields["expected_revision"]
	}
	if !ok {
		return profileError(profiledomain.ErrInvalidRevision)
	}
	var probe profilev1.EditOwnProfileRequest
	if (protojson.UnmarshalOptions{}).Unmarshal(append(append([]byte(`{"expectedRevision":`), revision...), '}'), &probe) != nil || probe.ExpectedRevision == nil || probe.GetExpectedRevision() <= 0 {
		return profileError(profiledomain.ErrInvalidRevision)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil || token == nil {
			return profileError(profiledomain.ErrInvalidEdit)
		}
	}
}

func emailHTTPPath(path string) bool {
	return path == "/v1/users/me/email-binding" || path == "/v1/email-bindings" || strings.HasPrefix(path, "/v1/email-bindings/")
}

func developerApplicationHTTPPath(path string) bool {
	return path == "/v1/users/me/developer-application" || path == "/v1/users/me/developer-eligibility"
}
