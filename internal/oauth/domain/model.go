// Package domain owns OAuth authorization state independently of its wire and
// persistence representations. All mutations share Auth's transaction fence.
package domain

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	ErrRequest         = errors.New("invalid_request")
	ErrScope           = errors.New("invalid_scope")
	ErrClient          = errors.New("invalid_client")
	ErrGrant           = errors.New("invalid_grant")
	ErrToken           = errors.New("invalid_token")
	ErrInsufficient    = errors.New("insufficient_scope")
	ErrUnavailable     = errors.New("temporarily_unavailable")
	ErrLogin           = errors.New("login_required")
	ErrConsent         = errors.New("consent_required")
	ErrConflict        = errors.New("interaction_changed")
	ErrStorageConflict = errors.New("application_user_storage_conflict")
	ErrStorageLimit    = errors.New("application_user_storage_limit_exceeded")
	ErrNotFound        = errors.New("not_found")
)

type StorageConflict struct{ MinimumRevision int64 }

func (e StorageConflict) Error() string { return ErrStorageConflict.Error() }
func (e StorageConflict) Unwrap() error { return ErrStorageConflict }

type Scope struct {
	Name, Label, Description, Kind, Audience string
	ProfileField                             string `json:",omitempty"`
	ProfileValueType                         string `json:"-"`
	Enabled                                  bool
	SourceResourceID                         string `bson:",omitempty"`
	SourceRevision                           int64  `bson:",omitempty"`
	SourceTargetDigest                       string `bson:",omitempty"`
	Requestable                              bool   `bson:",omitempty"`
}
type Catalog struct {
	Revision    int64
	GeneratedAt time.Time
	Scopes      []Scope
}

// ValidMetadata keeps reserved scope names tied to their immutable disclosure
// meaning. Campus certification is never a resource or self-asserted profile.
func (s Scope) ValidMetadata() bool {
	protocol := Contains([]string{"openid", "email", "offline_access"}, s.Name)
	if protocol != (s.Kind == "PROTOCOL") || (s.Name == "campus.whut") != (s.Kind == "USERINFO_CAMPUS") {
		return false
	}
	switch s.Kind {
	case "PROTOCOL", "USERINFO_CAMPUS":
		return s.Audience == "" && s.ProfileField == "" && s.ProfileValueType == ""
	case "RESOURCE":
		return s.Audience != "" && s.ProfileField == "" && s.ProfileValueType == ""
	case "USERINFO_PROFILE":
		return s.Audience == "" && s.ProfileField != "" && s.Name == "profile."+s.ProfileField && ValidProfileValueType(s.ProfileValueType)
	default:
		return false
	}
}

func (c Catalog) Enabled(refresh bool) []string {
	var out []string
	for _, s := range c.Scopes {
		if s.Enabled && s.ValidMetadata() && (s.Kind != "PROTOCOL" || s.Name != "offline_access" || refresh) {
			out = append(out, s.Name)
		}
	}
	return Union(out)
}

// Channels are explicit security boundaries, never fallback priorities.
func ValidChannel(channel string) bool {
	return channel == "TEST" || channel == "STABLE" || channel == "GREY"
}

func ValidMembership(channel, testerID string) bool {
	return ValidChannel(channel) && (channel == "TEST" && testerID != "" || channel != "TEST" && testerID == "")
}

type Client struct {
	ID, ApplicationID, Type, Channel                             string
	RegistrationRevision, AuthorizationEpoch, CredentialRevision int64
}
type Runtime struct {
	Client                                               Client
	Major                                                int32
	AdminID, VersionID, ProfileID, DisplayName, TesterID string
	PublicationRevision                                  int64
	Redirects, Required, Optional                        []string
	ScriptBindings                                       []ScriptBinding
	ObservedAt, ValidUntil                               time.Time
}

func (r Runtime) Fresh(now time.Time) bool {
	return !r.ObservedAt.After(now) && r.ValidUntil.After(now) && r.ValidUntil.Sub(r.ObservedAt) > 0 && r.ValidUntil.Sub(r.ObservedAt) <= 5*time.Second
}
func (r Runtime) SameTuple(o Runtime) bool {
	return r.Client == o.Client && r.Major == o.Major && r.AdminID == o.AdminID && r.VersionID == o.VersionID && r.ProfileID == o.ProfileID && r.PublicationRevision == o.PublicationRevision && r.TesterID == o.TesterID && ScriptBindingsDigest(r.ScriptBindings) == ScriptBindingsDigest(o.ScriptBindings) && Subset(UnavailableScriptScopes(r.ScriptBindings), UnavailableScriptScopes(o.ScriptBindings)) && Subset(UnavailableScriptScopes(o.ScriptBindings), UnavailableScriptScopes(r.ScriptBindings))
}

type RedirectEntry struct {
	Channel, VersionID  string
	Major               int32
	PublicationRevision int64
}
type RedirectSnapshot struct {
	ApplicationID          string
	Entries                []RedirectEntry
	URIs                   []string
	ObservedAt, ValidUntil time.Time
}
type Session struct {
	AccountRevision            int64
	ID, AuthID                 string
	AuthenticatedAt, ExpiresAt time.Time
}
type User struct {
	AccountRevision                  int64
	AuthID, Email, DeveloperHandle   string
	EmailVerified, DeveloperApproved bool
}
type ProfileValue struct {
	Type     string
	Text     string
	Integer  int32
	Boolean  bool
	Strings  []string
	Academic *ProfileGrade
}
type ProfileGrade struct {
	Stage                         string
	Year, FinalYear, AcademicYear int32
	ConfirmedAt                   *time.Time
}
type ProfileEntry struct {
	Key   string
	Value ProfileValue
}
type Profile struct {
	Entries   []ProfileEntry
	Revision  int64
	UpdatedAt time.Time
}
type AuthorizationRequest struct {
	ClientID, RedirectURI, State, Nonce, Challenge, ChallengeMethod, Channel, Prompt string
	Major                                                                            int32
	Scopes                                                                           []string
	MaxAge                                                                           *int64
}
type Interaction struct {
	AccountRevision                                           int64
	ID, CSRFHash, Status, AuthID, SessionID, InitialSessionID string
	Request                                                   AuthorizationRequest
	Runtime                                                   Runtime
	GrantRevision                                             int64
	AuthenticatedAt, ExpiresAt                                time.Time
	Presentation                                              *ConsentPresentation
}
type Grant struct {
	ID, AuthID, ApplicationID, Channel, Status, DisplayName string
	Scopes                                                  []string
	Revision, RevocationEpoch                               int64
	CreatedAt, UpdatedAt                                    time.Time
}
type Code struct {
	AccountRevision                                                            int64
	Digest, AuthID, ClientID, GrantID, RedirectURI, Nonce, Challenge, FamilyID string
	Scopes                                                                     []string
	ScriptBindings                                                             []ScriptBinding
	Runtime                                                                    Runtime
	GrantRevision, GrantEpoch                                                  int64
	AuthenticatedAt, ExpiresAt                                                 time.Time
	Consumed                                                                   bool
}
type Family struct {
	AccountRevision                                                 int64
	ID, AuthID, ClientID, ApplicationID, GrantID, Channel, TesterID string
	Major                                                           int32
	GrantEpoch, ClientEpoch                                         int64
	ScopeCeiling                                                    []string
	ScriptCeiling                                                   []ScriptBinding
	CreatedAt, IdleExpiresAt, AbsoluteExpiresAt                     time.Time
	LastRefreshedAt                                                 *time.Time
	Revoked                                                         bool
}
type Access struct {
	AccountRevision                        int64
	ID, AuthID, GrantID                    string
	GrantRevision, GrantEpoch, ClientEpoch int64
	Runtime                                Runtime
	IssuedAt                               time.Time
	Digest, FamilyID                       string
	Scopes, Audiences                      []string
	ScriptBindings                         []ScriptBinding
	ExpiresAt                              time.Time
	Revoked                                bool
}
type Refresh struct {
	Digest, FamilyID string
	Consumed         bool
}
type Sector struct{ ID, ApplicationID, Hostname string }
type Subject struct{ ID, AuthID, SectorID string }
type Audit struct {
	ID, AuthID, GrantID, ClientID, Action string
	Scopes                                []string
	ScriptBindings                        []ScriptBinding
	Revision, Epoch                       int64
	At                                    time.Time
	ConsentSource                         string
	ReusedGrantRevision                   int64
	Presentation                          *ConsentPresentation
}
type AuthorizationView struct {
	InteractionID, CSRF, DisplayName, DeveloperHandle, Channel string
	PresentationID                                             string
	Requested, Required, PreviouslyGranted                     []string
	Definitions                                                []Scope
	ScriptBindings                                             []ScriptBinding
	Redirect                                                   string
	LoginRequired                                              bool
}
type TokenResponse struct {
	AccessToken, RefreshToken, IDToken string
	ExpiresIn                          int64
	Scopes                             []string
}
type UserInfo struct {
	Subject, Email string
	EmailVerified  bool
	Profile        []ProfileEntry
	Campus         *CampusCertification
}

// CampusCertification is a consumer-owned snapshot read in the authorization
// transaction. Its account identifier and timestamp never become wire claims.
type CampusCertification struct {
	AuthID, Institution string
	CertifiedAt         time.Time
}
type StorageEntry struct {
	Key, Value string
}
type StorageNamespace struct {
	AuthID, ApplicationID, Channel string
	Revision                       int64
	Entries                        []StorageEntry
	UpdatedAt                      time.Time
}
type StorageMutation struct {
	Key, Action, Value string
}
type StorageSnapshot struct {
	ClientID    string
	Entries     []StorageEntry
	MissingKeys []string
	Revision    int64
	UpdatedAt   time.Time
}
type StorageMutationResult struct {
	ClientID  string
	Revision  int64
	UpdatedAt time.Time
	Changed   bool
}
type ClientProof struct {
	ClientID, Secret string
	Basic            bool
}
type Route struct {
	ID, Audience, Protocol, Method, Path string
	Scopes, Channels                     []string
}
type DelegationRequest struct{ RouteID, PolicyDigest, Protocol, Method, TargetPath string }
type ScriptExecutionRequest struct{ ScopeName, ResourceID, VersionID, ApplicationVersionID string }
type Delegation struct {
	Token     string
	ExpiresAt time.Time
}

func ValidScopes(xs []string) bool {
	if len(xs) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, s := range xs {
		if len(s) == 0 || len(s) > 128 || seen[s] {
			return false
		}
		seen[s] = true
		for _, c := range s {
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return false
			}
		}
	}
	return true
}
func ValidProfileValueType(value string) bool {
	return value == "STRING" || value == "INTEGER" || value == "BOOLEAN" || value == "DATE" || value == "STRING_SET" || value == "ACADEMIC_GRADE"
}
func Contains(xs []string, s string) bool { return slices.Contains(xs, s) }
func Subset(a, b []string) bool {
	for _, s := range a {
		if !Contains(b, s) {
			return false
		}
	}
	return true
}
func Union(sets ...[]string) []string {
	m := map[string]bool{}
	for _, ss := range sets {
		for _, s := range ss {
			m[s] = true
		}
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
func Intersect(first []string, rest ...[]string) []string {
	out := []string{}
	for _, s := range first {
		ok := true
		for _, set := range rest {
			ok = ok && Contains(set, s)
		}
		if ok {
			out = append(out, s)
		}
	}
	return Union(out)
}
func Difference(a, b []string) []string {
	out := []string{}
	for _, s := range a {
		if !Contains(b, s) {
			out = append(out, s)
		}
	}
	return Union(out)
}
func ParseScopes(s string) ([]string, error) {
	xs := strings.Split(s, " ")
	if !ValidScopes(xs) {
		return nil, ErrScope
	}
	return Union(xs), nil
}

// Registration describes Auth-owned static OIDC metadata. Origins are search
// hints only: CORS always re-resolves the current App runtime before allowing it.
type Registration struct {
	ClientID, ApplicationID, SectorID, SectorURI, Type string
	Major                                              int32
	Origins                                            []string
}
