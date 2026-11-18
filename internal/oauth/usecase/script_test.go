package usecase

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	d "iwut-auth-center/internal/oauth/domain"
	"iwut-auth-center/internal/oauth/port"
)

type scriptTestStore struct {
	*consentStore
	history           []d.ScriptBinding
	families          map[string]d.Family
	accesses          map[string]d.Access
	refreshes         map[string]d.Refresh
	registered        bool
	registrationErr   error
	registrationReads int
}

func copyTestMap[T any](source map[string]T) map[string]T {
	target := make(map[string]T, len(source))
	for key, value := range source {
		target[key] = value
	}
	return target
}

func (s *scriptTestStore) Transaction(_ context.Context, fn func(port.Tx) error) error {
	previous := s.state
	history := append([]d.ScriptBinding(nil), s.history...)
	families, accesses, refreshes := copyTestMap(s.families), copyTestMap(s.accesses), copyTestMap(s.refreshes)
	if err := fn(s); err != nil {
		s.state = previous
		s.history = history
		s.families, s.accesses, s.refreshes = families, accesses, refreshes
		return err
	}
	return nil
}
func (s *scriptTestStore) ScriptBindingsRegistered([]d.ScriptBinding) (bool, error) {
	s.registrationReads++
	return s.registered, s.registrationErr
}
func (s *scriptTestStore) GrantedScriptBindings(_ string, wanted []d.ScriptBinding) ([]d.ScriptBinding, error) {
	out := []d.ScriptBinding{}
	for _, binding := range s.history {
		if d.ContainsScriptBinding(wanted, binding) {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (s *scriptTestStore) ListGrantedScriptBindings(_ string, after string, limit int) (d.ScriptBindingPage, error) {
	rows := append([]d.ScriptBinding(nil), s.history...)
	sort.Slice(rows, func(i, j int) bool { return d.ScriptBindingKey(rows[i]) < d.ScriptBindingKey(rows[j]) })
	page := d.ScriptBindingPage{Bindings: []d.ScriptBinding{}}
	for _, binding := range rows {
		if d.ScriptBindingKey(binding) <= after {
			continue
		}
		if len(page.Bindings) == limit {
			page.NextCursor = d.ScriptBindingKey(page.Bindings[len(page.Bindings)-1])
			break
		}
		page.Bindings = append(page.Bindings, binding)
	}
	return page, nil
}

func (s *scriptTestStore) SaveGrantedScriptBindings(_ string, bindings []d.ScriptBinding, _ time.Time) error {
	for _, binding := range bindings {
		if !d.ContainsScriptBinding(s.history, binding) {
			s.history = append(s.history, binding)
		}
	}
	return nil
}
func (s *scriptTestStore) RevokeGrantedScriptBindings(_ string, names []string, _ time.Time) error {
	remaining := []d.ScriptBinding{}
	for _, binding := range s.history {
		if !d.Contains(names, binding.ScopeName) {
			remaining = append(remaining, binding)
		}
	}
	s.history = remaining
	return nil
}
func (s *scriptTestStore) Grant(string) (d.Grant, error) { return s.state.grant, nil }
func (s *scriptTestStore) Code(key string) (d.Code, error) {
	for _, code := range s.state.codes {
		if code.Digest == key {
			return code, nil
		}
	}
	return d.Code{}, d.ErrNotFound
}
func (s *scriptTestStore) SaveCode(code d.Code) error {
	saved := append([]d.Code(nil), s.state.codes...)
	for i, current := range saved {
		if current.Digest == code.Digest {
			saved[i] = code
			s.state.codes = saved
			return nil
		}
	}
	s.state.codes = append(saved, code)
	return nil
}
func (s *scriptTestStore) Family(key string) (d.Family, error) {
	value, ok := s.families[key]
	if !ok {
		return value, d.ErrNotFound
	}
	return value, nil
}
func (s *scriptTestStore) SaveFamily(value d.Family) error { s.families[value.ID] = value; return nil }
func (s *scriptTestStore) Access(key string) (d.Access, error) {
	value, ok := s.accesses[key]
	if !ok {
		return value, d.ErrNotFound
	}
	return value, nil
}
func (s *scriptTestStore) SaveAccess(value d.Access) error {
	s.accesses[value.Digest] = value
	return nil
}
func (s *scriptTestStore) Refresh(key string) (d.Refresh, error) {
	value, ok := s.refreshes[key]
	if !ok {
		return value, d.ErrNotFound
	}
	return value, nil
}
func (s *scriptTestStore) SaveRefresh(value d.Refresh) error {
	s.refreshes[value.Digest] = value
	return nil
}
func (*scriptTestStore) Sector(string) (d.Sector, error) {
	return d.Sector{ID: "sector", ApplicationID: "app"}, nil
}
func (*scriptTestStore) SaveRegistration(d.Registration) error { return nil }
func (*scriptTestStore) Subject(authID, sector string) (d.Subject, error) {
	return d.Subject{ID: "subject", AuthID: authID, SectorID: sector}, nil
}

type scriptTestApp struct {
	port.App
	store *scriptTestStore
}

func (a scriptTestApp) Client(context.Context, string) (d.Client, error) {
	return a.store.runtime.Client, nil
}
func (a scriptTestApp) VerifySecret(context.Context, d.Client, string) (bool, error) {
	return true, nil
}
func (a scriptTestApp) Runtime(context.Context, d.Client, int32) (d.Runtime, error) {
	return a.store.runtime, nil
}
func (a scriptTestApp) Authorize(context.Context, d.Runtime, string) (d.Runtime, error) {
	return a.store.runtime, nil
}
func (a scriptTestApp) Redirects(context.Context, string) (d.RedirectSnapshot, error) {
	runtime := a.store.runtime
	return d.RedirectSnapshot{ApplicationID: runtime.Client.ApplicationID, Entries: []d.RedirectEntry{{Channel: runtime.Client.Channel, VersionID: runtime.VersionID, Major: runtime.Major, PublicationRevision: runtime.PublicationRevision}}, URIs: runtime.Redirects, ObservedAt: a.store.now, ValidUntil: a.store.now.Add(5 * time.Second)}, nil
}

type scriptTestCrypto struct {
	consentCrypto
	scriptClaims     map[string]any
	delegationClaims map[string]any
}

func (*scriptTestCrypto) ValidOpaque(string) bool               { return true }
func (*scriptTestCrypto) SignID(map[string]any) (string, error) { return "id-token", nil }
func (c *scriptTestCrypto) SignScriptExecution(claims map[string]any) (string, error) {
	c.scriptClaims = claims
	return "script-proof", nil
}
func (c *scriptTestCrypto) SignDelegation(claims map[string]any) (string, error) {
	c.delegationClaims = claims
	return "route-proof", nil
}
func (*scriptTestCrypto) AccessHash(string) string { return "hash" }

const scriptResource = "0194a000-0000-7000-8000-000000000003"
const scriptVersionA = "0194a000-0000-7000-8000-000000000004"
const scriptVersionB = "0194a000-0000-7000-8000-000000000005"

func scriptBinding(digest string) d.ScriptBinding {
	return d.ScriptBinding{ScopeName: "script." + scriptResource, ResourceID: scriptResource, VersionID: scriptVersionA, ContentFormat: "json", Digest: strings.Repeat(digest, 64), ByteLength: 10, SourceRevision: 1, TargetDigest: strings.Repeat("c", 64)}
}
func newScriptService(t *testing.T) (*Service, *scriptTestStore, *scriptTestCrypto) {
	t.Helper()
	_, base, _ := newConsentService(t)
	base.state = consentState{}
	base.runtime.Client.Type = "CONFIDENTIAL_SECRET"
	base.runtime.Client.CredentialRevision = 1
	base.runtime.Redirects = []string{"https://client.example/callback"}
	binding := scriptBinding("a")
	base.runtime.ScriptBindings = []d.ScriptBinding{binding}
	base.runtime.Optional = []string{binding.ScopeName}
	base.catalog.Scopes = append(base.catalog.Scopes, d.Scope{Name: binding.ScopeName, Label: "Campus timetable", Description: "Run the reviewed content", Kind: "RESOURCE", Audience: "iwut-app-center", Enabled: true, Requestable: true, SourceResourceID: binding.ResourceID, SourceRevision: binding.SourceRevision, SourceTargetDigest: binding.TargetDigest})
	store := &scriptTestStore{consentStore: base, registered: true, families: map[string]d.Family{}, accesses: map[string]d.Access{}, refreshes: map[string]d.Refresh{}}
	crypto := &scriptTestCrypto{}
	service, err := New(store, scriptTestApp{store: store}, crypto, Config{Issuer: "https://auth.example", SectorSuffix: "sectors.example", RefreshEnabled: true, ScriptEnabled: true, ScriptExecutionEnabled: true, SigningHealthy: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return store.now }
	return service, store, crypto
}
func scriptView(t *testing.T, service *Service, store *scriptTestStore, prompt string, offline bool) d.AuthorizationView {
	t.Helper()
	scopes := d.Union(store.runtime.Required, store.runtime.Optional)
	if offline {
		scopes = d.Union(scopes, []string{"offline_access"})
	}
	crypto := service.crypto
	store.state.interaction = d.Interaction{ID: "interaction", CSRFHash: crypto.Digest("csrf", "csrf"), Status: "PENDING", Runtime: store.runtime, Request: d.AuthorizationRequest{ClientID: "client", Channel: "STABLE", Major: 1, Scopes: scopes, Prompt: prompt, RedirectURI: "https://client.example/callback", State: "state"}, ExpiresAt: store.now.Add(time.Minute)}
	view, err := service.View(t.Context(), "interaction", "csrf", "session")
	if err != nil {
		t.Fatal(err)
	}
	return view
}
func scriptConfirm(t *testing.T, service *Service, view d.AuthorizationView, selected []string) string {
	t.Helper()
	redirect, err := service.Confirm(t.Context(), view.InteractionID, view.CSRF, view.PresentationID, "session", selected, true)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil || parsed.Query().Get("code") == "" {
		t.Fatal("missing code", redirect, err)
	}
	return parsed.Query().Get("code")
}
func scriptExchange(t *testing.T, service *Service, code string) d.TokenResponse {
	t.Helper()
	result, err := service.Exchange(t.Context(), d.ClientProof{ClientID: "client", Secret: "secret", Basic: true}, code, "https://client.example/callback", "")
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func enableScriptOffline(store *scriptTestStore) {
	store.runtime.Optional = d.Union(store.runtime.Optional, []string{"offline_access"})
	store.catalog.Scopes = append(store.catalog.Scopes, d.Scope{Name: "offline_access", Label: "Offline access", Description: "Allow refresh", Kind: "PROTOCOL", Enabled: true})
}

func TestScriptConsentRetainsContentsAndReusesSameContentAcrossVersions(t *testing.T) {
	service, store, _ := newScriptService(t)
	name := store.runtime.ScriptBindings[0].ScopeName
	view := scriptView(t, service, store, "consent", false)
	scriptConfirm(t, service, view, []string{"openid", name})
	if store.state.grant.Revision != 1 || store.state.grant.RevocationEpoch != 1 || len(store.history) != 1 {
		t.Fatal("first content consent was not saved")
	}
	store.runtime.ScriptBindings[0].VersionID = scriptVersionB
	view = scriptView(t, service, store, "none", false)
	if view.Redirect == "" || strings.Contains(view.Redirect, "error=") || store.state.grant.Revision != 1 {
		t.Fatal("same content new version required consent", view)
	}
	store.runtime.ScriptBindings[0].Digest = strings.Repeat("b", 64)
	view = scriptView(t, service, store, "none", false)
	if !strings.Contains(view.Redirect, "consent_required") || len(store.history) != 1 {
		t.Fatal("name-only consent silently authorized new content")
	}
	view = scriptView(t, service, store, "consent", false)
	if d.Contains(view.PreviouslyGranted, name) {
		t.Fatal("new content presented as already granted")
	}
	scriptConfirm(t, service, view, []string{"openid", name})
	if store.state.grant.Revision != 2 || store.state.grant.RevocationEpoch != 1 || len(store.history) != 2 {
		t.Fatal("new content replaced history or revoked old credentials")
	}
	store.runtime.ScriptBindings[0].Digest = strings.Repeat("a", 64)
	store.runtime.ScriptBindings[0].SourceRevision = 2
	store.runtime.ScriptBindings[0].TargetDigest = strings.Repeat("d", 64)
	for i := range store.catalog.Scopes {
		if store.catalog.Scopes[i].Name == name {
			store.catalog.Scopes[i].Label = "Changed display name"
			store.catalog.Scopes[i].SourceRevision = 2
			store.catalog.Scopes[i].SourceTargetDigest = strings.Repeat("d", 64)
		}
	}
	view = scriptView(t, service, store, "none", false)
	if view.Redirect == "" || strings.Contains(view.Redirect, "error=") || store.state.grant.Revision != 2 {
		t.Fatal("returning to prior content lost consent", view)
	}
}

func TestScriptOptionalChoiceAndMissingLegacyBinding(t *testing.T) {
	service, store, _ := newScriptService(t)
	name := store.runtime.ScriptBindings[0].ScopeName
	view := scriptView(t, service, store, "consent", false)
	code := scriptConfirm(t, service, view, []string{"openid"})
	tokens := scriptExchange(t, service, code)
	if len(store.history) != 0 || d.Contains(tokens.Scopes, name) || len(store.state.codes[0].ScriptBindings) != 0 {
		t.Fatal("declining optional script added content")
	}
	store.state.grant.Scopes = d.Union(store.state.grant.Scopes, []string{name})
	view = scriptView(t, service, store, "none", false)
	if !strings.Contains(view.Redirect, "consent_required") {
		t.Fatal("legacy name-only grant gained a default binding")
	}
}

func TestScriptOldRefreshAndAccessCannotExpandToNewContent(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "optional", true: "required"}[required], func(t *testing.T) {
			service, store, _ := newScriptService(t)
			name := store.runtime.ScriptBindings[0].ScopeName
			if required {
				store.runtime.Required = []string{"openid", name}
				store.runtime.Optional = nil
			}
			enableScriptOffline(store)
			view := scriptView(t, service, store, "consent", true)
			original := scriptExchange(t, service, scriptConfirm(t, service, view, []string{"openid", "offline_access", name}))
			store.runtime.ScriptBindings[0].Digest = strings.Repeat("b", 64)
			store.runtime.ScriptBindings[0].VersionID = scriptVersionB
			view = scriptView(t, service, store, "consent", true)
			scriptConfirm(t, service, view, []string{"openid", "offline_access", name})
			// New grant content does not broaden either old credential.
			_, err := service.ScriptExecution(t.Context(), original.AccessToken, d.ScriptExecutionRequest{ScopeName: name, ResourceID: scriptResource, VersionID: scriptVersionB, ApplicationVersionID: store.runtime.VersionID})
			if !errors.Is(err, d.ErrInsufficient) {
				t.Fatal("old access executed new content", err)
			}
			oldRefresh := store.refreshes[service.crypto.Digest("refresh", original.RefreshToken)]
			refreshed, err := service.Refresh(t.Context(), d.ClientProof{ClientID: "client", Secret: "secret", Basic: true}, original.RefreshToken, nil)
			if required {
				if !errors.Is(err, d.ErrGrant) || store.refreshes[service.crypto.Digest("refresh", original.RefreshToken)].Consumed != oldRefresh.Consumed {
					t.Fatal("required missing content consumed old refresh", err)
				}
			} else {
				if err != nil || d.Contains(refreshed.Scopes, name) {
					t.Fatal("optional new content expanded old ceiling", err, refreshed.Scopes)
				}
				for _, family := range store.families {
					if !d.ContainsScriptBinding(family.ScriptCeiling, scriptBinding("a")) || d.ContainsScriptBinding(family.ScriptCeiling, scriptBinding("b")) {
						t.Fatal("family content ceiling changed")
					}
				}
			}
		})
	}
}

func TestScriptRevokeScopeInvalidatesAllContentsAndExplicitRegrantOnlyOne(t *testing.T) {
	service, store, _ := newScriptService(t)
	name := store.runtime.ScriptBindings[0].ScopeName
	for _, digest := range []string{"a", "b"} {
		store.runtime.ScriptBindings[0].Digest = strings.Repeat(digest, 64)
		view := scriptView(t, service, store, "consent", false)
		scriptConfirm(t, service, view, []string{"openid", name})
	}
	result, err := service.RevokeGrant(t.Context(), "session", store.state.grant.ID, store.state.grant.Revision, false, []string{name})
	if err != nil || result.RevocationEpoch != 2 || len(store.history) != 0 || !d.Contains(result.Scopes, "openid") {
		t.Fatal("scope revoke did not remove all content", err, result)
	}
	view := scriptView(t, service, store, "consent", false)
	scriptConfirm(t, service, view, []string{"openid", name})
	if len(store.history) != 1 || d.ContainsScriptBinding(store.history, scriptBinding("a")) {
		t.Fatal("regrant resurrected withdrawn content")
	}
}

func TestScriptExecutionProofTargetsExactContentAndFreshSource(t *testing.T) {
	service, store, crypto := newScriptService(t)
	binding := store.runtime.ScriptBindings[0]
	view := scriptView(t, service, store, "consent", false)
	tokens := scriptExchange(t, service, scriptConfirm(t, service, view, []string{"openid", binding.ScopeName}))
	request := d.ScriptExecutionRequest{ScopeName: binding.ScopeName, ResourceID: binding.ResourceID, VersionID: binding.VersionID, ApplicationVersionID: store.runtime.VersionID}
	proof, err := service.ScriptExecution(t.Context(), tokens.AccessToken, request)
	if err != nil || proof.Token != "script-proof" || crypto.scriptClaims["aud"] != "iwut-app-center" || crypto.scriptClaims["purpose"] != "SCRIPT_EXECUTION" {
		t.Fatal("exact execution proof failed", proof, err)
	}
	claim := crypto.scriptClaims["script_binding"].(map[string]any)
	if claim["digest"] != binding.Digest || claim["version_id"] != binding.VersionID || claim["resource_id"] != binding.ResourceID || proof.ExpiresAt.After(store.runtime.ValidUntil) {
		t.Fatal("proof omitted exact target")
	}
	for _, cause := range []string{"version", "application version", "unregistered", "source lag", "disabled feature"} {
		t.Run(cause, func(t *testing.T) {
			originalRequest := request
			originalRevision := store.runtime.ScriptBindings[0].SourceRevision
			switch cause {
			case "version":
				request.VersionID = scriptVersionB
			case "application version":
				request.ApplicationVersionID = "different"
			case "unregistered":
				store.registered = false
			case "source lag":
				store.runtime.ScriptBindings[0].SourceRevision++
			case "disabled feature":
				service.cfg.ScriptEnabled = false
			}
			if result, err := service.ScriptExecution(t.Context(), tokens.AccessToken, request); err == nil || result.Token != "" {
				t.Fatal("invalid execution selector/source accepted", result, err)
			}
			request = originalRequest
			store.registered = true
			store.runtime.ScriptBindings[0].SourceRevision = originalRevision
			service.cfg.ScriptEnabled = true
		})
	}
}

func TestScriptOwnBindingPaginationAndOwnership(t *testing.T) {
	service, store, _ := newScriptService(t)
	name := store.runtime.ScriptBindings[0].ScopeName
	for _, digest := range []string{"a", "b"} {
		store.runtime.ScriptBindings[0].Digest = strings.Repeat(digest, 64)
		view := scriptView(t, service, store, "consent", false)
		scriptConfirm(t, service, view, []string{"openid", name})
	}
	first, err := service.ListOwnScriptBindings(t.Context(), "session", store.state.grant.ID, "", 1)
	if err != nil || len(first.Bindings) != 1 || first.NextCursor == "" {
		t.Fatal("first binding page", first, err)
	}
	second, err := service.ListOwnScriptBindings(t.Context(), "session", store.state.grant.ID, first.NextCursor, 1)
	if err != nil || len(second.Bindings) != 1 || second.NextCursor != "" || first.Bindings[0].ContentEqual(second.Bindings[0]) {
		t.Fatal("second binding page", second, err)
	}
	if _, err = service.ListOwnScriptBindings(t.Context(), "session", "other-grant", first.NextCursor, 1); !errors.Is(err, d.ErrRequest) {
		t.Fatal("cursor accepted another grant", err)
	}
	store.state.grant.AuthID = "other-user"
	if _, err = service.ListOwnScriptBindings(t.Context(), "session", store.state.grant.ID, "", 1); !errors.Is(err, d.ErrNotFound) {
		t.Fatal("cross-user content history leaked", err)
	}
}

func TestScriptOptionalOutsideCeilingDoesNotBlockOrdinaryScopesOnSourceLag(t *testing.T) {
	service, store, _ := newScriptService(t)
	enableScriptOffline(store)
	name := store.runtime.ScriptBindings[0].ScopeName
	view := scriptView(t, service, store, "consent", true)
	original := scriptExchange(t, service, scriptConfirm(t, service, view, []string{"openid", "offline_access", name}))
	store.runtime.ScriptBindings[0].Digest = strings.Repeat("b", 64)
	store.runtime.ScriptBindings[0].VersionID = scriptVersionB
	store.runtime.ScriptBindings[0].SourceRevision++
	store.registered = false
	store.registrationReads = 0
	info, err := service.UserInfo(t.Context(), original.AccessToken)
	if err != nil || info.Subject != "subject" {
		t.Fatal("unusable optional content blocked ordinary UserInfo", info, err)
	}
	refreshed, err := service.Refresh(t.Context(), d.ClientProof{ClientID: "client", Secret: "secret", Basic: true}, original.RefreshToken, nil)
	if err != nil || d.Contains(refreshed.Scopes, name) || !d.Contains(refreshed.Scopes, "openid") || !d.Contains(refreshed.Scopes, "offline_access") {
		t.Fatal("unusable optional content blocked ordinary refresh", refreshed, err)
	}
	if store.registrationReads != 0 {
		t.Fatal("out-of-ceiling body invoked registration dependency", store.registrationReads)
	}
}
