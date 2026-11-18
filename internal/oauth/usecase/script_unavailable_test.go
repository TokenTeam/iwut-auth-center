package usecase

import (
	"errors"
	"strings"
	"testing"

	d "iwut-auth-center/internal/oauth/domain"
)

func unavailableOptionalScript(store *scriptTestStore) {
	store.runtime.ScriptBindings[0].Unavailable = true
	store.runtime.ScriptBindings[0].SourceRevision = 0
	store.runtime.ScriptBindings[0].TargetDigest = ""
	for index := range store.catalog.Scopes {
		if store.catalog.Scopes[index].Name == store.runtime.ScriptBindings[0].ScopeName {
			store.catalog.Scopes[index].Enabled = false
		}
	}
}

func beginScriptRequest(t *testing.T, service *Service, store *scriptTestStore) (d.AuthorizationView, error) {
	t.Helper()
	return service.Begin(t.Context(), d.AuthorizationRequest{ClientID: store.runtime.Client.ID, RedirectURI: store.runtime.Redirects[0], State: strings.Repeat("s", 43), Nonce: strings.Repeat("n", 43), Channel: store.runtime.Client.Channel, Major: store.runtime.Major, Prompt: "consent", Scopes: d.Union(store.runtime.Required, store.runtime.Optional)}, "session")
}

func TestUnavailableOptionalBeginPreservesRequestAndOnlyOffersGrantableConsent(t *testing.T) {
	service, store, _ := newScriptService(t)
	unavailableOptionalScript(store)
	marker := store.runtime.ScriptBindings[0]
	store.registrationErr = errors.New("unavailable optional must not consult registration")
	view, err := beginScriptRequest(t, service, store)
	if err != nil {
		t.Fatal(err)
	}
	interaction := store.state.interaction
	if !d.Contains(interaction.Request.Scopes, marker.ScopeName) || len(interaction.Runtime.ScriptBindings) != 1 || !interaction.Runtime.ScriptBindings[0].Unavailable || !d.Contains(interaction.Runtime.Optional, marker.ScopeName) {
		t.Fatal("original request or full declaration was discarded", interaction)
	}
	if len(view.Requested) != 1 || view.Requested[0] != "openid" || len(view.ScriptBindings) != 0 || len(view.Definitions) != 1 || view.Definitions[0].Name != "openid" {
		t.Fatal("unavailable optional offered as grantable", view)
	}
	presentation := interaction.Presentation
	if presentation == nil || !presentation.Valid(interaction.Request.Scopes) || len(presentation.UnavailableBindings) != 1 || presentation.UnavailableBindings[0] != marker || !d.Contains(presentation.RequestedScopes(), marker.ScopeName) {
		t.Fatal("original unavailable evidence was not bound", presentation)
	}
	if _, err = service.Confirm(t.Context(), view.InteractionID, view.CSRF, view.PresentationID, "session", []string{"openid", marker.ScopeName}, true); !errors.Is(err, d.ErrScope) {
		t.Fatal("caller selected unavailable content", err)
	}
	if store.state.grant.ID != "" || len(store.state.codes) != 0 {
		t.Fatal("rejected selection persisted authorization")
	}
	code := scriptConfirm(t, service, view, []string{"openid"})
	tokens := scriptExchange(t, service, code)
	if !d.Contains(tokens.Scopes, "openid") || d.Contains(tokens.Scopes, marker.ScopeName) || len(store.history) != 0 || len(store.state.codes[0].ScriptBindings) != 0 {
		t.Fatal("unavailable evidence became a grant or credential")
	}
	for _, access := range store.accesses {
		if len(access.ScriptBindings) != 0 || len(access.Runtime.ScriptBindings) != 1 || !access.Runtime.ScriptBindings[0].Unavailable {
			t.Fatal("access capability/full runtime separation lost", access)
		}
	}
	if store.registrationReads != 0 {
		t.Fatal("unavailable content touched registration", store.registrationReads)
	}
}

func TestUnavailableOptionalPresentationRejectsAvailabilityFlip(t *testing.T) {
	service, store, _ := newScriptService(t)
	healthy := store.runtime.ScriptBindings[0]
	unavailableOptionalScript(store)
	view, err := beginScriptRequest(t, service, store)
	if err != nil {
		t.Fatal(err)
	}
	store.runtime.ScriptBindings[0] = healthy
	for index := range store.catalog.Scopes {
		if store.catalog.Scopes[index].Name == healthy.ScopeName {
			store.catalog.Scopes[index].Enabled = true
		}
	}
	if _, err = service.Confirm(t.Context(), view.InteractionID, view.CSRF, view.PresentationID, "session", []string{"openid"}, true); !errors.Is(err, d.ErrConflict) {
		t.Fatal("old unavailable view submitted against available target", err)
	}
	if store.state.grant.ID != "" || len(store.state.codes) != 0 {
		t.Fatal("stale availability presentation committed")
	}
}

func TestUnavailableRuntimeRequiredAndContradictoryEvidenceFailClosed(t *testing.T) {
	for _, cause := range []string{"required", "positive source revision", "target digest present", "missing marker", "wrong resource identity"} {
		t.Run(cause, func(t *testing.T) {
			service, store, _ := newScriptService(t)
			unavailableOptionalScript(store)
			switch cause {
			case "required":
				store.runtime.Required = d.Union(store.runtime.Required, store.runtime.Optional)
				store.runtime.Optional = nil
			case "positive source revision":
				store.runtime.ScriptBindings[0].SourceRevision = 1
			case "target digest present":
				store.runtime.ScriptBindings[0].TargetDigest = strings.Repeat("a", 64)
			case "missing marker":
				store.runtime.ScriptBindings[0].Unavailable = false
			case "wrong resource identity":
				store.runtime.ScriptBindings[0].ResourceID = "0194a000-0000-7000-8000-000000000006"
			}
			if _, err := beginScriptRequest(t, service, store); !errors.Is(err, d.ErrUnavailable) {
				t.Fatal("malformed or required unavailable context accepted", err)
			}
			if store.state.interaction.ID != "" || store.state.grant.ID != "" || len(store.state.codes) != 0 {
				t.Fatal("rejected runtime persisted authorization")
			}
		})
	}
}

func TestUnavailableOptionalCurrentContentKeepsOrdinaryAccessRefreshAndDelegation(t *testing.T) {
	service, store, crypto := newScriptService(t)
	enableScriptOffline(store)
	store.runtime.Optional = d.Union(store.runtime.Optional, []string{"data.read"})
	binding := store.runtime.ScriptBindings[0]
	view := scriptView(t, service, store, "consent", true)
	original := scriptExchange(t, service, scriptConfirm(t, service, view, []string{"openid", "offline_access", "data.read", binding.ScopeName}))
	unavailableOptionalScript(store)
	store.registrationErr = errors.New("unavailable content should not consult registration")
	store.registrationReads = 0
	info, err := service.UserInfo(t.Context(), original.AccessToken)
	if err != nil || info.Subject != "subject" {
		t.Fatal("optional outage blocked ordinary UserInfo", info, err)
	}
	route := d.Route{ID: "data", Audience: "resource", Protocol: "HTTP", Method: "GET", Path: "/data/{id}", Scopes: []string{"data.read"}, Channels: []string{"STABLE"}}
	proof, err := service.Delegate(t.Context(), original.AccessToken, d.DelegationRequest{RouteID: "data", PolicyDigest: "policy", Protocol: "HTTP", Method: "GET", TargetPath: "/data/1"}, route, "policy")
	if err != nil || proof.Token != "route-proof" {
		t.Fatal("optional outage blocked ordinary delegation", proof, err)
	}
	if d.Contains(crypto.delegationClaims["scopes"].([]string), binding.ScopeName) {
		t.Fatal("unavailable script leaked into generic proof")
	}
	if proof, err := service.ScriptExecution(t.Context(), original.AccessToken, d.ScriptExecutionRequest{ScopeName: binding.ScopeName, ResourceID: binding.ResourceID, VersionID: binding.VersionID, ApplicationVersionID: store.runtime.VersionID}); !errors.Is(err, d.ErrInsufficient) || proof.Token != "" {
		t.Fatal("unavailable current body obtained execution proof", proof, err)
	}
	refreshed, err := service.Refresh(t.Context(), d.ClientProof{ClientID: "client", Secret: "secret", Basic: true}, original.RefreshToken, nil)
	if err != nil || d.Contains(refreshed.Scopes, binding.ScopeName) || !d.Contains(refreshed.Scopes, "data.read") {
		t.Fatal("unavailable optional broke ordinary refresh or retained script scope", refreshed, err)
	}
	for _, family := range store.families {
		if len(family.ScriptCeiling) != 1 || family.ScriptCeiling[0].Unavailable || !family.ScriptCeiling[0].ContentEqual(binding) {
			t.Fatal("temporary outage changed immutable content ceiling", family)
		}
	}
	if store.registrationReads != 0 {
		t.Fatal("unavailable body consulted source registration")
	}
	// Current eligibility may return without a new grant. The original ceiling
	// remains content-specific and cannot acquire a new body on restoration.
	store.runtime.ScriptBindings[0] = binding
	store.registrationErr = nil
	for index := range store.catalog.Scopes {
		if store.catalog.Scopes[index].Name == binding.ScopeName {
			store.catalog.Scopes[index].Enabled = true
		}
	}
	restored, err := service.Refresh(t.Context(), d.ClientProof{ClientID: "client", Secret: "secret", Basic: true}, refreshed.RefreshToken, nil)
	if err != nil || !d.Contains(restored.Scopes, binding.ScopeName) {
		t.Fatal("original exact content did not resume within unchanged ceiling", restored, err)
	}
}
