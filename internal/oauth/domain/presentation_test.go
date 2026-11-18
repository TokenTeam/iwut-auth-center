package domain

import (
	"testing"
	"time"
)

func TestRequestedDefinitionsDigestIncludesNonJSONMetadata(t *testing.T) {
	definitions := []Scope{
		{Name: "profile.test", Kind: "USERINFO_PROFILE", ProfileField: "test", ProfileValueType: "STRING", Label: "Test", Description: "Test description", Enabled: true},
		{Name: "openid", Kind: "PROTOCOL", Label: "Login", Description: "Identify", Enabled: true},
	}
	digest := RequestedDefinitionsDigest(definitions)
	if digest != RequestedDefinitionsDigest([]Scope{definitions[1], definitions[0]}) {
		t.Fatal("digest depends on catalog order")
	}
	definitions[0].ProfileValueType = "INTEGER"
	if digest == RequestedDefinitionsDigest(definitions) {
		t.Fatal("json-excluded profile type not included in display digest")
	}
	definitions[0].ProfileValueType = "STRING"
	p := ConsentPresentation{ID: "presentation", Digest: digest, Definitions: definitions, PreparedAt: time.Now()}
	if !p.Valid([]string{"openid", "profile.test"}) || p.Valid([]string{"openid"}) {
		t.Fatal("presentation does not bind exact requested definitions")
	}
	definitions[0].Enabled = false
	if p.Valid([]string{"openid", "profile.test"}) {
		t.Fatal("mutated presentation accepted")
	}
}

func TestPresentationRetainsUnavailableOriginalRequestEvidence(t *testing.T) {
	marker := scriptDomainFixture()
	marker.Unavailable = true
	marker.SourceRevision = 0
	marker.TargetDigest = ""
	definitions := []Scope{{Name: "openid", Label: "Login", Description: "Identify", Kind: "PROTOCOL", Enabled: true}}
	presentation := ConsentPresentation{ID: "page", Definitions: definitions, UnavailableBindings: []ScriptBinding{marker}, PreparedAt: time.Now()}
	presentation.Digest = ConsentPresentationDigest(definitions, nil, presentation.UnavailableBindings)
	requested := []string{"openid", marker.ScopeName}
	if !presentation.Valid(requested) || !Subset(requested, presentation.RequestedScopes()) || presentation.Valid([]string{"openid"}) {
		t.Fatal("presentation lost original request coverage")
	}
	presentation.UnavailableBindings[0].VersionID = "0194a000-0000-7000-8000-000000000005"
	if presentation.Valid(requested) {
		t.Fatal("unavailable exact target changed without invalidating presentation")
	}
	presentation.UnavailableBindings[0] = marker
	presentation.ScriptBindings = []ScriptBinding{marker}
	if presentation.Valid(requested) {
		t.Fatal("unavailable marker entered grantable evidence")
	}
}
