package domain

import (
	"strings"
	"testing"
)

func scriptDomainFixture() ScriptBinding {
	return ScriptBinding{ScopeName: "script.0194a000-0000-7000-8000-000000000003", ResourceID: "0194a000-0000-7000-8000-000000000003", VersionID: "0194a000-0000-7000-8000-000000000004", ContentFormat: "json", Digest: strings.Repeat("a", 64), ByteLength: 10, SourceRevision: 1, TargetDigest: strings.Repeat("c", 64)}
}

func TestScriptContentIdentityAndRuntimeEvidenceAreSeparate(t *testing.T) {
	first := scriptDomainFixture()
	later := first
	later.VersionID = "0194a000-0000-7000-8000-000000000005"
	later.SourceRevision++
	later.TargetDigest = strings.Repeat("d", 64)
	if !first.Valid() || !later.Valid() || !first.ContentEqual(later) || ScriptBindingsDigest([]ScriptBinding{first}) == ScriptBindingsDigest([]ScriptBinding{later}) {
		t.Fatal("same content failed reuse or changed runtime evidence was ignored")
	}
	changed := first
	changed.Digest = strings.Repeat("b", 64)
	if first.ContentEqual(changed) {
		t.Fatal("new bytes retained prior consent identity")
	}
	changed = first
	changed.ContentFormat = "lua"
	if first.ContentEqual(changed) || changed.Valid() {
		t.Fatal("unimplemented format reused JSON consent")
	}
	changed = first
	changed.ResourceID = "0194a000-0000-7000-8000-000000000006"
	changed.ScopeName = "script." + changed.ResourceID
	if first.ContentEqual(changed) {
		t.Fatal("same bytes shared consent across resources")
	}
}

func TestScriptRuntimeDigestGoldenAndBindingBounds(t *testing.T) {
	binding := scriptDomainFixture()
	const golden = "ae3d8039394dce63c557e7031ec60d695aba1f32514b8458d2cb8b13daa7b929"
	if got := ScriptBindingsDigest([]ScriptBinding{binding}); got != golden {
		t.Fatalf("runtime digest changed: %s", got)
	}
	scopes := []string{"openid", binding.ScopeName}
	if !ValidScriptBindings([]ScriptBinding{binding}, scopes) || ValidScriptBindings(nil, scopes) || ValidScriptBindings([]ScriptBinding{binding, binding}, scopes) {
		t.Fatal("missing or duplicate exact declaration accepted")
	}
	invalid := binding
	invalid.ResourceID = "0194a000-0000-7000-0000-000000000003"
	invalid.ScopeName = "script." + invalid.ResourceID
	if invalid.Valid() {
		t.Fatal("non-RFC4122 resource UUID accepted")
	}
	if !ValidScriptBindingKey(ScriptBindingKey(binding)) || ValidScriptBindingKey(binding.ScopeName+"\x00json\x00"+strings.Repeat("z", 64)) {
		t.Fatal("invalid content cursor key accepted")
	}
}

func TestRuntimeUnavailableMarkerIsOptionalEvidenceOnly(t *testing.T) {
	marker := scriptDomainFixture()
	marker.Unavailable = true
	marker.SourceRevision = 0
	marker.TargetDigest = ""
	marker.ByteLength = 7
	required := []string{"openid"}
	optional := []string{marker.ScopeName}
	if !ValidRuntimeScriptBindings([]ScriptBinding{marker}, required, optional) || marker.Valid() || ValidScriptBindings([]ScriptBinding{marker}, optional) {
		t.Fatal("runtime marker accepted as credential or rejected as optional evidence")
	}
	const appGolden = "b223cc74054abfb69f5cd045eaf419b6dd775fe429c1a8bb61913756abae565a"
	if digest := ScriptBindingsDigest([]ScriptBinding{marker}); digest != appGolden {
		t.Fatal("App unavailable runtime digest differs", digest)
	}
	if ValidRuntimeScriptBindings([]ScriptBinding{marker}, []string{"openid", marker.ScopeName}, nil) {
		t.Fatal("required unavailable binding accepted")
	}
	for _, cause := range []string{"revision", "digest", "missing marker", "duplicate classification"} {
		invalid := marker
		invalidRequired := required
		switch cause {
		case "revision":
			invalid.SourceRevision = 1
		case "digest":
			invalid.TargetDigest = strings.Repeat("c", 64)
		case "missing marker":
			invalid.Unavailable = false
		case "duplicate classification":
			invalidRequired = append([]string{"openid"}, marker.ScopeName)
		}
		if ValidRuntimeScriptBindings([]ScriptBinding{invalid}, invalidRequired, optional) {
			t.Fatal("contradictory unavailable evidence accepted", cause)
		}
	}
}
