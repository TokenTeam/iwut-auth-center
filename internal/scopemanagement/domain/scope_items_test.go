package domain

import (
	"strings"
	"testing"
	"time"
)

const (
	testResourceID    = "0194a000-0000-7000-8000-000000000001"
	testOperationID   = "90c77db1-e62b-458c-a53b-98bc0bc44424"
	testContentDigest = "e346432021b04179518d9614f3560ccd71354a4ee101ddcb893d6959a9d6301c"
)

func sourceResourceFixture() ResourceState {
	return ResourceState{
		ScopeName: ScriptName(testResourceID), ResourceID: testResourceID,
		SourceRevision: 12, DisplayName: "校园课程", Description: "读取本资源的精确受审内容",
		SourceRequestable: true, SourceAvailable: false,
	}
}

func sourceContentFixture() ContentRegistration {
	return ContentRegistration{
		ScopeName: ScriptName(testResourceID), ResourceID: testResourceID,
		ContentFormat: "json", Digest: testContentDigest, SourceRevision: 1, ByteLength: 8,
		FirstApprovedVersionID: "0194a000-0000-7000-8000-000000000002",
		ApprovedReviewID:       "0194a000-0000-7000-8000-000000000003",
		ApprovedDecisionID:     "0194a000-0000-7000-8000-000000000004",
	}
}

func TestSourceDigestIndependentCrossServiceVectors(t *testing.T) {
	// Pinned independently with Python hashlib/struct, encoding each field as
	// struct.pack(">I", len(field.encode("utf-8"))) + field.encode("utf-8").
	// The content is the eight exact bytes of {"a":1} followed by LF.
	resource := sourceResourceFixture()
	content := sourceContentFixture()
	if !resource.Valid() || !content.Valid() {
		t.Fatal("cross-service fixtures must be valid")
	}
	for _, test := range []struct{ name, actual, expected string }{
		{"resource target", ResourceTargetDigest(resource), "a3dd0bdda6cedc654ee8d87cfb410f343defcedad01638a858140db42340bf83"},
		{"content target", ContentTargetDigest(content), "c1536dab8dc31b74318df0d48cff25bf55da6c10fc43984c4a379a59c032260a"},
		{"resource request", (SourceCommand{ServiceID: AppServiceID, OperationID: testOperationID, Resource: &resource}).RequestDigest(), "06cf0a19d6eb9de1a91cb52c9201cfb231e7c8899db65b368822c6f18a8bf3bd"},
		{"content request", (SourceCommand{ServiceID: AppServiceID, OperationID: testOperationID, Content: &content}).RequestDigest(), "54ab62c141f7b71f7c6294b7214d268d40d830850168edb1aa45d4ffcae4da70"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.actual != test.expected {
				t.Fatalf("digest = %s, expected independently derived %s", test.actual, test.expected)
			}
		})
	}
}

func TestResourceTargetCoversRevisionMetadataAndBothBooleans(t *testing.T) {
	original := sourceResourceFixture()
	before := ResourceTargetDigest(original)
	for _, test := range []struct {
		name   string
		change func(*ResourceState)
	}{
		{"revision", func(v *ResourceState) { v.SourceRevision++ }},
		{"name", func(v *ResourceState) { v.DisplayName = "校区课程" }},
		{"description", func(v *ResourceState) { v.Description += "。" }},
		{"requestable", func(v *ResourceState) { v.SourceRequestable = false }},
		{"available", func(v *ResourceState) { v.SourceAvailable = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			after := original
			test.change(&after)
			if ResourceTargetDigest(after) == before {
				t.Fatal("changed source field retained its old target digest")
			}
		})
	}
	if ResourceTargetDigest(original) != before {
		t.Fatal("unchanged target is unstable")
	}
	left, right := original, original
	left.DisplayName, left.Description = "ab", "c"
	right.DisplayName, right.Description = "a", "bc"
	if ResourceTargetDigest(left) == ResourceTargetDigest(right) {
		t.Fatal("field boundaries were lost during digest encoding")
	}
	left.DisplayName, left.Description = "first", "second"
	right.DisplayName, right.Description = "second", "first"
	if ResourceTargetDigest(left) == ResourceTargetDigest(right) {
		t.Fatal("field order was lost during digest encoding")
	}
}

func TestRequestDigestBindsTrustedServiceAndImmutableOperation(t *testing.T) {
	resource := sourceResourceFixture()
	original := SourceCommand{ServiceID: AppServiceID, OperationID: testOperationID, Resource: &resource}
	before := original.RequestDigest()
	otherService := original
	otherService.ServiceID = "other-service"
	otherOperation := original
	otherOperation.OperationID = "a0c77db1-e62b-458c-a53b-98bc0bc44424"
	for _, changed := range []SourceCommand{otherService, otherOperation} {
		if changed.RequestDigest() == before || changed.TargetDigest() != original.TargetDigest() {
			t.Fatal("request authority/operation must affect only the request digest")
		}
	}
	changedTarget := resource
	changedTarget.SourceAvailable = true
	changedRequest := original
	changedRequest.Resource = &changedTarget
	if changedRequest.RequestDigest() == before {
		t.Fatal("same operation with changed content retained the original request digest")
	}
}

func TestCanonicalUUIDv7ResourceValidation(t *testing.T) {
	if !ValidResourceID(testResourceID) {
		t.Fatal("canonical RFC4122 UUIDv7 rejected")
	}
	for _, invalid := range []string{
		"", "00000000-0000-0000-0000-000000000000",
		"0194a000-0000-4000-8000-000000000001",
		"0194a000-0000-7000-0000-000000000001",
		"0194a000-0000-7000-c000-000000000001",
		"urn:uuid:" + testResourceID,
		strings.ToUpper(testResourceID), strings.ReplaceAll(testResourceID, "-", ""),
	} {
		t.Run(invalid, func(t *testing.T) {
			if ValidResourceID(invalid) {
				t.Fatalf("invalid canonical UUIDv7 accepted: %q", invalid)
			}
		})
	}
}

func TestResourceStateValidationAndUTF8ByteBudgets(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*ResourceState)
	}{
		{"scope mismatch", func(v *ResourceState) { v.ScopeName = ScriptName("0194a000-0000-7000-8000-000000000002") }},
		{"zero revision", func(v *ResourceState) { v.SourceRevision = 0 }},
		{"negative revision", func(v *ResourceState) { v.SourceRevision = -1 }},
		{"not submitted", func(v *ResourceState) { v.SourceRequestable = false }},
		{"empty label", func(v *ResourceState) { v.DisplayName = "" }},
		{"label padding", func(v *ResourceState) { v.DisplayName = " label" }},
		{"label over byte budget", func(v *ResourceState) { v.DisplayName = strings.Repeat("课", 86) }},
		{"invalid UTF8", func(v *ResourceState) { v.Description = string([]byte{0xff}) }},
		{"NUL", func(v *ResourceState) { v.Description = "a\x00b" }},
		{"description over byte budget", func(v *ResourceState) { v.Description = strings.Repeat("a", 4097) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := sourceResourceFixture()
			test.change(&v)
			if v.Valid() {
				t.Fatal("invalid resource source accepted")
			}
		})
	}
	v := sourceResourceFixture()
	v.DisplayName, v.Description = strings.Repeat("课", 85), strings.Repeat("a", 4096)
	if !v.Valid() {
		t.Fatal("within-byte-budget UTF8 metadata rejected")
	}
}

func TestContentRegistrationRejectsMutableOrMalformedIdentity(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*ContentRegistration)
	}{
		{"wrong scope", func(v *ContentRegistration) { v.ScopeName = "script.other" }},
		{"wrong resource UUID version", func(v *ContentRegistration) { v.ResourceID = testOperationID; v.ScopeName = ScriptName(v.ResourceID) }},
		{"zero source revision", func(v *ContentRegistration) { v.SourceRevision = 0 }},
		{"mutable content revision", func(v *ContentRegistration) { v.SourceRevision = 2 }},
		{"unsupported format", func(v *ContentRegistration) { v.ContentFormat = "lua" }},
		{"format case", func(v *ContentRegistration) { v.ContentFormat = "JSON" }},
		{"format padding", func(v *ContentRegistration) { v.ContentFormat = "json " }},
		{"uppercase digest", func(v *ContentRegistration) { v.Digest = strings.ToUpper(v.Digest) }},
		{"short digest", func(v *ContentRegistration) { v.Digest = v.Digest[:63] }},
		{"zero bytes", func(v *ContentRegistration) { v.ByteLength = 0 }},
		{"oversize content", func(v *ContentRegistration) { v.ByteLength = 1048577 }},
		{"wrong approved version UUID", func(v *ContentRegistration) { v.FirstApprovedVersionID = testOperationID }},
		{"missing review", func(v *ContentRegistration) { v.ApprovedReviewID = "" }},
		{"nil decision", func(v *ContentRegistration) { v.ApprovedDecisionID = "00000000-0000-0000-0000-000000000000" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := sourceContentFixture()
			test.change(&v)
			if v.Valid() {
				t.Fatal("invalid immutable content registration accepted")
			}
		})
	}
	v := sourceContentFixture()
	v.ByteLength = 1048576
	if !v.Valid() {
		t.Fatal("maximum accepted content byte length rejected")
	}
}

func TestHistoryContentKeysRemainIndependentOfResourceOrdering(t *testing.T) {
	a, b := sourceContentFixture(), sourceContentFixture()
	b.Digest = strings.Repeat("a", 64)
	resource := sourceResourceFixture()
	resource.SourceRevision = 20
	aCommand := SourceCommand{ServiceID: AppServiceID, OperationID: testOperationID, Content: &a}
	resourceCommand := SourceCommand{ServiceID: AppServiceID, OperationID: testOperationID, Resource: &resource}
	if !aCommand.Valid() || aCommand.AggregateKey() == resourceCommand.AggregateKey() || ContentKey(a) == ContentKey(b) {
		t.Fatal("resource state and multiple historical contents must have separate aggregate keys")
	}
	laterProvenance := a
	laterProvenance.FirstApprovedVersionID = "0194a000-0000-7000-8000-000000000005"
	if ContentKey(laterProvenance) != ContentKey(a) || ContentTargetDigest(laterProvenance) == ContentTargetDigest(a) {
		t.Fatal("same content retains identity while immutable provenance conflicts remain detectable")
	}
	otherResource := a
	otherResource.ResourceID = "0194a000-0000-7000-8000-000000000006"
	otherResource.ScopeName = ScriptName(otherResource.ResourceID)
	if ContentKey(otherResource) == ContentKey(a) {
		t.Fatal("equal digest must not merge different resources")
	}
}

func TestSourceCommandRequiresExactlyOneAggregateAndTrustedAuthority(t *testing.T) {
	resource, content := sourceResourceFixture(), sourceContentFixture()
	for _, v := range []SourceCommand{
		{ServiceID: AppServiceID, OperationID: testOperationID},
		{ServiceID: AppServiceID, OperationID: testOperationID, Resource: &resource, Content: &content},
		{ServiceID: "client-supplied-service", OperationID: testOperationID, Resource: &resource},
		{ServiceID: AppServiceID, OperationID: testResourceID, Resource: &resource},
		{ServiceID: AppServiceID, OperationID: strings.ToUpper(testOperationID), Content: &content},
	} {
		if v.Valid() {
			t.Fatal("ambiguous or unauthorized source command accepted")
		}
	}
}

func TestItemSeparatesPlatformControlDeclarationAndRuntimeAvailability(t *testing.T) {
	r := sourceResourceFixture()
	item := Item{
		Definition: Definition{Name: r.ScopeName, Label: r.DisplayName, Description: r.Description, Kind: "RESOURCE", Audience: AppServiceID},
		Revision:   1, UpdatedAt: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC), PlatformEnabled: true,
		Source: &SourceState{ServiceID: AppServiceID, ResourceID: r.ResourceID, DisplayName: r.DisplayName, Description: r.Description, TargetDigest: ResourceTargetDigest(r), Revision: r.SourceRevision, Requestable: r.SourceRequestable, Available: r.SourceAvailable},
	}
	if !item.Valid() || !item.Requestable() || item.Available() {
		t.Fatal("submitted unpublished source may be declared while execution remains unavailable")
	}
	r.SourceAvailable = true
	item.Source.Available, item.Source.TargetDigest = true, ResourceTargetDigest(r)
	item.Definition.Enabled = true
	if !item.Valid() || !item.Available() {
		t.Fatal("published source did not become runtime available")
	}
	item.PlatformEnabled, item.Definition.Enabled = false, false
	if !item.Valid() || item.Requestable() || item.Available() {
		t.Fatal("platform disable must dominate App source state")
	}
	item.Source.TargetDigest = strings.Repeat("0", 64)
	if item.Valid() {
		t.Fatal("corrupt source target digest accepted")
	}
	item.Source = nil
	if item.Valid() {
		t.Fatal("script definition without structural source binding accepted")
	}
}
