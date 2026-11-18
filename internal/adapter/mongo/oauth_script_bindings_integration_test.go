package mongo

import (
	"encoding/base64"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	d "iwut-auth-center/internal/oauth/domain"
	p "iwut-auth-center/internal/oauth/port"
	source "iwut-auth-center/internal/scopemanagement/domain"
)

func oauthScriptMongoBinding(resourceID, digest string) d.ScriptBinding {
	return d.ScriptBinding{ScopeName: "script." + resourceID, ResourceID: resourceID, VersionID: "0194a000-0000-7000-8000-000000000004", ContentFormat: "json", Digest: strings.Repeat(digest, 64), ByteLength: 10, SourceRevision: 1, TargetDigest: strings.Repeat("c", 64)}
}
func oauthScriptMongoGrant(t *testing.T, f *oauthFixture, bindings ...d.ScriptBinding) d.Grant {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	scopes := []string{"openid"}
	for _, binding := range bindings {
		scopes = d.Union(scopes, []string{binding.ScopeName})
	}
	grant := d.Grant{ID: uuid.NewString(), AuthID: f.auth.c.AuthID, ApplicationID: "app-one", Channel: "TEST", Status: "ACTIVE", Scopes: scopes, Revision: 1, RevocationEpoch: 1, CreatedAt: now, UpdatedAt: now}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { return tx.SaveGrant(grant) }); err != nil {
		t.Fatal(err)
	}
	return grant
}
func oauthScriptMongoSave(t *testing.T, f *oauthFixture, grant string, binding d.ScriptBinding, at time.Time) {
	t.Helper()
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { return tx.SaveGrantedScriptBindings(grant, []d.ScriptBinding{binding}, at) }); err != nil {
		t.Fatal(err)
	}
}
func oauthScriptMongoRead(t *testing.T, f *oauthFixture, grant string, binding d.ScriptBinding) []d.ScriptBinding {
	t.Helper()
	var out []d.ScriptBinding
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		var err error
		out, err = tx.GrantedScriptBindings(grant, []d.ScriptBinding{binding})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOAuthScriptMongoHistoryIdentityRevokeAndRegrant(t *testing.T) {
	f := newOAuthFixture(t)
	resource := "0194a000-0000-7000-8000-000000000003"
	a := oauthScriptMongoBinding(resource, "a")
	b := a
	b.Digest = strings.Repeat("b", 64)
	unrelated := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000006", "d")
	grant := oauthScriptMongoGrant(t, f, a, unrelated)
	first := time.Now().UTC().Truncate(time.Millisecond)
	oauthScriptMongoSave(t, f, grant.ID, a, first)
	oauthScriptMongoSave(t, f, grant.ID, b, first.Add(time.Millisecond))
	oauthScriptMongoSave(t, f, grant.ID, unrelated, first.Add(2*time.Millisecond))
	if len(oauthScriptMongoRead(t, f, grant.ID, a)) != 1 || len(oauthScriptMongoRead(t, f, grant.ID, b)) != 1 {
		t.Fatal("two contents did not coexist")
	}
	reused := a
	reused.VersionID = "0194a000-0000-7000-8000-000000000005"
	reused.SourceRevision = 2
	reused.TargetDigest = strings.Repeat("e", 64)
	if len(oauthScriptMongoRead(t, f, grant.ID, reused)) != 1 {
		t.Fatal("same content new source/version did not reuse prior consent")
	}
	oauthScriptMongoSave(t, f, grant.ID, reused, first.Add(3*time.Millisecond))
	var saved scriptGrantDocument
	if err := f.repo.db.Collection(scriptGrantCollection).FindOne(t.Context(), bson.M{"_id": scriptGrantID(grant.ID, a)}).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if !saved.FirstConfirmedAt.Equal(first) || saved.Binding.VersionID != a.VersionID || saved.Binding.SourceRevision != a.SourceRevision {
		t.Fatal("reconfirmation rewrote first consent provenance", saved)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		return tx.RevokeGrantedScriptBindings(grant.ID, []string{a.ScopeName}, first.Add(4*time.Millisecond))
	}); err != nil {
		t.Fatal(err)
	}
	if len(oauthScriptMongoRead(t, f, grant.ID, a)) != 0 || len(oauthScriptMongoRead(t, f, grant.ID, b)) != 0 || len(oauthScriptMongoRead(t, f, grant.ID, unrelated)) != 1 {
		t.Fatal("scope marker failed to invalidate exactly its contents")
	}
	c := a
	c.Digest = strings.Repeat("f", 64)
	oauthScriptMongoSave(t, f, grant.ID, c, first.Add(5*time.Millisecond))
	if len(oauthScriptMongoRead(t, f, grant.ID, c)) != 1 || len(oauthScriptMongoRead(t, f, grant.ID, a)) != 0 || len(oauthScriptMongoRead(t, f, grant.ID, b)) != 0 {
		t.Fatal("explicit new consent revived old withdrawn content")
	}
	count, err := f.repo.db.Collection(scriptGrantCollection).CountDocuments(t.Context(), bson.M{"grantId": grant.ID})
	if err != nil || count != 4 {
		t.Fatal("marker revocation deleted immutable history", count, err)
	}
}

func TestOAuthScriptMongoBoundedHistoryContinuesAcrossRevokedRows(t *testing.T) {
	f := newOAuthFixture(t)
	a := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000003", "a")
	b := a
	b.Digest = strings.Repeat("b", 64)
	live := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000006", "d")
	grant := oauthScriptMongoGrant(t, f, a, live)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, binding := range []d.ScriptBinding{a, b, live} {
		oauthScriptMongoSave(t, f, grant.ID, binding, now)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { return tx.RevokeGrantedScriptBindings(grant.ID, []string{a.ScopeName}, now) }); err != nil {
		t.Fatal(err)
	}
	var first, second, third d.ScriptBindingPage
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		var err error
		first, err = tx.ListGrantedScriptBindings(grant.ID, "", 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(first.Bindings) != 0 || first.NextCursor != d.ScriptBindingKey(a) {
		t.Fatal("first revoked row hid continuation", first)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		var err error
		second, err = tx.ListGrantedScriptBindings(grant.ID, first.NextCursor, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(second.Bindings) != 0 || second.NextCursor != d.ScriptBindingKey(b) {
		t.Fatal("second revoked row hid continuation", second)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		var err error
		third, err = tx.ListGrantedScriptBindings(grant.ID, second.NextCursor, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(third.Bindings) != 1 || !third.Bindings[0].ContentEqual(live) || third.NextCursor != "" {
		t.Fatal("live row beyond revoked history was skipped", third)
	}
}

func TestOAuthScriptMongoRegisteredContentAndSourceProof(t *testing.T) {
	f := newOAuthFixture(t)
	items, err := NewScopeItemRepository(f.auth.r, f.seed, func([]d.Scope) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = items.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	binding := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000003", "a")
	resource := source.ResourceState{ScopeName: binding.ScopeName, ResourceID: binding.ResourceID, DisplayName: "Timetable", Description: "Exact reviewed campus timetable", SourceRevision: 1, SourceRequestable: true, SourceAvailable: true}
	applied, err := items.ApplySource(t.Context(), source.SourceCommand{ServiceID: source.AppServiceID, OperationID: uuid.NewString(), Resource: &resource})
	if err != nil {
		t.Fatal(err)
	}
	binding.TargetDigest = applied.TargetDigest
	content := source.ContentRegistration{ScopeName: binding.ScopeName, ResourceID: binding.ResourceID, ContentFormat: binding.ContentFormat, Digest: binding.Digest, SourceRevision: 1, ByteLength: binding.ByteLength, FirstApprovedVersionID: binding.VersionID, ApprovedReviewID: uuid.NewString(), ApprovedDecisionID: uuid.NewString()}
	if _, err = items.ApplySource(t.Context(), source.SourceCommand{ServiceID: source.AppServiceID, OperationID: uuid.NewString(), Content: &content}); err != nil {
		t.Fatal(err)
	}
	registered := func(candidate d.ScriptBinding) (bool, error) {
		var value bool
		err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
			var err error
			value, err = tx.ScriptBindingsRegistered([]d.ScriptBinding{candidate})
			return err
		})
		return value, err
	}
	if value, err := registered(binding); err != nil || !value {
		t.Fatal("matching source and immutable content rejected", value, err)
	}
	for _, cause := range []string{"source revision", "source digest", "content missing", "byte length", "malformed binding"} {
		t.Run(cause, func(t *testing.T) {
			candidate := binding
			wantError := false
			switch cause {
			case "source revision":
				candidate.SourceRevision++
			case "source digest":
				candidate.TargetDigest = strings.Repeat("b", 64)
			case "content missing":
				candidate.Digest = strings.Repeat("b", 64)
			case "byte length":
				candidate.ByteLength++
				wantError = true
			case "malformed binding":
				candidate.ContentFormat = "lua"
				wantError = true
			}
			value, err := registered(candidate)
			if value || wantError && !errors.Is(err, d.ErrUnavailable) || !wantError && err != nil {
				t.Fatal("invalid binding/source accepted or misclassified", value, err)
			}
		})
	}
	resource.SourceRevision = 2
	resource.SourceAvailable = false
	if _, err = items.ApplySource(t.Context(), source.SourceCommand{ServiceID: source.AppServiceID, OperationID: uuid.NewString(), Resource: &resource}); err != nil {
		t.Fatal(err)
	}
	binding.SourceRevision = 2
	binding.TargetDigest = source.ResourceTargetDigest(resource)
	if value, err := registered(binding); err != nil || value {
		t.Fatal("source pause remained registered as executable", value, err)
	}
	resource.SourceRevision = 3
	resource.SourceAvailable = true
	if _, err = items.ApplySource(t.Context(), source.SourceCommand{ServiceID: source.AppServiceID, OperationID: uuid.NewString(), Resource: &resource}); err != nil {
		t.Fatal(err)
	}
	binding.SourceRevision = 3
	binding.TargetDigest = source.ResourceTargetDigest(resource)
	if value, err := registered(binding); err != nil || !value {
		t.Fatal("source restore lost historical content registration", value, err)
	}
	if _, err = f.repo.db.Collection(ScopeSourceContentCollection).UpdateOne(t.Context(), bson.M{"_id": source.ContentKey(content)}, bson.M{"$set": bson.M{"data.registration.bytelength": int32(10)}}); err != nil {
		t.Fatal(err)
	}
	if value, err := registered(binding); value || !errors.Is(err, d.ErrUnavailable) {
		t.Fatal("damaged content record was not a dependency error", value, err)
	}
}

func TestOAuthScriptMongoHistoryCorruptionFailsWholePage(t *testing.T) {
	f := newOAuthFixture(t)
	a := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000003", "a")
	b := a
	b.Digest = strings.Repeat("b", 64)
	grant := oauthScriptMongoGrant(t, f, a)
	for _, binding := range []d.ScriptBinding{a, b} {
		oauthScriptMongoSave(t, f, grant.ID, binding, time.Now().UTC().Truncate(time.Millisecond))
	}
	keys := []string{scriptGrantID(grant.ID, a), scriptGrantID(grant.ID, b)}
	sort.Strings(keys)
	if _, err := f.repo.db.Collection(scriptGrantCollection).UpdateOne(t.Context(), bson.M{"_id": keys[1]}, bson.M{"$set": bson.M{"binding.bytelength": int32(10)}}); err != nil {
		t.Fatal(err)
	}
	err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { _, err := tx.ListGrantedScriptBindings(grant.ID, "", 2); return err })
	if !errors.Is(err, d.ErrUnavailable) {
		t.Fatal("malformed child did not fail entire bounded page", err)
	}
}

func TestOAuthScriptMongoNestedRuntimeEvidenceRejectsCoercedInteger(t *testing.T) {
	f := newOAuthFixture(t)
	binding := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000003", "a")
	now := time.Now().UTC().Truncate(time.Millisecond)
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	code := d.Code{AccountRevision: 1, Digest: digest, AuthID: f.auth.c.AuthID, ClientID: "test-client", GrantID: "test-grant", Scopes: []string{"openid", binding.ScopeName}, ScriptBindings: []d.ScriptBinding{binding}, Runtime: d.Runtime{Client: d.Client{ID: "test-client", ApplicationID: "test-app"}, Required: []string{"openid"}, Optional: []string{binding.ScopeName}, ScriptBindings: []d.ScriptBinding{binding}}, GrantRevision: 1, GrantEpoch: 1, AuthenticatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { return tx.SaveCode(code) }); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { _, err := tx.Code(digest); return err }); err != nil {
		t.Fatal("valid nested evidence rejected", err)
	}
	if _, err := f.repo.db.Collection("auth_oauth_codes").UpdateOne(t.Context(), bson.M{"_id": digest}, bson.M{"$set": bson.M{"data.runtime.scriptbindings.0.sourcerevision": int32(1)}}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { _, err := tx.Code(digest); return err }); !errors.Is(err, d.ErrUnavailable) {
		t.Fatal("coerced nested runtime integer accepted", err)
	}
}
