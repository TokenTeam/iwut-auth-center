package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	account "iwut-auth-center/internal/account/domain"
	lookupadapter "iwut-auth-center/internal/adapter/manageduserlookup"
	admin "iwut-auth-center/internal/administrator/domain"
	d "iwut-auth-center/internal/manageduserlookup/domain"
	search "iwut-auth-center/internal/managedusersearch/domain"
)

func lookupFixture(t *testing.T) (*ManagedUserLookupRepository, *m.Database, string) {
	t.Helper()
	f, db, subject := reviewerFixture(t)
	for _, ensure := range []func(context.Context, *m.Database) error{EnsurePrincipalSchema, EnsureDeveloperApplicationSchema, EnsureManagedUserLookupSchema} {
		if e := ensure(t.Context(), db); e != nil {
			t.Fatal(e)
		}
	}
	codec, _ := lookupadapter.NewCursorCodec([]byte(strings.Repeat("k", 32)))
	return NewManagedUserLookupRepository(f.authentication, codec, lookupadapter.NewLimiter()), db, subject
}

func TestManagedUserLookupMongoExactHandleAndNullSemantics(t *testing.T) {
	r, db, subject := lookupFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	q := d.Query{Kind: "authId", Value: subject, Mode: d.Exact}
	got, err := r.Lookup(ctx, "admin", q)
	if err != nil || len(got.Items) != 1 || got.Items[0].DeveloperHandle != "" || got.Items[0].DeveloperStatus != "" || got.NextPageToken != "" {
		t.Fatal(got, err)
	}
	if _, e := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": subject}, bson.M{"$set": bson.M{"developerStatus": "APPROVED", "developerRevision": int64(1)}}); e != nil {
		t.Fatal(e)
	}
	legacy, e := r.Lookup(ctx, "admin", q)
	if e != nil || legacy.Items[0].DeveloperStatus != "APPROVED" || legacy.Items[0].DeveloperHandle != "" {
		t.Fatal("legacy approved without handle", legacy, e)
	}
	if _, e := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": subject}, bson.M{"$set": bson.M{"developerStatus": nil, "developerRevision": int64(0)}}); e != nil {
		t.Fatal(e)
	}
	adminVerifiedEmail(t, db, subject)
	var session SessionDocument
	if e := db.Collection(SessionCollection).FindOne(t.Context(), bson.M{"authId": subject}).Decode(&session); e != nil {
		t.Fatal(e)
	}
	developerRepo, _ := NewDeveloperApplicationRepository(r.auth)
	if _, e := developerRepo.Evaluate(t.Context(), session.TokenDigest, developerApplyName("Lookup_Dev")); e != nil {
		t.Fatal(e)
	}
	for _, q := range []d.Query{{Kind: "developerHandle", Value: "LOOKUP_DEV", Mode: d.Exact}, {Kind: "developerHandle", Value: "LOOK", Mode: d.Prefix}, {Kind: "authId", Value: subject, Mode: d.Exact}} {
		got, err = r.Lookup(ctx, "admin", q)
		if err != nil || len(got.Items) != 1 || got.Items[0].AuthID != subject || got.Items[0].DeveloperHandle != "lookup_dev" || got.Items[0].DeveloperStatus != "APPROVED" {
			t.Fatal(got, err)
		}
	}
	for _, status := range []string{"PENDING", "APPROVED", "REJECTED", "SUSPENDED", "WITHDRAWN"} {
		if _, e := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": subject}, bson.M{"$set": bson.M{"developerStatus": status, "developerRevision": int64(1), "accountStatus": "DISABLED"}}); e != nil {
			t.Fatal(e)
		}
		got, err = r.Lookup(ctx, "admin", q)
		if err != nil || got.Items[0].DeveloperStatus != status || got.Items[0].AccountStatus != "DISABLED" {
			t.Fatal(got, err)
		}
	}
	// The legacy projection still contains no handle and has no pagination.
	old, err := NewManagedUserSearchRepository(r.auth).Search(ctx, "admin", search.Query{Kind: "authId", Value: subject})
	if err != nil || len(old.Items) != 1 || old.Items[0].DeveloperStatus != "WITHDRAWN" {
		t.Fatal(old, err)
	}
	if _, e := db.Collection(DeveloperHandleCollection).DeleteOne(t.Context(), bson.M{"authId": subject}); e != nil {
		t.Fatal(e)
	}
	if out, e := r.Lookup(ctx, "admin", q); !errors.Is(e, d.ErrUnavailable) || out.Items != nil || out.NextPageToken != "" {
		t.Fatal("missing ownership silently became null", out, e)
	}
	if _, e := r.Lookup(ctx, "admin", d.Query{Kind: "developerHandle", Value: "lookup_dev", Mode: d.Exact}); !errors.Is(e, d.ErrUnavailable) {
		t.Fatal("known claim silently became an unused handle", e)
	}
}

func TestManagedUserLookupMongoPrefixBudgetStableContinuationAndAuthority(t *testing.T) {
	r, db, _ := lookupFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	docs := make([]any, 0, 260)
	for i := 0; i < 260; i++ {
		id := fmt.Sprintf("lookup-%03d", i)
		v := bson.M{"authId": id, "principalType": "USER", "accountStatus": "ACTIVE", "accountRevision": int64(1), "developerStatus": nil, "developerRevision": int64(0)}
		if i < 200 {
			v = bson.M{"authId": id, "principalType": "USER", "accountStatus": "CLOSED", "accountRevision": int64(2), "terminatedAt": time.Now().UTC(), "closureOperationId": uuid.NewString()}
		}
		docs = append(docs, v)
	}
	if _, e := db.Collection(PrincipalCollection).InsertMany(t.Context(), docs); e != nil {
		t.Fatal(e)
	}
	q := d.Query{Kind: "authId", Value: "lookup-", Mode: d.Prefix, PageSize: 20}
	first, err := r.Lookup(ctx, "admin", q)
	if err != nil || len(first.Items) != 0 || first.Items == nil || first.NextPageToken == "" {
		t.Fatal("empty scan window truncated range", first, err)
	}
	seen := map[string]bool{}
	q.PageToken = first.NextPageToken
	for pages := 0; pages < 10; pages++ {
		out, e := r.Lookup(ctx, "admin", q)
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range out.Items {
			if seen[v.AuthID] {
				t.Fatal("duplicate", v)
			}
			seen[v.AuthID] = true
		}
		if out.NextPageToken == "" {
			break
		}
		q.PageToken = out.NextPageToken
		if pages == 9 {
			t.Fatal("continuation did not terminate")
		}
	}
	if len(seen) != 60 {
		t.Fatal("prefetched candidates skipped", len(seen))
	}
	for _, change := range []func(*d.Query){func(v *d.Query) { v.Value = "look" }, func(v *d.Query) { v.PageSize = 50 }, func(v *d.Query) { v.PageToken += "x" }} {
		bad := q
		bad.PageToken = first.NextPageToken
		change(&bad)
		if _, e := r.Lookup(ctx, "admin", bad); !errors.Is(e, d.ErrCursor) {
			t.Fatal(bad, e)
		}
	}
	// All index operations stay within the explicit binary key range and limit.
	var plan bson.M
	e := db.RunCommand(t.Context(), bson.D{{Key: "explain", Value: bson.D{{Key: "find", Value: PrincipalCollection}, {Key: "filter", Value: bson.M{"authId": bson.M{"$gte": "lookup-", "$lt": d.PrefixUpper("lookup-")}}}, {Key: "sort", Value: bson.M{"authId": 1}}, {Key: "hint", Value: bson.M{"authId": 1}}, {Key: "limit", Value: 200}, {Key: "collation", Value: bson.M{"locale": "simple"}}}}, {Key: "verbosity", Value: "executionStats"}}).Decode(&plan)
	b, _ := bson.MarshalExtJSON(plan, false, false)
	if e != nil || strings.Contains(string(b), `"stage":"COLLSCAN"`) || strings.Contains(string(b), `"stage":"SORT"`) || !strings.Contains(string(b), "IXSCAN") {
		t.Fatal(string(b), e)
	}
	t.Log("bounded lookup plan", string(b))
	adminVerifiedEmail(t, db, "admin")
	adminCandidate(t, db, "backup")
	management, _ := NewPlatformAdministratorRepository(r.auth, true)
	if _, e := management.Manage(ctx, admin.Command{ActorAuthID: "admin", SubjectAuthID: "backup", Action: "GRANT", ExpectedRevision: 1, Reason: "lookup authority lifecycle"}); e != nil {
		t.Fatal(e)
	}
	state, e := management.Get(ctx, "admin", "admin")
	if e != nil {
		t.Fatal(e)
	}
	backupCtx := account.WithIdentity(t.Context(), "backup", 1)
	revoked, e := management.Manage(backupCtx, admin.Command{ActorAuthID: "backup", SubjectAuthID: "admin", Action: "REVOKE", ExpectedRevision: state.Revision, Reason: "end lookup authority"})
	if e != nil {
		t.Fatal(e)
	}
	q.PageToken = first.NextPageToken
	if _, e := r.Lookup(ctx, "admin", q); !errors.Is(e, d.ErrForbidden) {
		t.Fatal("old cursor retained authority", e)
	}
	if _, e := r.Lookup(ctx, "admin", d.Query{}); !errors.Is(e, d.ErrForbidden) {
		t.Fatal("validation preceded authority", e)
	}
	if _, e := management.Manage(backupCtx, admin.Command{ActorAuthID: "backup", SubjectAuthID: "admin", Action: "GRANT", ExpectedRevision: revoked.Revision, Reason: "restore lookup authority"}); e != nil {
		t.Fatal(e)
	}
	if _, e := r.Lookup(ctx, "admin", q); !errors.Is(e, d.ErrCursor) {
		t.Fatal("regrant resurrected token", e)
	}
	q.PageToken = ""
	if _, e := r.Lookup(ctx, "admin", q); e != nil {
		t.Fatal(e)
	}
}

func TestManagedUserLookupMongoClosedHandleHistoryAndIndexFailure(t *testing.T) {
	r, db, _ := lookupFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	closed := bson.M{"authId": "closed-user", "principalType": "USER", "accountStatus": "CLOSED", "accountRevision": int64(2), "terminatedAt": time.Now().UTC(), "closureOperationId": uuid.NewString()}
	if _, e := db.Collection(PrincipalCollection).InsertOne(t.Context(), closed); e != nil {
		t.Fatal(e)
	}
	if _, e := db.Collection(DeveloperHandleCollection).InsertOne(t.Context(), bson.M{"authId": "closed-user", "developerHandle": "closed_handle", "claimedAt": time.Now().UTC(), "terminal": true}); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{d.Exact, d.Prefix} {
		got, e := r.Lookup(ctx, "admin", d.Query{Kind: "developerHandle", Value: "closed_handle", Mode: mode})
		if e != nil || len(got.Items) != 0 {
			t.Fatal(got, e)
		}
	}
	if _, e := db.Collection(DeveloperHandleCollection).InsertOne(t.Context(), bson.M{"authId": "missing-user", "developerHandle": "missing_handle", "claimedAt": time.Now().UTC(), "eventId": "claim"}); e != nil {
		t.Fatal(e)
	}
	if _, e := r.Lookup(ctx, "admin", d.Query{Kind: "developerHandle", Value: "missing", Mode: d.Prefix}); !errors.Is(e, d.ErrUnavailable) {
		t.Fatal("dangling owner hidden", e)
	}
	if e := db.Collection(DeveloperHandleCollection).Indexes().DropOne(t.Context(), "developer_handle_unique"); e != nil {
		t.Fatal(e)
	}
	if e := EnsureManagedUserLookupSchema(t.Context(), db); !errors.Is(e, d.ErrUnavailable) {
		t.Fatal("missing index accepted", e)
	}
	if _, e := r.Lookup(ctx, "admin", d.Query{Kind: "developerHandle", Value: "closed", Mode: d.Prefix}); !errors.Is(e, d.ErrUnavailable) {
		t.Fatal("index failure became collection scan", e)
	}
}
