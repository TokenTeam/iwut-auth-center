package mongo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"

	account "iwut-auth-center/internal/account/domain"
	closure "iwut-auth-center/internal/accountclosure/domain"
	d "iwut-auth-center/internal/manageduserdirectory/domain"
	lookup "iwut-auth-center/internal/manageduserlookup/domain"
	oldsearch "iwut-auth-center/internal/managedusersearch/domain"
)

func directoryFixture(t *testing.T) (*ManagedUserDirectoryRepository, *ManagedUserDirectoryMigration, *m.Database) {
	t.Helper()
	lookupRepo, db, _ := lookupFixture(t)
	repo, err := NewManagedUserDirectoryRepository(lookupRepo.auth, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return repo, NewManagedUserDirectoryMigration(lookupRepo.auth), db
}

func directorySeed(t *testing.T, db *m.Database, id, handle string) {
	t.Helper()
	principal := bson.M{"principalType": "USER", "authId": id, "accountStatus": "ACTIVE", "accountRevision": int64(1), "developerStatus": nil, "developerRevision": int64(0)}
	if handle != "" {
		principal["developerStatus"] = "APPROVED"
		principal["developerRevision"] = int64(1)
	}
	if _, err := db.Collection(PrincipalCollection).InsertOne(t.Context(), principal); err != nil {
		t.Fatal(err)
	}
	if handle == "" {
		return
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	event := uuid.NewString()
	owner := bson.M{"authId": id, "developerHandle": handle, "claimedAt": now, "eventId": event}
	if _, err := db.Collection(DeveloperHandleCollection).InsertOne(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	audit := bson.M{
		"eventId": event, "actorAuthId": id, "subjectAuthId": id, "action": developerClaimAction,
		"beforeStatus": "APPROVED", "afterStatus": "APPROVED", "emailBindingRevision": int64(1),
		"occurredAt": now, "result": "APPROVED", "developerHandle": handle,
	}
	if _, err := db.Collection(DeveloperApplicationAuditCollection).InsertOne(t.Context(), audit); err != nil {
		t.Fatal(err)
	}
}

func TestManagedUserDirectoryMongoRankedUnionAndCurrentEmail(t *testing.T) {
	repo, migration, db := directoryFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	for id, handle := range map[string]string{
		"ABCD": "different", "ABCD-prefix": "also-abcd", "handle-exact": "abcd", "fragment": "before-abcd-after",
		"false-positive": "abc-bcd", "numeric": "dev-123_lab", "caseLower": "other", "Abcd-prefix": "differentcase",
		"target@example.test": "", "target": "", "xy": "",
	} {
		directorySeed(t, db, id, handle)
	}
	adminVerifiedEmail(t, db, "target")
	if _, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: "ABCD"}); !errors.Is(err, lookup.ErrUnavailable) {
		t.Fatalf("query before readiness: %v", err)
	}
	if _, err := migration.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q := d.Request{Query: "ABCD", PageSize: 3}
	first, err := repo.SearchDirectory(ctx, "admin", q)
	if err != nil || first.NextPageToken == "" {
		t.Fatal(first, err)
	}
	want := []d.MatchType{d.AuthIDExact, d.HandleExact, d.AuthIDPrefix}
	var matches []d.MatchType
	for _, v := range first.Items {
		matches = append(matches, v.Match)
	}
	if !slices.Equal(matches, want) || first.Items[2].AuthID != "ABCD-prefix" {
		t.Fatal(first)
	}
	q.PageToken = first.NextPageToken
	second, err := repo.SearchDirectory(ctx, "admin", q)
	if err != nil || len(second.Items) != 1 || second.Items[0].AuthID != "fragment" || second.Items[0].Match != d.HandleContains || second.NextPageToken != "" {
		t.Fatal(second, err)
	}
	for _, q := range []string{"123", "-123", "_lab"} {
		result, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: q})
		if err != nil || len(result.Items) != 1 || result.Items[0].AuthID != "numeric" || result.Items[0].Match != d.HandleContains {
			t.Fatal(result, err)
		}
	}
	email, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: "target@example.test"})
	if err != nil || len(email.Items) != 2 || email.Items[0].Match != d.AuthIDExact || email.Items[1].Match != d.EmailExact || email.Items[1].AuthID != "target" {
		t.Fatal(email, err)
	}
	if _, err = db.Collection(EmailBindingCollection).DeleteOne(t.Context(), bson.M{"authId": "target"}); err != nil {
		t.Fatal(err)
	}
	lost, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: "target@example.test"})
	if err != nil || len(lost.Items) != 1 || lost.Items[0].Match != d.AuthIDExact {
		t.Fatal(lost, err)
	}
	short, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: "xy"})
	if err != nil || len(short.Items) != 1 || short.Items[0].Match != d.AuthIDExact {
		t.Fatal(short, err)
	}

	if err := migration.Invalidate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SearchDirectory(ctx, "admin", q); !errors.Is(err, lookup.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := migration.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SearchDirectory(ctx, "admin", q); !errors.Is(err, d.ErrCursor) {
		t.Fatal("old generation accepted", err)
	}
}

func TestManagedUserDirectoryMongoSparsePageResumeAndClosureProjection(t *testing.T) {
	repo, migration, db := directoryFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	for i := range 201 {
		directorySeed(t, db, fmt.Sprintf("candidate-%03d", i), fmt.Sprintf("abc-bcd-%03d", i))
	}
	directorySeed(t, db, "late", "late-abcd")
	if err := ensureDirectoryGramIndex(ctx, db); err != nil {
		t.Fatal(err)
	}
	generation := uuid.NewString()
	if err := writeDirectoryMigration(ctx, db, DirectoryMigrationState{
		Generation: generation, Phase: directoryBackfill, Version: directoryGramVersion,
	}); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := migration.step(ctx, generation)
	if err != nil || checkpoint.Phase != directoryBackfill || checkpoint.After != "candidate-099" {
		t.Fatal(checkpoint, err)
	}
	// A new operator process resumes from the committed checkpoint.
	state, err := NewManagedUserDirectoryMigration(repo.auth).Migrate(ctx)
	if err != nil || state.Phase != directoryReady {
		t.Fatal(state, err)
	}
	q := d.Request{Query: "abcd", PageSize: 3}
	first, err := repo.SearchDirectory(ctx, "admin", q)
	if err != nil || len(first.Items) != 0 || first.NextPageToken == "" {
		t.Fatal(first, err)
	}
	q.PageToken = first.NextPageToken
	page, err := repo.SearchDirectory(ctx, "admin", q)
	if err != nil || len(page.Items) != 1 || page.Items[0].AuthID != "late" || page.NextPageToken != "" {
		t.Fatal(page, err)
	}

	closureRepo, err := NewAccountClosureRepository(repo.auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		return closureRepo.writeTerminalTx(tx, closure.Termination{AuthID: "late", AccountRevision: 2, TerminatedAt: time.Now().UTC(), OperationID: uuid.NewString()})
	}); err != nil {
		t.Fatal(err)
	}
	var owner bson.Raw
	if err := db.Collection(DeveloperHandleCollection).FindOne(ctx, bson.M{"authId": "late"}).Decode(&owner); err != nil || !directoryGramsAbsent(owner) || owner.Lookup("developerHandle").StringValue() != "late-abcd" {
		t.Fatal("closing did not remove only the derivation", err)
	}
	page, err = repo.SearchDirectory(ctx, "admin", q)
	if err != nil || len(page.Items) != 0 || page.NextPageToken != "" {
		t.Fatal(page, err)
	}
}

func TestManagedUserDirectoryMongoCoverageRejectsMissingOwnership(t *testing.T) {
	repo, migration, db := directoryFixture(t)
	directorySeed(t, db, "corrupt", "missing-ownership")
	if _, err := db.Collection(DeveloperHandleCollection).DeleteOne(t.Context(), bson.M{"authId": "corrupt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Migrate(t.Context()); err == nil {
		t.Fatal("incomplete coverage marked ready")
	}
	state, err := migration.Status(t.Context())
	if err != nil || state.Phase != directoryVerifyUsers {
		t.Fatal(state, err)
	}
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	if _, err := repo.SearchDirectory(ctx, "admin", d.Request{Query: "missing"}); !errors.Is(err, lookup.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := NewManagedUserSearchRepository(repo.auth).Search(ctx, "admin", oldsearch.Query{Kind: "authId", Value: "corrupt"}); err != nil {
		t.Fatal("new projection failure affected legacy search", err)
	}
}
