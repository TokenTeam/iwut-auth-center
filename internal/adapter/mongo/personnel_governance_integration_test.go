package mongo

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	account "iwut-auth-center/internal/account/domain"
	admin "iwut-auth-center/internal/administrator/domain"
	directory "iwut-auth-center/internal/manageduserdirectory/domain"
	lookup "iwut-auth-center/internal/manageduserlookup/domain"
	d "iwut-auth-center/internal/personnelgovernance/domain"
)

func TestPersonnelGovernanceMongoRosterAndSearch(t *testing.T) {
	old, migration, db := directoryFixture(t)
	if err := EnsurePersonnelGovernanceSchema(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	// Same bytes deliberately test the separation of the cursor purposes.
	repo, err := NewPersonnelGovernanceRepository(old.auth, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	seed := func(id, handle, status string, permissions []string) {
		t.Helper()
		directorySeed(t, db, id, handle)
		_, err := db.Collection(PrincipalCollection).UpdateOne(ctx, bson.M{"authId": id}, bson.M{"$set": bson.M{
			"accountStatus": status, "minimumCredentialRevision": int64(1), "permissionRevision": int64(1), "permissions": permissions,
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	seed("b-disabled", "one-abcd", "DISABLED", append(admin.Permissions(),
		"app.profile.review", "app.application.restore", "app.application.search", "app.script.publish", "app.script.suspend"))
	seed("c-active", "", "ACTIVE", admin.Permissions())
	seed("d-active", "", "ACTIVE", admin.Permissions())
	seed("abcd", "abcd", "ACTIVE", []string{"app.version.review", "app.script.review", "app.script.publish"})
	seed("abcd-prefix", "other-id", "ACTIVE", []string{})
	seed("handle-a", "a-abcd", "ACTIVE", []string{})

	query := "abcd"
	search := d.Request{Source: d.Search, Query: &query, PageSize: 3}
	if _, err := repo.ListPersonnel(ctx, "admin", search); !errors.Is(err, lookup.ErrUnavailable) {
		t.Fatalf("unready search: %v", err)
	}
	roster := d.Request{Source: d.AdminRoster, PageSize: 3}
	first, err := repo.ListPersonnel(ctx, "admin", roster)
	if err != nil || len(first.Items) != 3 || first.NextPageToken == "" {
		t.Fatal(first, err)
	}
	disabled := first.Items[1]
	if disabled.AuthID != "b-disabled" || disabled.DeveloperHandle != "one-abcd" || disabled.DeveloperStatus != "APPROVED" ||
		disabled.AccountStatus != "DISABLED" || disabled.Match != 0 || !disabled.PlatformAdministratorGranted || disabled.PlatformAdministratorEffective ||
		disabled.ApplicationReview != (d.Counts{Granted: 1}) || disabled.ApplicationOperations != (d.Counts{Granted: 2}) || disabled.Script != (d.Counts{Granted: 2}) {
		t.Fatal(disabled)
	}
	if first.Items[0].AuthID != "admin" || first.Items[0].DeveloperHandle != "" || first.Items[2].AuthID != "c-active" {
		t.Fatal(first.Items)
	}
	if _, err := migration.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cross := search
	cross.PageToken = first.NextPageToken
	if _, err := repo.ListPersonnel(ctx, "admin", cross); !errors.Is(err, directory.ErrCursor) {
		t.Fatalf("roster token could cross mode: %v", err)
	}
	roster.PageToken = first.NextPageToken
	last, err := repo.ListPersonnel(ctx, "admin", roster)
	if err != nil || len(last.Items) != 1 || last.Items[0].AuthID != "d-active" || last.NextPageToken != "" {
		t.Fatal(last, err)
	}
	part, err := repo.ListPersonnel(ctx, "admin", search)
	if err != nil || len(part.Items) != 3 || part.NextPageToken == "" {
		t.Fatal(part, err)
	}
	if row := part.Items[0]; row.AuthID != "abcd" || row.Match != int32(directory.AuthIDExact) ||
		row.PlatformAdministratorGranted || row.ApplicationReview != (d.Counts{Granted: 1, Effective: 1}) ||
		row.Script != (d.Counts{Granted: 2, Effective: 2}) || row.ApplicationOperations != (d.Counts{}) {
		t.Fatal(row)
	}
	if part.Items[1].AuthID != "abcd-prefix" || part.Items[1].Match != int32(directory.AuthIDPrefix) ||
		part.Items[2].AuthID != "b-disabled" || part.Items[2].Match != int32(directory.HandleContains) {
		t.Fatal(part)
	}
	search.PageToken = part.NextPageToken
	if _, err := old.SearchDirectory(ctx, "admin", directory.Request{Query: query, PageSize: 3, PageToken: search.PageToken}); !errors.Is(err, directory.ErrCursor) {
		t.Fatalf("personnel token could enter legacy route: %v", err)
	}
	last, err = repo.ListPersonnel(ctx, "admin", search)
	if err != nil || len(last.Items) != 1 || last.Items[0].AuthID != "handle-a" || last.NextPageToken != "" {
		t.Fatal(last, err)
	}

	adminRepo, err := NewPlatformAdministratorRepository(old.auth, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminRepo.Manage(ctx, admin.Command{ActorAuthID: "admin", SubjectAuthID: "admin", ExpectedRevision: 2, Action: "REVOKE", Reason: "handover"}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ListPersonnel(ctx, "admin", roster); !errors.Is(err, lookup.ErrForbidden) {
		t.Fatalf("revoked actor could continue: %v", err)
	}
	other := account.WithIdentity(t.Context(), "d-active", 1)
	if _, err := repo.ListPersonnel(other, "d-active", roster); !errors.Is(err, directory.ErrCursor) {
		t.Fatalf("another administrator could use original token: %v", err)
	}
}

func TestPersonnelGovernanceMongoBoundedPlanAndFailClosed(t *testing.T) {
	old, migration, db := directoryFixture(t)
	if err := EnsurePersonnelGovernanceSchema(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	repo, err := NewPersonnelGovernanceRepository(old.auth, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	principals := db.Collection(PrincipalCollection)
	fixtures := make([]any, 0, 5000)
	for i := range 5000 {
		fixtures = append(fixtures, bson.M{
			"authId": fmt.Sprintf("fixture-%04d", i), "permissions": bson.A{"app.profile.review"}, "permissionRevision": int64(1),
			"principalType": "USER", "accountStatus": "ACTIVE", "accountRevision": int64(1),
			"developerStatus": nil, "developerRevision": int64(0),
		})
	}
	if _, err := principals.InsertMany(ctx, fixtures); err != nil {
		t.Fatal(err)
	}
	stages := bson.D{
		{Key: "find", Value: PrincipalCollection},
		{Key: "filter", Value: bson.M{"permissions": admin.Permissions()[0], "authId": bson.M{"$gt": ""}}},
		{Key: "sort", Value: bson.D{{Key: "authId", Value: 1}}},
		{Key: "projection", Value: bson.M{"authId": 1, "_id": 0}},
		{Key: "collation", Value: bson.M{"locale": "simple"}},
		{Key: "hint", Value: personnelAdministratorIndex},
		{Key: "limit", Value: 51},
	}
	var plan struct {
		ExecutionStats struct {
			Keys int64 `bson:"totalKeysExamined"`
			Docs int64 `bson:"totalDocsExamined"`
		} `bson:"executionStats"`
		QueryPlanner bson.Raw `bson:"queryPlanner"`
	}
	command := bson.D{{Key: "explain", Value: stages}, {Key: "verbosity", Value: "executionStats"}}
	if err := db.RunCommand(ctx, command).Decode(&plan); err != nil {
		t.Fatal(err)
	}
	if plan.ExecutionStats.Keys > 2 || plan.ExecutionStats.Docs != 0 ||
		!bytes.Contains(plan.QueryPlanner, []byte(personnelAdministratorIndex)) {
		t.Fatalf("unbounded roster index plan: %+v", plan.ExecutionStats)
	}
	roster := d.Request{Source: d.AdminRoster, PageSize: 50}
	page, err := repo.ListPersonnel(ctx, "admin", roster)
	if err != nil || len(page.Items) != 1 || page.Items[0].AuthID != "admin" || page.NextPageToken != "" {
		t.Fatal(page, err)
	}
	// A partial bundle without the manager permission must still fail closed.
	directorySeed(t, db, "partial", "")
	partial := slices.DeleteFunc(admin.Permissions(), func(permission string) bool { return permission == admin.Manager })
	if _, err := principals.UpdateOne(ctx, bson.M{"authId": "partial"}, bson.M{"$set": bson.M{
		"permissions": partial, "permissionRevision": int64(1),
	}}); err != nil {
		t.Fatal(err)
	}
	if page, err := repo.ListPersonnel(ctx, "admin", roster); !errors.Is(err, lookup.ErrUnavailable) || len(page.Items) != 0 {
		t.Fatal(page, err)
	}
	if _, err := migration.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	query := "partial"
	if page, err := repo.ListPersonnel(ctx, "admin", d.Request{Source: d.Search, Query: &query}); !errors.Is(err, lookup.ErrUnavailable) || len(page.Items) != 0 {
		t.Fatal(page, err)
	}
	if page, err := old.SearchDirectory(ctx, "admin", directory.Request{Query: query}); err != nil || len(page.Items) != 1 {
		t.Fatal(page, err)
	}
	if err := principals.Indexes().DropOne(ctx, personnelAdministratorIndex); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ListPersonnel(ctx, "admin", roster); !errors.Is(err, lookup.ErrUnavailable) {
		t.Fatalf("missing index was accepted: %v", err)
	}
}
