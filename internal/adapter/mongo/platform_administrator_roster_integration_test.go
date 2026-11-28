package mongo

import (
	"errors"
	"fmt"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	account "iwut-auth-center/internal/account/domain"
	d "iwut-auth-center/internal/administrator/domain"
)

func TestPlatformAdministratorRosterMongoSamePageAndCurrentAuthority(t *testing.T) {
	lookup, db, _ := lookupFixture(t)
	repo, err := NewPlatformAdministratorRepository(lookup.auth, true)
	if err != nil {
		t.Fatal(err)
	}
	actor := account.WithIdentity(t.Context(), "admin", 1)
	directorySeed(t, db, "b-disabled", "campus-admin")
	directorySeed(t, db, "c-active", "")
	adminVerifiedEmail(t, db, "b-disabled")
	adminVerifiedEmail(t, db, "c-active")
	grant := func(id string) {
		t.Helper()
		if _, err := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": id},
			bson.M{"$set": bson.M{"permissionRevision": int64(1), "permissions": bson.A{}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Manage(actor, d.Command{ActorAuthID: "admin", SubjectAuthID: id, ExpectedRevision: 1, Action: "GRANT", Reason: "roster test"}); err != nil {
			t.Fatal(err)
		}
	}
	grant("b-disabled")
	grant("c-active")
	if _, err := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": "b-disabled"},
		bson.M{"$set": bson.M{"accountStatus": "DISABLED", "accountRevision": int64(2), "developerStatus": "WITHDRAWN"}}); err != nil {
		t.Fatal(err)
	}
	legacy, err := repo.List(actor, "admin", "", 2)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := repo.ListRoster(actor, "admin", "", 2)
	if err != nil || len(roster.Items) != 2 || roster.NextAfterAuthID != legacy.NextAfterAuthID ||
		roster.Items[0].AuthID != legacy.Items[0].AuthID || roster.Items[0].DeveloperHandle != "" ||
		roster.Items[1].AuthID != "b-disabled" || roster.Items[1].AccountStatus != "DISABLED" ||
		roster.Items[1].Effective || roster.Items[1].DeveloperHandle != "campus-admin" {
		t.Fatal(roster, err)
	}
	if _, err := repo.Manage(actor, d.Command{ActorAuthID: "admin", SubjectAuthID: "b-disabled", ExpectedRevision: 2, Action: "REVOKE", Reason: "advance retired cursor"}); err != nil {
		t.Fatal(err)
	}
	page, err := repo.ListRoster(actor, "admin", roster.NextAfterAuthID, 2)
	if err != nil || page.NextAfterAuthID != "" || len(page.Items) != 1 || page.Items[0].AuthID != "c-active" || !page.Items[0].Effective {
		t.Fatal(page, err)
	}
	if _, err := repo.Manage(actor, d.Command{ActorAuthID: "admin", SubjectAuthID: "admin", ExpectedRevision: 2, Action: "REVOKE", Reason: "handover"}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ListRoster(actor, "admin", "", 2); !errors.Is(err, d.ErrForbidden) {
		t.Fatalf("revoked caller retained roster access: %v", err)
	}
}

func TestPlatformAdministratorRosterMongoBoundedLookaheadAndOwnershipFailure(t *testing.T) {
	lookup, db, _ := lookupFixture(t)
	repo, err := NewPlatformAdministratorRepository(lookup.auth, true)
	if err != nil {
		t.Fatal(err)
	}
	actor := account.WithIdentity(t.Context(), "admin", 1)
	for i := range 50 {
		id := fmt.Sprintf("member-%02d", i)
		handle := ""
		if i == 49 {
			handle = "owner-missing"
		}
		directorySeed(t, db, id, handle)
		if _, err := db.Collection(PrincipalCollection).UpdateOne(t.Context(), bson.M{"authId": id},
			bson.M{"$set": bson.M{"permissions": d.Permissions(), "permissionRevision": int64(2)}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Collection(DeveloperHandleCollection).DeleteOne(t.Context(), bson.M{"authId": "member-49"}); err != nil {
		t.Fatal(err)
	}
	first, err := repo.ListRoster(actor, "admin", "", 50)
	if err != nil || len(first.Items) != 50 || first.NextAfterAuthID != "member-48" {
		t.Fatal(first, err)
	}
	page, err := repo.ListRoster(actor, "admin", first.NextAfterAuthID, 50)
	if !errors.Is(err, d.ErrUnavailable) || len(page.Items) != 0 || page.NextAfterAuthID != "" {
		t.Fatalf("corrupt handle returned a partial page: %+v %v", page, err)
	}
	adminVerifiedEmail(t, db, "member-49")
	legacy, err := repo.List(actor, "admin", first.NextAfterAuthID, 50)
	if err != nil || len(legacy.Items) != 1 || legacy.Items[0].AuthID != "member-49" {
		t.Fatal(legacy, err)
	}
}
