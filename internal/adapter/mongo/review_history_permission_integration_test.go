package mongo

import (
	"errors"
	"slices"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	account "iwut-auth-center/internal/account/domain"
	reviewer "iwut-auth-center/internal/reviewer/domain"
	d "iwut-auth-center/internal/reviewhistorypermission/domain"
)

func TestReviewHistoryPermissionMongoScopeAndDisabledTargets(t *testing.T) {
	old, db, subject := reviewerFixture(t)
	admin := account.WithIdentity(t.Context(), "admin", 1)
	user := account.WithIdentity(t.Context(), subject, 1)
	repo := NewReviewHistoryPermissionRepository(old.authentication)
	if got, err := repo.GetOwn(admin, "admin"); err != nil || len(got.EffectivePermissions) != 0 {
		t.Fatal(got, err)
	}
	if _, err := repo.Get(user, subject, subject); !errors.Is(err, d.ErrForbidden) {
		t.Fatal(err)
	}
	if got, err := repo.Get(admin, "admin", subject); err != nil || got.Granted || got.Effective || got.Revision != 1 {
		t.Fatal(got, err)
	}
	command := d.Command{
		ActorAuthID: "admin", SubjectAuthID: subject, ExpectedRevision: 1, Action: "GRANT",
		Permission: "app.version.review.history.read", Reason: "confirm first-release scope",
	}
	if _, err := repo.Manage(admin, command); !errors.Is(err, d.ErrInvalid) {
		t.Fatal(err)
	}
	command.Permission = d.ProfileHistoryRead
	got, err := repo.Manage(admin, command)
	if err != nil || !got.Granted || !got.Effective || got.Revision != 2 {
		t.Fatal(got, err)
	}
	if got, err := repo.GetOwn(user, subject); err != nil || !slices.Equal(got.EffectivePermissions, []string{d.ProfileHistoryRead}) {
		t.Fatal(got, err)
	}
	accountManagement, err := NewAccountManagementRepository(old.authentication)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accountManagement.Manage(admin, account.Command{
		ActorAuthID: "admin", SubjectAuthID: subject, Action: "DISABLE", ExpectedRevision: 1, Reason: "account hold",
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.Get(admin, "admin", subject); err != nil || !got.Granted || got.Effective || got.Revision != 2 {
		t.Fatal(got, err)
	}
	if _, err := repo.GetOwn(user, subject); !errors.Is(err, d.ErrIdentity) {
		t.Fatal(err)
	}
	command.Action, command.ExpectedRevision = "REVOKE", 2
	if got, err := repo.Manage(admin, command); err != nil || got.Granted || got.Effective || got.Revision != 3 {
		t.Fatal(got, err)
	}
	command.Action, command.ExpectedRevision = "GRANT", 3
	if got, err := repo.Manage(admin, command); err != nil || !got.Granted || got.Effective || got.Revision != 4 {
		t.Fatal(got, err)
	}
	if n, err := db.Collection(PermissionAuditCollection).CountDocuments(admin, bson.M{"subjectAuthId": subject, "permission": d.ProfileHistoryRead}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
}

func TestReviewHistoryPermissionMongoSharedCASAndOwnWithoutBootstrap(t *testing.T) {
	old, db, subject := reviewerFixture(t)
	admin := account.WithIdentity(t.Context(), "admin", 1)
	repo := NewReviewHistoryPermissionRepository(old.authentication)
	command := d.Command{
		ActorAuthID: "admin", SubjectAuthID: subject, ExpectedRevision: 1, Action: "GRANT",
		Permission: d.ProfileHistoryRead, Reason: "history permission onboarding",
	}
	outcomes := make(chan error, 2)
	go func() {
		_, err := repo.Manage(admin, command)
		outcomes <- err
	}()
	go func() {
		_, err := old.Manage(admin, reviewer.Command{
			ActorAuthID: "admin", SubjectAuthID: subject, ExpectedRevision: 1, Action: "GRANT",
			Permission: reviewer.ProfileReviewer, Reason: "review permission onboarding",
		})
		outcomes <- err
	}()
	successes := 0
	for range 2 {
		if err := <-outcomes; err == nil {
			successes++
		} else if !errors.Is(err, d.ErrConflict) && !errors.Is(err, reviewer.ErrConflict) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
	if _, err := db.Collection(AuthenticationRuntimeCollection).DeleteOne(admin, bson.M{"_id": bootstrapMarker}); err != nil {
		t.Fatal(err)
	}
	user := account.WithIdentity(t.Context(), subject, 1)
	if own, err := repo.GetOwn(user, subject); err != nil || own.Revision != 2 || len(own.EffectivePermissions) != 1 {
		t.Fatal(own, err)
	}
}
