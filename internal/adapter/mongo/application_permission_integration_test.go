package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"

	account "iwut-auth-center/internal/account/domain"
	operations "iwut-auth-center/internal/applicationoperations/domain"
	d "iwut-auth-center/internal/applicationpermission/domain"
	reviewer "iwut-auth-center/internal/reviewer/domain"
)

func TestApplicationPermissionMongoDisabledGrantsAndLegacyWrites(t *testing.T) {
	oldReview, db, subject := reviewerFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	adminVerifiedEmail(t, db, subject)
	repo := NewApplicationPermissionRepository(oldReview.authentication, true)
	oldOps, err := NewApplicationOperationsPermissionRepository(oldReview.authentication, true)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := NewAccountManagementRepository(oldReview.authentication)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureAccountManagementSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	command := d.Command{ActorAuthID: "admin", SubjectAuthID: subject, Permission: reviewer.ProfileReviewer,
		Action: "GRANT", ExpectedRevision: 1, Reason: "prepare app roles"}
	if changed, err := repo.Manage(ctx, command); err != nil || !changed.Effective || changed.Revision != 2 {
		t.Fatal(changed, err)
	}
	if _, err := accounts.Manage(ctx, account.Command{ActorAuthID: "admin", SubjectAuthID: subject, Action: "DISABLE", ExpectedRevision: 1, Reason: "account hold"}); err != nil {
		t.Fatal(err)
	}
	if _, err := oldReview.Get(ctx, "admin", subject); !errors.Is(err, reviewer.ErrSubject) {
		t.Fatal(err)
	}
	command.Permission, command.ExpectedRevision = reviewer.Reviewer, 2
	if state, err := oldReview.Manage(ctx, reviewer.Command(command)); err != nil || state.Revision != 3 {
		t.Fatal(state, err)
	}
	command.Permission, command.ExpectedRevision = operations.Search, 3
	if state, err := oldOps.Manage(ctx, operations.Command(command)); err != nil || state.Revision != 4 || !state.Has(operations.Search) {
		t.Fatal(state, err)
	}
	for i, permission := range []string{operations.Suspend, operations.Restore} {
		command.Permission, command.ExpectedRevision = permission, int64(4+i)
		if state, err := repo.Manage(ctx, command); err != nil || !state.Granted || state.Effective {
			t.Fatal(state, err)
		}
	}
	page, err := repo.Get(ctx, "admin", subject)
	if err != nil || page.Revision != 6 || page.AccountStatus != "DISABLED" || len(page.Permissions) != 5 {
		t.Fatal(page, err)
	}
	for _, row := range page.Permissions {
		if !row.Granted || row.Effective || len(row.GrantBlockers) != 0 {
			t.Fatal(row)
		}
	}
	if _, err := db.Collection(EmailDirectoryCollection).DeleteOne(ctx, bson.M{"authId": subject}); err != nil {
		t.Fatal(err)
	}
	command.Permission, command.Action, command.ExpectedRevision = operations.Search, "REVOKE", 6
	if state, err := oldOps.Manage(ctx, operations.Command(command)); err != nil || state.Has(operations.Search) || len(state.GrantBlockers) != 0 {
		t.Fatal(state, err)
	}
	command.Action, command.ExpectedRevision = "GRANT", 7
	if _, err := repo.Manage(ctx, command); !errors.Is(err, d.ErrUnavailable) {
		t.Fatalf("missing directory did not block grant: %v", err)
	}
	command.Permission, command.Action = reviewer.Reviewer, "REVOKE"
	if state, err := repo.Manage(ctx, command); err != nil || state.Granted || state.Revision != 8 {
		t.Fatal(state, err)
	}
}

func TestApplicationPermissionMongoCrossEndpointCASAndClosedSubject(t *testing.T) {
	oldReview, db, subject := reviewerFixture(t)
	ctx := account.WithIdentity(t.Context(), "admin", 1)
	repo := NewApplicationPermissionRepository(oldReview.authentication, true)
	cmd := d.Command{ActorAuthID: "admin", SubjectAuthID: subject, Permission: reviewer.ProfileReviewer,
		Action: "GRANT", ExpectedRevision: 1, Reason: "app authority"}
	errs := make(chan error, 2)
	go func() {
		_, err := repo.Manage(ctx, cmd)
		errs <- err
	}()
	go func() {
		old := reviewer.Command(cmd)
		old.Permission = reviewer.Reviewer
		_, err := oldReview.Manage(ctx, old)
		errs <- err
	}()
	successes := 0
	for range 2 {
		err := <-errs
		if err == nil {
			successes++
		} else if !errors.Is(err, d.ErrConflict) && !errors.Is(err, reviewer.ErrConflict) {
			t.Fatal(err)
		}
	}
	if audit, err := db.Collection(PermissionAuditCollection).CountDocuments(ctx, bson.M{"subjectAuthId": subject}); err != nil || audit != 1 || successes != 1 {
		t.Fatal(audit, successes, err)
	}
	// Commit the same tombstone shape as UC025 under the Auth fence before
	// attempting either writing API. It must not regain a permission record.
	if err := repo.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		_, err := db.Collection(PrincipalCollection).ReplaceOne(tx, bson.M{"authId": subject}, bson.M{
			"authId": subject, "principalType": "USER", "accountStatus": "CLOSED", "accountRevision": int64(2),
			"terminatedAt": time.Now().UTC(), "closureOperationId": uuid.NewString(),
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cmd.ExpectedRevision = 2
	if _, err := repo.Manage(ctx, cmd); !errors.Is(err, d.ErrSubject) {
		t.Fatal(err)
	}
	if _, err := oldReview.Manage(ctx, reviewer.Command(cmd)); !errors.Is(err, reviewer.ErrSubject) {
		t.Fatal(err)
	}
}
