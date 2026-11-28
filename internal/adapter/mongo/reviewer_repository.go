package mongo

import (
	"context"
	"errors"
	"go.mongodb.org/mongo-driver/v2/bson"
	drivermongo "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	admin "iwut-auth-center/internal/administrator/domain"
	application "iwut-auth-center/internal/applicationpermission/domain"
	"iwut-auth-center/internal/reviewer/domain"
)

const PermissionAuditCollection = "auth_permission_audit_events"
const bootstrapMarker = "platform-admin-bootstrap"

type ReviewerRepository struct {
	authentication *AuthenticationRepository
	recoveryReady  bool
}

func NewReviewerRepository(a *AuthenticationRepository, recoveryReady ...bool) (*ReviewerRepository, error) {
	if a == nil {
		return nil, domain.ErrUnavailable
	}
	ready := len(recoveryReady) > 0 && recoveryReady[0]
	return &ReviewerRepository{a, ready}, nil
}
func EnsureReviewerSchema(ctx context.Context, db *drivermongo.Database) error {
	_, err := db.Collection(PermissionAuditCollection).Indexes().CreateMany(ctx, []drivermongo.IndexModel{
		{Keys: bson.D{{Key: "eventId", Value: 1}}, Options: options.Index().SetUnique(true).SetName("permission_event_unique")},
		{Keys: bson.D{{Key: "subjectAuthId", Value: 1}, {Key: "afterRevision", Value: 1}}, Options: options.Index().SetUnique(true).SetName("permission_subject_revision_unique")},
	})
	return err
}
func (r *ReviewerRepository) transaction(ctx context.Context, fn func(context.Context) error) error {
	var applicationErr error
	err := r.authentication.WithAuthTransaction(ctx, func(tx context.Context) error {
		applicationErr = nil
		err := fn(tx)
		for _, known := range []error{domain.ErrIdentity, domain.ErrForbidden, domain.ErrSubject, domain.ErrConflict, domain.ErrExhausted, domain.ErrBootstrapConsumed, domain.ErrUnavailable} {
			if errors.Is(err, known) {
				applicationErr = known
				break
			}
		}
		return err
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if applicationErr != nil {
			return applicationErr
		}
		return domain.ErrUnavailable
	}
	return nil
}
func (r *ReviewerRepository) read(ctx context.Context, id string) (domain.State, error) {
	var raw bson.Raw
	err := r.authentication.database.Collection(PrincipalCollection).FindOne(ctx, bson.M{"authId": id}).Decode(&raw)
	if errors.Is(err, drivermongo.ErrNoDocuments) {
		return domain.State{}, domain.ErrSubject
	}
	if err != nil {
		return domain.State{}, err
	}
	if !identityFields(raw, map[string]bson.Type{"authId": bson.TypeString, "principalType": bson.TypeString, "accountStatus": bson.TypeString}) {
		return domain.State{}, domain.ErrUnavailable
	}
	if raw.Lookup("principalType").StringValue() != "USER" || raw.Lookup("accountStatus").StringValue() != "ACTIVE" {
		return domain.State{}, domain.ErrSubject
	}
	if !identityFields(raw, map[string]bson.Type{"permissions": bson.TypeArray, "permissionRevision": bson.TypeInt64}) {
		return domain.State{}, domain.ErrUnavailable
	}
	s := domain.State{AuthID: id, Revision: raw.Lookup("permissionRevision").Int64(), Permissions: []string{}}
	values, err := raw.Lookup("permissions").Array().Values()
	if err != nil {
		return domain.State{}, domain.ErrUnavailable
	}
	for _, v := range values {
		if v.Type != bson.TypeString {
			return domain.State{}, domain.ErrUnavailable
		}
		s.Permissions = append(s.Permissions, v.StringValue())
	}
	if _, err := admin.Membership(s.Permissions); err != nil {
		return domain.State{}, domain.ErrUnavailable
	}
	if !s.Valid() {
		return domain.State{}, domain.ErrUnavailable
	}
	return s, nil
}
func (r *ReviewerRepository) authorize(ctx context.Context, actor string) error {
	err := r.authentication.RequireAdministratorTx(ctx, actor)
	if errors.Is(err, admin.ErrIdentity) {
		return domain.ErrIdentity
	}
	if errors.Is(err, admin.ErrForbidden) {
		return domain.ErrForbidden
	}
	if err != nil {
		return domain.ErrUnavailable
	}
	return nil
}
func (r *ReviewerRepository) Get(ctx context.Context, actor, subject string) (domain.State, error) {
	var state domain.State
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.authorize(tx, actor); err != nil {
			return err
		}
		var err error
		state, err = r.read(tx, subject)
		return err
	})
	if err != nil {
		return domain.State{}, err
	}
	return state, nil
}
func (r *ReviewerRepository) Manage(ctx context.Context, c domain.Command) (domain.State, error) {
	if !c.Valid() {
		return domain.State{}, domain.ErrInvalid
	}
	repo := NewApplicationPermissionRepository(r.authentication, r.recoveryReady)
	change, err := repo.manage(ctx, application.Command(c))
	if err != nil {
		for _, pair := range [][2]error{
			{application.ErrIdentity, domain.ErrIdentity}, {application.ErrForbidden, domain.ErrForbidden},
			{application.ErrSubject, domain.ErrSubject}, {application.ErrConflict, domain.ErrConflict},
			{application.ErrInvalid, domain.ErrInvalid}, {application.ErrExhausted, domain.ErrExhausted},
			{application.ErrUnavailable, domain.ErrUnavailable},
		} {
			if errors.Is(err, pair[0]) {
				return domain.State{}, pair[1]
			}
		}
		return domain.State{}, err
	}
	return domain.State{AuthID: change.next.AuthID, Permissions: change.next.Permissions, Revision: change.next.Revision}, nil
}
func (r *ReviewerRepository) Bootstrap(ctx context.Context, id string) (bool, error) {
	repo, _ := NewPlatformAdministratorRepository(r.authentication, r.recoveryReady)
	result, err := repo.Bootstrap(ctx, id)
	if err != nil {
		for _, pair := range []struct{ from, to error }{{admin.ErrBootstrapConsumed, domain.ErrBootstrapConsumed}, {admin.ErrSubject, domain.ErrSubject}, {admin.ErrConflict, domain.ErrConflict}, {admin.ErrExhausted, domain.ErrExhausted}} {
			if errors.Is(err, pair.from) {
				return false, pair.to
			}
		}
		return false, domain.ErrUnavailable
	}
	return result.Applied, nil
}
