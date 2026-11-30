package mongo

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"

	admin "iwut-auth-center/internal/administrator/domain"
	authport "iwut-auth-center/internal/authentication/port"
	reviewer "iwut-auth-center/internal/reviewer/domain"
	d "iwut-auth-center/internal/reviewhistorypermission/domain"
)

type ReviewHistoryPermissionRepository struct{ auth *AuthenticationRepository }

func NewReviewHistoryPermissionRepository(auth *AuthenticationRepository) *ReviewHistoryPermissionRepository {
	return &ReviewHistoryPermissionRepository{auth: auth}
}

func (r *ReviewHistoryPermissionRepository) readAdmin(ctx context.Context, actor string) error {
	switch err := r.auth.RequireAdministratorTx(ctx, actor); {
	case err == nil:
		return nil
	case errors.Is(err, admin.ErrIdentity):
		return d.ErrIdentity
	case errors.Is(err, admin.ErrForbidden):
		return d.ErrForbidden
	default:
		return err
	}
}

func (r *ReviewHistoryPermissionRepository) transaction(ctx context.Context, read func(context.Context) error) error {
	var cause error
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		cause = read(tx)
		return cause
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	for _, known := range []error{d.ErrInvalid, d.ErrIdentity, d.ErrForbidden, d.ErrSubject, d.ErrConflict, d.ErrExhausted, d.ErrUnavailable} {
		if errors.Is(cause, known) {
			return known
		}
	}
	return d.ErrUnavailable
}

func (r *ReviewHistoryPermissionRepository) subject(ctx context.Context, subject string) (admin.Snapshot, error) {
	snapshot, err := r.auth.administratorSnapshotTx(ctx, subject)
	if errors.Is(err, admin.ErrSubject) {
		return admin.Snapshot{}, d.ErrSubject
	}
	return snapshot, err
}

func historyPermissionState(snapshot admin.Snapshot) d.State {
	granted := slices.Contains(snapshot.Permissions, d.ProfileHistoryRead)
	return d.State{
		AuthID: snapshot.AuthID, AccountStatus: snapshot.AccountStatus, Revision: snapshot.Revision,
		Granted: granted, Effective: granted && snapshot.AccountStatus == "ACTIVE",
	}
}

func (r *ReviewHistoryPermissionRepository) Get(ctx context.Context, actor, subject string) (d.State, error) {
	var out d.State
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.readAdmin(tx, actor); err != nil {
			return err
		}
		if !d.ValidID(subject) {
			return d.ErrInvalid
		}
		snapshot, err := r.subject(tx, subject)
		if err != nil {
			return err
		}
		out = historyPermissionState(snapshot)
		return nil
	})
	if err != nil {
		return d.State{}, err
	}
	return out, nil
}

func (r *ReviewHistoryPermissionRepository) Manage(ctx context.Context, command d.Command) (d.State, error) {
	var out d.State
	eventID := uuid.NewString()
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.readAdmin(tx, command.ActorAuthID); err != nil {
			return err
		}
		if !command.Valid() {
			return d.ErrInvalid
		}
		snapshot, err := r.subject(tx, command.SubjectAuthID)
		if err != nil {
			return err
		}
		next, err := d.Change(command, snapshot.Revision, snapshot.Permissions)
		if err != nil {
			return err
		}
		err = r.auth.writeManagedPermissionTx(tx, managedPermissionChange{
			subject: snapshot.AuthID, status: snapshot.AccountStatus, actor: command.ActorAuthID,
			permission: command.Permission, action: command.Action, reason: command.Reason, eventID: eventID,
			beforeRevision: snapshot.Revision, afterRevision: snapshot.Revision + 1,
			beforePermissions: snapshot.Permissions, afterPermissions: next,
		})
		if errors.Is(err, errManagedPermissionConflict) {
			return d.ErrConflict
		}
		if err != nil {
			return err
		}
		snapshot.Revision++
		snapshot.Permissions = next
		out = historyPermissionState(snapshot)
		return nil
	})
	if err != nil {
		return d.State{}, err
	}
	return out, nil
}

func (r *ReviewHistoryPermissionRepository) GetOwn(ctx context.Context, actor string) (d.Own, error) {
	var out d.Own
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.auth.ConfirmIdentityTx(tx, actor); err != nil {
			if errors.Is(err, authport.ErrAuthenticationFailed) {
				return d.ErrIdentity
			}
			return err
		}
		snapshot, err := r.subject(tx, actor)
		if err != nil {
			return err
		}
		out = d.Own{AuthID: snapshot.AuthID, Revision: snapshot.Revision, EffectivePermissions: []string{}}
		for _, permission := range []string{reviewer.ProfileReviewer, d.ProfileHistoryRead} {
			if slices.Contains(snapshot.Permissions, permission) {
				out.EffectivePermissions = append(out.EffectivePermissions, permission)
			}
		}
		return nil
	})
	if err != nil {
		return d.Own{}, err
	}
	return out, nil
}
