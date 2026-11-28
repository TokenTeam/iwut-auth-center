package mongo

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"

	admin "iwut-auth-center/internal/administrator/domain"
	operations "iwut-auth-center/internal/applicationoperations/domain"
	d "iwut-auth-center/internal/applicationpermission/domain"
	reviewer "iwut-auth-center/internal/reviewer/domain"
)

type ApplicationPermissionRepository struct {
	auth          *AuthenticationRepository
	recoveryReady bool
}

func NewApplicationPermissionRepository(auth *AuthenticationRepository, recoveryReady bool) *ApplicationPermissionRepository {
	return &ApplicationPermissionRepository{auth: auth, recoveryReady: recoveryReady}
}

func (r *ApplicationPermissionRepository) transaction(ctx context.Context, actor string, operation func(context.Context) error) error {
	var cause error
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		cause = r.auth.RequireAdministratorTx(tx, actor)
		if cause != nil {
			cause = applicationPermissionError(cause)
			return cause
		}
		cause = operation(tx)
		return cause
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	if cause != nil {
		return cause
	}
	return d.ErrUnavailable
}

func (r *ApplicationPermissionRepository) Get(ctx context.Context, actor, subject string) (d.State, error) {
	var result d.State
	err := r.transaction(ctx, actor, func(tx context.Context) error {
		if !admin.ValidID(subject) {
			return d.ErrInvalid
		}
		snapshot, err := r.auth.administratorSnapshotTx(tx, subject)
		if err != nil {
			return applicationPermissionError(err)
		}
		ops, err := r.operationsSnapshot(tx, snapshot, true)
		if err != nil {
			return err
		}
		operationState, err := ops.State()
		if err != nil {
			return applicationPermissionError(err)
		}
		result = d.State{AuthID: subject, AccountStatus: snapshot.AccountStatus, Revision: snapshot.Revision}
		for _, permission := range []string{reviewer.ProfileReviewer, reviewer.Reviewer, operations.Search, operations.Suspend, operations.Restore} {
			granted := slices.Contains(snapshot.Permissions, permission)
			var blockers []string
			if operations.ValidPermission(permission) {
				blockers = operationState.GrantBlockers
			}
			result.Permissions = append(result.Permissions, d.PermissionState{
				Permission: permission, Granted: granted, Effective: granted && snapshot.AccountStatus == "ACTIVE", GrantBlockers: blockers,
			})
		}
		return nil
	})
	if err != nil {
		return d.State{}, err
	}
	return result, nil
}

func (r *ApplicationPermissionRepository) Manage(ctx context.Context, command d.Command) (d.Changed, error) {
	change, err := r.manage(ctx, command)
	if err != nil {
		return d.Changed{}, err
	}
	granted := command.Action == "GRANT"
	return d.Changed{
		AuthID: change.next.AuthID, AccountStatus: change.next.AccountStatus, Revision: change.next.Revision,
		Permission: command.Permission, Granted: granted, Effective: granted && change.next.AccountStatus == "ACTIVE",
	}, nil
}

type applicationPermissionMutation struct {
	next               admin.Snapshot
	operationsBlockers []string
}

func (r *ApplicationPermissionRepository) manage(ctx context.Context, command d.Command) (applicationPermissionMutation, error) {
	var result applicationPermissionMutation
	eventID := uuid.NewString()
	err := r.transaction(ctx, command.ActorAuthID, func(tx context.Context) error {
		isReview := command.Permission == reviewer.ProfileReviewer || command.Permission == reviewer.Reviewer
		reviewCommand := reviewer.Command(command)
		opsCommand := operations.Command(command)
		if !reviewCommand.Valid() && !opsCommand.Valid() {
			return d.ErrInvalid
		}
		before, err := r.auth.administratorSnapshotTx(tx, command.SubjectAuthID)
		if err != nil {
			return applicationPermissionError(err)
		}
		next := before
		var blockers []string
		if isReview {
			s := reviewer.State{AuthID: before.AuthID, Revision: before.Revision, Permissions: before.Permissions}
			after, err := reviewer.Change(s, command.Permission, command.Action, command.ExpectedRevision)
			if err != nil {
				return applicationPermissionError(err)
			}
			next.Revision, next.Permissions = after.Revision, after.Permissions
		} else {
			grant := command.Action == "GRANT"
			if before.Revision != command.ExpectedRevision || grant == slices.Contains(before.Permissions, command.Permission) {
				return d.ErrConflict
			}
			ops, err := r.operationsSnapshot(tx, before, grant)
			if err != nil {
				return err
			}
			after, err := operations.Change(ops, opsCommand)
			if err != nil {
				return applicationPermissionError(err)
			}
			next.Revision, next.Permissions = after.Revision, after.Permissions
			// Revocation does not assert any email-derived blocker. The old
			// response can still report the known deployment gate.
			if !after.RecoveryReady {
				blockers = []string{"EMAIL_RECOVERY_UNAVAILABLE"}
			}
		}
		err = r.auth.writeManagedPermissionTx(tx, managedPermissionChange{
			subject: before.AuthID, status: before.AccountStatus, actor: command.ActorAuthID,
			permission: command.Permission, action: command.Action, reason: command.Reason, eventID: eventID,
			beforeRevision: before.Revision, afterRevision: next.Revision,
			beforePermissions: before.Permissions, afterPermissions: next.Permissions,
		})
		if err != nil {
			return applicationPermissionError(err)
		}
		result = applicationPermissionMutation{next: next, operationsBlockers: blockers}
		return nil
	})
	if err != nil {
		return applicationPermissionMutation{}, err
	}
	return result, nil
}

func (r *ApplicationPermissionRepository) operationsSnapshot(ctx context.Context, subject admin.Snapshot, verifyEmail bool) (operations.Snapshot, error) {
	result := operations.Snapshot{
		AuthID: subject.AuthID, AccountStatus: subject.AccountStatus, Revision: subject.Revision,
		Permissions: subject.Permissions, RecoveryReady: r.recoveryReady,
	}
	if verifyEmail {
		_, revision, err := ReadPrimaryEmailTx(ctx, r.auth.database, subject.AuthID)
		if err != nil {
			return operations.Snapshot{}, d.ErrUnavailable
		}
		result.EmailVerified = revision > 0
	}
	return result, nil
}

func applicationPermissionError(err error) error {
	var blocked *operations.Blocked
	switch {
	case errors.As(err, &blocked):
		return &d.Blocked{Blocker: blocked.Blocker}
	case errors.Is(err, admin.ErrIdentity):
		return d.ErrIdentity
	case errors.Is(err, admin.ErrForbidden):
		return d.ErrForbidden
	case errors.Is(err, admin.ErrSubject):
		return d.ErrSubject
	case errors.Is(err, errManagedPermissionConflict), errors.Is(err, reviewer.ErrConflict), errors.Is(err, operations.ErrConflict):
		return d.ErrConflict
	case errors.Is(err, reviewer.ErrInvalid), errors.Is(err, operations.ErrInvalid):
		return d.ErrInvalid
	case errors.Is(err, reviewer.ErrExhausted), errors.Is(err, operations.ErrExhausted):
		return d.ErrExhausted
	default:
		return d.ErrUnavailable
	}
}
