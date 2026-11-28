package domain

import "errors"

var (
	ErrIdentity     = errors.New("INVALID_USER_IDENTITY")
	ErrInvalid      = errors.New("INVALID_APPLICATION_PERMISSION_REQUEST")
	ErrForbidden    = errors.New("APPLICATION_PERMISSION_FORBIDDEN")
	ErrSubject      = errors.New("APPLICATION_PERMISSION_SUBJECT_UNAVAILABLE")
	ErrConflict     = errors.New("APPLICATION_PERMISSION_CONFLICT")
	ErrGrantBlocked = errors.New("APPLICATION_PERMISSION_GRANT_BLOCKED")
	ErrExhausted    = errors.New("PERMISSION_REVISION_EXHAUSTED")
	ErrRate         = errors.New("APPLICATION_PERMISSION_RATE_LIMITED")
	ErrUnavailable  = errors.New("APPLICATION_PERMISSION_UNAVAILABLE")
)

type Blocked struct{ Blocker string }

func (e *Blocked) Error() string { return ErrGrantBlocked.Error() }
func (e *Blocked) Unwrap() error { return ErrGrantBlocked }

type Command struct {
	ActorAuthID, SubjectAuthID, Permission, Action, Reason string
	ExpectedRevision                                       int64
}

type PermissionState struct {
	Permission         string
	Granted, Effective bool
	GrantBlockers      []string
}

type State struct {
	AuthID, AccountStatus string
	Revision              int64
	Permissions           []PermissionState
}

type Changed struct {
	AuthID, AccountStatus, Permission string
	Revision                          int64
	Granted, Effective                bool
}
