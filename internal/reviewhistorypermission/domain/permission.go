package domain

import (
	"errors"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const ProfileHistoryRead = "app.profile.review.history.read"

var (
	ErrIdentity    = errors.New("INVALID_USER_IDENTITY")
	ErrInvalid     = errors.New("INVALID_REVIEW_HISTORY_PERMISSION_REQUEST")
	ErrForbidden   = errors.New("REVIEW_HISTORY_PERMISSION_FORBIDDEN")
	ErrSubject     = errors.New("REVIEW_HISTORY_PERMISSION_SUBJECT_UNAVAILABLE")
	ErrConflict    = errors.New("REVIEW_HISTORY_PERMISSION_CONFLICT")
	ErrExhausted   = errors.New("PERMISSION_REVISION_EXHAUSTED")
	ErrRate        = errors.New("REVIEW_HISTORY_PERMISSION_RATE_LIMITED")
	ErrUnavailable = errors.New("REVIEW_HISTORY_PERMISSION_UNAVAILABLE")
)

type State struct {
	AuthID, AccountStatus string
	Revision              int64
	Granted, Effective    bool
}

type Own struct {
	AuthID               string
	Revision             int64
	EffectivePermissions []string
}

type Command struct {
	ActorAuthID, SubjectAuthID, Permission, Action, Reason string
	ExpectedRevision                                       int64
}

func ValidID(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value && utf8.ValidString(value)
}

func (c Command) Valid() bool {
	return ValidID(c.ActorAuthID) && ValidID(c.SubjectAuthID) && c.Permission == ProfileHistoryRead &&
		(c.Action == "GRANT" || c.Action == "REVOKE") && c.ExpectedRevision > 0 &&
		c.Reason != "" && strings.TrimSpace(c.Reason) == c.Reason && len(c.Reason) <= 1024 && utf8.ValidString(c.Reason)
}

func Change(c Command, revision int64, permissions []string) ([]string, error) {
	if !c.Valid() {
		return nil, ErrInvalid
	}
	grant := c.Action == "GRANT"
	if revision != c.ExpectedRevision || grant == slices.Contains(permissions, c.Permission) {
		return nil, ErrConflict
	}
	if revision == math.MaxInt64 {
		return nil, ErrExhausted
	}
	next := make([]string, 0, len(permissions)+1)
	for _, permission := range permissions {
		if permission != c.Permission {
			next = append(next, permission)
		}
	}
	if grant {
		next = append(next, c.Permission)
	}
	slices.Sort(next)
	return next, nil
}
