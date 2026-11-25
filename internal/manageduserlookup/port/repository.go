package port

import (
	"context"
	"iwut-auth-center/internal/manageduserlookup/domain"
	"time"
)

type Repository interface {
	Lookup(context.Context, string, domain.Query) (domain.Result, error)
}
type CursorCodec interface {
	Seal(domain.Cursor) (string, error)
	Open(string) (domain.Cursor, error)
}
type Limiter interface {
	Allow(string, bool, time.Time) (time.Duration, bool)
}
