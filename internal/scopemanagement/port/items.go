package port

import (
	"context"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

type ItemRepository interface {
	Batch(context.Context, []string) ([]d.Item, error)
	Get(context.Context, string, string) (d.Item, error)
	List(context.Context, string, d.PageQuery) (d.Page, error)
	Change(context.Context, d.AdminCommand) (d.AdminOperation, error)
	Operation(context.Context, string, string) (d.AdminOperation, error)
	ApplySource(context.Context, d.SourceCommand) (d.SourceOperation, error)
	SourceOperation(context.Context, string, string) (d.SourceOperation, error)
}
