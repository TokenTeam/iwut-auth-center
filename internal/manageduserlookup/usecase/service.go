package usecase

import (
	"context"
	"iwut-auth-center/internal/manageduserlookup/domain"
	"iwut-auth-center/internal/manageduserlookup/port"
)

type Service struct{ repository port.Repository }

func New(repository port.Repository) *Service { return &Service{repository} }
func (s *Service) Lookup(ctx context.Context, actor string, q domain.Query) (domain.Result, error) {
	return s.repository.Lookup(ctx, actor, q)
}
