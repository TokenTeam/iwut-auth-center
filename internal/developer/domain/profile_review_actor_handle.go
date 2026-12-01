package domain

import (
	"strings"
	"unicode/utf8"
)

type ProfileReviewActorHandle struct {
	AuthID          string
	DeveloperHandle string
}

func ValidProfileReviewActorIDs(ids []string) bool {
	if len(ids) == 0 || len(ids) > 100 {
		return false
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" || len(id) > 256 || !utf8.ValidString(id) || strings.TrimSpace(id) != id {
			return false
		}
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}
