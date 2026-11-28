package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalid = errors.New("INVALID_MANAGED_USER_DIRECTORY_REQUEST")
	ErrCursor  = errors.New("INVALID_MANAGED_USER_DIRECTORY_PAGE_TOKEN")
)

type MatchType uint8

const (
	AuthIDExact MatchType = iota + 1
	EmailExact
	HandleExact
	AuthIDPrefix
	HandleContains
	ScanBudget       = 200
	AnchorProbeLimit = 9
	TokenLimit       = 4096
	CursorLifetime   = 10 * time.Minute
)

type Request struct {
	Query     string
	PageSize  int32
	PageToken string
}

func (r Request) Normalize() (Request, error) {
	if !utf8.ValidString(r.Query) || len(r.Query) > 256 || strings.TrimSpace(r.Query) == "" ||
		!utf8.ValidString(r.PageToken) || len(r.PageToken) > TokenLimit {
		return Request{}, ErrInvalid
	}
	if r.PageSize == 0 {
		r.PageSize = 20
	}
	if r.PageSize < 3 || r.PageSize > 50 {
		return Request{}, ErrInvalid
	}
	return r, nil
}

func (r Request) Digest() string {
	digest := sha256.Sum256([]byte(r.Query))
	return hex.EncodeToString(digest[:])
}

type Item struct {
	AuthID, DeveloperHandle, AccountStatus, DeveloperStatus string
	Match                                                   MatchType
}

type Result struct {
	Items         []Item
	NextPageToken string
	AsOf          time.Time
}

// Cursor stores opaque IDs as bytes so valid control characters cannot cause
// JSON string escaping to exhaust the token's encoded size budget.
type Cursor struct {
	Actor              []byte
	AccountRevision    int64
	PermissionRevision int64
	Generation         string
	QueryDigest        string
	PageSize           int32
	Phase              MatchType
	After              []byte
	Anchor             string
	ExactIDs           [][]byte
	IssuedAt           int64
	ExpiresAt          int64
}

func (c Cursor) Matches(request Request, actor, generation string, accountRevision, permissionRevision int64, now time.Time) bool {
	return string(c.Actor) == actor && c.Generation == generation &&
		c.AccountRevision == accountRevision && c.PermissionRevision == permissionRevision &&
		c.QueryDigest == request.Digest() && c.PageSize == request.PageSize &&
		c.IssuedAt > 0 && c.IssuedAt <= now.Unix() && c.ExpiresAt == c.IssuedAt+int64(CursorLifetime/time.Second) &&
		now.Unix() < c.ExpiresAt && len(c.ExactIDs) <= 3
}

// Fragment accepts the handle alphabet but permits any character at the start.
func Fragment(value string) string {
	if len(value) < 3 || len(value) > 32 {
		return ""
	}
	for i := range len(value) {
		b := value[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return ""
		}
	}
	return strings.ToLower(value)
}

func Trigrams(value string) []string {
	keys := make([]string, 0, max(0, len(value)-2))
	for i := 0; i+3 <= len(value); i++ {
		keys = append(keys, value[i:i+3])
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

func AnchorOptions(fragment string) []string {
	last := len(fragment) - 3
	keys := []string{fragment[:3], fragment[last/2 : last/2+3], fragment[last:]}
	slices.Sort(keys)
	return slices.Compact(keys)
}
