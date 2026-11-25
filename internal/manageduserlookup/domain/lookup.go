package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrIdentity    = errors.New("INVALID_USER_IDENTITY")
	ErrForbidden   = errors.New("MANAGED_USER_SEARCH_FORBIDDEN")
	ErrLarge       = errors.New("MANAGED_USER_SEARCH_REQUEST_TOO_LARGE")
	ErrRate        = errors.New("MANAGED_USER_SEARCH_RATE_LIMITED")
	ErrUnavailable = errors.New("MANAGED_USER_SEARCH_UNAVAILABLE")
	ErrInvalid     = errors.New("INVALID_MANAGED_USER_LOOKUP_REQUEST")
	ErrCursor      = errors.New("INVALID_MANAGED_USER_LOOKUP_PAGE_TOKEN")
)

const (
	Exact          = "EXACT"
	Prefix         = "PREFIX"
	ScanBudget     = 200
	CursorPurpose  = "MANAGED_USER_LOOKUP"
	CursorLifetime = 10 * time.Minute
)

type Query struct {
	Kind, Value, Mode string
	PageSize          int32
	PageToken         string
}
type Item struct{ AuthID, DeveloperHandle, AccountStatus, DeveloperStatus string }
type Result struct {
	Items         []Item
	NextPageToken string
	AsOf          time.Time
}
type Cursor struct {
	Version            int    `json:"v"`
	Purpose            string `json:"purpose"`
	Actor              string `json:"actor"`
	AccountRevision    int64  `json:"accountRevision"`
	PermissionRevision int64  `json:"permissionRevision"`
	QueryHash          string `json:"queryHash"`
	LastKey            string `json:"lastKey"`
	LastAuthID         string `json:"lastAuthId"`
	IssuedAt           int64  `json:"issuedAt"`
	ExpiresAt          int64  `json:"expiresAt"`
}
type RateError struct{ RetryAfter time.Duration }

func (e *RateError) Error() string { return ErrRate.Error() }
func (e *RateError) Unwrap() error { return ErrRate }

func Normalize(q Query) (Query, error) {
	if !utf8.ValidString(q.PageToken) || len(q.PageToken) > 4096 || q.PageSize < 0 || q.PageSize > 50 {
		return Query{}, ErrInvalid
	}
	if q.Mode != Exact && q.Mode != Prefix {
		return Query{}, ErrInvalid
	}
	if q.Mode == Exact && (q.PageToken != "" || q.PageSize != 0) {
		return Query{}, ErrInvalid
	}
	switch q.Kind {
	case "authId":
		if !validID(q.Value) || (q.Mode == Prefix && utf8.RuneCountInString(q.Value) < 3) {
			return Query{}, ErrInvalid
		}
	case "developerHandle":
		v, err := normalizeHandle(q.Value)
		if err != nil {
			return Query{}, ErrInvalid
		}
		q.Value = v
	default:
		return Query{}, ErrInvalid
	}
	if q.Mode == Prefix && q.PageSize == 0 {
		q.PageSize = 20
	}
	return q, nil
}

func QueryHash(q Query) string {
	h := sha256.New()
	for _, value := range []string{q.Kind, q.Value, q.Mode, strconv.FormatInt(int64(q.PageSize), 10)} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
		h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PrefixUpper is a valid UTF-8 binary successor. A suffix of maximum scalar
// values is truncated; an all-maximum prefix has no finite upper bound.
func PrefixUpper(prefix string) string {
	r := []rune(prefix)
	for i := len(r) - 1; i >= 0; i-- {
		if r[i] == utf8.MaxRune {
			continue
		}
		r[i]++
		if r[i] >= 0xd800 && r[i] <= 0xdfff {
			r[i] = 0xe000
		}
		return string(r[:i+1])
	}
	return ""
}

func (c Cursor) Valid(q Query, actor string, accountRevision, permissionRevision int64, now time.Time) bool {
	if c.Version != 1 || c.Purpose != CursorPurpose || c.Actor != actor || c.AccountRevision != accountRevision || c.PermissionRevision != permissionRevision || c.QueryHash != QueryHash(q) || c.IssuedAt <= 0 || c.IssuedAt > now.Unix() || c.ExpiresAt != c.IssuedAt+int64(CursorLifetime/time.Second) || now.Unix() >= c.ExpiresAt || !validID(c.LastAuthID) || !strings.HasPrefix(c.LastKey, q.Value) {
		return false
	}
	if q.Kind == "authId" {
		return validID(c.LastKey) && c.LastKey == c.LastAuthID
	}
	v, err := normalizeHandle(c.LastKey)
	return err == nil && v == c.LastKey
}

// These lexical values follow UC039/UC013 while keeping this domain a leaf.
func validID(value string) bool {
	return value != "" && len(value) <= 256 && utf8.ValidString(value) && strings.TrimSpace(value) == value
}
func normalizeHandle(value string) (string, error) {
	if len(value) < 3 || len(value) > 32 {
		return "", ErrInvalid
	}
	letter := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
	if !letter(value[0]) {
		return "", ErrInvalid
	}
	for i := 1; i < len(value); i++ {
		b := value[i]
		if !letter(b) && !(b >= '0' && b <= '9') && b != '_' && b != '-' {
			return "", ErrInvalid
		}
	}
	return strings.ToLower(value), nil
}
