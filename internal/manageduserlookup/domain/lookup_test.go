package domain

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestLookupExactAndLiteralPrefixBoundaries(t *testing.T) {
	for _, q := range []Query{
		{Kind: "authId", Value: "a", Mode: Exact},
		{Kind: "authId", Value: "学😃校", Mode: Prefix},
		{Kind: "authId", Value: "a.*", Mode: Prefix},
		{Kind: "authId", Value: strings.Repeat("x", 256), Mode: Prefix},
		{Kind: "developerHandle", Value: "ABC_-09", Mode: Prefix},
	} {
		n, err := Normalize(q)
		if err != nil {
			t.Fatal(q, err)
		}
		if n.Kind == "developerHandle" && n.Value != "abc_-09" {
			t.Fatal(n)
		}
	}
	for _, q := range []Query{
		{Kind: "authId", Value: "ab", Mode: Prefix},
		{Kind: "authId", Value: "校学", Mode: Prefix},
		{Kind: "authId", Value: " abc", Mode: Prefix},
		{Kind: "authId", Value: strings.Repeat("x", 257), Mode: Exact},
		{Kind: "authId", Value: "\xffabc", Mode: Prefix},
		{Kind: "developerHandle", Value: "123", Mode: Prefix},
		{Kind: "developerHandle", Value: "a.*", Mode: Prefix},
		{Kind: "authId", Value: "abc", Mode: "CONTAINS"},
		{Kind: "authId", Value: "abc", Mode: Exact, PageSize: 20},
		{Kind: "authId", Value: "abc", Mode: Exact, PageToken: "token"},
		{Kind: "email", Value: "a@b.test", Mode: Exact},
		{Kind: "authId", Value: "abc", Mode: Prefix, PageSize: 51},
	} {
		if _, err := Normalize(q); err == nil {
			t.Fatal("accepted", q)
		}
	}
	for _, s := range []string{"abc", "ab\ud7ff", string(utf8.MaxRune), "学😃校", "abc" + string(utf8.MaxRune)} {
		upper := PrefixUpper(s)
		if upper != "" && (!utf8.ValidString(upper) || upper <= s || s+"tail" >= upper) {
			t.Fatal(s, upper)
		}
	}
}

func TestCursorBindsAuthorityAndNormalizedQuery(t *testing.T) {
	now := time.Unix(1800000000, 0)
	q, _ := Normalize(Query{Kind: "developerHandle", Value: "ABC", Mode: Prefix})
	c := Cursor{Version: 1, Purpose: CursorPurpose, Actor: "admin", AccountRevision: 1, PermissionRevision: 4, QueryHash: QueryHash(q), LastKey: "abc_dev", LastAuthID: "user", IssuedAt: now.Unix(), ExpiresAt: now.Add(CursorLifetime).Unix()}
	if !c.Valid(q, "admin", 1, 4, now) {
		t.Fatal(c)
	}
	if c.Valid(q, "admin", 1, 5, now) || c.Valid(q, "admin", 2, 4, now) || c.Valid(q, "other", 1, 4, now) || c.Valid(q, "admin", 1, 4, now.Add(CursorLifetime)) {
		t.Fatal("replayed authority or expiry")
	}
	for _, change := range []func(*Cursor){func(v *Cursor) { v.Purpose = "APP" }, func(v *Cursor) { v.LastKey = "xyz" }, func(v *Cursor) { v.ExpiresAt++ }, func(v *Cursor) { v.Version = 2 }} {
		bad := c
		change(&bad)
		if bad.Valid(q, "admin", 1, 4, now) {
			t.Fatal(bad)
		}
	}
	other := q
	other.PageSize = 50
	if c.Valid(other, "admin", 1, 4, now) {
		t.Fatal("page size unbound")
	}
}
