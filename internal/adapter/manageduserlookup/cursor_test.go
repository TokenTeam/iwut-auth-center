package manageduserlookup

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	d "iwut-auth-center/internal/manageduserlookup/domain"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCursorIndependentPublicVector(t *testing.T) {
	var vector struct {
		KeyBase64   string   `json:"keyBase64"`
		NonceBase64 string   `json:"nonceBase64"`
		QueryHash   string   `json:"queryHash"`
		Cursor      d.Cursor `json:"cursor"`
		Token       string   `json:"token"`
	}
	b, err := os.ReadFile("testdata/cursor-v1.json")
	if err != nil || json.Unmarshal(b, &vector) != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(vector.KeyBase64)
	codec, _ := NewCursorCodec(key)
	nonce, _ := base64.StdEncoding.DecodeString(vector.NonceBase64)
	codec.random = bytes.NewReader(nonce)
	q, _ := d.Normalize(d.Query{Kind: "developerHandle", Value: "ABC", Mode: d.Prefix})
	if d.QueryHash(q) != vector.QueryHash {
		t.Fatal("query framing drift")
	}
	token, err := codec.Seal(vector.Cursor)
	if err != nil || token != vector.Token {
		t.Fatal("cursor encoding drift", token, err)
	}
	got, err := codec.Open(vector.Token)
	if err != nil || got != vector.Cursor || !got.Valid(q, "admin", 1, 4, time.Unix(1800000001, 0)) {
		t.Fatal(got, err)
	}
}

func TestCursorAuthenticatesBeforeInterpretationAndKeyRotation(t *testing.T) {
	codec, _ := NewCursorCodec([]byte(strings.Repeat("k", 32)))
	want := d.Cursor{Version: 1, Purpose: d.CursorPurpose, Actor: "admin", LastKey: "abc", LastAuthID: "abc"}
	token, err := codec.Seal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := codec.Open(token)
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	rotated, _ := NewCursorCodec([]byte(strings.Repeat("r", 32)))
	if _, e := rotated.Open(token); !errors.Is(e, d.ErrCursor) {
		t.Fatal(e)
	}
	for _, bad := range []string{"", "2" + token[1:], token[:len(token)-1], token + ".tail", strings.Repeat("x", 4097)} {
		if _, e := codec.Open(bad); !errors.Is(e, d.ErrCursor) {
			t.Fatal(bad, e)
		}
	}
	parts := strings.Split(token, ".")
	parts[1] = "not-json"
	if _, e := codec.Open(strings.Join(parts, ".")); !errors.Is(e, d.ErrCursor) {
		t.Fatal(e)
	}
}

func TestCursorBoundsOpaqueIDsWithWorstCaseJSONEscaping(t *testing.T) {
	codec, _ := NewCursorCodec([]byte(strings.Repeat("k", 32)))
	id := strings.Repeat("\x00", 256)
	actor := strings.Repeat("<", 256)
	q, err := d.Normalize(d.Query{Kind: "authId", Value: id[:3], Mode: d.Prefix})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	cursor := d.Cursor{Version: 1, Purpose: d.CursorPurpose, Actor: actor, AccountRevision: 1, PermissionRevision: 1, QueryHash: d.QueryHash(q), LastKey: id, LastAuthID: id, IssuedAt: now.Unix(), ExpiresAt: now.Add(d.CursorLifetime).Unix()}
	token, err := codec.Seal(cursor)
	if err != nil || len(token) > 4096 {
		t.Fatal(len(token), err)
	}
	got, err := codec.Open(token)
	if err != nil || got != cursor || !got.Valid(q, actor, 1, 1, now) {
		t.Fatal(got, err)
	}
}

func TestLookupLimiterActorPrefixGlobalCapacityAndRecovery(t *testing.T) {
	now := time.Unix(1800000000, 0)
	l := NewLimiter()
	for i := 0; i < 30; i++ {
		if _, ok := l.Allow("admin", true, now); !ok {
			t.Fatal(i)
		}
	}
	if retry, ok := l.Allow("admin", true, now); ok || retry != time.Minute {
		t.Fatal(retry, ok)
	}
	for i := 0; i < 30; i++ {
		if _, ok := l.Allow("admin", false, now); !ok {
			t.Fatal(i)
		}
	}
	if _, ok := l.Allow("admin", false, now); ok {
		t.Fatal("actor exhausted")
	}
	if _, ok := l.Allow("admin", true, now.Add(time.Minute)); !ok {
		t.Fatal("minute failed to recover")
	}
	l = NewLimiter()
	for i := 0; i < 300; i++ {
		if _, ok := l.Allow(string(rune(i+256)), false, now); !ok {
			t.Fatal(i)
		}
	}
	if _, ok := l.Allow("other", false, now); ok {
		t.Fatal("global exhausted")
	}
	l = NewLimiter()
	for i := 0; i < 4096; i++ {
		l.actors[string(rune(i+256))] = bucket{minute: now.Unix() / 60, last: now}
	}
	if _, ok := l.Allow("new", false, now); ok {
		t.Fatal("capacity grew")
	}
	if _, ok := l.Allow("new", false, now.Add(2*time.Minute)); !ok || len(l.actors) != 1 {
		t.Fatal("idle recovery", len(l.actors))
	}
}
