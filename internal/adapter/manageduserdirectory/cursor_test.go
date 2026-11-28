package manageduserdirectory

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	d "iwut-auth-center/internal/manageduserdirectory/domain"
)

func TestDirectoryCursorBoundsOpaqueIDsAndRejectsReplay(t *testing.T) {
	codec, err := NewCursorCodec(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	query := d.Request{Query: "literal-value", PageSize: 50}
	id := strings.Repeat("\x00", 256)
	c := d.Cursor{
		Actor: []byte(id), AccountRevision: 1, PermissionRevision: 2, Generation: "directory-generation",
		QueryDigest: query.Digest(), PageSize: query.PageSize, Phase: d.HandleContains, Anchor: "val", After: []byte(id),
		ExactIDs: [][]byte{[]byte(id), []byte(strings.Repeat("<", 256)), []byte(strings.Repeat(">", 256))},
		IssuedAt: now.Unix(), ExpiresAt: now.Add(d.CursorLifetime).Unix(),
	}
	token, err := codec.Seal(c)
	if err != nil || len(token) > d.TokenLimit {
		t.Fatal(len(token), err)
	}
	opened, err := codec.Open(token)
	if err != nil || !bytes.Equal(opened.After, c.After) || !opened.Matches(query, id, c.Generation, 1, 2, now) {
		t.Fatal(err)
	}
	if opened.Matches(query, id, "another-generation", 1, 2, now) || opened.Matches(query, id, c.Generation, 1, 3, now) ||
		opened.Matches(query, id, c.Generation, 1, 2, now.Add(d.CursorLifetime)) {
		t.Fatal("accepted an invalid cursor binding")
	}
	tampered := []byte(token)
	tampered[3] ^= 1
	if _, err := codec.Open(string(tampered)); !errors.Is(err, d.ErrCursor) {
		t.Fatal(err)
	}
	rotated, err := NewCursorCodec(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Open(token); !errors.Is(err, d.ErrCursor) {
		t.Fatal(err)
	}
}
