package manageduserlookup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	d "iwut-auth-center/internal/manageduserlookup/domain"
	"strings"
	"unicode/utf8"
)

type CursorCodec struct {
	aead   cipher.AEAD
	random io.Reader
}

var cursorAAD = []byte("MANAGED_USER_LOOKUP:1")

func NewCursorCodec(key []byte) (*CursorCodec, error) {
	if len(key) != 32 {
		return nil, d.ErrUnavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, d.ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, d.ErrUnavailable
	}
	return &CursorCodec{aead: aead, random: rand.Reader}, nil
}
func (c *CursorCodec) Seal(cursor d.Cursor) (string, error) {
	// Encode opaque identity bytes before JSON framing. Even a legal 256-byte
	// control-character ID cannot inflate into an oversized escaped token.
	cursor.Actor = base64.RawURLEncoding.EncodeToString([]byte(cursor.Actor))
	cursor.LastKey = base64.RawURLEncoding.EncodeToString([]byte(cursor.LastKey))
	cursor.LastAuthID = base64.RawURLEncoding.EncodeToString([]byte(cursor.LastAuthID))
	b, err := json.Marshal(cursor)
	if err != nil {
		return "", d.ErrUnavailable
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(c.random, nonce); err != nil {
		return "", d.ErrUnavailable
	}
	// The continuation position may be a CLOSED/SYSTEM key omitted from the
	// result, so confidentiality is required as well as integrity.
	sealed := c.aead.Seal(nonce, nonce, b, cursorAAD)
	token := "1." + base64.RawURLEncoding.EncodeToString(sealed)
	if len(token) > 4096 {
		return "", d.ErrUnavailable
	}
	return token, nil
}
func (c *CursorCodec) Open(token string) (d.Cursor, error) {
	if len(token) > 4096 {
		return d.Cursor{}, d.ErrCursor
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] != "1" {
		return d.Cursor{}, d.ErrCursor
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(sealed) < c.aead.NonceSize()+c.aead.Overhead() {
		return d.Cursor{}, d.ErrCursor
	}
	b, err := c.aead.Open(nil, sealed[:c.aead.NonceSize()], sealed[c.aead.NonceSize():], cursorAAD)
	if err != nil {
		return d.Cursor{}, d.ErrCursor
	}
	var out d.Cursor
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&out); err != nil {
		return d.Cursor{}, d.ErrCursor
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		return d.Cursor{}, d.ErrCursor
	}
	for _, value := range []*string{&out.Actor, &out.LastKey, &out.LastAuthID} {
		decoded, err := base64.RawURLEncoding.DecodeString(*value)
		if err != nil || !utf8.Valid(decoded) {
			return d.Cursor{}, d.ErrCursor
		}
		*value = string(decoded)
	}
	return out, nil
}
