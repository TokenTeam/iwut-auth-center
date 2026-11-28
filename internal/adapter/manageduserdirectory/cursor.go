package manageduserdirectory

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	d "iwut-auth-center/internal/manageduserdirectory/domain"
)

type CursorCodec struct {
	cipher cipher.AEAD
	aad    []byte
}

const tokenPrefix = "1."

func NewCursorCodec(key []byte) (*CursorCodec, error) {
	return newCursorCodec(key, "MANAGED_USER_DIRECTORY:1")
}

func NewPersonnelSearchCursorCodec(key []byte) (*CursorCodec, error) {
	return newCursorCodec(key, "PERSONNEL_GOVERNANCE_SEARCH:1")
}

func NewPersonnelRosterCursorCodec(key []byte) (*CursorCodec, error) {
	return newCursorCodec(key, "PERSONNEL_GOVERNANCE_ROSTER:1")
}

func newCursorCodec(key []byte, purpose string) (*CursorCodec, error) {
	if len(key) != 32 {
		return nil, errors.New("managed user directory requires a 32-byte cursor key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &CursorCodec{cipher: aead, aad: []byte(purpose)}, nil
}

func (c *CursorCodec) Seal(value d.Cursor) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, c.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	encoded := tokenPrefix + base64.RawURLEncoding.EncodeToString(c.cipher.Seal(nonce, nonce, data, c.aad))
	if len(encoded) > d.TokenLimit {
		return "", d.ErrCursor
	}
	return encoded, nil
}

func (c *CursorCodec) Open(value string) (d.Cursor, error) {
	token, ok := strings.CutPrefix(value, tokenPrefix)
	if !ok || len(value) > d.TokenLimit {
		return d.Cursor{}, d.ErrCursor
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	nonceSize := c.cipher.NonceSize()
	if err != nil || len(encoded) < nonceSize+c.cipher.Overhead() {
		return d.Cursor{}, d.ErrCursor
	}
	var cursor d.Cursor
	data, err := c.cipher.Open(nil, encoded[:nonceSize], encoded[nonceSize:], c.aad)
	if err != nil || json.Unmarshal(data, &cursor) != nil {
		return d.Cursor{}, d.ErrCursor
	}
	return cursor, nil
}
