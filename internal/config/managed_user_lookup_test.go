package config

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestManagedUserLookupOptInAndIndependentKey(t *testing.T) {
	env := map[string]string{}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if c, e := loadManagedUserLookup(lookup, false); c != nil || e != nil {
		t.Fatal(c, e)
	}
	env[ManagedUserLookupEnabledEnv] = "true"
	env[ManagedUserLookupCursorKeyEnv] = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if _, e := loadManagedUserLookup(lookup, false); !errors.Is(e, ErrInvalidConfiguration) {
		t.Fatal(e)
	}
	if c, e := loadManagedUserLookup(lookup, true); e != nil || len(c.CursorKey) != 32 {
		t.Fatal(c, e)
	}
	for _, key := range []string{"", "not-base64", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		env[ManagedUserLookupCursorKeyEnv] = key
		if _, e := loadManagedUserLookup(lookup, true); !errors.Is(e, ErrInvalidConfiguration) || strings.Contains(e.Error(), "not-base64") {
			t.Fatal(e)
		}
	}
	env[ManagedUserLookupEnabledEnv] = "false"
	if c, e := loadManagedUserLookup(lookup, false); c != nil || e != nil {
		t.Fatal(c, e)
	}
	env[ManagedUserLookupEnabledEnv] = "invalid"
	if _, e := loadManagedUserLookup(lookup, true); !errors.Is(e, ErrInvalidConfiguration) {
		t.Fatal(e)
	}
}
