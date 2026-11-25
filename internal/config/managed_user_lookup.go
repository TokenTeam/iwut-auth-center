package config

import (
	"encoding/base64"
	"fmt"
	"strconv"
)

const ManagedUserLookupEnabledEnv = "AUTH_MANAGED_USER_LOOKUP_ENDPOINTS_ENABLED"
const ManagedUserLookupCursorKeyEnv = "AUTH_MANAGED_USER_LOOKUP_CURSOR_KEY"

type ManagedUserLookup struct{ CursorKey []byte }

func loadManagedUserLookup(lookup LookupEnv, searchEnabled bool) (*ManagedUserLookup, error) {
	raw, present := lookup(ManagedUserLookupEnabledEnv)
	if !present {
		return nil, nil
	}
	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, ManagedUserLookupEnabledEnv)
	}
	if !enabled {
		return nil, nil
	}
	if !searchEnabled {
		return nil, fmt.Errorf("%w: managed user lookup requires managed user search identity configuration", ErrInvalidConfiguration)
	}
	raw, _ = lookup(ManagedUserLookupCursorKeyEnv)
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: %s must encode 32 bytes", ErrInvalidConfiguration, ManagedUserLookupCursorKeyEnv)
	}
	return &ManagedUserLookup{CursorKey: key}, nil
}
