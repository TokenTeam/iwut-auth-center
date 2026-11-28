package config

import (
	"encoding/base64"
	"fmt"
	"strconv"
)

const ManagedUserDirectoryEnabledEnv = "AUTH_MANAGED_USER_DIRECTORY_ENDPOINTS_ENABLED"
const ManagedUserDirectoryCursorKeyEnv = "AUTH_MANAGED_USER_DIRECTORY_CURSOR_KEY"

type ManagedUserDirectory struct{ CursorKey []byte }

func loadManagedUserDirectory(lookup LookupEnv, users *UserEndpoints, issuance *IdentityIssuance) (*ManagedUserDirectory, error) {
	value, present := lookup(ManagedUserDirectoryEnabledEnv)
	if !present {
		return nil, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, ManagedUserDirectoryEnabledEnv)
	}
	if !enabled {
		return nil, nil
	}
	if users == nil || issuance == nil {
		return nil, fmt.Errorf("%w: managed user directory requires user endpoints and identity issuance", ErrInvalidConfiguration)
	}
	value, _ = lookup(ManagedUserDirectoryCursorKeyEnv)
	key, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: %s must encode 32 bytes", ErrInvalidConfiguration, ManagedUserDirectoryCursorKeyEnv)
	}
	return &ManagedUserDirectory{CursorKey: key}, nil
}
