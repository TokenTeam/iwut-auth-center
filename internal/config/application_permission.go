package config

import (
	"fmt"
	"strconv"
)

const ApplicationPermissionManagementEnabledEnv = "AUTH_APPLICATION_PERMISSION_MANAGEMENT_ENDPOINTS_ENABLED"

type ApplicationPermissionManagement struct{ RecoveryReady bool }

func loadApplicationPermissionManagement(lookup LookupEnv, user *UserEndpoints, issuance *IdentityIssuance) (*ApplicationPermissionManagement, error) {
	var enabled, recovery, emailLogin bool
	for name, flag := range map[string]*bool{
		ApplicationPermissionManagementEnabledEnv: &enabled,
		"AUTH_EMAIL_RECOVERY_READY":               &recovery, "AUTH_EMAIL_LOGIN_ENABLED": &emailLogin,
	} {
		if raw, found := lookup(name); found {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, name)
			}
			*flag = v
		}
	}
	if !enabled {
		return nil, nil
	}
	if user == nil || issuance == nil {
		return nil, fmt.Errorf("%w: application permission management requires user endpoints and identity issuance", ErrInvalidConfiguration)
	}
	return &ApplicationPermissionManagement{RecoveryReady: recovery && emailLogin}, nil
}
