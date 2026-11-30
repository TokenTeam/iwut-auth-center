package config

import (
	"fmt"
	"strconv"
)

const ReviewHistoryPermissionEnabledEnv = "AUTH_REVIEW_HISTORY_PERMISSION_ENDPOINTS_ENABLED"

func loadReviewHistoryPermission(lookup LookupEnv, user *UserEndpoints, issuance *IdentityIssuance) (bool, error) {
	raw, present := lookup(ReviewHistoryPermissionEnabledEnv)
	if !present {
		return false, nil
	}
	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, ReviewHistoryPermissionEnabledEnv)
	}
	if enabled && (user == nil || issuance == nil) {
		return false, fmt.Errorf("%w: review history permissions require user endpoints and identity issuance", ErrInvalidConfiguration)
	}
	return enabled, nil
}
