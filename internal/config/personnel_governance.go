package config

import (
	"encoding/base64"
	"fmt"
	"strconv"
)

const PersonnelGovernanceEnabledEnv = "AUTH_PERSONNEL_GOVERNANCE_ENDPOINTS_ENABLED"
const PersonnelGovernanceCursorKeyEnv = "AUTH_PERSONNEL_GOVERNANCE_CURSOR_KEY"

type PersonnelGovernance struct{ CursorKey []byte }

func loadPersonnelGovernance(lookup LookupEnv, users *UserEndpoints, issuance *IdentityIssuance) (*PersonnelGovernance, error) {
	value, present := lookup(PersonnelGovernanceEnabledEnv)
	if !present {
		return nil, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, PersonnelGovernanceEnabledEnv)
	}
	if !enabled {
		return nil, nil
	}
	if users == nil || issuance == nil {
		return nil, fmt.Errorf("%w: personnel governance requires user endpoints and identity issuance", ErrInvalidConfiguration)
	}
	value, _ = lookup(PersonnelGovernanceCursorKeyEnv)
	key, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: %s must encode 32 bytes", ErrInvalidConfiguration, PersonnelGovernanceCursorKeyEnv)
	}
	return &PersonnelGovernance{CursorKey: key}, nil
}
