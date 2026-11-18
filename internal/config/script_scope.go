package config

import (
	"fmt"
	"strconv"
)

const (
	ScriptScopeSourceEnabledEnv = "AUTH_SCRIPT_SCOPE_SOURCE_ENABLED"
	ScriptExecutionEnabledEnv   = "AUTH_SCRIPT_EXECUTION_ENABLED"
)

func loadScriptScopes(lookup LookupEnv, oauth *OAuth) (bool, bool, error) {
	source, err := optionalScriptFlag(lookup, ScriptScopeSourceEnabledEnv)
	if err != nil {
		return false, false, err
	}
	execution, err := optionalScriptFlag(lookup, ScriptExecutionEnabledEnv)
	if err != nil {
		return false, false, err
	}
	if source && (oauth == nil || oauth.CatalogFile == "" || !oauth.ResourceScopesReady) {
		return false, false, fmt.Errorf("%w: script source requires a persistent resource provider", ErrInvalidConfiguration)
	}
	if execution && (!source || oauth == nil || oauth.ClockObservationFile == "") {
		return false, false, fmt.Errorf("%w: script execution requires source and clock configuration", ErrInvalidConfiguration)
	}
	return source, execution, nil
}

func optionalScriptFlag(lookup LookupEnv, name string) (bool, error) {
	raw, exists := lookup(name)
	if !exists {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s", ErrInvalidConfiguration, name)
	}
	return value, nil
}
