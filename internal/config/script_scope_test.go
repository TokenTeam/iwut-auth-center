package config

import "testing"

func TestScriptScopeFeaturesRequireExplicitDependencies(t *testing.T) {
	lookup := func(values map[string]string) LookupEnv {
		return func(key string) (string, bool) { value, ok := values[key]; return value, ok }
	}
	if source, execution, err := loadScriptScopes(lookup(nil), nil); err != nil || source || execution {
		t.Fatalf("default flags = %v %v %v", source, execution, err)
	}
	for _, values := range []map[string]string{
		{ScriptScopeSourceEnabledEnv: "invalid"},
		{ScriptExecutionEnabledEnv: ""},
		{ScriptScopeSourceEnabledEnv: "true"},
		{ScriptExecutionEnabledEnv: "true"},
	} {
		if _, _, err := loadScriptScopes(lookup(values), nil); err == nil {
			t.Fatalf("accepted missing dependency or invalid flags %v", values)
		}
	}
	oauth := &OAuth{CatalogFile: "providers.json", ResourceScopesReady: true}
	if source, execution, err := loadScriptScopes(lookup(map[string]string{ScriptScopeSourceEnabledEnv: "true"}), oauth); err != nil || !source || execution {
		t.Fatalf("source = %v %v %v", source, execution, err)
	}
	flags := map[string]string{ScriptScopeSourceEnabledEnv: "true", ScriptExecutionEnabledEnv: "true"}
	if _, _, err := loadScriptScopes(lookup(flags), oauth); err == nil {
		t.Fatal("execution accepted missing clock")
	}
	oauth.ClockObservationFile = "clock.json"
	if source, execution, err := loadScriptScopes(lookup(flags), oauth); err != nil || !source || !execution {
		t.Fatalf("execution = %v %v %v", source, execution, err)
	}
}
