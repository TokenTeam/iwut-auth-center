package usecase

import (
	d "iwut-auth-center/internal/oauth/domain"
	"iwut-auth-center/internal/oauth/port"
)

// checkedScriptBindings resolves only this request's bounded content keys.
// The runtime originates at the App provider, not at the requesting client.
func checkedScriptBindings(tx port.Tx, rt d.Runtime, scopes []string, catalog d.Catalog) ([]d.ScriptBinding, error) {
	if !d.ValidRuntimeScriptBindings(rt.ScriptBindings, rt.Required, rt.Optional) {
		return nil, d.ErrUnavailable
	}
	bindings := d.ScriptBindingsForScopes(rt.ScriptBindings, scopes)
	if len(bindings) == 0 {
		return nil, nil
	}
	for _, binding := range bindings {
		if binding.Unavailable {
			return nil, d.ErrScope
		}
		matched := false
		for _, scope := range catalog.Scopes {
			if scope.Name == binding.ScopeName {
				if scope.SourceResourceID != binding.ResourceID || scope.SourceRevision != binding.SourceRevision || scope.SourceTargetDigest != binding.TargetDigest || scope.Kind != "RESOURCE" || scope.Audience != "iwut-app-center" {
					return nil, d.ErrUnavailable
				}
				matched = true
			}
		}
		if !matched {
			return nil, d.ErrScope
		}
	}
	registered, err := tx.ScriptBindingsRegistered(bindings)
	if err != nil {
		return nil, d.ErrUnavailable
	}
	if !registered {
		return nil, d.ErrUnavailable
	}
	return bindings, nil
}

func grantedBindings(tx port.Tx, grant d.Grant, requested []d.ScriptBinding) ([]d.ScriptBinding, error) {
	if len(requested) == 0 || grant.ID == "" || grant.Status != "ACTIVE" {
		return nil, nil
	}
	granted, err := tx.GrantedScriptBindings(grant.ID, requested)
	if err != nil {
		return nil, d.ErrUnavailable
	}
	for _, binding := range granted {
		if !binding.Valid() || !d.ContainsScriptBinding(requested, binding) || !d.Contains(grant.Scopes, binding.ScopeName) {
			return nil, d.ErrUnavailable
		}
	}
	return granted, nil
}

// effectiveScriptScopes intersects the exact current content with both current
// consent and the immutable credential ceiling. Names alone never add content.
func (s *Service) effectiveScriptScopes(tx port.Tx, rt d.Runtime, g d.Grant, scopes []string, ceiling []d.ScriptBinding, catalog d.Catalog) ([]string, []d.ScriptBinding, error) {
	if !d.ValidRuntimeScriptBindings(rt.ScriptBindings, rt.Required, rt.Optional) {
		return nil, nil, d.ErrUnavailable
	}
	scopes = grantableRequestScopes(rt, scopes)
	wanted := d.ScriptBindingsForScopes(rt.ScriptBindings, scopes)
	if len(wanted) == 0 {
		return scopes, nil, nil
	}
	if !s.cfg.ScriptEnabled {
		blocked := make([]string, 0, len(wanted))
		for _, binding := range wanted {
			blocked = append(blocked, binding.ScopeName)
		}
		return d.Difference(scopes, blocked), nil, nil
	}
	candidates := make([]d.ScriptBinding, 0, len(wanted))
	blocked := []string{}
	for _, binding := range wanted {
		if d.ContainsScriptBinding(ceiling, binding) {
			candidates = append(candidates, binding)
		} else {
			blocked = append(blocked, binding.ScopeName)
		}
	}
	granted, err := grantedBindings(tx, g, candidates)
	if err != nil {
		return nil, nil, err
	}
	effective := make([]d.ScriptBinding, 0, len(candidates))
	names := make([]string, 0, len(candidates))
	for _, binding := range candidates {
		if d.ContainsScriptBinding(granted, binding) {
			effective = append(effective, binding)
			names = append(names, binding.ScopeName)
		} else {
			blocked = append(blocked, binding.ScopeName)
		}
	}
	// An optional current body outside the credential ceiling is unavailable to
	// this token regardless of its registration. It must not block other scopes.
	if len(effective) > 0 {
		if _, err = checkedScriptBindings(tx, rt, names, catalog); err != nil {
			return nil, nil, err
		}
	}
	return d.Difference(scopes, blocked), effective, nil
}

func missingRequiredScript(rt d.Runtime, effective []string) bool {
	for _, name := range rt.Required {
		if d.ScriptScopeName(name) && !d.Contains(effective, name) {
			return true
		}
	}
	return false
}

func scriptBindingsSubset(first, second []d.ScriptBinding) bool {
	for _, binding := range first {
		if !d.ContainsScriptBinding(second, binding) {
			return false
		}
	}
	return true
}

// The original request and full App declaration remain intact on interaction.
// Only this derived set may become a user choice or credential capability.
func grantableRequestScopes(rt d.Runtime, scopes []string) []string {
	return d.Difference(scopes, d.UnavailableScriptScopes(rt.ScriptBindings))
}

func unavailableRequestBindings(rt d.Runtime, scopes []string) []d.ScriptBinding {
	return d.ScriptBindingsForScopes(rt.ScriptBindings, d.Intersect(scopes, d.UnavailableScriptScopes(rt.ScriptBindings)))
}
