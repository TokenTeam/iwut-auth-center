package usecase

import (
	"context"
	"encoding/base64"
	"encoding/json"

	d "iwut-auth-center/internal/oauth/domain"
	"iwut-auth-center/internal/oauth/port"
)

type scriptGrantCursor struct {
	AuthID  string `json:"auth"`
	GrantID string `json:"grant"`
	After   string `json:"after"`
}

func decodeScriptGrantCursor(raw, auth, grant string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 1024 {
		return "", d.ErrRequest
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return "", d.ErrRequest
	}
	var cursor scriptGrantCursor
	if json.Unmarshal(data, &cursor) != nil || cursor.AuthID != auth || cursor.GrantID != grant || cursor.After == "" || len(cursor.After) > 256 {
		return "", d.ErrRequest
	}
	canonical, err := json.Marshal(cursor)
	if err != nil || string(canonical) != string(data) {
		return "", d.ErrRequest
	}
	if !d.ValidScriptBindingKey(cursor.After) {
		return "", d.ErrRequest
	}
	return cursor.After, nil
}

// ListOwnScriptBindings shows active, content-specific consent without an App
// provider dependency, so an offline App cannot prevent account inspection.
func (s *Service) ListOwnScriptBindings(ctx context.Context, session, grantID, cursor string, limit int) (d.ScriptBindingPage, error) {
	if grantID == "" || limit < 1 || limit > 50 {
		return d.ScriptBindingPage{}, d.ErrRequest
	}
	var out d.ScriptBindingPage
	err := s.transaction(ctx, func(tx port.Tx) error {
		out = d.ScriptBindingPage{}
		identity, err := tx.Session(session, s.now())
		if err != nil {
			return err
		}
		grant, err := tx.Grant(grantID)
		if err != nil {
			return err
		}
		if grant.AuthID != identity.AuthID {
			return d.ErrNotFound
		}
		after, err := decodeScriptGrantCursor(cursor, identity.AuthID, grantID)
		if err != nil {
			return err
		}
		page, err := tx.ListGrantedScriptBindings(grantID, after, limit)
		if err != nil {
			return err
		}
		if len(page.Bindings) > limit {
			return d.ErrUnavailable
		}
		previous := after
		for _, binding := range page.Bindings {
			key := d.ScriptBindingKey(binding)
			if !binding.Valid() || key <= previous || grant.Status != "ACTIVE" || !d.Contains(grant.Scopes, binding.ScopeName) {
				return d.ErrUnavailable
			}
			previous = key
		}
		out.Bindings = page.Bindings
		if page.NextCursor != "" {
			if !d.ValidScriptBindingKey(page.NextCursor) || page.NextCursor <= after || page.NextCursor < previous {
				return d.ErrUnavailable
			}
			encoded, err := json.Marshal(scriptGrantCursor{AuthID: identity.AuthID, GrantID: grantID, After: page.NextCursor})
			if err != nil {
				return d.ErrUnavailable
			}
			out.NextCursor = base64.RawURLEncoding.EncodeToString(encoded)
		}
		if out.Bindings == nil {
			out.Bindings = []d.ScriptBinding{}
		}
		return nil
	})
	if err != nil {
		return d.ScriptBindingPage{}, err
	}
	return out, nil
}
