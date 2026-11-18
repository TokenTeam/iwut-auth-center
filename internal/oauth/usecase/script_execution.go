package usecase

import (
	"context"
	"time"

	d "iwut-auth-center/internal/oauth/domain"
	"iwut-auth-center/internal/oauth/port"
)

// ScriptExecution issues only to the fixed App resource verifier. The caller's
// selectors must exactly match the trusted current runtime and never set claims.
func (s *Service) ScriptExecution(ctx context.Context, raw string, q d.ScriptExecutionRequest) (d.Delegation, error) {
	if !s.cfg.ScriptEnabled || !s.cfg.ScriptExecutionEnabled || s.cfg.SigningHealthy == nil || !s.cfg.SigningHealthy() {
		return d.Delegation{}, d.ErrUnavailable
	}
	if q.ScopeName == "" || q.ResourceID == "" || q.VersionID == "" || q.ApplicationVersionID == "" || q.ScopeName != "script."+q.ResourceID {
		return d.Delegation{}, d.ErrRequest
	}
	var out d.Delegation
	err := s.transaction(ctx, func(tx port.Tx) error {
		out = d.Delegation{}
		a, f, rt, g, scopes, now, err := s.access(ctx, tx, raw)
		if err != nil {
			return err
		}
		if rt.VersionID != q.ApplicationVersionID || !d.Contains(scopes, q.ScopeName) || !d.Contains(a.Audiences, "iwut-app-center") {
			return d.ErrInsufficient
		}
		var selected d.ScriptBinding
		for _, binding := range rt.ScriptBindings {
			if binding.ScopeName == q.ScopeName && binding.ResourceID == q.ResourceID && binding.VersionID == q.VersionID {
				selected = binding
			}
		}
		if !selected.Valid() || !d.ContainsScriptBinding(a.ScriptBindings, selected) {
			return d.ErrInsufficient
		}
		expiry := earliest(now.Add(5*time.Second), a.ExpiresAt, rt.ValidUntil)
		if expiry.Unix() <= now.Unix() {
			return d.ErrToken
		}
		bindingClaims := map[string]any{"scope_name": selected.ScopeName, "resource_id": selected.ResourceID, "version_id": selected.VersionID, "content_format": selected.ContentFormat, "digest": selected.Digest, "byte_length": selected.ByteLength, "source_revision": selected.SourceRevision, "target_digest": selected.TargetDigest}
		claims := map[string]any{"iss": s.cfg.Issuer, "aud": "iwut-app-center", "purpose": "SCRIPT_EXECUTION", "sub": f.AuthID, "client_id": f.ClientID, "application_id": f.ApplicationID, "application_version_id": rt.VersionID, "publication_revision": rt.PublicationRevision, "profile_revision_id": rt.ProfileID, "grant_id": g.ID, "grant_revision": g.Revision, "grant_revocation_epoch": g.RevocationEpoch, "channel": f.Channel, "rpc_api_major": f.Major, "client_authorization_epoch": f.ClientEpoch, "script_binding": bindingClaims, "iat": now.Unix(), "nbf": now.Unix(), "exp": expiry.Unix(), "jti": s.crypto.ID()}
		signed, err := s.crypto.SignScriptExecution(claims)
		if err != nil {
			return err
		}
		if err = tx.Audit(d.Audit{ID: s.crypto.ID(), AuthID: g.AuthID, GrantID: g.ID, ClientID: f.ClientID, Action: "SCRIPT_EXECUTION_ISSUED", Scopes: []string{selected.ScopeName}, ScriptBindings: []d.ScriptBinding{selected}, Revision: g.Revision, Epoch: g.RevocationEpoch, At: now}); err != nil {
			return err
		}
		if !s.cfg.SigningHealthy() {
			return d.ErrUnavailable
		}
		if err = s.fresh(rt); err != nil {
			return err
		}
		out = d.Delegation{Token: signed, ExpiresAt: time.Unix(expiry.Unix(), 0).UTC()}
		return nil
	})
	if err != nil {
		return d.Delegation{}, err
	}
	return out, nil
}
