package mongo

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	d "iwut-auth-center/internal/oauth/domain"
	p "iwut-auth-center/internal/oauth/port"
)

func TestOAuthUnavailableMongoKeepsRuntimeAndPresentationEvidence(t *testing.T) {
	f := newOAuthFixture(t)
	binding := oauthScriptMongoBinding("0194a000-0000-7000-8000-000000000003", "a")
	binding.Unavailable = true
	binding.SourceRevision = 0
	binding.TargetDigest = ""
	now := time.Now().UTC().Truncate(time.Millisecond)
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	runtime := d.Runtime{Client: d.Client{ID: "test-client", ApplicationID: "test-app", Channel: "TEST"}, Major: 1, Required: []string{"openid"}, Optional: []string{binding.ScopeName}, ScriptBindings: []d.ScriptBinding{binding}}
	code := d.Code{AccountRevision: 1, Digest: digest, AuthID: f.auth.c.AuthID, ClientID: runtime.Client.ID, GrantID: "test-grant", Scopes: []string{"openid"}, Runtime: runtime, GrantRevision: 1, GrantEpoch: 1, AuthenticatedAt: now, ExpiresAt: now.Add(time.Minute)}
	definition := d.Scope{Name: "openid", Label: "Sign in", Description: "Identify the user", Kind: "PROTOCOL", Enabled: true}
	presentation := &d.ConsentPresentation{ID: digest, Definitions: []d.Scope{definition}, UnavailableBindings: []d.ScriptBinding{binding}, PreparedAt: now}
	presentation.Digest = d.ConsentPresentationDigest(presentation.Definitions, nil, presentation.UnavailableBindings)
	interaction := d.Interaction{ID: digest, CSRFHash: digest, Status: "PENDING", AccountRevision: 1, AuthID: f.auth.c.AuthID, SessionID: "test-session", Runtime: runtime, Request: d.AuthorizationRequest{ClientID: runtime.Client.ID, Channel: "TEST", Major: 1, Scopes: []string{"openid", binding.ScopeName}}, Presentation: presentation, ExpiresAt: now.Add(time.Minute)}
	if !presentation.Valid(interaction.Request.Scopes) {
		t.Fatal("complete unavailable evidence rejected")
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		if err := tx.SaveCode(code); err != nil {
			return err
		}
		if err := tx.SaveInteraction(interaction); err != nil {
			return err
		}
		return tx.Audit(d.Audit{ID: "test-unavailable-audit", AuthID: f.auth.c.AuthID, GrantID: code.GrantID, ClientID: code.ClientID, Action: "AUTHORIZE", Scopes: []string{"openid"}, ConsentSource: "EXPLICIT", Presentation: presentation, At: now})
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		actual, err := tx.Code(digest)
		if err != nil {
			return err
		}
		if len(actual.Scopes) != 1 || len(actual.ScriptBindings) != 0 || len(actual.Runtime.ScriptBindings) != 1 || !actual.Runtime.ScriptBindings[0].Unavailable {
			t.Fatal("runtime declaration became credential authority", actual)
		}
		stored, err := tx.Interaction(digest)
		if err != nil {
			return err
		}
		if len(stored.Request.Scopes) != 2 || stored.Presentation == nil || len(stored.Presentation.UnavailableBindings) != 1 || !stored.Presentation.Valid(stored.Request.Scopes) {
			t.Fatal("interaction evidence lost", stored)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Unavailable evidence cannot be written into an actual content grant.
	if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error {
		return tx.SaveGrantedScriptBindings(code.GrantID, []d.ScriptBinding{binding}, now)
	}); !errors.Is(err, d.ErrUnavailable) {
		t.Fatal("unavailable evidence persisted as consent", err)
	}
	for name, change := range map[string]bson.M{
		"wrong bool type":            {"$set": bson.M{"data.runtime.scriptbindings.0.unavailable": "true"}},
		"missing content identity":   {"$unset": bson.M{"data.runtime.scriptbindings.0.digest": ""}},
		"contradictory confirmation": {"$set": bson.M{"data.runtime.scriptbindings.0.sourcerevision": int64(1)}},
		"required unavailable":       {"$set": bson.M{"data.runtime.required": bson.A{"openid", binding.ScopeName}, "data.runtime.optional": bson.A{}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { return tx.SaveCode(code) }); err != nil {
				t.Fatal(err)
			}
			if _, err := f.repo.db.Collection("auth_oauth_codes").UpdateOne(t.Context(), bson.M{"_id": digest}, change); err != nil {
				t.Fatal(err)
			}
			if err := f.repo.Transaction(t.Context(), func(tx p.Tx) error { _, err := tx.Code(digest); return err }); !errors.Is(err, d.ErrUnavailable) {
				t.Fatal("corrupt runtime evidence accepted", err)
			}
		})
	}
}
