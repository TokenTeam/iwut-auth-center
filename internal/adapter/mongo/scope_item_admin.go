package mongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	od "iwut-auth-center/internal/oauth/domain"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

type scopeAdminOperationDocument struct {
	ID   string           `bson:"_id"`
	Data d.AdminOperation `bson:"data"`
}

func scopeAdminDigest(c d.AdminCommand) string {
	encoded, _ := json.Marshal(c)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}
func (r *ScopeItemRepository) Change(ctx context.Context, c d.AdminCommand) (d.AdminOperation, error) {
	c.Reason = strings.TrimSpace(c.Reason)
	check := d.Command{ActorAuthID: c.ActorAuthID, OperationID: c.OperationID, Reason: c.Reason, ExpectedRevision: 1, ExpectedDigest: strings.Repeat("0", 64), Changes: []d.Change{c.Change}}
	if !check.Valid() || c.ExpectedRevision < 0 || (c.Change.Kind == "REGISTER") != (c.ExpectedRevision == 0) {
		return d.AdminOperation{}, d.ErrInvalid
	}
	name := c.Change.Name
	if c.Change.Kind == "REGISTER" {
		name = c.Change.Definition.Name
	}
	var out d.AdminOperation
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.auth.RequireAdministratorTx(tx, c.ActorAuthID); err != nil {
			return scopeAdministratorError(err)
		}
		if err := r.requireMode(tx); err != nil {
			return err
		}
		old, err := readScopeAdminOperation(tx, r.auth.database, c.OperationID)
		if err == nil {
			if old.ActorAuthID != c.ActorAuthID || old.RequestDigest != scopeAdminDigest(c) {
				return d.ErrOperationConflict
			}
			out = old
			return nil
		}
		if !errors.Is(err, d.ErrNotFound) {
			return err
		}
		doc, err := readScopeItem(tx, r.auth.database, name)
		exists := err == nil
		if err != nil && !errors.Is(err, d.ErrSourceNotFound) {
			return err
		}
		if (exists && doc.Data.Revision != c.ExpectedRevision) || (!exists && c.ExpectedRevision != 0) {
			return d.ErrConflict
		}
		before := doc.Data
		if c.Change.Kind == "REGISTER" {
			if exists || strings.HasPrefix(name, "script.") {
				return d.ErrBlocked
			}
			provider, ok := r.providers[name]
			if !ok {
				return d.ErrBlocked
			}
			value := c.Change.Definition
			value.ProfileValueType = provider.ProfileValueType
			if !value.StableEqual(provider) || value.Label != provider.Label || value.Description != provider.Description {
				return d.ErrBlocked
			}
			doc = scopeItemDocument{ID: name, Origin: "ADMINISTRATOR_REGISTRATION", Contract: c.Change.Contract, ProviderEvidence: c.Change.ProviderEvidence, Data: d.Item{Definition: value, PlatformEnabled: value.Enabled, Revision: 1}}
		} else {
			if !exists {
				return d.ErrBlocked
			}
			switch c.Change.Kind {
			case "SET_ENABLED":
				doc.Data.PlatformEnabled = c.Change.Enabled
				doc.Data.Definition.Enabled = doc.Data.Available()
			case "CORRECT_TEXT":
				if doc.Data.Source != nil {
					return d.ErrBlocked
				}
				doc.Data.Definition.Label = c.Change.Label
				doc.Data.Definition.Description = c.Change.Description
			default:
				return d.ErrInvalid
			}
		}
		now := scopeItemTime(r)
		out = d.AdminOperation{OperationID: c.OperationID, RequestDigest: scopeAdminDigest(c), ActorAuthID: c.ActorAuthID, Name: name, Reason: c.Reason, Outcome: "NO_CHANGE", BaseRevision: c.ExpectedRevision, ResultRevision: doc.Data.Revision, OccurredAt: now}
		changed := !exists || doc.Data.Definition != before.Definition || doc.Data.PlatformEnabled != before.PlatformEnabled
		if changed {
			if exists {
				if doc.Data.Revision == math.MaxInt64 {
					return d.ErrRevisionExhausted
				}
				doc.Data.Revision++
			}
			doc.Data.UpdatedAt = now
			if !doc.Data.Valid() {
				return d.ErrInvalid
			}
			if doc.Data.Source == nil {
				if err := r.validateStaticChange(tx, doc.Data.Definition); err != nil {
					return err
				}
			}
			if err := writeScopeItem(tx, r.auth.database, doc); err != nil {
				return err
			}
			if err := bumpScopeItemMeta(tx, r.auth.database, now); err != nil {
				return err
			}
			out.Outcome = "APPLIED"
			out.ResultRevision = doc.Data.Revision
		}
		out.Item = doc.Data
		if _, err = r.auth.database.Collection(ScopeItemOperationCollection).InsertOne(tx, scopeAdminOperationDocument{ID: c.OperationID, Data: out}); err != nil {
			return d.ErrUnavailable
		}
		if _, err = r.auth.database.Collection(ScopeItemAuditCollection).InsertOne(tx, bson.M{"_id": "admin:" + c.OperationID, "source": "ADMINISTRATOR", "operation": out, "before": before, "after": doc.Data}); err != nil {
			return d.ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return d.AdminOperation{}, err
	}
	return out, nil
}
func (r *ScopeItemRepository) validateStaticChange(ctx context.Context, value d.Definition) error {
	values := []od.Scope{}
	for name := range r.providers {
		if name == value.Name {
			values = append(values, oauthScopes([]d.Definition{value})[0])
			continue
		}
		doc, err := readScopeItem(ctx, r.auth.database, name)
		if errors.Is(err, d.ErrSourceNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if doc.Data.Source != nil {
			return d.ErrBlocked
		}
		values = append(values, scopeItemOAuth(doc.Data))
	}
	if r.validate(values) != nil {
		return d.ErrBlocked
	}
	return nil
}
func readScopeAdminOperation(ctx context.Context, db *m.Database, id string) (d.AdminOperation, error) {
	var raw bson.Raw
	err := db.Collection(ScopeItemOperationCollection).FindOne(ctx, bson.M{"_id": id}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return d.AdminOperation{}, d.ErrNotFound
	}
	if err != nil {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	var doc scopeAdminOperationDocument
	if !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "data": bson.TypeEmbeddedDocument}) || bson.Unmarshal(raw, &doc) != nil {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	data := raw.Lookup("data").Document()
	if !exactScopeFields(data, map[string]bson.Type{"operationid": bson.TypeString, "requestdigest": bson.TypeString, "actorauthid": bson.TypeString, "name": bson.TypeString, "reason": bson.TypeString, "outcome": bson.TypeString, "baserevision": bson.TypeInt64, "resultrevision": bson.TypeInt64, "occurredat": bson.TypeDateTime, "item": bson.TypeEmbeddedDocument}) {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	if !validScopeItemBSON(data.Lookup("item").Document()) {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	v := doc.Data
	if doc.ID != id || v.OperationID != id || !d.ValidOperationID(id) || !d.ValidDigest(v.RequestDigest) || !d.ValidAuthID(v.ActorAuthID) || v.Name != v.Item.Definition.Name || v.Reason == "" || v.BaseRevision < 0 || v.ResultRevision < 1 || v.Item.Revision != v.ResultRevision || !v.Item.Valid() || v.OccurredAt.UnixMilli() <= 0 || (v.Outcome != "APPLIED" && v.Outcome != "NO_CHANGE") {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	if v.Outcome == "APPLIED" && v.ResultRevision != v.BaseRevision+1 || v.Outcome == "NO_CHANGE" && v.ResultRevision != v.BaseRevision {
		return d.AdminOperation{}, d.ErrUnavailable
	}
	return v, nil
}
func (r *ScopeItemRepository) Operation(ctx context.Context, actor, id string) (d.AdminOperation, error) {
	if !d.ValidOperationID(id) {
		return d.AdminOperation{}, d.ErrInvalid
	}
	var out d.AdminOperation
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.auth.RequireAdministratorTx(tx, actor); err != nil {
			return scopeAdministratorError(err)
		}
		if err := r.requireMode(tx); err != nil {
			return err
		}
		var err error
		out, err = readScopeAdminOperation(tx, r.auth.database, id)
		return err
	})
	return out, err
}
