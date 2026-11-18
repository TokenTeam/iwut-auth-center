package mongo

import (
	"errors"
	"math"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	d "iwut-auth-center/internal/oauth/domain"
	source "iwut-auth-center/internal/scopemanagement/domain"
)

const scriptGrantCollection = "auth_oauth_script_grants"
const scriptConsentEpochCollection = "auth_oauth_script_consent_epochs"

type scriptGrantDocument struct {
	ID               string          `bson:"_id"`
	GrantID          string          `bson:"grantId"`
	AuthID           string          `bson:"authId"`
	ApplicationID    string          `bson:"applicationId"`
	Channel          string          `bson:"channel"`
	ScopeName        string          `bson:"scopeName"`
	IdentityKey      string          `bson:"identityKey"`
	Binding          d.ScriptBinding `bson:"binding"`
	ConsentEpoch     int64           `bson:"consentEpoch"`
	FirstConfirmedAt time.Time       `bson:"firstConfirmedAt"`
	ConfirmedAt      time.Time       `bson:"confirmedAt"`
}

func scriptGrantID(grant string, b d.ScriptBinding) string {
	return grant + ":" + b.ScopeName + ":" + b.ContentFormat + ":" + b.Digest
}
func scriptScopeEpochID(grant, name string) string { return grant + ":" + name }
func (tx *oauthTx) scriptConsentEpoch(grant, name string) (int64, error) {
	var raw bson.Raw
	err := tx.r.db.Collection(scriptConsentEpochCollection).FindOne(tx.ctx, bson.M{"_id": scriptScopeEpochID(grant, name)}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return 0, d.ErrNotFound
	}
	if err != nil {
		return 0, d.ErrUnavailable
	}
	if !identityFields(raw, map[string]bson.Type{"_id": bson.TypeString, "grantId": bson.TypeString, "scopeName": bson.TypeString, "epoch": bson.TypeInt64, "authId": bson.TypeString}) || raw.Lookup("grantId").StringValue() != grant || raw.Lookup("scopeName").StringValue() != name || raw.Lookup("epoch").Int64() < 1 {
		return 0, d.ErrUnavailable
	}
	return raw.Lookup("epoch").Int64(), nil
}
func (tx *oauthTx) readGrantedScriptBinding(grant d.Grant, b d.ScriptBinding) (scriptGrantDocument, error) {
	var raw bson.Raw
	err := tx.r.db.Collection(scriptGrantCollection).FindOne(tx.ctx, bson.M{"_id": scriptGrantID(grant.ID, b)}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return scriptGrantDocument{}, d.ErrNotFound
	}
	if err != nil {
		return scriptGrantDocument{}, d.ErrUnavailable
	}
	if !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "grantId": bson.TypeString, "authId": bson.TypeString, "applicationId": bson.TypeString, "channel": bson.TypeString, "scopeName": bson.TypeString, "identityKey": bson.TypeString, "binding": bson.TypeEmbeddedDocument, "consentEpoch": bson.TypeInt64, "firstConfirmedAt": bson.TypeDateTime, "confirmedAt": bson.TypeDateTime}) || !validScriptBindingBSON(raw.Lookup("binding")) {
		return scriptGrantDocument{}, d.ErrUnavailable
	}
	var doc scriptGrantDocument
	if bson.Unmarshal(raw, &doc) != nil || doc.ID != scriptGrantID(grant.ID, b) || doc.GrantID != grant.ID || doc.AuthID != grant.AuthID || doc.ApplicationID != grant.ApplicationID || doc.Channel != grant.Channel || doc.ScopeName != b.ScopeName || doc.IdentityKey != d.ScriptBindingKey(b) || !doc.Binding.Valid() || !doc.Binding.ContentEqual(b) || doc.ConsentEpoch < 1 || doc.FirstConfirmedAt.UnixMilli() <= 0 || doc.ConfirmedAt.Before(doc.FirstConfirmedAt) {
		return scriptGrantDocument{}, d.ErrUnavailable
	}
	return doc, nil
}
func scriptBindingNames(bindings []d.ScriptBinding) []string {
	names := make([]string, 0, len(bindings))
	for _, v := range bindings {
		names = append(names, v.ScopeName)
	}
	return names
}
func (tx *oauthTx) GrantedScriptBindings(grantID string, requested []d.ScriptBinding) ([]d.ScriptBinding, error) {
	if !d.ValidScriptBindings(requested, scriptBindingNames(requested)) {
		return nil, d.ErrUnavailable
	}
	grant, err := tx.Grant(grantID)
	if err != nil {
		return nil, err
	}
	out := []d.ScriptBinding{}
	for _, binding := range requested {
		doc, err := tx.readGrantedScriptBinding(grant, binding)
		if errors.Is(err, d.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		epoch, err := tx.scriptConsentEpoch(grantID, binding.ScopeName)
		if err != nil {
			return nil, d.ErrUnavailable
		}
		if doc.ConsentEpoch == epoch && d.Contains(grant.Scopes, binding.ScopeName) {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (tx *oauthTx) SaveGrantedScriptBindings(grantID string, bindings []d.ScriptBinding, at time.Time) error {
	if !d.ValidScriptBindings(bindings, scriptBindingNames(bindings)) || at.UnixMilli() <= 0 {
		return d.ErrUnavailable
	}
	grant, err := tx.Grant(grantID)
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		if !d.Contains(grant.Scopes, binding.ScopeName) {
			return d.ErrUnavailable
		}
		epoch, err := tx.scriptConsentEpoch(grantID, binding.ScopeName)
		if errors.Is(err, d.ErrNotFound) {
			epoch = 1
			_, err = tx.r.db.Collection(scriptConsentEpochCollection).InsertOne(tx.ctx, bson.M{"_id": scriptScopeEpochID(grantID, binding.ScopeName), "grantId": grantID, "scopeName": binding.ScopeName, "epoch": epoch, "authId": grant.AuthID})
		}
		if err != nil {
			return d.ErrUnavailable
		}
		doc, err := tx.readGrantedScriptBinding(grant, binding)
		if errors.Is(err, d.ErrNotFound) {
			doc = scriptGrantDocument{ID: scriptGrantID(grantID, binding), GrantID: grantID, AuthID: grant.AuthID, ApplicationID: grant.ApplicationID, Channel: grant.Channel, ScopeName: binding.ScopeName, IdentityKey: d.ScriptBindingKey(binding), Binding: binding, FirstConfirmedAt: at}
		}
		if err != nil && !errors.Is(err, d.ErrNotFound) {
			return err
		}
		doc.ConsentEpoch = epoch
		doc.ConfirmedAt = at
		if _, err = tx.r.db.Collection(scriptGrantCollection).ReplaceOne(tx.ctx, bson.M{"_id": doc.ID}, doc, options.Replace().SetUpsert(true)); err != nil {
			return d.ErrUnavailable
		}
	}
	return nil
}
func (tx *oauthTx) RevokeGrantedScriptBindings(grantID string, scopes []string, at time.Time) error {
	if len(scopes) > 32 {
		return d.ErrRequest
	}
	for _, name := range scopes {
		if !d.ScriptScopeName(name) {
			continue
		}
		epoch, err := tx.scriptConsentEpoch(grantID, name)
		if errors.Is(err, d.ErrNotFound) {
			continue
		}
		if err != nil || epoch == math.MaxInt64 {
			return d.ErrUnavailable
		}
		if _, err = tx.r.db.Collection(scriptConsentEpochCollection).UpdateOne(tx.ctx, bson.M{"_id": scriptScopeEpochID(grantID, name), "epoch": epoch}, bson.M{"$inc": bson.M{"epoch": int64(1)}, "$set": bson.M{"revokedAt": at}}); err != nil {
			return d.ErrUnavailable
		}
	}
	return nil
}
func (tx *oauthTx) ScriptBindingsRegistered(bindings []d.ScriptBinding) (bool, error) {
	if !d.ValidScriptBindings(bindings, scriptBindingNames(bindings)) {
		return false, d.ErrUnavailable
	}
	for _, binding := range bindings {
		item, err := readScopeItem(tx.ctx, tx.r.db, binding.ScopeName)
		if errors.Is(err, source.ErrSourceNotFound) {
			return false, nil
		}
		if err != nil {
			return false, d.ErrUnavailable
		}
		if item.Data.Source == nil || item.Data.Source.ResourceID != binding.ResourceID {
			return false, d.ErrUnavailable
		}
		if !item.Data.Available() || item.Data.Source.Revision != binding.SourceRevision || item.Data.Source.TargetDigest != binding.TargetDigest {
			return false, nil
		}
		content, err := readScriptContent(tx.ctx, tx.r.db, source.ContentRegistration{ScopeName: binding.ScopeName, ResourceID: binding.ResourceID, ContentFormat: binding.ContentFormat, Digest: binding.Digest})
		if errors.Is(err, source.ErrSourceNotFound) {
			return false, nil
		}
		if err != nil {
			return false, d.ErrUnavailable
		}
		if content.Registration.ByteLength != binding.ByteLength {
			return false, d.ErrUnavailable
		}
	}
	return true, nil
}
func validScriptBindingBSON(value bson.RawValue) bool {
	if !validRuntimeScriptBindingBSON(value) {
		return false
	}
	marker := value.Document().Lookup("unavailable")
	return marker.Type == 0 || !marker.Boolean()
}

func validRuntimeScriptBindingBSON(value bson.RawValue) bool {
	if value.Type != bson.TypeEmbeddedDocument {
		return false
	}
	fields := map[string]bson.Type{"scopename": bson.TypeString, "resourceid": bson.TypeString, "versionid": bson.TypeString, "contentformat": bson.TypeString, "digest": bson.TypeString, "bytelength": bson.TypeInt64, "sourcerevision": bson.TypeInt64, "targetdigest": bson.TypeString}
	if value.Document().Lookup("unavailable").Type != 0 {
		fields["unavailable"] = bson.TypeBoolean
	}
	return exactScopeFields(value.Document(), fields)
}

func validRuntimeScriptBindingsBSON(value bson.RawValue) bool {
	if value.Type == 0 || value.Type == bson.TypeNull {
		return true
	}
	if value.Type != bson.TypeArray {
		return false
	}
	items, err := value.Array().Values()
	if err != nil || len(items) > 16 {
		return false
	}
	for _, item := range items {
		if !validRuntimeScriptBindingBSON(item) {
			return false
		}
	}
	return true
}
func validScriptBindingsBSON(value bson.RawValue) bool {
	if value.Type == 0 || value.Type == bson.TypeNull {
		return true
	}
	if value.Type != bson.TypeArray {
		return false
	}
	list, err := value.Array().Values()
	if err != nil || len(list) > 16 {
		return false
	}
	for _, v := range list {
		if !validScriptBindingBSON(v) {
			return false
		}
	}
	return true
}

// A page scans at most limit records. Revoked historical rows still advance its
// continuation so an empty active page cannot hide later active content.
func (tx *oauthTx) ListGrantedScriptBindings(grantID, after string, limit int) (d.ScriptBindingPage, error) {
	if limit < 1 || limit > 50 || (after != "" && !d.ValidScriptBindingKey(after)) {
		return d.ScriptBindingPage{}, d.ErrRequest
	}
	grant, err := tx.Grant(grantID)
	if err != nil {
		return d.ScriptBindingPage{}, err
	}
	query := bson.M{"grantId": grantID}
	if after != "" {
		query["identityKey"] = bson.M{"$gt": after}
	}
	cur, err := tx.r.db.Collection(scriptGrantCollection).Find(tx.ctx, query, options.Find().SetSort(bson.D{{Key: "identityKey", Value: 1}}).SetLimit(int64(limit+1)))
	if err != nil {
		return d.ScriptBindingPage{}, d.ErrUnavailable
	}
	defer cur.Close(tx.ctx)
	page := d.ScriptBindingPage{Bindings: []d.ScriptBinding{}}
	scanned := 0
	last := ""
	for cur.Next(tx.ctx) {
		if scanned == limit {
			page.NextCursor = last
			break
		}
		var doc scriptGrantDocument
		if cur.Decode(&doc) != nil || !doc.Binding.Valid() {
			return d.ScriptBindingPage{}, d.ErrUnavailable
		}
		checked, err := tx.readGrantedScriptBinding(grant, doc.Binding)
		if err != nil {
			return d.ScriptBindingPage{}, err
		}
		key := d.ScriptBindingKey(checked.Binding)
		if key <= after || last != "" && key <= last {
			return d.ScriptBindingPage{}, d.ErrUnavailable
		}
		last = key
		scanned++
		epoch, err := tx.scriptConsentEpoch(grantID, doc.ScopeName)
		if err != nil {
			return d.ScriptBindingPage{}, d.ErrUnavailable
		}
		if checked.ConsentEpoch == epoch && d.Contains(grant.Scopes, doc.ScopeName) {
			page.Bindings = append(page.Bindings, checked.Binding)
		}
	}
	if cur.Err() != nil {
		return d.ScriptBindingPage{}, d.ErrUnavailable
	}
	return page, nil
}
