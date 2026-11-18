package mongo

import (
	"context"
	"errors"
	"math"
	"sort"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
	od "iwut-auth-center/internal/oauth/domain"
	d "iwut-auth-center/internal/scopemanagement/domain"
	"iwut-auth-center/internal/scopemanagement/port"
)

const (
	ScopeItemCollection            = "auth_scope_items"
	ScopeItemMetaCollection        = "auth_scope_item_meta"
	ScopeSourceContentCollection   = "auth_scope_content"
	ScopeSourceOperationCollection = "auth_scope_source_operations"
	ScopeItemOperationCollection   = "auth_scope_item_operations"
	ScopeItemAuditCollection       = "auth_scope_item_audit"
)

type scopeItemDocument struct {
	ID                                 string `bson:"_id"`
	Data                               d.Item `bson:"data"`
	Origin, Contract, ProviderEvidence string
}
type ScopeItemRepository struct {
	auth      *AuthenticationRepository
	providers map[string]d.Definition
	validate  func([]od.Scope) error
}

func NewScopeItemRepository(auth *AuthenticationRepository, providers []od.Scope, validate func([]od.Scope) error) (*ScopeItemRepository, error) {
	if auth == nil || validate == nil {
		return nil, d.ErrSourceUnavailable
	}
	defs, err := d.CanonicalDefinitions(scopeDefinitions(providers))
	if err != nil {
		return nil, d.ErrSourceUnavailable
	}
	r := &ScopeItemRepository{auth: auth, providers: map[string]d.Definition{}, validate: validate}
	for _, def := range defs {
		r.providers[def.Name] = def
	}
	return r, nil
}
func EnsureScopeItemSchema(ctx context.Context, db *m.Database) error {
	for _, name := range []string{ScopeItemCollection, ScopeItemMetaCollection, ScopeSourceContentCollection, ScopeSourceOperationCollection, ScopeItemOperationCollection, ScopeItemAuditCollection, "auth_oauth_script_grants", "auth_oauth_script_consent_epochs"} {
		err := db.CreateCollection(ctx, name)
		var command m.CommandError
		if err != nil && (!errors.As(err, &command) || command.Code != 48) {
			return err
		}
	}
	indexes := map[string][]m.IndexModel{
		ScopeItemCollection:                {{Keys: bson.D{{Key: "data.source.serviceid", Value: 1}, {Key: "_id", Value: 1}}}},
		ScopeSourceOperationCollection:     {{Keys: bson.D{{Key: "data.sourceserviceid", Value: 1}, {Key: "data.operationid", Value: 1}}, Options: options.Index().SetUnique(true)}},
		ScopeItemOperationCollection:       {{Keys: bson.D{{Key: "data.operationid", Value: 1}}, Options: options.Index().SetUnique(true)}},
		"auth_oauth_script_grants":         {{Keys: bson.D{{Key: "grantId", Value: 1}, {Key: "identityKey", Value: 1}}, Options: options.Index().SetUnique(true).SetName("grant_content_identity")}, {Keys: bson.D{{Key: "authId", Value: 1}}}},
		"auth_oauth_script_consent_epochs": {{Keys: bson.D{{Key: "authId", Value: 1}}}},
	}
	for name, models := range indexes {
		if _, err := db.Collection(name).Indexes().CreateMany(ctx, models); err != nil {
			return err
		}
	}
	return nil
}
func scopeItemsEnabled(ctx context.Context, db *m.Database) (bool, error) {
	var raw bson.Raw
	if err := db.Collection(AuthenticationRuntimeCollection).FindOne(ctx, bson.M{"_id": "authentication"}).Decode(&raw); err != nil {
		return false, d.ErrSourceUnavailable
	}
	v := raw.Lookup("scopeItemsEnabled")
	if v.Type == 0 {
		return false, nil
	}
	if v.Type != bson.TypeBoolean {
		return false, d.ErrSourceUnavailable
	}
	return v.Boolean(), nil
}
func (r *ScopeItemRepository) transaction(ctx context.Context, fn func(context.Context) error) error {
	var semantic error
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		semantic = nil
		semantic = fn(tx)
		return semantic
	})
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return d.ErrSourceUnavailable
	}
	if semantic != nil {
		return semantic
	}
	return d.ErrSourceUnavailable
}
func (r *ScopeItemRepository) Initialize(ctx context.Context) error {
	return r.transaction(ctx, func(tx context.Context) error {
		enabled, err := scopeItemsEnabled(tx, r.auth.database)
		if err != nil {
			return err
		}
		if enabled {
			return validateScopeItemMeta(tx, r.auth.database)
		}
		baseline, err := readManagedCatalog(tx, r.auth.database)
		if err != nil {
			return d.ErrSourceUnavailable
		}
		for _, v := range baseline.Scopes {
			doc, err := readScopeItem(tx, r.auth.database, v.Name)
			if err != nil || doc.Data.Definition != scopeDefinitions([]od.Scope{v})[0] {
				return d.ErrSourceUnavailable
			}
		}
		if err = validateScopeItemMeta(tx, r.auth.database); err != nil {
			return err
		}
		_, err = r.auth.database.Collection(AuthenticationRuntimeCollection).UpdateOne(tx, bson.M{"_id": "authentication"}, bson.M{"$set": bson.M{"scopeItemsEnabled": true}})
		if err != nil {
			return d.ErrSourceUnavailable
		}
		return nil
	})
}
func validateScopeItemMeta(ctx context.Context, db *m.Database) error {
	var raw bson.Raw
	if db.Collection(ScopeItemMetaCollection).FindOne(ctx, bson.M{"_id": "current"}).Decode(&raw) != nil || !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "revision": bson.TypeInt64, "updatedAt": bson.TypeDateTime}) || raw.Lookup("revision").Int64() < 1 || raw.Lookup("updatedAt").DateTime() <= 0 {
		return d.ErrSourceUnavailable
	}
	return nil
}
func (r *ScopeItemRepository) requireMode(ctx context.Context) error {
	enabled, err := scopeItemsEnabled(ctx, r.auth.database)
	if err != nil || !enabled {
		return d.ErrSourceUnavailable
	}
	return validateScopeItemMeta(ctx, r.auth.database)
}
func readScopeItem(ctx context.Context, db *m.Database, name string) (scopeItemDocument, error) {
	var raw bson.Raw
	err := db.Collection(ScopeItemCollection).FindOne(ctx, bson.M{"_id": name}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return scopeItemDocument{}, d.ErrSourceNotFound
	}
	if err != nil {
		return scopeItemDocument{}, d.ErrSourceUnavailable
	}
	return decodeScopeItem(raw)
}
func decodeScopeItem(raw bson.Raw) (scopeItemDocument, error) {
	var doc scopeItemDocument
	if !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "data": bson.TypeEmbeddedDocument, "origin": bson.TypeString, "contract": bson.TypeString, "providerevidence": bson.TypeString}) {
		return doc, d.ErrSourceUnavailable
	}
	data := raw.Lookup("data").Document()
	if !validScopeItemBSON(data) {
		return doc, d.ErrSourceUnavailable
	}
	if _, err := decodeScopeDefinition(data.Lookup("definition").Document(), false); err != nil {
		return doc, d.ErrSourceUnavailable
	}
	source := data.Lookup("source")
	if source.Type != bson.TypeNull {
		if source.Type != bson.TypeEmbeddedDocument || !exactScopeFields(source.Document(), map[string]bson.Type{"serviceid": bson.TypeString, "resourceid": bson.TypeString, "displayname": bson.TypeString, "description": bson.TypeString, "targetdigest": bson.TypeString, "revision": bson.TypeInt64, "requestable": bson.TypeBoolean, "available": bson.TypeBoolean}) {
			return doc, d.ErrSourceUnavailable
		}
	}
	if bson.Unmarshal(raw, &doc) != nil || doc.ID != doc.Data.Definition.Name || !doc.Data.Valid() {
		return scopeItemDocument{}, d.ErrSourceUnavailable
	}
	if doc.Data.Source != nil {
		if doc.Origin != "APP_SCRIPT_SOURCE" || doc.Contract != scriptContentContract || doc.ProviderEvidence != "UC-APP-053" {
			return scopeItemDocument{}, d.ErrSourceUnavailable
		}
	} else if doc.Origin != "SYSTEM_INITIAL_MANIFEST" && doc.Origin != "ADMINISTRATOR_REGISTRATION" {
		return scopeItemDocument{}, d.ErrSourceUnavailable
	}
	return doc, nil
}
func writeScopeItem(ctx context.Context, db *m.Database, doc scopeItemDocument) error {
	if !doc.Data.Valid() {
		return d.ErrSourceUnavailable
	}
	_, err := db.Collection(ScopeItemCollection).ReplaceOne(ctx, bson.M{"_id": doc.ID}, doc, options.Replace().SetUpsert(true))
	if err != nil {
		return d.ErrSourceUnavailable
	}
	return nil
}
func scopeItemOAuth(v d.Item) od.Scope {
	s := oauthScopes([]d.Definition{v.Definition})[0]
	s.Requestable = v.Requestable()
	if v.Source != nil {
		s.SourceResourceID = v.Source.ResourceID
		s.SourceRevision = v.Source.Revision
		s.SourceTargetDigest = v.Source.TargetDigest
	}
	return s
}
func (r *ScopeItemRepository) Batch(ctx context.Context, names []string) ([]d.Item, error) {
	if len(names) < 1 || len(names) > 32 {
		return nil, d.ErrSourceInvalid
	}
	unique := map[string]bool{}
	for _, name := range names {
		if !d.ValidName(name) || unique[name] {
			return nil, d.ErrSourceInvalid
		}
		unique[name] = true
	}
	session, err := r.auth.database.Client().StartSession()
	if err != nil {
		return nil, d.ErrSourceUnavailable
	}
	defer session.EndSession(ctx)
	var out []d.Item
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) {
		out = nil
		if err := r.requireMode(tx); err != nil {
			return nil, err
		}
		for _, name := range names {
			doc, err := readScopeItem(tx, r.auth.database, name)
			if errors.Is(err, d.ErrSourceNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, doc.Data)
		}
		return nil, nil
	}, options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()).SetReadPreference(readpref.Primary()))
	if err != nil {
		return nil, d.ErrSourceUnavailable
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Definition.Name < out[j].Definition.Name })
	return out, nil
}
func (r *ScopeItemRepository) Get(ctx context.Context, actor, name string) (d.Item, error) {
	if !d.ValidName(name) {
		return d.Item{}, d.ErrInvalid
	}
	var out d.Item
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.auth.RequireAdministratorTx(tx, actor); err != nil {
			return scopeAdministratorError(err)
		}
		if err := r.requireMode(tx); err != nil {
			return err
		}
		doc, err := readScopeItem(tx, r.auth.database, name)
		out = doc.Data
		return err
	})
	return out, err
}
func (r *ScopeItemRepository) List(ctx context.Context, actor string, q d.PageQuery) (d.Page, error) {
	if q.Limit < 1 || q.Limit > 100 || (q.After != "" && !d.ValidName(q.After)) || (q.SourceServiceID != "" && q.SourceServiceID != d.AppServiceID) {
		return d.Page{}, d.ErrInvalid
	}
	var page d.Page
	err := r.transaction(ctx, func(tx context.Context) error {
		page = d.Page{Items: []d.Item{}}
		if err := r.auth.RequireAdministratorTx(tx, actor); err != nil {
			return scopeAdministratorError(err)
		}
		if err := r.requireMode(tx); err != nil {
			return err
		}
		query := bson.M{}
		if q.After != "" {
			query["_id"] = bson.M{"$gt": q.After}
		}
		if q.SourceServiceID != "" {
			query["data.source.serviceid"] = q.SourceServiceID
		}
		cur, err := r.auth.database.Collection(ScopeItemCollection).Find(tx, query, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(q.Limit+1)))
		if err != nil {
			return d.ErrSourceUnavailable
		}
		defer cur.Close(tx)
		for cur.Next(tx) {
			doc, err := decodeScopeItem(cur.Current)
			if err != nil {
				return err
			}
			if len(page.Items) == q.Limit {
				page.Next = page.Items[len(page.Items)-1].Definition.Name
				break
			}
			page.Items = append(page.Items, doc.Data)
		}
		if cur.Err() != nil {
			return d.ErrSourceUnavailable
		}
		return nil
	})
	return page, err
}
func bumpScopeItemMeta(ctx context.Context, db *m.Database, now time.Time) error {
	result, err := db.Collection(ScopeItemMetaCollection).UpdateOne(ctx, bson.M{"_id": "current", "revision": bson.M{"$lt": int64(math.MaxInt64)}}, bson.M{"$inc": bson.M{"revision": int64(1)}, "$set": bson.M{"updatedAt": now}})
	if err != nil {
		return d.ErrSourceUnavailable
	}
	if result.MatchedCount != 1 {
		return d.ErrSourceRevisionExhausted
	}
	return nil
}
func scopeItemTime(r *ScopeItemRepository) time.Time {
	return r.auth.currentTime(time.Time{}).UTC().Truncate(time.Millisecond)
}

var _ port.ItemRepository = (*ScopeItemRepository)(nil)

func validScopeItemBSON(data bson.Raw) bool {
	source := data.Lookup("source")
	if source.Type != bson.TypeNull && source.Type != bson.TypeEmbeddedDocument {
		return false
	}
	if !exactScopeFields(data, map[string]bson.Type{"definition": bson.TypeEmbeddedDocument, "revision": bson.TypeInt64, "updatedat": bson.TypeDateTime, "platformenabled": bson.TypeBoolean, "source": source.Type}) {
		return false
	}
	if _, err := decodeScopeDefinition(data.Lookup("definition").Document(), false); err != nil {
		return false
	}
	return source.Type == bson.TypeNull || exactScopeFields(source.Document(), map[string]bson.Type{"serviceid": bson.TypeString, "resourceid": bson.TypeString, "displayname": bson.TypeString, "description": bson.TypeString, "targetdigest": bson.TypeString, "revision": bson.TypeInt64, "requestable": bson.TypeBoolean, "available": bson.TypeBoolean})
}
