package mongo

import (
	"context"
	"errors"
	"math"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	od "iwut-auth-center/internal/oauth/domain"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

func seedScopeItems(ctx context.Context, db *m.Database, definitions []d.Definition, now time.Time) error {
	for _, v := range definitions {
		item := scopeItemDocument{ID: v.Name, Origin: "SYSTEM_INITIAL_MANIFEST", Data: d.Item{Definition: v, Revision: 1, UpdatedAt: now, PlatformEnabled: v.Enabled}}
		if !item.Data.Valid() {
			return d.ErrSourceUnavailable
		}
		if _, err := db.Collection(ScopeItemCollection).InsertOne(ctx, item); err != nil {
			return d.ErrSourceUnavailable
		}
	}
	_, err := db.Collection(ScopeItemMetaCollection).InsertOne(ctx, bson.M{"_id": "current", "revision": int64(1), "updatedAt": now})
	if err != nil {
		return d.ErrSourceUnavailable
	}
	return nil
}
func readManagedCatalog(ctx context.Context, db *m.Database) (od.Catalog, error) {
	enabled, err := scopeItemsEnabled(ctx, db)
	if err != nil {
		return od.Catalog{}, d.ErrUnavailable
	}
	if !enabled {
		return readLegacyManagedCatalog(ctx, db)
	}
	return readCompleteScopeItems(ctx, db)
}

// The compatibility full snapshot has an explicit finite budget. It never truncates.
func readCompleteScopeItems(ctx context.Context, db *m.Database) (od.Catalog, error) {
	if err := validateScopeItemMeta(ctx, db); err != nil {
		return od.Catalog{}, d.ErrUnavailable
	}
	var meta struct {
		Revision  int64
		UpdatedAt time.Time `bson:"updatedAt"`
	}
	if db.Collection(ScopeItemMetaCollection).FindOne(ctx, bson.M{"_id": "current"}).Decode(&meta) != nil {
		return od.Catalog{}, d.ErrUnavailable
	}
	cur, err := db.Collection(ScopeItemCollection).Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(33))
	if err != nil {
		return od.Catalog{}, d.ErrUnavailable
	}
	defer cur.Close(ctx)
	out := od.Catalog{Revision: meta.Revision, GeneratedAt: meta.UpdatedAt, Scopes: []od.Scope{}}
	for cur.Next(ctx) {
		if len(out.Scopes) == 32 {
			return od.Catalog{}, d.ErrUnavailable
		}
		doc, err := decodeScopeItem(cur.Current)
		if err != nil {
			return od.Catalog{}, d.ErrUnavailable
		}
		out.Scopes = append(out.Scopes, scopeItemOAuth(doc.Data))
	}
	if cur.Err() != nil {
		return od.Catalog{}, d.ErrUnavailable
	}
	return out, nil
}
func readScopeItemSubset(ctx context.Context, db *m.Database, names []string) (od.Catalog, error) {
	if len(names) > 32 {
		return od.Catalog{}, od.ErrRequest
	}
	if err := validateScopeItemMeta(ctx, db); err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	var meta struct {
		Revision  int64
		UpdatedAt time.Time `bson:"updatedAt"`
	}
	if db.Collection(ScopeItemMetaCollection).FindOne(ctx, bson.M{"_id": "current"}).Decode(&meta) != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	out := od.Catalog{Revision: meta.Revision, GeneratedAt: meta.UpdatedAt, Scopes: []od.Scope{}}
	seen := map[string]bool{}
	for _, name := range names {
		if !d.ValidName(name) || seen[name] {
			return od.Catalog{}, od.ErrRequest
		}
		seen[name] = true
		doc, err := readScopeItem(ctx, db, name)
		if errors.Is(err, d.ErrSourceNotFound) {
			continue
		}
		if err != nil {
			return od.Catalog{}, od.ErrUnavailable
		}
		out.Scopes = append(out.Scopes, scopeItemOAuth(doc.Data))
	}
	return out, nil
}
func (tx *oauthTx) CatalogForScopes(names []string) (od.Catalog, error) {
	enabled, err := scopeItemsEnabled(tx.ctx, tx.r.db)
	if err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	if enabled {
		return readScopeItemSubset(tx.ctx, tx.r.db, names)
	}
	catalog, err := readLegacyManagedCatalog(tx.ctx, tx.r.db)
	if err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	if len(names) > 32 {
		return od.Catalog{}, od.ErrRequest
	}
	set := map[string]bool{}
	for _, name := range names {
		if !d.ValidName(name) || set[name] {
			return od.Catalog{}, od.ErrRequest
		}
		set[name] = true
	}
	selected := []od.Scope{}
	for _, value := range catalog.Scopes {
		if set[value.Name] {
			selected = append(selected, value)
		}
	}
	catalog.Scopes = selected
	return catalog, nil
}

// ReadProviderCatalog checks bounded static deployment providers without loading dynamic resources.
func (r *OAuthRepository) ReadProviderCatalog(ctx context.Context, providers []od.Scope) (od.Catalog, error) {
	var out od.Catalog
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		enabled, err := scopeItemsEnabled(tx, r.db)
		if err != nil {
			return err
		}
		if !enabled {
			out, err = readLegacyManagedCatalog(tx, r.db)
			return err
		}
		out, err = readStaticScopeItemProviders(tx, r.db, providers)
		return err
	})
	if err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	return out, nil
}
func readStaticScopeItemProviders(ctx context.Context, db *m.Database, providers []od.Scope) (od.Catalog, error) {
	allowed := map[string]d.Definition{}
	for _, v := range scopeDefinitions(providers) {
		allowed[v.Name] = v
	}
	if err := validateScopeItemMeta(ctx, db); err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	var meta struct {
		Revision  int64
		UpdatedAt time.Time `bson:"updatedAt"`
	}
	if db.Collection(ScopeItemMetaCollection).FindOne(ctx, bson.M{"_id": "current"}).Decode(&meta) != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	cur, err := db.Collection(ScopeItemCollection).Find(ctx, bson.M{"data.source": nil}, options.Find().SetLimit(33))
	if err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	defer cur.Close(ctx)
	out := od.Catalog{Revision: meta.Revision, GeneratedAt: meta.UpdatedAt, Scopes: []od.Scope{}}
	for cur.Next(ctx) {
		if len(out.Scopes) == 32 {
			return od.Catalog{}, od.ErrUnavailable
		}
		doc, err := decodeScopeItem(cur.Current)
		if err != nil {
			return od.Catalog{}, od.ErrUnavailable
		}
		provider, ok := allowed[doc.ID]
		if providers != nil && (!ok || !doc.Data.Definition.StableEqual(provider)) {
			return od.Catalog{}, od.ErrScope
		}
		out.Scopes = append(out.Scopes, scopeItemOAuth(doc.Data))
	}
	if cur.Err() != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	// A lost initial record is corruption, not a reason to synthesize a default.
	var marker bson.Raw
	if db.Collection(AuthenticationRuntimeCollection).FindOne(ctx, bson.M{"_id": scopeCatalogProvisionID}).Decode(&marker) != nil || !validScopeProvision(marker) {
		return od.Catalog{}, od.ErrUnavailable
	}
	baseline, err := readScopeBaseline(ctx, db, marker)
	if err != nil {
		return od.Catalog{}, od.ErrUnavailable
	}
	present := map[string]bool{}
	for _, v := range out.Scopes {
		present[v.Name] = true
	}
	for name := range baseline {
		if !present[name] {
			return od.Catalog{}, od.ErrUnavailable
		}
	}
	return out, nil
}

func readStaticDiscoveryScopes(ctx context.Context, db *m.Database) (od.Catalog, error) {
	return readStaticScopeItemProviders(ctx, db, nil)
}

// While legacy writers are still enabled, their static definitions keep the
// independently stored rows current for a later explicit mode switch.
func mirrorLegacyScopeItems(ctx context.Context, db *m.Database, after []d.Definition, contracts []bson.M, now time.Time) error {
	for _, value := range after {
		doc, err := readScopeItem(ctx, db, value.Name)
		if errors.Is(err, d.ErrSourceNotFound) {
			var evidence bson.M
			for _, v := range contracts {
				if v["_id"] == value.Name {
					evidence = v
					break
				}
			}
			if evidence == nil {
				return d.ErrSourceUnavailable
			}
			doc = scopeItemDocument{ID: value.Name, Origin: "ADMINISTRATOR_REGISTRATION", Contract: evidence["contract"].(string), ProviderEvidence: evidence["providerEvidence"].(string), Data: d.Item{Revision: 1, UpdatedAt: now, PlatformEnabled: value.Enabled, Definition: value}}
		} else if err != nil {
			return err
		} else {
			if doc.Data.Source != nil {
				return d.ErrSourceUnavailable
			}
			if doc.Data.Definition == value {
				continue
			}
			if doc.Data.Revision == math.MaxInt64 {
				return d.ErrSourceRevisionExhausted
			}
			doc.Data.Revision++
			doc.Data.Definition = value
			doc.Data.PlatformEnabled = value.Enabled
			doc.Data.UpdatedAt = now
		}
		if err := writeScopeItem(ctx, db, doc); err != nil {
			return err
		}
	}
	return bumpScopeItemMeta(ctx, db, now)
}
