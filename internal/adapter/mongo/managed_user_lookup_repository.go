package mongo

import (
	"context"
	"errors"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	admin "iwut-auth-center/internal/administrator/domain"
	developer "iwut-auth-center/internal/developer/domain"
	d "iwut-auth-center/internal/manageduserlookup/domain"
	p "iwut-auth-center/internal/manageduserlookup/port"
)

type ManagedUserLookupRepository struct {
	auth    *AuthenticationRepository
	cursor  p.CursorCodec
	limiter p.Limiter
}

func NewManagedUserLookupRepository(auth *AuthenticationRepository, cursor p.CursorCodec, limiter p.Limiter) *ManagedUserLookupRepository {
	return &ManagedUserLookupRepository{auth, cursor, limiter}
}

// Existing unique binary indexes suffice. Check readiness rather than silently
// falling back to a collection scan or materializing a second identity catalog.
func EnsureManagedUserLookupSchema(ctx context.Context, db *m.Database) error {
	for collection, keys := range map[string][]string{PrincipalCollection: {"authId"}, DeveloperHandleCollection: {"authId", "developerHandle"}} {
		cur, err := db.Collection(collection).Indexes().List(ctx)
		if err != nil {
			return d.ErrUnavailable
		}
		found := map[string]bool{}
		for cur.Next(ctx) {
			var v struct {
				Key       bson.D `bson:"key"`
				Unique    bool   `bson:"unique"`
				Collation *struct {
					Locale string `bson:"locale"`
				} `bson:"collation"`
				Partial bson.M `bson:"partialFilterExpression"`
				Sparse  bool   `bson:"sparse"`
			}
			if cur.Decode(&v) != nil {
				cur.Close(ctx)
				return d.ErrUnavailable
			}
			if len(v.Key) == 1 && v.Unique && !v.Sparse && len(v.Partial) == 0 && (v.Collation == nil || v.Collation.Locale == "simple") {
				if v.Key[0].Value == int32(1) || v.Key[0].Value == int64(1) || v.Key[0].Value == 1 {
					found[v.Key[0].Key] = true
				}
			}
		}
		err = cur.Err()
		cur.Close(ctx)
		if err != nil {
			return d.ErrUnavailable
		}
		for _, key := range keys {
			if !found[key] {
				return d.ErrUnavailable
			}
		}
	}
	return nil
}

func (r *ManagedUserLookupRepository) Lookup(ctx context.Context, actor string, input d.Query) (d.Result, error) {
	var result d.Result
	var cause error
	charged := false
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		result = d.Result{}
		cause = r.auth.RequireAdministratorTx(tx, actor)
		if cause != nil {
			switch {
			case errors.Is(cause, admin.ErrIdentity):
				cause = d.ErrIdentity
			case errors.Is(cause, admin.ErrForbidden):
				cause = d.ErrForbidden
			default:
				cause = d.ErrUnavailable
			}
			return cause
		}
		now := r.auth.currentTime(time.Time{})
		if !charged {
			charged = true
			if retry, ok := r.limiter.Allow(actor, input.Mode == d.Prefix, now); !ok {
				cause = &d.RateError{RetryAfter: retry}
				return cause
			}
		}
		q, e := d.Normalize(input)
		if e != nil {
			cause = e
			return cause
		}
		result, cause = r.lookupTx(tx, actor, q, now)
		return cause
	})
	if ctx.Err() != nil {
		return d.Result{}, ctx.Err()
	}
	if err != nil {
		for _, known := range []error{d.ErrIdentity, d.ErrForbidden, d.ErrInvalid, d.ErrCursor, d.ErrRate} {
			if errors.Is(cause, known) {
				return d.Result{}, cause
			}
		}
		return d.Result{}, d.ErrUnavailable
	}
	return result, nil
}

func (r *ManagedUserLookupRepository) lookupTx(ctx context.Context, actor string, q d.Query, now time.Time) (d.Result, error) {
	result := d.Result{Items: []d.Item{}, AsOf: now}
	actorRaw, err := r.lookupUnique(ctx, PrincipalCollection, bson.M{"authId": actor})
	if err != nil || !identityFields(actorRaw, map[string]bson.Type{"accountRevision": bson.TypeInt64, "permissionRevision": bson.TypeInt64}) {
		return d.Result{}, d.ErrUnavailable
	}
	accountRevision, permissionRevision := actorRaw.Lookup("accountRevision").Int64(), actorRaw.Lookup("permissionRevision").Int64()
	cursor := d.Cursor{Version: 1, Purpose: d.CursorPurpose, Actor: actor, AccountRevision: accountRevision, PermissionRevision: permissionRevision, QueryHash: d.QueryHash(q), IssuedAt: now.Unix(), ExpiresAt: now.Add(d.CursorLifetime).Unix()}
	if q.PageToken != "" {
		cursor, err = r.cursor.Open(q.PageToken)
		if err != nil || !cursor.Valid(q, actor, accountRevision, permissionRevision, now) {
			return d.Result{}, d.ErrCursor
		}
	}
	collection, key := PrincipalCollection, "authId"
	if q.Kind == "developerHandle" {
		collection, key = DeveloperHandleCollection, "developerHandle"
	}
	if q.Mode == d.Exact {
		item, visible, err := r.lookupExact(ctx, q.Kind, q.Value)
		if err != nil {
			return d.Result{}, err
		}
		if visible {
			result.Items = append(result.Items, item)
		}
		return result, nil
	}

	bound := bson.M{"$gte": q.Value}
	if upper := d.PrefixUpper(q.Value); upper != "" {
		bound["$lt"] = upper
	}
	if q.PageToken != "" {
		bound["$gt"] = cursor.LastKey
	}
	rows, err := r.auth.database.Collection(collection).Find(ctx, bson.M{key: bound}, options.Find().SetCollation(&options.Collation{Locale: "simple"}).SetHint(bson.D{{Key: key, Value: 1}}).SetSort(bson.D{{Key: key, Value: 1}}).SetLimit(d.ScanBudget).SetBatchSize(d.ScanBudget))
	if err != nil {
		return d.Result{}, d.ErrUnavailable
	}
	defer rows.Close(ctx)
	scanned := 0
	for rows.Next(ctx) {
		var raw bson.Raw
		if rows.Decode(&raw) != nil || !identityFields(raw, map[string]bson.Type{key: bson.TypeString, "authId": bson.TypeString}) {
			return d.Result{}, d.ErrUnavailable
		}
		lastKey, lastID := raw.Lookup(key).StringValue(), raw.Lookup("authId").StringValue()
		if !strings.HasPrefix(lastKey, q.Value) || (cursor.LastKey != "" && lastKey <= cursor.LastKey) {
			return d.Result{}, d.ErrUnavailable
		}
		item, visible, e := r.lookupItem(ctx, q.Kind, raw)
		if e != nil {
			return d.Result{}, d.ErrUnavailable
		}
		cursor.LastKey, cursor.LastAuthID = lastKey, lastID
		scanned++
		if visible {
			result.Items = append(result.Items, item)
		}
		if len(result.Items) == int(q.PageSize) || scanned == d.ScanBudget {
			// No lookahead is consumed: the next page resumes strictly after the
			// last processed row, even if the driver prefetched the entire batch.
			result.NextPageToken, err = r.cursor.Seal(cursor)
			if err != nil {
				return d.Result{}, d.ErrUnavailable
			}
			return result, nil
		}
	}
	if rows.Err() != nil {
		return d.Result{}, d.ErrUnavailable
	}
	return result, nil
}

func (r *ManagedUserLookupRepository) lookupExact(ctx context.Context, kind, value string) (d.Item, bool, error) {
	collection, key := PrincipalCollection, "authId"
	if kind == "developerHandle" {
		collection, key = DeveloperHandleCollection, "developerHandle"
	}
	raw, err := r.lookupUnique(ctx, collection, bson.M{key: value})
	if err != nil {
		return d.Item{}, false, err
	}
	if raw != nil {
		return r.lookupItem(ctx, kind, raw)
	}
	if kind == "developerHandle" {
		// History is not an ownership authority. A known claim must not
		// silently become an unused name when the ownership row is missing.
		for _, history := range []string{DeveloperActivationCollection, DeveloperApplicationAuditCollection} {
			evidence, err := r.lookupUnique(ctx, history, bson.M{"developerHandle": value})
			if err != nil || evidence != nil {
				return d.Item{}, false, d.ErrUnavailable
			}
		}
	}
	return d.Item{}, false, nil
}

func (r *ManagedUserLookupRepository) lookupItem(ctx context.Context, kind string, raw bson.Raw) (d.Item, bool, error) {
	if !identityFields(raw, map[string]bson.Type{"authId": bson.TypeString}) {
		return d.Item{}, false, d.ErrUnavailable
	}
	id := raw.Lookup("authId").StringValue()
	if !validLookupID(id) {
		return d.Item{}, false, d.ErrUnavailable
	}
	var owned bson.Raw
	if kind == "developerHandle" {
		owned = raw
		if !validHandleDocument(owned) && !validTerminalHandleDocument(owned) {
			return d.Item{}, false, d.ErrUnavailable
		}
		var err error
		raw, err = r.lookupUnique(ctx, PrincipalCollection, bson.M{"authId": id})
		if err != nil || raw == nil {
			return d.Item{}, false, d.ErrUnavailable
		}
	}
	summary, visible, err := managedUserSummary(raw, id)
	if err != nil {
		return d.Item{}, false, d.ErrUnavailable
	}
	if !visible {
		if owned != nil && raw.Lookup("principalType").StringValue() != "USER" {
			return d.Item{}, false, d.ErrUnavailable
		}
		return d.Item{}, false, nil
	}
	activation, err := r.lookupUnique(ctx, DeveloperActivationCollection, bson.M{"authId": id})
	if err != nil {
		return d.Item{}, false, d.ErrUnavailable
	}
	state := developer.ApplicationState{AuthID: id, Status: developer.DeveloperStatus(summary.DeveloperStatus)}
	if activation != nil {
		if !identityFields(activation, map[string]bson.Type{"authId": bson.TypeString, "activatedAt": bson.TypeDateTime, "emailBindingRevision": bson.TypeInt64, "eventId": bson.TypeString}) || activation.Lookup("emailBindingRevision").Int64() <= 0 || activation.Lookup("eventId").StringValue() == "" {
			return d.Item{}, false, d.ErrUnavailable
		}
		at := time.UnixMilli(activation.Lookup("activatedAt").DateTime()).UTC()
		state.ActivatedAt = &at
	}
	if !state.Valid() {
		return d.Item{}, false, d.ErrUnavailable
	}
	handle, err := (&DeveloperApplicationRepository{authentication: r.auth}).readHandleHistory(ctx, state, activation)
	if err != nil || (owned != nil && owned.Lookup("developerHandle").StringValue() != handle) {
		return d.Item{}, false, d.ErrUnavailable
	}
	if state.Status == "" && handle != "" {
		return d.Item{}, false, d.ErrUnavailable
	}
	return d.Item{AuthID: id, DeveloperHandle: handle, AccountStatus: summary.AccountStatus, DeveloperStatus: summary.DeveloperStatus}, true, nil
}

func validLookupID(id string) bool {
	_, err := d.Normalize(d.Query{Kind: "authId", Value: id, Mode: d.Exact})
	return err == nil
}

// Every new point lookup names its unique key index explicitly. Missing indexes
// are an unavailable dependency, never a fallback full collection scan.
func (r *ManagedUserLookupRepository) lookupUnique(ctx context.Context, collection string, filter bson.M) (bson.Raw, error) {
	var hint bson.D
	for key := range filter {
		hint = bson.D{{Key: key, Value: 1}}
	}
	rows, err := r.auth.database.Collection(collection).Find(ctx, filter, options.Find().SetCollation(&options.Collation{Locale: "simple"}).SetHint(hint).SetLimit(2))
	if err != nil {
		return nil, d.ErrUnavailable
	}
	defer rows.Close(ctx)
	var found []bson.Raw
	if rows.All(ctx, &found) != nil || len(found) > 1 {
		return nil, d.ErrUnavailable
	}
	if len(found) == 0 {
		return nil, nil
	}
	return found[0], nil
}
