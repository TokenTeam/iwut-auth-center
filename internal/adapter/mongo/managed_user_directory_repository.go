package mongo

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"

	"iwut-auth-center/internal/adapter/deviceprotocol"
	codec "iwut-auth-center/internal/adapter/manageduserdirectory"
	admin "iwut-auth-center/internal/administrator/domain"
	developer "iwut-auth-center/internal/developer/domain"
	email "iwut-auth-center/internal/emailbinding/domain"
	d "iwut-auth-center/internal/manageduserdirectory/domain"
	lookup "iwut-auth-center/internal/manageduserlookup/domain"
	oldsearch "iwut-auth-center/internal/managedusersearch/domain"
)

var errDirectoryUnavailable = lookup.ErrUnavailable

type ManagedUserDirectoryRepository struct {
	auth     *AuthenticationRepository
	reader   *ManagedUserLookupRepository
	email    *ManagedUserSearchRepository
	codec    *codec.CursorCodec
	limiter  *deviceprotocol.Limiter
	inflight chan struct{}
}

func NewManagedUserDirectoryRepository(auth *AuthenticationRepository, key []byte) (*ManagedUserDirectoryRepository, error) {
	cursor, err := codec.NewCursorCodec(key)
	if err != nil {
		return nil, err
	}
	return newManagedUserDirectoryRepository(auth, cursor)
}

func newManagedUserDirectoryRepository(auth *AuthenticationRepository, cursor *codec.CursorCodec) (*ManagedUserDirectoryRepository, error) {
	limiter, err := deviceprotocol.NewLimiter(deviceprotocol.RateLimits{
		BeginGlobal: 150, CompleteGlobal: 150, BeginSource: 30, CompleteLocator: 30, MaxBuckets: 4096,
	})
	if err != nil {
		return nil, err
	}
	return &ManagedUserDirectoryRepository{
		auth: auth, reader: &ManagedUserLookupRepository{auth: auth}, email: NewManagedUserSearchRepository(auth),
		codec: cursor, limiter: limiter, inflight: make(chan struct{}, 4),
	}, nil
}

func (r *ManagedUserDirectoryRepository) SearchDirectory(ctx context.Context, actor string, input d.Request) (d.Result, error) {
	var result d.Result
	err := r.withDirectoryRead(ctx, actor, func(tx context.Context, now time.Time) error {
		query, err := normalizeDirectoryQuery(input)
		if err != nil {
			return err
		}
		result, err = r.searchPage(tx, actor, query, now)
		return err
	})
	if err != nil {
		return d.Result{}, err
	}
	return result, nil
}

func (r *ManagedUserDirectoryRepository) withDirectoryRead(ctx context.Context, actor string, read func(context.Context, time.Time) error) error {
	select {
	case r.inflight <- struct{}{}:
		defer func() { <-r.inflight }()
	default:
		return &lookup.RateError{RetryAfter: time.Second}
	}
	var cause error
	charged := false
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		cause = r.auth.RequireAdministratorTx(tx, actor)
		if cause != nil {
			return cause
		}
		now := r.auth.currentTime(time.Time{})
		if !charged {
			charged = true
			if !r.limiter.AllowBegin(actor, now) {
				cause = &lookup.RateError{RetryAfter: time.Duration(60-now.Unix()%60) * time.Second}
				return cause
			}
		}
		cause = read(tx, now)
		return cause
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(cause, admin.ErrIdentity):
		return lookup.ErrIdentity
	case errors.Is(cause, admin.ErrForbidden):
		return lookup.ErrForbidden
	case errors.Is(cause, d.ErrInvalid), errors.Is(cause, d.ErrCursor), errors.Is(cause, lookup.ErrRate):
		return cause
	default:
		return errDirectoryUnavailable
	}
}

type directoryQuery struct {
	d.Request
	id, email, handle, fragment string
	prefix                      bool
}

func normalizeDirectoryQuery(input d.Request) (directoryQuery, error) {
	request, err := input.Normalize()
	if err != nil {
		return directoryQuery{}, err
	}
	q := directoryQuery{Request: request, fragment: d.Fragment(request.Query)}
	if oldsearch.ValidID(q.Query) {
		q.id = q.Query
		q.prefix = utf8.RuneCountInString(q.Query) >= 3
	}
	q.email, _ = email.NormalizeEmail(q.Query)
	q.handle, _ = developer.NormalizeDeveloperHandle(q.Query)
	if q.id == "" && q.email == "" && q.handle == "" && q.fragment == "" {
		return directoryQuery{}, d.ErrInvalid
	}
	return q, nil
}

func (r *ManagedUserDirectoryRepository) searchPage(ctx context.Context, actor string, q directoryQuery, now time.Time) (d.Result, error) {
	result := d.Result{Items: []d.Item{}, AsOf: now}
	state, err := readDirectoryMigration(ctx, r.auth.database)
	if err != nil || state.Phase != directoryReady {
		return d.Result{}, errDirectoryUnavailable
	}
	// A stale readiness marker cannot turn a dropped/hidden index into a
	// partial success, including requests that only use an exact path.
	if _, err := r.probeDirectoryGram(ctx, "", 1); err != nil {
		return d.Result{}, errDirectoryUnavailable
	}
	accountRevision, permissionRevision, err := r.actorRevisions(ctx, actor)
	if err != nil {
		return d.Result{}, err
	}
	cursor := d.Cursor{
		Actor: []byte(actor), Generation: state.Generation, QueryDigest: q.Digest(), PageSize: q.PageSize,
		AccountRevision: accountRevision, PermissionRevision: permissionRevision,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(d.CursorLifetime).Unix(), Phase: d.AuthIDPrefix,
	}
	if q.PageToken != "" {
		cursor, err = r.codec.Open(q.PageToken)
		if err != nil || !cursor.Matches(q.Request, actor, state.Generation, accountRevision, permissionRevision, now) ||
			!validDirectoryPosition(q, cursor) {
			return d.Result{}, d.ErrCursor
		}
	} else {
		if err := r.directoryExact(ctx, q, &result, &cursor); err != nil {
			return d.Result{}, err
		}
		if q.fragment != "" {
			cursor.Anchor, err = r.chooseDirectoryAnchor(ctx, q.fragment)
			if err != nil {
				return d.Result{}, err
			}
		}
	}

	remaining := d.ScanBudget
	if cursor.Phase == d.AuthIDPrefix {
		if q.prefix {
			exhausted, e := r.scanDirectoryGroup(ctx, q, &result, &cursor, &remaining)
			if e != nil {
				return d.Result{}, e
			}
			if !exhausted {
				return r.directoryContinue(result, cursor)
			}
		}
		cursor.Phase, cursor.After = d.HandleContains, nil
	}
	if cursor.Anchor != "" {
		if remaining == 0 || len(result.Items) == int(q.PageSize) {
			return r.directoryContinue(result, cursor)
		}
		exhausted, e := r.scanDirectoryGroup(ctx, q, &result, &cursor, &remaining)
		if e != nil {
			return d.Result{}, e
		}
		if !exhausted {
			return r.directoryContinue(result, cursor)
		}
	}
	return result, nil
}

func (r *ManagedUserDirectoryRepository) actorRevisions(ctx context.Context, actor string) (int64, int64, error) {
	raw, err := r.reader.lookupUnique(ctx, PrincipalCollection, bson.M{"authId": actor})
	if err != nil || !identityFields(raw, map[string]bson.Type{"accountRevision": bson.TypeInt64, "permissionRevision": bson.TypeInt64}) {
		return 0, 0, errDirectoryUnavailable
	}
	return raw.Lookup("accountRevision").Int64(), raw.Lookup("permissionRevision").Int64(), nil
}

func validDirectoryPosition(q directoryQuery, c d.Cursor) bool {
	if c.Anchor != "" && (len(c.Anchor) != 3 || q.fragment == "" || !strings.Contains(q.fragment, c.Anchor)) {
		return false
	}
	after := string(c.After)
	switch c.Phase {
	case d.AuthIDPrefix:
		return q.prefix && oldsearch.ValidID(after) && strings.HasPrefix(after, q.id)
	case d.HandleContains:
		return c.Anchor != "" && (after == "" || oldsearch.ValidID(after))
	default:
		return false
	}
}

func (r *ManagedUserDirectoryRepository) directoryContinue(result d.Result, cursor d.Cursor) (d.Result, error) {
	token, err := r.codec.Seal(cursor)
	if err != nil {
		return d.Result{}, errDirectoryUnavailable
	}
	result.NextPageToken = token
	return result, nil
}

func (r *ManagedUserDirectoryRepository) directoryExact(ctx context.Context, q directoryQuery, result *d.Result, cursor *d.Cursor) error {
	for _, branch := range []struct {
		kind, value string
		match       d.MatchType
	}{
		{"authId", q.id, d.AuthIDExact}, {"email", q.email, d.EmailExact}, {"developerHandle", q.handle, d.HandleExact},
	} {
		if branch.value == "" {
			continue
		}
		kind, value := branch.kind, branch.value
		if kind == "email" {
			found, err := r.email.search(ctx, oldsearch.Query{Kind: kind, Value: value})
			if err != nil {
				return err
			}
			if len(found.Items) == 0 {
				continue
			}
			kind, value = "authId", found.Items[0].AuthID
		}
		item, visible, err := r.reader.lookupExact(ctx, kind, value)
		if err != nil {
			return err
		}
		if visible && !directorySeen(cursor.ExactIDs, item.AuthID) {
			result.Items = append(result.Items, directoryItem(item, branch.match))
			cursor.ExactIDs = append(cursor.ExactIDs, []byte(item.AuthID))
		}
	}
	return nil
}

func directorySeen(ids [][]byte, id string) bool {
	return slices.ContainsFunc(ids, func(value []byte) bool { return string(value) == id })
}

func directoryItem(item lookup.Item, match d.MatchType) d.Item {
	return d.Item{AuthID: item.AuthID, DeveloperHandle: item.DeveloperHandle,
		AccountStatus: item.AccountStatus, DeveloperStatus: item.DeveloperStatus, Match: match}
}

func (r *ManagedUserDirectoryRepository) probeDirectoryGram(ctx context.Context, anchor string, limit int) (int, error) {
	opts := directoryFindOptions(directoryGramIndex, limit).SetProjection(bson.M{"_id": 0, "authId": 1}).SetBatchSize(int32(limit))
	rows, err := r.auth.database.Collection(DeveloperHandleCollection).Find(ctx, directoryGramFilter(anchor, ""), opts)
	if err != nil {
		return 0, err
	}
	defer rows.Close(ctx)
	count := 0
	for rows.Next(ctx) {
		count++
	}
	return count, rows.Err()
}

func (r *ManagedUserDirectoryRepository) chooseDirectoryAnchor(ctx context.Context, fragment string) (string, error) {
	best, count := "", d.AnchorProbeLimit+1
	for _, gram := range d.AnchorOptions(fragment) {
		n, err := r.probeDirectoryGram(ctx, gram, d.AnchorProbeLimit)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", nil
		}
		if n < count {
			best, count = gram, n
		}
	}
	return best, nil
}

func (r *ManagedUserDirectoryRepository) scanDirectoryGroup(ctx context.Context, q directoryQuery, result *d.Result, cursor *d.Cursor, remaining *int) (bool, error) {
	after := string(cursor.After)
	collection, kind := PrincipalCollection, "authId"
	var hint any = bson.D{{Key: "authId", Value: 1}}
	bound := bson.M{"$gte": q.id}
	if upper := lookup.PrefixUpper(q.id); upper != "" {
		bound["$lt"] = upper
	}
	if after != "" {
		bound["$gt"] = after
	}
	filter := bson.M{"authId": bound}
	if cursor.Phase == d.HandleContains {
		collection, kind, hint = DeveloperHandleCollection, "developerHandle", directoryGramIndex
		filter = directoryGramFilter(cursor.Anchor, after)
	}
	// The per-group query cannot scan more than the remaining global budget.
	// Small batches limit prefetch independently of the number of matches.
	limit := *remaining
	rows, err := r.auth.database.Collection(collection).Find(ctx, filter, directoryFindOptions(hint, limit))
	if err != nil {
		return false, err
	}
	defer rows.Close(ctx)

	for rows.Next(ctx) {
		*remaining = *remaining - 1
		var raw bson.Raw
		if rows.Decode(&raw) != nil || !identityFields(raw, map[string]bson.Type{"authId": bson.TypeString}) {
			return false, errDirectoryUnavailable
		}
		id := raw.Lookup("authId").StringValue()
		if !oldsearch.ValidID(id) || (after != "" && id <= after) {
			return false, errDirectoryUnavailable
		}
		after, cursor.After = id, []byte(id)
		item, visible, err := r.directoryCandidate(ctx, q, cursor, kind, raw, id)
		if err != nil {
			return false, err
		}
		if visible {
			result.Items = append(result.Items, item)
		}
		if len(result.Items) == int(q.PageSize) || *remaining == 0 {
			// No guess about an unread index range. An empty last page can
			// confirm exhaustion without skipping prefetched candidates.
			return false, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return true, nil
}

func (r *ManagedUserDirectoryRepository) directoryCandidate(ctx context.Context, q directoryQuery, c *d.Cursor, kind string, raw bson.Raw, id string) (d.Item, bool, error) {
	if c.Phase == d.HandleContains {
		if !validHandleDocument(raw) || raw.Lookup("terminal").Type != 0 {
			return d.Item{}, false, errDirectoryUnavailable
		}
		handle := raw.Lookup("developerHandle").StringValue()
		if !validDirectoryGrams(raw, handle) {
			return d.Item{}, false, errDirectoryUnavailable
		}
		if !strings.Contains(handle, q.fragment) || (q.prefix && strings.HasPrefix(id, q.id)) {
			return d.Item{}, false, nil
		}
	} else if !strings.HasPrefix(id, q.id) {
		return d.Item{}, false, errDirectoryUnavailable
	}
	if directorySeen(c.ExactIDs, id) {
		return d.Item{}, false, nil
	}
	item, visible, err := r.reader.lookupItem(ctx, kind, raw)
	return directoryItem(item, c.Phase), visible, err
}
