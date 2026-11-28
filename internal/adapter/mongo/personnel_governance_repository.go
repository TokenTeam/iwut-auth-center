package mongo

import (
	"context"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	codec "iwut-auth-center/internal/adapter/manageduserdirectory"
	admin "iwut-auth-center/internal/administrator/domain"
	directory "iwut-auth-center/internal/manageduserdirectory/domain"
	d "iwut-auth-center/internal/personnelgovernance/domain"
	"iwut-auth-center/internal/personnelgovernance/usecase"
)

const personnelAdministratorIndex = "personnel_administrator_permission_auth_id"
const personnelRosterGeneration = "personnel-administrator-roster-v1"

func EnsurePersonnelGovernanceSchema(ctx context.Context, db *m.Database) error {
	_, err := db.Collection(PrincipalCollection).Indexes().CreateOne(ctx, m.IndexModel{
		Keys: bson.D{{Key: "permissions", Value: 1}, {Key: "authId", Value: 1}},
		Options: options.Index().SetName(personnelAdministratorIndex).
			SetCollation(&options.Collation{Locale: "simple"}),
	})
	return err
}

type PersonnelGovernanceRepository struct {
	directory *ManagedUserDirectoryRepository
	roster    *codec.CursorCodec
}

func NewPersonnelGovernanceRepository(auth *AuthenticationRepository, key []byte) (*PersonnelGovernanceRepository, error) {
	search, err := codec.NewPersonnelSearchCursorCodec(key)
	if err != nil {
		return nil, err
	}
	roster, err := codec.NewPersonnelRosterCursorCodec(key)
	if err != nil {
		return nil, err
	}
	engine, err := newManagedUserDirectoryRepository(auth, search)
	if err != nil {
		return nil, err
	}
	return &PersonnelGovernanceRepository{directory: engine, roster: roster}, nil
}

func (r *PersonnelGovernanceRepository) ListPersonnel(ctx context.Context, actor string, input d.Request) (d.Page, error) {
	var result d.Page
	err := r.directory.withDirectoryRead(ctx, actor, func(tx context.Context, now time.Time) error {
		var err error
		switch input.Source {
		case d.AdminRoster:
			result, err = r.rosterPage(tx, actor, input, now)
		case d.Search:
			result, err = r.searchPage(tx, actor, input, now)
		default:
			err = directory.ErrInvalid
		}
		return err
	})
	if err != nil {
		return d.Page{}, err
	}
	return result, nil
}

func (r *PersonnelGovernanceRepository) searchPage(ctx context.Context, actor string, input d.Request, now time.Time) (d.Page, error) {
	if input.Query == nil {
		return d.Page{}, directory.ErrInvalid
	}
	query, err := normalizeDirectoryQuery(directory.Request{Query: *input.Query, PageSize: input.PageSize, PageToken: input.PageToken})
	if err != nil {
		return d.Page{}, err
	}
	page, err := r.directory.searchPage(ctx, actor, query, now)
	if err != nil {
		return d.Page{}, err
	}
	ids := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		ids = append(ids, item.AuthID)
	}
	principals, err := r.readPrincipals(ctx, ids)
	if err != nil {
		return d.Page{}, err
	}
	result := d.Page{Items: make([]d.Item, 0, len(ids)), NextPageToken: page.NextPageToken, ObservedAt: page.AsOf}
	for _, item := range page.Items {
		principal, err := administratorSnapshotFromRaw(principals[item.AuthID], item.AuthID)
		if err != nil {
			return d.Page{}, err
		}
		row, err := usecase.Summarize(item, principal)
		if err != nil {
			return d.Page{}, err
		}
		result.Items = append(result.Items, row)
	}
	return result, nil
}

func (r *PersonnelGovernanceRepository) rosterPage(ctx context.Context, actor string, input d.Request, now time.Time) (d.Page, error) {
	if input.Query != nil {
		return d.Page{}, directory.ErrInvalid
	}
	request, err := (directory.Request{Query: personnelRosterGeneration, PageSize: input.PageSize, PageToken: input.PageToken}).Normalize()
	if err != nil {
		return d.Page{}, err
	}
	accountRevision, permissionRevision, err := r.directory.actorRevisions(ctx, actor)
	if err != nil {
		return d.Page{}, err
	}
	cursor := directory.Cursor{
		Actor: []byte(actor), AccountRevision: accountRevision, PermissionRevision: permissionRevision,
		Generation: personnelRosterGeneration, QueryDigest: request.Digest(), PageSize: request.PageSize,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(directory.CursorLifetime).Unix(),
	}
	if request.PageToken != "" {
		cursor, err = r.roster.Open(request.PageToken)
		if err != nil || !cursor.Matches(request, actor, personnelRosterGeneration, accountRevision, permissionRevision, now) ||
			!admin.ValidID(string(cursor.After)) || cursor.Phase != 0 || cursor.Anchor != "" || len(cursor.ExactIDs) != 0 {
			return d.Page{}, directory.ErrCursor
		}
	}

	size := int(request.PageSize)
	ids, err := r.administratorIDs(ctx, string(cursor.After), size+1)
	if err != nil {
		return d.Page{}, err
	}
	principals, err := r.readPrincipals(ctx, ids)
	if err != nil {
		return d.Page{}, err
	}
	result := d.Page{Items: make([]d.Item, 0, min(size, len(ids))), ObservedAt: now}
	for index, id := range ids {
		raw := principals[id]
		principal, err := administratorSnapshotFromRaw(raw, id)
		if err != nil {
			return d.Page{}, err
		}
		granted, err := admin.Membership(principal.Permissions)
		if err != nil || !granted {
			return d.Page{}, admin.ErrUnavailable
		}
		if index == size {
			cursor.After = []byte(ids[index-1])
			result.NextPageToken, err = r.roster.Seal(cursor)
			if err != nil {
				return d.Page{}, admin.ErrUnavailable
			}
			break
		}
		identity, visible, err := r.directory.reader.lookupItem(ctx, "authId", raw)
		if err != nil || !visible {
			return d.Page{}, admin.ErrUnavailable
		}
		row, err := usecase.Summarize(directoryItem(identity, 0), principal)
		if err != nil {
			return d.Page{}, err
		}
		result.Items = append(result.Items, row)
	}
	return result, nil
}

// Four bounded equality scans preserve index order even when the optimizer
// would otherwise sort the union. Include every fixed permission so a partial
// administrator bundle reaches the authority validator.
func (r *PersonnelGovernanceRepository) administratorIDs(ctx context.Context, after string, limit int) ([]string, error) {
	permissions := admin.Permissions()
	ids := make([]string, 0, len(permissions)*limit)
	for _, permission := range permissions {
		find := options.Find().SetHint(personnelAdministratorIndex).SetLimit(int64(limit)).
			SetCollation(&options.Collation{Locale: "simple"}).
			SetSort(bson.D{{Key: "authId", Value: 1}}).
			SetProjection(bson.M{"_id": 0, "authId": 1})
		filter := bson.M{"permissions": permission, "authId": bson.M{"$gt": after}}
		cursor, err := r.directory.auth.database.Collection(PrincipalCollection).Find(ctx, filter, find)
		if err != nil {
			return nil, err
		}
		var matches []bson.Raw
		if err := cursor.All(ctx, &matches); err != nil {
			return nil, err
		}
		previous := after
		for _, row := range matches {
			id, ok := row.Lookup("authId").StringValueOK()
			if !ok || !admin.ValidID(id) || id <= previous {
				return nil, admin.ErrUnavailable
			}
			ids = append(ids, id)
			previous = id
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	return ids[:min(limit, len(ids))], nil
}

func (r *PersonnelGovernanceRepository) readPrincipals(ctx context.Context, ids []string) (map[string]bson.Raw, error) {
	principals := make(map[string]bson.Raw, len(ids))
	if len(ids) == 0 {
		return principals, nil
	}
	find := options.Find().SetHint("auth_id_unique").SetLimit(int64(len(ids) + 1)).
		SetCollation(&options.Collation{Locale: "simple"})
	cursor, err := r.directory.auth.database.Collection(PrincipalCollection).Find(ctx, bson.M{"authId": bson.M{"$in": ids}}, find)
	if err != nil {
		return nil, err
	}
	var rows []bson.Raw
	if err := cursor.All(ctx, &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, ok := row.Lookup("authId").StringValueOK()
		if _, repeated := principals[id]; !ok || repeated {
			return nil, admin.ErrUnavailable
		}
		principals[id] = row
	}
	for _, id := range ids {
		if _, ok := principals[id]; !ok {
			return nil, admin.ErrUnavailable
		}
	}
	if len(principals) != len(ids) {
		return nil, admin.ErrUnavailable
	}
	return principals, nil
}
