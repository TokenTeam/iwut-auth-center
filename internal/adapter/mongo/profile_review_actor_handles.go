package mongo

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	developer "iwut-auth-center/internal/developer/domain"
)

type ProfileReviewActorHandleRepository struct{ database *mongo.Database }

func NewProfileReviewActorHandleRepository(db *mongo.Database) *ProfileReviewActorHandleRepository {
	return &ProfileReviewActorHandleRepository{database: db}
}

func (r *ProfileReviewActorHandleRepository) BatchGetProfileReviewActorHandles(ctx context.Context, ids []string) ([]developer.ProfileReviewActorHandle, error) {
	if !developer.ValidProfileReviewActorIDs(ids) {
		return nil, developer.ErrApplicationInvalid
	}
	session, err := r.database.Client().StartSession()
	if err != nil {
		return nil, err
	}
	defer session.EndSession(ctx)
	var entries []developer.ProfileReviewActorHandle
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) {
		var readErr error
		entries, readErr = r.readActorHandles(tx, ids)
		return nil, readErr
	}, options.Transaction().SetReadConcern(readconcern.Snapshot()).SetReadPreference(readpref.Primary()).SetWriteConcern(writeconcern.Majority()))
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (r *ProfileReviewActorHandleRepository) readActorHandles(ctx context.Context, ids []string) ([]developer.ProfileReviewActorHandle, error) {
	principals, err := actorHandleRows(ctx, r.database.Collection(PrincipalCollection), "authId", "auth_id_unique", ids, 1)
	if err != nil {
		return nil, err
	}
	entries := make([]developer.ProfileReviewActorHandle, len(ids))
	visibleIDs := make([]string, 0, len(ids))
	states := make(map[string]developer.ApplicationState, len(ids))
	for i, id := range ids {
		entries[i].AuthID = id
		principal := firstActorHandleRow(principals[id])
		if principal == nil {
			continue
		}
		summary, visible, err := managedUserSummary(principal, id)
		if err != nil {
			return nil, err
		}
		if visible {
			visibleIDs = append(visibleIDs, id)
			states[id] = developer.ApplicationState{AuthID: id, Status: developer.DeveloperStatus(summary.DeveloperStatus)}
		}
	}
	if len(visibleIDs) == 0 {
		return entries, nil
	}
	owners, err := actorHandleRows(ctx, r.database.Collection(DeveloperHandleCollection), "authId", "developer_auth_unique", visibleIDs, 1)
	if err != nil {
		return nil, err
	}
	activations, err := actorHandleRows(ctx, r.database.Collection(DeveloperActivationCollection), "authId", "authId_1", visibleIDs, 1)
	if err != nil {
		return nil, err
	}
	audit, err := actorHandleRows(ctx, r.database.Collection(DeveloperApplicationAuditCollection), "subjectAuthId", "developer_subject_action_unique", visibleIDs, 2)
	if err != nil {
		return nil, err
	}
	for i, id := range ids {
		state, visible := states[id]
		if !visible {
			continue
		}
		activation := firstActorHandleRow(activations[id])
		if activation != nil {
			if !identityFields(activation, map[string]bson.Type{"authId": bson.TypeString, "activatedAt": bson.TypeDateTime, "emailBindingRevision": bson.TypeInt64, "eventId": bson.TypeString}) ||
				activation.Lookup("emailBindingRevision").Int64() <= 0 || activation.Lookup("eventId").StringValue() == "" {
				return nil, developer.ErrApplicationUnavailable
			}
			at := time.UnixMilli(activation.Lookup("activatedAt").DateTime()).UTC()
			state.ActivatedAt = &at
		}
		if !state.Valid() {
			return nil, developer.ErrApplicationUnavailable
		}
		handle, err := verifiedDeveloperHandle(state, activation, firstActorHandleRow(owners[id]), audit[id])
		if err != nil {
			return nil, err
		}
		entries[i].DeveloperHandle = handle
	}
	return entries, nil
}

func firstActorHandleRow(rows []bson.Raw) bson.Raw {
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func actorHandleRows(ctx context.Context, collection *mongo.Collection, key, index string, ids []string, maxPerID int) (map[string][]bson.Raw, error) {
	maximum := len(ids) * maxPerID
	find := options.Find().SetHint(index).SetCollation(&options.Collation{Locale: "simple"}).SetLimit(int64(maximum + 1)).SetBatchSize(int32(maximum + 1))
	cursor, err := collection.Find(ctx, bson.M{key: bson.M{"$in": ids}}, find)
	if err != nil {
		return nil, err
	}
	var documents []bson.Raw
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, err
	}
	rows := make(map[string][]bson.Raw, len(ids))
	for _, id := range ids {
		rows[id] = nil
	}
	for _, document := range documents {
		id, valid := document.Lookup(key).StringValueOK()
		matches, expected := rows[id]
		if !valid || !expected || len(matches) >= maxPerID {
			return nil, developer.ErrApplicationUnavailable
		}
		rows[id] = append(matches, document)
	}
	return rows, nil
}
