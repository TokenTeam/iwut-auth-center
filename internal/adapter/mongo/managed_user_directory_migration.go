package mongo

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	oldsearch "iwut-auth-center/internal/managedusersearch/domain"
)

const (
	directoryBackfill     = "BACKFILL"
	directoryVerifyOwners = "VERIFY_OWNERS"
	directoryVerifyUsers  = "VERIFY_USERS"
	directoryReady        = "READY"
	directoryDisabled     = "DISABLED"
	directoryBatchSize    = 100
)

type DirectoryMigrationState struct {
	Generation string `bson:"generation" json:"generation"`
	Phase      string `bson:"phase" json:"phase"`
	After      string `bson:"after" json:"-"`
	Version    int32  `bson:"version" json:"version"`
}

func readDirectoryMigration(ctx context.Context, db *m.Database) (DirectoryMigrationState, error) {
	var raw bson.Raw
	err := db.Collection(AuthenticationRuntimeCollection).FindOne(ctx, bson.M{"_id": directoryMigrationID}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return DirectoryMigrationState{}, nil
	}
	if err != nil {
		return DirectoryMigrationState{}, err
	}
	var state DirectoryMigrationState
	if !identityFields(raw, map[string]bson.Type{"generation": bson.TypeString, "phase": bson.TypeString, "version": bson.TypeInt32}) ||
		bson.Unmarshal(raw, &state) != nil || state.Version != directoryGramVersion ||
		uuid.Validate(state.Generation) != nil || (state.After != "" && !oldsearch.ValidID(state.After)) {
		return DirectoryMigrationState{}, errDirectoryUnavailable
	}
	switch state.Phase {
	case directoryBackfill, directoryVerifyOwners, directoryVerifyUsers:
	case directoryReady, directoryDisabled:
		if state.After != "" {
			return DirectoryMigrationState{}, errDirectoryUnavailable
		}
	default:
		return DirectoryMigrationState{}, errDirectoryUnavailable
	}
	return state, nil
}

func writeDirectoryMigration(ctx context.Context, db *m.Database, state DirectoryMigrationState) error {
	_, err := db.Collection(AuthenticationRuntimeCollection).UpdateOne(ctx, bson.M{"_id": directoryMigrationID},
		bson.M{"$set": state}, options.UpdateOne().SetUpsert(true))
	return err
}

// VerifyManagedUserDirectoryReady performs a startup check without modifying
// the migration checkpoint. The live generation is still verified per page.
func VerifyManagedUserDirectoryReady(ctx context.Context, db *m.Database) error {
	state, err := readDirectoryMigration(ctx, db)
	if err != nil || state.Phase != directoryReady {
		return errDirectoryUnavailable
	}
	if err := EnsureManagedUserLookupSchema(ctx, db); err != nil {
		return err
	}
	return checkDirectoryGramPlan(ctx, db)
}

type ManagedUserDirectoryMigration struct{ auth *AuthenticationRepository }

func NewManagedUserDirectoryMigration(auth *AuthenticationRepository) *ManagedUserDirectoryMigration {
	return &ManagedUserDirectoryMigration{auth: auth}
}

func (r *ManagedUserDirectoryMigration) Status(ctx context.Context) (DirectoryMigrationState, error) {
	return readDirectoryMigration(ctx, r.auth.database)
}

// Invalidate revokes the readiness generation atomically. Run before rolling
// back a writer or repairing the search projection/index.
func (r *ManagedUserDirectoryMigration) Invalidate(ctx context.Context) error {
	state := DirectoryMigrationState{Generation: uuid.NewString(), Phase: directoryDisabled, Version: directoryGramVersion}
	return r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		return writeDirectoryMigration(tx, r.auth.database, state)
	})
}

// Migrate assumes every writer has already been upgraded. Readers stay closed
// until a forward pass and both coverage verification passes have completed.
func (r *ManagedUserDirectoryMigration) Migrate(ctx context.Context) (DirectoryMigrationState, error) {
	db := r.auth.database
	if err := EnsureManagedUserLookupSchema(ctx, db); err != nil {
		return DirectoryMigrationState{}, err
	}
	current, err := r.Status(ctx)
	if err != nil {
		return DirectoryMigrationState{}, err
	}
	if current.Phase == directoryReady {
		return current, checkDirectoryGramPlan(ctx, db)
	}
	if err := ensureDirectoryGramIndex(ctx, db); err != nil {
		return DirectoryMigrationState{}, err
	}
	if err := checkDirectoryGramPlan(ctx, db); err != nil {
		return DirectoryMigrationState{}, err
	}
	var state DirectoryMigrationState
	nextGeneration := uuid.NewString()
	err = r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		var e error
		state, e = readDirectoryMigration(tx, db)
		if e != nil {
			return e
		}
		if state.Phase == "" || state.Phase == directoryDisabled {
			state = DirectoryMigrationState{Generation: nextGeneration, Phase: directoryBackfill, Version: directoryGramVersion}
			return writeDirectoryMigration(tx, db, state)
		}
		return nil
	})
	if err != nil {
		return DirectoryMigrationState{}, err
	}
	for state.Phase != directoryReady {
		if e := ctx.Err(); e != nil {
			return DirectoryMigrationState{}, e
		}
		state, err = r.step(ctx, state.Generation)
		if err != nil {
			return DirectoryMigrationState{}, err
		}
	}
	return state, nil
}

func (r *ManagedUserDirectoryMigration) step(ctx context.Context, generation string) (DirectoryMigrationState, error) {
	db := r.auth.database
	var state DirectoryMigrationState
	err := r.auth.WithAuthTransaction(ctx, func(tx context.Context) error {
		var err error
		state, err = readDirectoryMigration(tx, db)
		if err != nil {
			return err
		}
		if state.Generation != generation || state.Phase == directoryDisabled {
			return errDirectoryUnavailable
		}
		if state.Phase == directoryReady {
			return nil
		}

		collection := DeveloperHandleCollection
		if state.Phase == directoryVerifyUsers {
			collection = PrincipalCollection
		}
		filter := bson.M{}
		if state.After != "" {
			filter["authId"] = bson.M{"$gt": state.After}
		}
		opts := directoryFindOptions(bson.D{{Key: "authId", Value: 1}}, directoryBatchSize).SetBatchSize(directoryBatchSize)
		rows, err := db.Collection(collection).Find(tx, filter, opts)
		if err != nil {
			return err
		}
		defer rows.Close(tx)
		reader := &ManagedUserLookupRepository{auth: r.auth}
		processed := 0
		for rows.Next(tx) {
			var raw bson.Raw
			if rows.Decode(&raw) != nil || !identityFields(raw, map[string]bson.Type{"authId": bson.TypeString}) {
				return errDirectoryUnavailable
			}
			id := raw.Lookup("authId").StringValue()
			if !oldsearch.ValidID(id) || id <= state.After {
				return errDirectoryUnavailable
			}
			if state.Phase == directoryVerifyUsers {
				err = r.verifyDirectoryUser(tx, reader, raw, id)
			} else {
				err = r.reconcileDirectoryOwner(tx, reader, raw, id, state.Phase == directoryBackfill)
			}
			if err != nil {
				return err
			}
			state.After = id
			processed++
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if processed < directoryBatchSize {
			state.After = ""
			switch state.Phase {
			case directoryBackfill:
				state.Phase = directoryVerifyOwners
			case directoryVerifyOwners:
				state.Phase = directoryVerifyUsers
			case directoryVerifyUsers:
				state.Phase = directoryReady
			}
		}
		return writeDirectoryMigration(tx, db, state)
	})
	if err != nil {
		return DirectoryMigrationState{}, err
	}
	return state, nil
}

func (r *ManagedUserDirectoryMigration) reconcileDirectoryOwner(ctx context.Context, reader *ManagedUserLookupRepository, raw bson.Raw, id string, backfill bool) error {
	validTerminal := validTerminalHandleDocument(raw)
	if !validTerminal && (!validHandleDocument(raw) || raw.Lookup("terminal").Type != 0) {
		return errDirectoryUnavailable
	}
	principal, err := reader.lookupUnique(ctx, PrincipalCollection, bson.M{"authId": id})
	if err != nil || principal == nil {
		return errDirectoryUnavailable
	}
	if validClosedPrincipal(principal) {
		if directoryGramsAbsent(raw) {
			return nil
		}
		if !backfill {
			return errDirectoryUnavailable
		}
		return clearDirectoryGrams(ctx, r.auth.database, id)
	}
	if validTerminal {
		return errDirectoryUnavailable
	}
	item, visible, err := reader.lookupItem(ctx, "developerHandle", raw)
	if err != nil || !visible {
		return errDirectoryUnavailable
	}
	if validDirectoryGrams(raw, item.DeveloperHandle) {
		return nil
	}
	if !backfill || !directoryGramsAbsent(raw) {
		return errDirectoryUnavailable
	}
	result, err := r.auth.database.Collection(DeveloperHandleCollection).UpdateOne(ctx, bson.M{
		"authId": id, "developerHandle": item.DeveloperHandle,
		"searchGramVersion": bson.M{"$exists": false}, "searchTrigrams": bson.M{"$exists": false},
	}, bson.M{"$set": directoryGramFields(item.DeveloperHandle)})
	if err != nil {
		return err
	}
	if result.MatchedCount != 1 {
		return errDirectoryUnavailable
	}
	return nil
}

func (r *ManagedUserDirectoryMigration) verifyDirectoryUser(ctx context.Context, reader *ManagedUserLookupRepository, raw bson.Raw, id string) error {
	item, visible, err := reader.lookupItem(ctx, "authId", raw)
	if err != nil {
		return err
	}
	// lookupItem checks existing activation/audit evidence even if the USER
	// lacks an ownership row. Missing rows must not be counted as no handle.
	if !visible || item.DeveloperHandle == "" {
		return nil
	}
	owner, err := reader.lookupUnique(ctx, DeveloperHandleCollection, bson.M{"authId": id})
	if err != nil || !validDirectoryGrams(owner, item.DeveloperHandle) {
		return errDirectoryUnavailable
	}
	return nil
}
