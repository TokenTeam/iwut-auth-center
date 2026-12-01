package mongo

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	developer "iwut-auth-center/internal/developer/domain"
)

func TestProfileReviewActorHandlesMongoSnapshot(t *testing.T) {
	enrollment, database, claimed := developerFixture(t)
	if err := EnsurePrincipalSchema(t.Context(), database); err != nil {
		t.Fatal(err)
	}
	legacy := developerAdditionalUser(t, database)
	principals := database.Collection(PrincipalCollection)
	if _, err := principals.UpdateOne(t.Context(), bson.M{"authId": legacy.AuthID}, bson.M{"$set": bson.M{"developerStatus": "APPROVED", "developerRevision": int64(1)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollment.Evaluate(t.Context(), claimed.TokenDigest, developerApplyName("Actual_Actor")); err != nil {
		t.Fatal(err)
	}
	if _, err := principals.UpdateOne(t.Context(), bson.M{"authId": claimed.AuthID}, bson.M{"$set": bson.M{"accountStatus": "DISABLED", "accountRevision": int64(2), "developerStatus": "WITHDRAWN", "developerRevision": int64(2)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := principals.InsertOne(t.Context(), bson.M{"authId": "system-review-actor", "principalType": "SYSTEM", "developerStatus": nil, "systemPurpose": "app-center.review-auto-rejection"}); err != nil {
		t.Fatal(err)
	}

	ids := []string{"system-review-actor", claimed.AuthID, "missing-actor", legacy.AuthID}
	var fixtures []any
	for i := 0; i < 96; i++ {
		id := fmt.Sprintf("review-actor-%03d", i)
		ids = append(ids, id)
		fixtures = append(fixtures, bson.M{"authId": id, "principalType": "USER", "accountStatus": "ACTIVE", "accountRevision": int64(1), "developerStatus": nil, "developerRevision": int64(0)})
	}
	if _, err := principals.InsertMany(t.Context(), fixtures); err != nil {
		t.Fatal(err)
	}

	var finds atomic.Int64
	var updateDuringRead atomic.Bool
	readReached, resumeRead := make(chan struct{}), make(chan struct{})
	monitor := &event.CommandMonitor{Started: func(ctx context.Context, command *event.CommandStartedEvent) {
		if command.CommandName != "find" {
			return
		}
		finds.Add(1)
		if command.Command.Lookup("find").StringValue() == DeveloperHandleCollection && updateDuringRead.CompareAndSwap(true, false) {
			close(readReached)
			select {
			case <-resumeRead:
			case <-ctx.Done():
			}
		}
	}}
	reader, err := mongo.Connect(options.Client().ApplyURI(os.Getenv("MONGODB_INTEGRATION_URI")).SetMonitor(monitor))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Disconnect(context.Background()) })
	repository := NewProfileReviewActorHandleRepository(reader.Database(database.Name()))
	start := time.Now()
	entries, err := repository.BatchGetProfileReviewActorHandles(t.Context(), ids)
	if err != nil || len(entries) != len(ids) || finds.Load() != 4 {
		t.Fatalf("initial batch: %d entries, %d indexed find commands, err %v", len(entries), finds.Load(), err)
	}
	t.Logf("100 IDs resolved with %d indexed finds in %v", finds.Load(), time.Since(start))
	for i, row := range entries {
		want := ""
		if i == 1 {
			want = "actual_actor"
		}
		if row.AuthID != ids[i] || row.DeveloperHandle != want {
			t.Fatalf("unexpected result at %d: %#v", i, row)
		}
	}

	for _, item := range []struct{ collection, field, index string }{
		{PrincipalCollection, "authId", "auth_id_unique"},
		{DeveloperHandleCollection, "authId", "developer_auth_unique"},
		{DeveloperActivationCollection, "authId", "authId_1"},
		{DeveloperApplicationAuditCollection, "subjectAuthId", "developer_subject_action_unique"},
	} {
		var plan bson.M
		command := bson.D{{Key: "find", Value: item.collection}, {Key: "filter", Value: bson.M{item.field: bson.M{"$in": ids}}}, {Key: "hint", Value: item.index}, {Key: "collation", Value: bson.M{"locale": "simple"}}}
		if err := database.RunCommand(t.Context(), bson.D{{Key: "explain", Value: command}}).Decode(&plan); err != nil {
			t.Fatal(err)
		}
		encoded, err := bson.MarshalExtJSON(plan, false, false)
		if err != nil || strings.Contains(string(encoded), `"stage":"COLLSCAN"`) || !strings.Contains(string(encoded), item.index) {
			t.Fatalf("unindexed plan for %s: %v", item.collection, err)
		}
	}

	updateDuringRead.Store(true)
	type result struct {
		entries []developer.ProfileReviewActorHandle
		err     error
	}
	readResult := make(chan result, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		rows, err := repository.BatchGetProfileReviewActorHandles(ctx, []string{claimed.AuthID, legacy.AuthID})
		readResult <- result{rows, err}
	}()
	select {
	case <-readReached:
	case <-ctx.Done():
		t.Fatal("snapshot did not reach ownership read")
	}
	// After the snapshot's principal read, commit a legacy handle claim and a
	// termination. The in-flight batch must see neither later change.
	if _, err := enrollment.Evaluate(t.Context(), legacy.TokenDigest, developerApplyName("Legacy_Actor")); err != nil {
		t.Fatal(err)
	}
	term := time.Now().UTC()
	if _, err := principals.ReplaceOne(t.Context(), bson.M{"authId": claimed.AuthID}, bson.M{"authId": claimed.AuthID, "principalType": "USER", "accountStatus": "CLOSED", "accountRevision": int64(3), "terminatedAt": term, "closureOperationId": uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	close(resumeRead)
	before := <-readResult
	if before.err != nil || len(before.entries) != 2 || before.entries[0].DeveloperHandle != "actual_actor" || before.entries[1].DeveloperHandle != "" {
		t.Fatal("in-flight snapshot mixed identity facts", before)
	}
	after, err := repository.BatchGetProfileReviewActorHandles(t.Context(), []string{claimed.AuthID, legacy.AuthID})
	if err != nil || len(after) != 2 || after[0].DeveloperHandle != "" || after[1].DeveloperHandle != "legacy_actor" {
		t.Fatal("next read did not see closure and legacy claim", after, err)
	}
	if _, err := database.Collection(DeveloperHandleCollection).ReplaceOne(t.Context(), bson.M{"authId": claimed.AuthID}, bson.M{"authId": claimed.AuthID, "developerHandle": "actual_actor", "claimedAt": term, "terminal": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Collection(DeveloperApplicationAuditCollection).DeleteOne(t.Context(), bson.M{"subjectAuthId": claimed.AuthID}); err != nil {
		t.Fatal(err)
	}
	if rows, err := repository.BatchGetProfileReviewActorHandles(t.Context(), []string{claimed.AuthID}); err != nil || len(rows) != 1 || rows[0].DeveloperHandle != "" {
		t.Fatal("closed tombstone leaked retained handle after cleanup", rows, err)
	}
	if _, err := database.Collection(DeveloperHandleCollection).DeleteOne(t.Context(), bson.M{"authId": legacy.AuthID}); err != nil {
		t.Fatal(err)
	}
	if rows, err := repository.BatchGetProfileReviewActorHandles(t.Context(), []string{"missing-actor", legacy.AuthID}); err == nil || rows != nil {
		t.Fatal("missing authority did not fail the whole projection", rows, err)
	}
	if err := database.Collection(DeveloperHandleCollection).Indexes().DropOne(t.Context(), "developer_auth_unique"); err != nil {
		t.Fatal(err)
	}
	if rows, err := repository.BatchGetProfileReviewActorHandles(t.Context(), []string{ids[len(ids)-1]}); err == nil || rows != nil {
		t.Fatal("missing index did not fail closed", rows, err)
	}
}
