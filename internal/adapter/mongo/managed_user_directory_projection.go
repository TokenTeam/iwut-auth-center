package mongo

import (
	"context"
	"fmt"
	"slices"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	d "iwut-auth-center/internal/manageduserdirectory/domain"
)

const (
	directoryGramVersion int32 = 1
	directoryGramIndex         = "managed_user_directory_grams_v1"
	directoryMigrationID       = "managed_user_directory_v1"
)

func directoryGramFields(handle string) bson.M {
	return bson.M{"searchGramVersion": directoryGramVersion, "searchTrigrams": d.Trigrams(handle)}
}

func validDirectoryGrams(raw bson.Raw, handle string) bool {
	version, ok := raw.Lookup("searchGramVersion").Int32OK()
	values, array := raw.Lookup("searchTrigrams").ArrayOK()
	if !ok || version != directoryGramVersion || !array {
		return false
	}
	expected := d.Trigrams(handle)
	stored, err := values.Values()
	if err != nil || len(stored) != len(expected) {
		return false
	}
	for i, gram := range stored {
		value, ok := gram.StringValueOK()
		if !ok || value != expected[i] {
			return false
		}
	}
	return true
}

func directoryGramsAbsent(raw bson.Raw) bool {
	return raw.Lookup("searchGramVersion").Type == 0 && raw.Lookup("searchTrigrams").Type == 0
}

func clearDirectoryGrams(ctx context.Context, db *m.Database, authID string) error {
	_, err := db.Collection(DeveloperHandleCollection).UpdateOne(ctx, bson.M{"authId": authID, "$or": bson.A{
		bson.M{"searchGramVersion": bson.M{"$exists": true}},
		bson.M{"searchTrigrams": bson.M{"$exists": true}},
	}}, bson.M{"$unset": bson.M{"searchGramVersion": "", "searchTrigrams": ""}})
	return err
}

func ensureDirectoryGramIndex(ctx context.Context, db *m.Database) error {
	_, err := db.Collection(DeveloperHandleCollection).Indexes().CreateOne(ctx, m.IndexModel{
		Keys: bson.D{{Key: "searchTrigrams", Value: 1}, {Key: "authId", Value: 1}},
		Options: options.Index().SetName(directoryGramIndex).
			SetPartialFilterExpression(bson.M{"searchGramVersion": directoryGramVersion}).
			SetCollation(&options.Collation{Locale: "simple"}),
	})
	return err
}

func directoryGramFilter(anchor, after string) bson.M {
	filter := bson.M{"searchGramVersion": directoryGramVersion, "searchTrigrams": anchor}
	if after != "" {
		filter["authId"] = bson.M{"$gt": after}
	}
	return filter
}

func directoryFindOptions(hint any, limit int) *options.FindOptionsBuilder {
	return options.Find().SetHint(hint).SetSort(bson.D{{Key: "authId", Value: 1}}).
		SetCollation(&options.Collation{Locale: "simple"}).SetLimit(int64(limit)).SetBatchSize(int32(min(limit, 32)))
}

func verifyDirectoryGramIndex(ctx context.Context, db *m.Database) error {
	rows, err := db.Collection(DeveloperHandleCollection).Indexes().List(ctx)
	if err != nil {
		return err
	}
	defer rows.Close(ctx)
	for rows.Next(ctx) {
		var index struct {
			Name      string `bson:"name"`
			Key       bson.D `bson:"key"`
			Partial   bson.M `bson:"partialFilterExpression"`
			Collation *struct {
				Locale string `bson:"locale"`
			} `bson:"collation"`
			Hidden bool `bson:"hidden"`
			Unique bool `bson:"unique"`
			Sparse bool `bson:"sparse"`
		}
		if err := rows.Decode(&index); err != nil {
			return err
		}
		if index.Name != directoryGramIndex {
			continue
		}
		if len(index.Key) != 2 || index.Key[0].Key != "searchTrigrams" || index.Key[1].Key != "authId" ||
			index.Key[0].Value != int32(1) || index.Key[1].Value != int32(1) ||
			len(index.Partial) != 1 || index.Partial["searchGramVersion"] != directoryGramVersion ||
			index.Hidden || index.Unique || index.Sparse || (index.Collation != nil && index.Collation.Locale != "simple") {
			return errDirectoryUnavailable
		}
		return nil
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return errDirectoryUnavailable
}

// Require the actual bounded range plan before marking a generation ready.
func checkDirectoryGramPlan(ctx context.Context, db *m.Database) error {
	if err := verifyDirectoryGramIndex(ctx, db); err != nil {
		return err
	}
	var out struct {
		QueryPlanner struct {
			WinningPlan bson.M `bson:"winningPlan"`
		} `bson:"queryPlanner"`
	}
	command := bson.D{
		{Key: "explain", Value: bson.D{
			{Key: "find", Value: DeveloperHandleCollection},
			{Key: "filter", Value: directoryGramFilter("aaa", "directory-plan-probe")},
			{Key: "sort", Value: bson.D{{Key: "authId", Value: 1}}},
			{Key: "limit", Value: 9},
			{Key: "hint", Value: directoryGramIndex},
			{Key: "collation", Value: bson.M{"locale": "simple"}},
		}},
		{Key: "verbosity", Value: "queryPlanner"},
	}
	if err := db.RunCommand(ctx, command).Decode(&out); err != nil {
		return err
	}
	var kinds []string
	var matchingIndex bool
	var walk func(any)
	walk = func(node any) {
		switch value := node.(type) {
		case bson.M:
			if stage, ok := value["stage"].(string); ok {
				kinds = append(kinds, stage)
			}
			if value["indexName"] == directoryGramIndex {
				matchingIndex = true
			}
			for _, sub := range value {
				walk(sub)
			}
		case bson.D:
			converted := make(bson.M, len(value))
			for _, field := range value {
				converted[field.Key] = field.Value
			}
			walk(converted)
		case bson.A:
			for _, sub := range value {
				walk(sub)
			}
		}
	}
	walk(out.QueryPlanner.WinningPlan)
	if !matchingIndex || !slices.Contains(kinds, "IXSCAN") || slices.Contains(kinds, "COLLSCAN") ||
		slices.Contains(kinds, "SORT") || slices.Contains(kinds, "SORT_SIMPLE") {
		return fmt.Errorf("managed user directory index plan does not use the expected ordered range: stages=%v", kinds)
	}
	return nil
}
