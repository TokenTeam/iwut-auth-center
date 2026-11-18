package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	account "iwut-auth-center/internal/account/domain"
	od "iwut-auth-center/internal/oauth/domain"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

func scopeItemFixture(t *testing.T) (*ScopeItemRepository, *OAuthRepository, string) {
	t.Helper()
	legacy, oauth, actor := scopeManagementFixture(t)
	providers := []od.Scope{}
	for _, v := range legacy.providers {
		providers = append(providers, oauthScopes([]d.Definition{v})...)
	}
	r, err := NewScopeItemRepository(legacy.auth, providers, func([]od.Scope) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r, oauth, actor
}
func scopeResourceTarget() d.ResourceState {
	id := "0194a000-0000-7000-8000-000000000003"
	return d.ResourceState{ScopeName: d.ScriptName(id), ResourceID: id, DisplayName: "Campus timetable", Description: "Read the selected timetable content", SourceRevision: 1, SourceRequestable: true, SourceAvailable: true}
}
func resourceCommand(v d.ResourceState) d.SourceCommand {
	return d.SourceCommand{ServiceID: d.AppServiceID, OperationID: uuid.NewString(), Resource: &v}
}
func contentTarget(v d.ResourceState, digest string) d.ContentRegistration {
	return d.ContentRegistration{ScopeName: v.ScopeName, ResourceID: v.ResourceID, ContentFormat: "json", Digest: digest, SourceRevision: 1, ByteLength: 10, FirstApprovedVersionID: "0194a000-0000-7000-8000-000000000004", ApprovedReviewID: "0194a000-0000-7000-8000-000000000005", ApprovedDecisionID: uuid.NewString()}
}
func TestScopeItemMongoSourceOrderingReceiptsAndPlatformDisable(t *testing.T) {
	r, _, actor := scopeItemFixture(t)
	target := scopeResourceTarget()
	first := resourceCommand(target)
	applied, err := r.ApplySource(t.Context(), first)
	if err != nil || applied.Outcome != "APPLIED" || applied.ResultRevision != 1 {
		t.Fatal(applied, err)
	}
	// A lost response is recovered through the same immutable operation receipt.
	receipt, err := r.SourceOperation(t.Context(), d.AppServiceID, first.OperationID)
	if err != nil || receipt != applied {
		t.Fatal(receipt, err)
	}
	replay, err := r.ApplySource(t.Context(), first)
	if err != nil || replay != applied {
		t.Fatal(replay, err)
	}
	changed := first
	modified := target
	modified.Description = "Changed under reused operation"
	changed.Resource = &modified
	if _, err = r.ApplySource(t.Context(), changed); !errors.Is(err, d.ErrSourceConflict) {
		t.Fatal("operation was rebound", err)
	}
	ctx := account.WithIdentity(t.Context(), actor, 1)
	disabled, err := r.Change(ctx, d.AdminCommand{ActorAuthID: actor, OperationID: uuid.NewString(), Reason: "risk mitigation", ExpectedRevision: 1, Change: d.Change{Kind: "SET_ENABLED", Name: target.ScopeName, Enabled: false}})
	if err != nil || disabled.ResultRevision != 2 || disabled.Item.PlatformEnabled {
		t.Fatal(disabled, err)
	}
	target.SourceRevision = 3
	target.DisplayName = "New name"
	newer, err := r.ApplySource(t.Context(), resourceCommand(target))
	if err != nil || newer.SourceRevision != 3 || newer.ResultRevision != 3 {
		t.Fatal(newer, err)
	}
	old := scopeResourceTarget()
	old.SourceRevision = 2
	stale, err := r.ApplySource(t.Context(), resourceCommand(old))
	if err != nil || stale.Outcome != "SUPERSEDED" || stale.SourceRevision != 3 {
		t.Fatal(stale, err)
	}
	current, err := r.Get(ctx, actor, target.ScopeName)
	if err != nil || current.PlatformEnabled || current.Available() || current.Requestable() || current.Source.Revision != 3 {
		t.Fatal(current, err)
	}
	if _, err = r.ApplySource(t.Context(), d.SourceCommand{ServiceID: "another-service", OperationID: uuid.NewString(), Resource: &target}); !errors.Is(err, d.ErrSourceForbidden) {
		t.Fatal(err)
	}
	altered := target
	altered.SourceAvailable = false
	if _, err = r.ApplySource(t.Context(), resourceCommand(altered)); !errors.Is(err, d.ErrSourceConflict) {
		t.Fatal("same source revision changed", err)
	}
}
func TestScopeItemMongoHistoricalContentIndependentOfResourceRevision(t *testing.T) {
	r, _, _ := scopeItemFixture(t)
	target := scopeResourceTarget()
	target.SourceRevision = 20
	target.SourceAvailable = false
	if _, err := r.ApplySource(t.Context(), resourceCommand(target)); err != nil {
		t.Fatal(err)
	}
	a := contentTarget(target, strings.Repeat("a", 64))
	b := contentTarget(target, strings.Repeat("b", 64))
	for _, content := range []d.ContentRegistration{b, a} {
		command := d.SourceCommand{ServiceID: d.AppServiceID, OperationID: uuid.NewString(), Content: &content}
		result, err := r.ApplySource(t.Context(), command)
		if err != nil || result.ResultRevision != 1 || result.SourceRevision != 1 {
			t.Fatal(result, err)
		}
		same, err := r.ApplySource(t.Context(), d.SourceCommand{ServiceID: d.AppServiceID, OperationID: uuid.NewString(), Content: &content})
		if err != nil || same.Outcome != "NO_CHANGE" {
			t.Fatal(same, err)
		}
	}
	count, err := r.auth.database.Collection(ScopeSourceContentCollection).CountDocuments(t.Context(), bson.M{})
	if err != nil || count != 2 {
		t.Fatal(count, err)
	}
	changed := a
	changed.FirstApprovedVersionID = "0194a000-0000-7000-8000-000000000006"
	if _, err = r.ApplySource(t.Context(), d.SourceCommand{ServiceID: d.AppServiceID, OperationID: uuid.NewString(), Content: &changed}); !errors.Is(err, d.ErrSourceConflict) {
		t.Fatal("first provenance was rewritten", err)
	}
}
func TestScopeItemMongoIndependentCASAndBoundedDynamicCatalog(t *testing.T) {
	r, oauth, actor := scopeItemFixture(t)
	ctx := account.WithIdentity(t.Context(), actor, 1)
	start := make(chan struct{})
	var wg sync.WaitGroup
	failures := make(chan error, 2)
	for _, name := range []string{"openid", "email"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			<-start
			_, err := r.Change(ctx, d.AdminCommand{ActorAuthID: actor, OperationID: uuid.NewString(), Reason: "independent definition correction", ExpectedRevision: 1, Change: d.Change{Kind: "CORRECT_TEXT", Name: name, Label: name, Description: "Same permission, corrected explanatory text"}})
			failures <- err
		}(name)
	}
	close(start)
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 34; i++ {
		v := scopeResourceTarget()
		v.ResourceID = fmt.Sprintf("0194a000-0000-7000-8000-%012x", i+20)
		v.ScopeName = d.ScriptName(v.ResourceID)
		v.SourceAvailable = false
		if _, err := r.ApplySource(t.Context(), resourceCommand(v)); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"openid", d.ScriptName("0194a000-0000-7000-8000-000000000014"), "unknown"}
	items, err := r.Batch(t.Context(), names)
	if err != nil || len(items) != 2 || !items[1].Requestable() || items[1].Available() {
		t.Fatal(items, err)
	}
	if _, err := oauth.ReadCatalog(t.Context()); !errors.Is(err, od.ErrUnavailable) {
		t.Fatal("full legacy directory silently truncated", err)
	}
	page, err := r.List(ctx, actor, d.PageQuery{Limit: 5, SourceServiceID: d.AppServiceID})
	if err != nil || len(page.Items) != 5 || page.Next == "" {
		t.Fatal(page, err)
	}
	page2, err := r.List(ctx, actor, d.PageQuery{Limit: 5, SourceServiceID: d.AppServiceID, After: page.Next})
	if err != nil || len(page2.Items) != 5 || page2.Items[0].Definition.Name <= page.Items[4].Definition.Name {
		t.Fatal(page2, err)
	}
}
func TestScopeItemMongoAtomicRollbackAndCorruptSourceRejected(t *testing.T) {
	r, _, _ := scopeItemFixture(t)
	target := scopeResourceTarget()
	// The audit validator forces a real insert failure inside the write transaction.
	if err := r.auth.database.RunCommand(t.Context(), bson.D{{Key: "collMod", Value: ScopeItemAuditCollection}, {Key: "validator", Value: bson.M{"source": "impossible"}}, {Key: "validationLevel", Value: "strict"}}).Err(); err != nil {
		t.Fatal(err)
	}
	command := resourceCommand(target)
	if _, err := r.ApplySource(t.Context(), command); !errors.Is(err, d.ErrSourceUnavailable) {
		t.Fatal(err)
	}
	if count, err := r.auth.database.Collection(ScopeItemCollection).CountDocuments(t.Context(), bson.M{"_id": target.ScopeName}); err != nil || count != 0 {
		t.Fatal("partial item persisted", count, err)
	}
	if _, err := r.SourceOperation(t.Context(), d.AppServiceID, command.OperationID); !errors.Is(err, d.ErrSourceNotFound) {
		t.Fatal(err)
	}
	if err := r.auth.database.RunCommand(t.Context(), bson.D{{Key: "collMod", Value: ScopeItemAuditCollection}, {Key: "validator", Value: bson.M{}}}).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ApplySource(t.Context(), command); err != nil {
		t.Fatal(err)
	}
	if _, err := r.auth.database.Collection(ScopeItemCollection).UpdateOne(t.Context(), bson.M{"_id": target.ScopeName}, bson.M{"$unset": bson.M{"data.source.available": ""}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Batch(t.Context(), []string{target.ScopeName}); !errors.Is(err, d.ErrSourceUnavailable) {
		t.Fatal("missing source state defaulted", err)
	}
}

func TestScopeItemMongoUnknownCommitRetainsOperationIdentity(t *testing.T) {
	r, _, _ := scopeItemFixture(t)
	fault, appName := sessionRevocationFaultRepository(t, r.auth.database)
	providers := []od.Scope{}
	for _, v := range r.providers {
		providers = append(providers, oauthScopes([]d.Definition{v})...)
	}
	retrying, err := NewScopeItemRepository(fault, providers, func([]od.Scope) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	admin := r.auth.database.Client().Database("admin")
	if err = admin.RunCommand(t.Context(), bson.D{{Key: "configureFailPoint", Value: "failCommand"}, {Key: "mode", Value: "alwaysOn"}, {Key: "data", Value: bson.M{"appName": appName, "failCommands": bson.A{"commitTransaction"}, "errorCode": 50, "errorLabels": bson.A{"UnknownTransactionCommitResult"}}}}).Err(); err != nil {
		t.Fatal(err)
	}
	off := func() {
		_ = admin.RunCommand(context.Background(), bson.D{{Key: "configureFailPoint", Value: "failCommand"}, {Key: "mode", Value: "off"}}).Err()
	}
	t.Cleanup(off)
	command := resourceCommand(scopeResourceTarget())
	bounded, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	result, err := retrying.ApplySource(bounded, command)
	if !errors.Is(err, d.ErrSourceUnavailable) || result.OperationID != "" {
		t.Fatal("uncertain result escaped", result, err)
	}
	off()
	// Reusing the original identity is safe whether the uncertain request committed.
	result, err = r.ApplySource(t.Context(), command)
	if err != nil {
		t.Fatal(result, err)
	}
	receipt, err := r.SourceOperation(t.Context(), d.AppServiceID, command.OperationID)
	if err != nil || receipt != result {
		t.Fatal(receipt, err)
	}
	replay, err := r.ApplySource(t.Context(), command)
	if err != nil || replay != result {
		t.Fatal(replay, err)
	}
}
