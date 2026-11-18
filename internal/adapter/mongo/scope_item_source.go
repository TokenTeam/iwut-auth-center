package mongo

import (
	"context"
	"errors"
	"math"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	m "go.mongodb.org/mongo-driver/v2/mongo"
	d "iwut-auth-center/internal/scopemanagement/domain"
)

const scriptContentContract = "Access the exact approved script content explicitly consented to for this resource"

type sourceOperationDocument struct {
	ID   string            `bson:"_id"`
	Data d.SourceOperation `bson:"data"`
}
type contentRecordDocument struct {
	ID   string          `bson:"_id"`
	Data d.ContentRecord `bson:"data"`
}

func readSourceOperation(ctx context.Context, db *m.Database, service, id string) (d.SourceOperation, error) {
	var raw bson.Raw
	err := db.Collection(ScopeSourceOperationCollection).FindOne(ctx, bson.M{"_id": service + ":" + id}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return d.SourceOperation{}, d.ErrSourceNotFound
	}
	if err != nil {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	var doc sourceOperationDocument
	data := raw.Lookup("data")
	if !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "data": bson.TypeEmbeddedDocument}) || data.Type != bson.TypeEmbeddedDocument {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	if !exactScopeFields(data.Document(), map[string]bson.Type{"operationid": bson.TypeString, "requestdigest": bson.TypeString, "sourceserviceid": bson.TypeString, "aggregatekey": bson.TypeString, "requestedsourcerevision": bson.TypeInt64, "requestedtargetdigest": bson.TypeString, "outcome": bson.TypeString, "sourcerevision": bson.TypeInt64, "resultrevision": bson.TypeInt64, "targetdigest": bson.TypeString, "committedat": bson.TypeDateTime}) || bson.Unmarshal(raw, &doc) != nil {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	v := doc.Data
	if doc.ID != service+":"+id || v.OperationID != id || v.SourceServiceID != service || !d.ValidOperationID(id) || !d.ValidDigest(v.RequestDigest) || !d.ValidDigest(v.RequestedTargetDigest) || !d.ValidDigest(v.TargetDigest) || v.RequestedSourceRevision < 1 || v.SourceRevision < 1 || v.ResultRevision < 1 || v.CommittedAt.UnixMilli() <= 0 || (v.Outcome != "APPLIED" && v.Outcome != "NO_CHANGE" && v.Outcome != "SUPERSEDED") {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	if v.CommittedAt.Year() > 9999 || !d.ValidAggregateKey(v.AggregateKey) {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	if v.Outcome == "SUPERSEDED" {
		if v.SourceRevision <= v.RequestedSourceRevision {
			return d.SourceOperation{}, d.ErrSourceUnavailable
		}
	} else if v.SourceRevision != v.RequestedSourceRevision || v.TargetDigest != v.RequestedTargetDigest {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	if strings.HasPrefix(v.AggregateKey, "CONTENT_REGISTRATION:") && (v.SourceRevision != 1 || v.ResultRevision != 1 || v.Outcome == "SUPERSEDED") {
		return d.SourceOperation{}, d.ErrSourceUnavailable
	}
	return v, nil
}
func (r *ScopeItemRepository) SourceOperation(ctx context.Context, service, id string) (d.SourceOperation, error) {
	if service != d.AppServiceID {
		return d.SourceOperation{}, d.ErrSourceForbidden
	}
	if !d.ValidOperationID(id) {
		return d.SourceOperation{}, d.ErrSourceInvalid
	}
	var out d.SourceOperation
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.requireMode(tx); err != nil {
			return err
		}
		var err error
		out, err = readSourceOperation(tx, r.auth.database, service, id)
		return err
	})
	return out, err
}
func (r *ScopeItemRepository) ApplySource(ctx context.Context, c d.SourceCommand) (d.SourceOperation, error) {
	if c.ServiceID != d.AppServiceID {
		return d.SourceOperation{}, d.ErrSourceForbidden
	}
	if !c.Valid() {
		return d.SourceOperation{}, d.ErrSourceInvalid
	}
	var out d.SourceOperation
	err := r.transaction(ctx, func(tx context.Context) error {
		if err := r.requireMode(tx); err != nil {
			return err
		}
		previous, err := readSourceOperation(tx, r.auth.database, c.ServiceID, c.OperationID)
		if err == nil {
			if previous.RequestDigest != c.RequestDigest() {
				return d.ErrSourceConflict
			}
			out = previous
			return nil
		}
		if !errors.Is(err, d.ErrSourceNotFound) {
			return err
		}
		out = d.SourceOperation{OperationID: c.OperationID, RequestDigest: c.RequestDigest(), SourceServiceID: c.ServiceID, AggregateKey: c.AggregateKey(), RequestedTargetDigest: c.TargetDigest(), TargetDigest: c.TargetDigest(), Outcome: "APPLIED", CommittedAt: scopeItemTime(r)}
		if out.CommittedAt.UnixMilli() <= 0 || out.CommittedAt.Year() > 9999 {
			return d.ErrSourceUnavailable
		}
		if c.Resource != nil {
			err = r.applyResourceSource(tx, *c.Resource, &out)
		} else {
			err = r.applyContentSource(tx, *c.Content, &out)
		}
		if err != nil {
			return err
		}
		document := sourceOperationDocument{ID: c.ServiceID + ":" + c.OperationID, Data: out}
		if _, err = r.auth.database.Collection(ScopeSourceOperationCollection).InsertOne(tx, document); err != nil {
			return d.ErrSourceUnavailable
		}
		if _, err = r.auth.database.Collection(ScopeItemAuditCollection).InsertOne(tx, bson.M{"_id": "source:" + document.ID, "source": c.ServiceID, "operation": out, "resourceTarget": c.Resource, "contentTarget": c.Content}); err != nil {
			return d.ErrSourceUnavailable
		}
		return nil
	})
	if err != nil {
		return d.SourceOperation{}, err
	}
	return out, nil
}
func (r *ScopeItemRepository) applyResourceSource(ctx context.Context, v d.ResourceState, out *d.SourceOperation) error {
	doc, err := readScopeItem(ctx, r.auth.database, v.ScopeName)
	exists := err == nil
	if err != nil && !errors.Is(err, d.ErrSourceNotFound) {
		return err
	}
	out.RequestedSourceRevision = v.SourceRevision
	if exists {
		current := doc.Data.Source
		if current == nil || current.ServiceID != d.AppServiceID || current.ResourceID != v.ResourceID {
			return d.ErrSourceConflict
		}
		out.SourceRevision = current.Revision
		out.TargetDigest = current.TargetDigest
		out.ResultRevision = doc.Data.Revision
		if v.SourceRevision < current.Revision {
			out.Outcome = "SUPERSEDED"
			return nil
		}
		if v.SourceRevision == current.Revision {
			if current.TargetDigest != d.ResourceTargetDigest(v) {
				return d.ErrSourceConflict
			}
			out.Outcome = "NO_CHANGE"
			return nil
		}
		if doc.Data.Revision == math.MaxInt64 {
			return d.ErrSourceRevisionExhausted
		}
		doc.Data.Revision++
	} else {
		doc = scopeItemDocument{ID: v.ScopeName, Origin: "APP_SCRIPT_SOURCE", Contract: scriptContentContract, ProviderEvidence: "UC-APP-053", Data: d.Item{Revision: 1, PlatformEnabled: true}}
	}
	doc.Data.Source = &d.SourceState{ServiceID: d.AppServiceID, ResourceID: v.ResourceID, DisplayName: v.DisplayName, Description: v.Description, TargetDigest: d.ResourceTargetDigest(v), Revision: v.SourceRevision, Requestable: v.SourceRequestable, Available: v.SourceAvailable}
	doc.Data.Definition = d.Definition{Name: v.ScopeName, Label: v.DisplayName, Description: v.Description, Kind: "RESOURCE", Audience: d.AppServiceID, Enabled: doc.Data.Available()}
	doc.Data.UpdatedAt = out.CommittedAt
	if err := writeScopeItem(ctx, r.auth.database, doc); err != nil {
		return err
	}
	if err := bumpScopeItemMeta(ctx, r.auth.database, out.CommittedAt); err != nil {
		return err
	}
	out.SourceRevision = v.SourceRevision
	out.TargetDigest = d.ResourceTargetDigest(v)
	out.ResultRevision = doc.Data.Revision
	return nil
}
func readScriptContent(ctx context.Context, db *m.Database, v d.ContentRegistration) (d.ContentRecord, error) {
	var raw bson.Raw
	err := db.Collection(ScopeSourceContentCollection).FindOne(ctx, bson.M{"_id": d.ContentKey(v)}).Decode(&raw)
	if errors.Is(err, m.ErrNoDocuments) {
		return d.ContentRecord{}, d.ErrSourceNotFound
	}
	if err != nil {
		return d.ContentRecord{}, d.ErrSourceUnavailable
	}
	var doc contentRecordDocument
	data := raw.Lookup("data")
	if !exactScopeFields(raw, map[string]bson.Type{"_id": bson.TypeString, "data": bson.TypeEmbeddedDocument}) || data.Type != bson.TypeEmbeddedDocument || !exactScopeFields(data.Document(), map[string]bson.Type{"registration": bson.TypeEmbeddedDocument, "serviceid": bson.TypeString, "targetdigest": bson.TypeString, "registeredat": bson.TypeDateTime}) {
		return d.ContentRecord{}, d.ErrSourceUnavailable
	}
	registration := data.Document().Lookup("registration").Document()
	if !exactScopeFields(registration, map[string]bson.Type{"scopename": bson.TypeString, "resourceid": bson.TypeString, "contentformat": bson.TypeString, "digest": bson.TypeString, "sourcerevision": bson.TypeInt64, "bytelength": bson.TypeInt64, "firstapprovedversionid": bson.TypeString, "approvedreviewid": bson.TypeString, "approveddecisionid": bson.TypeString}) || bson.Unmarshal(raw, &doc) != nil {
		return d.ContentRecord{}, d.ErrSourceUnavailable
	}
	if doc.ID != d.ContentKey(v) || doc.Data.ServiceID != d.AppServiceID || !doc.Data.Registration.Valid() || doc.Data.TargetDigest != d.ContentTargetDigest(doc.Data.Registration) || doc.Data.RegisteredAt.UnixMilli() <= 0 {
		return d.ContentRecord{}, d.ErrSourceUnavailable
	}
	return doc.Data, nil
}
func (r *ScopeItemRepository) applyContentSource(ctx context.Context, v d.ContentRegistration, out *d.SourceOperation) error {
	resource, err := readScopeItem(ctx, r.auth.database, v.ScopeName)
	if errors.Is(err, d.ErrSourceNotFound) {
		return d.ErrSourceDependency
	}
	if err != nil {
		return err
	}
	if resource.Data.Source == nil || resource.Data.Source.ServiceID != d.AppServiceID || resource.Data.Source.ResourceID != v.ResourceID {
		return d.ErrSourceConflict
	}
	out.RequestedSourceRevision = 1
	out.SourceRevision = 1
	out.ResultRevision = 1
	previous, err := readScriptContent(ctx, r.auth.database, v)
	if err == nil {
		if previous.Registration != v {
			return d.ErrSourceConflict
		}
		out.Outcome = "NO_CHANGE"
		return nil
	}
	if !errors.Is(err, d.ErrSourceNotFound) {
		return err
	}
	doc := contentRecordDocument{ID: d.ContentKey(v), Data: d.ContentRecord{Registration: v, ServiceID: d.AppServiceID, TargetDigest: d.ContentTargetDigest(v), RegisteredAt: out.CommittedAt}}
	if _, err = r.auth.database.Collection(ScopeSourceContentCollection).InsertOne(ctx, doc); err != nil {
		return d.ErrSourceUnavailable
	}
	return nil
}
