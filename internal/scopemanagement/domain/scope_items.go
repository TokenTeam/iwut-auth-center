// Package domain owns independently versioned Scope definitions and App source facts.
package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const AppServiceID = "iwut-app-center"

var (
	ErrSourceInvalid           = errors.New("INVALID_SCRIPT_SCOPE_SOURCE_REQUEST")
	ErrSourceForbidden         = errors.New("SCRIPT_SCOPE_SOURCE_FORBIDDEN")
	ErrSourceConflict          = errors.New("SCRIPT_SCOPE_SOURCE_CONFLICT")
	ErrSourceRevisionExhausted = errors.New("SCRIPT_SCOPE_SOURCE_REVISION_EXHAUSTED")
	ErrSourceDependency        = errors.New("SCRIPT_SCOPE_SOURCE_DEPENDENCY_REQUIRED")
	ErrSourceNotFound          = errors.New("SCRIPT_SCOPE_SOURCE_OPERATION_NOT_FOUND")
	ErrSourceUnavailable       = errors.New("SCRIPT_SCOPE_SOURCE_UNAVAILABLE")
)

// SourceState is the full accepted App-owned resource target. PlatformEnabled is separate.
type SourceState struct {
	ServiceID, ResourceID, DisplayName, Description, TargetDigest string
	Revision                                                      int64
	Requestable, Available                                        bool
}

type Item struct {
	Definition      Definition
	Revision        int64
	UpdatedAt       time.Time
	PlatformEnabled bool
	Source          *SourceState
}

func (v Item) Requestable() bool {
	return v.PlatformEnabled && (v.Source == nil || v.Source.Requestable)
}
func (v Item) Available() bool { return v.PlatformEnabled && (v.Source == nil || v.Source.Available) }
func (v Item) Valid() bool {
	if !v.Definition.Valid() || v.Revision < 1 || v.UpdatedAt.UnixMilli() <= 0 || v.UpdatedAt.Year() > 9999 || v.Definition.Enabled != v.Available() {
		return false
	}
	if v.Source == nil {
		return !strings.HasPrefix(v.Definition.Name, "script.")
	}
	s := v.Source
	r := ResourceState{ScopeName: v.Definition.Name, ResourceID: s.ResourceID, DisplayName: s.DisplayName, Description: s.Description, SourceRevision: s.Revision, SourceRequestable: s.Requestable, SourceAvailable: s.Available}
	return s.ServiceID == AppServiceID && r.Valid() && s.TargetDigest == ResourceTargetDigest(r) && v.Definition.Kind == "RESOURCE" && v.Definition.Audience == AppServiceID && v.Definition.Label == s.DisplayName && v.Definition.Description == s.Description
}

type ResourceState struct {
	ScopeName, ResourceID, DisplayName, Description string
	SourceRevision                                  int64
	SourceRequestable, SourceAvailable              bool
}
type ContentRegistration struct {
	ScopeName, ResourceID, ContentFormat, Digest                 string
	SourceRevision, ByteLength                                   int64
	FirstApprovedVersionID, ApprovedReviewID, ApprovedDecisionID string
}
type ContentRecord struct {
	Registration            ContentRegistration
	ServiceID, TargetDigest string
	RegisteredAt            time.Time
}
type SourceCommand struct {
	ServiceID, OperationID string
	Resource               *ResourceState
	Content                *ContentRegistration
}
type SourceOperation struct {
	OperationID, RequestDigest, SourceServiceID, AggregateKey string
	RequestedSourceRevision                                   int64
	RequestedTargetDigest, Outcome                            string
	SourceRevision, ResultRevision                            int64
	TargetDigest                                              string
	CommittedAt                                               time.Time
}
type AdminCommand struct {
	ActorAuthID, OperationID, Reason string
	ExpectedRevision                 int64
	Change                           Change
}
type AdminOperation struct {
	OperationID, RequestDigest, ActorAuthID, Name, Reason, Outcome string
	BaseRevision, ResultRevision                                   int64
	OccurredAt                                                     time.Time
	Item                                                           Item
}
type PageQuery struct {
	SourceServiceID, After string
	Limit                  int
}
type Page struct {
	Items []Item
	Next  string
}

func ScriptName(resourceID string) string { return "script." + resourceID }
func ValidResourceID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == s && id.Version() == 7 && id.Variant() == uuid.RFC4122
}
func validUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == s && id != uuid.Nil && id.Variant() == uuid.RFC4122
}
func validText(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsRune(s, 0)
}
func (v ResourceState) Valid() bool {
	return ValidResourceID(v.ResourceID) && v.ScopeName == ScriptName(v.ResourceID) && v.SourceRevision > 0 && validText(v.DisplayName, 256) && validText(v.Description, 4096) && v.SourceRequestable
}
func (v ContentRegistration) Valid() bool {
	return ValidResourceID(v.ResourceID) && v.ScopeName == ScriptName(v.ResourceID) && v.SourceRevision == 1 && v.ContentFormat == "json" && ValidDigest(v.Digest) && v.ByteLength > 0 && v.ByteLength <= 1048576 && ValidResourceID(v.FirstApprovedVersionID) && validUUID(v.ApprovedReviewID) && validUUID(v.ApprovedDecisionID)
}
func (v SourceCommand) Valid() bool {
	return v.ServiceID == AppServiceID && ValidOperationID(v.OperationID) && ((v.Resource != nil && v.Content == nil && v.Resource.Valid()) || (v.Content != nil && v.Resource == nil && v.Content.Valid()))
}
func (v SourceCommand) AggregateKey() string {
	if v.Resource != nil {
		return "RESOURCE_STATE:" + v.Resource.ResourceID
	}
	if v.Content != nil {
		return ContentKey(*v.Content)
	}
	return ""
}
func ContentKey(v ContentRegistration) string {
	return "CONTENT_REGISTRATION:" + v.ResourceID + ":" + v.ContentFormat + ":" + v.Digest
}
func digestFields(fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		h.Write(size[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}
func ResourceTargetDigest(v ResourceState) string {
	return digestFields("iwut-script-scope-source-target-v1", "RESOURCE_STATE", v.ScopeName, v.ResourceID, strconv.FormatInt(v.SourceRevision, 10), v.DisplayName, v.Description, strconv.FormatBool(v.SourceRequestable), strconv.FormatBool(v.SourceAvailable))
}
func ContentTargetDigest(v ContentRegistration) string {
	return digestFields("iwut-script-scope-source-target-v1", "CONTENT_REGISTRATION", v.ScopeName, v.ResourceID, strconv.FormatInt(v.SourceRevision, 10), v.ContentFormat, v.Digest, strconv.FormatInt(v.ByteLength, 10), v.FirstApprovedVersionID, v.ApprovedReviewID, v.ApprovedDecisionID)
}
func (v SourceCommand) TargetDigest() string {
	if v.Resource != nil {
		return ResourceTargetDigest(*v.Resource)
	}
	if v.Content != nil {
		return ContentTargetDigest(*v.Content)
	}
	return ""
}
func (v SourceCommand) RequestDigest() string {
	return digestFields("iwut-script-scope-source-request-v1", v.ServiceID, v.OperationID, v.AggregateKey(), v.TargetDigest())
}

func ValidAggregateKey(key string) bool {
	parts := strings.Split(key, ":")
	if len(parts) == 2 {
		return parts[0] == "RESOURCE_STATE" && ValidResourceID(parts[1])
	}
	return len(parts) == 4 && parts[0] == "CONTENT_REGISTRATION" && ValidResourceID(parts[1]) && parts[2] == "json" && ValidDigest(parts[3])
}
