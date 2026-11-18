package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"sort"
	"strconv"
	"time"
)

// ConsentPresentation records definitions prepared for one specific consent
// page, never user profile values. Only explicit confirmation copies it to audit.
type ConsentPresentation struct {
	ID, Digest          string
	Definitions         []Scope
	ScriptBindings      []ScriptBinding
	UnavailableBindings []ScriptBinding `bson:",omitempty"`
	PreparedAt          time.Time
}

// RequestedDefinitionsDigest is independent of catalog revision and ordering.
// Length-prefixed fields include ProfileValueType even though it is excluded
// from JSON. Thus unrelated catalog changes cannot invalidate a consent page.
func RequestedDefinitionsDigest(definitions []Scope) string {
	ordered := append([]Scope(nil), definitions...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	h := sha256.New()
	writePresentationField(h, "iwut-consent-definitions-v1")
	for _, s := range ordered {
		for _, field := range []string{s.Name, s.Label, s.Description, s.Kind, s.Audience, s.ProfileField, s.ProfileValueType} {
			writePresentationField(h, field)
		}
		if s.SourceResourceID != "" {
			for _, field := range []string{"script-source", s.SourceResourceID, strconv.FormatInt(s.SourceRevision, 10), s.SourceTargetDigest, strconv.FormatBool(s.Requestable)} {
				writePresentationField(h, field)
			}
		}
		if s.Enabled {
			writePresentationField(h, "true")
		} else {
			writePresentationField(h, "false")
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writePresentationField(h hash.Hash, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	h.Write(length[:])
	h.Write([]byte(value))
}

func (p ConsentPresentation) Valid(requested []string) bool {
	if p.ID == "" || p.PreparedAt.IsZero() || len(p.Definitions)+len(p.UnavailableBindings) != len(requested) || !ValidScopes(requested) {
		return false
	}
	names := make([]string, 0, len(p.Definitions))
	for _, definition := range p.Definitions {
		if definition.Label == "" || definition.Description == "" || !definition.Enabled || !definition.ValidMetadata() {
			return false
		}
		names = append(names, definition.Name)
	}
	unavailableNames := make([]string, 0, len(p.UnavailableBindings))
	for _, binding := range p.UnavailableBindings {
		if !binding.Unavailable {
			return false
		}
		unavailableNames = append(unavailableNames, binding.ScopeName)
	}
	return ValidScopes(names) && ValidRuntimeScriptBindings(p.UnavailableBindings, nil, unavailableNames) && len(Intersect(names, unavailableNames)) == 0 && Subset(requested, p.RequestedScopes()) && ValidScriptBindings(p.ScriptBindings, names) && p.Digest == ConsentPresentationDigest(p.Definitions, p.ScriptBindings, p.UnavailableBindings)
}

func (p ConsentPresentation) RequestedScopes() []string {
	names := make([]string, 0, len(p.Definitions)+len(p.UnavailableBindings))
	for _, definition := range p.Definitions {
		names = append(names, definition.Name)
	}
	for _, binding := range p.UnavailableBindings {
		names = append(names, binding.ScopeName)
	}
	return Union(names)
}

func ConsentPresentationDigest(definitions []Scope, bindings, unavailable []ScriptBinding) string {
	if len(unavailable) == 0 {
		return ConsentDefinitionsDigest(definitions, bindings)
	}
	h := sha256.New()
	writePresentationField(h, "iwut-consent-definitions-v3")
	writePresentationField(h, ConsentDefinitionsDigest(definitions, bindings))
	writePresentationField(h, ScriptBindingsDigest(unavailable))
	return hex.EncodeToString(h.Sum(nil))
}

func ConsentDefinitionsDigest(definitions []Scope, bindings []ScriptBinding) string {
	if len(bindings) == 0 {
		return RequestedDefinitionsDigest(definitions)
	}
	h := sha256.New()
	writePresentationField(h, "iwut-consent-definitions-v2")
	writePresentationField(h, RequestedDefinitionsDigest(definitions))
	writePresentationField(h, ScriptBindingsDigest(bindings))
	return hex.EncodeToString(h.Sum(nil))
}
