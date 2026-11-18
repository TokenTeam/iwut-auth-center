package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// ScriptBinding locates one approved version while ContentEqual compares the
// resource-specific content identity that the user actually consents to.
type ScriptBinding struct {
	ScopeName, ResourceID, VersionID, ContentFormat, Digest string
	ByteLength, SourceRevision                              int64
	TargetDigest                                            string
}

func ScriptScopeName(name string) bool { return strings.HasPrefix(name, "script.") }

func canonicalScriptID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.Version() == 7 && id.Variant() == uuid.RFC4122 && id.String() == value
}

func scriptDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (b ScriptBinding) Valid() bool {
	return canonicalScriptID(b.ResourceID) && canonicalScriptID(b.VersionID) && b.ScopeName == "script."+b.ResourceID && b.ContentFormat == "json" && scriptDigest(b.Digest) && b.ByteLength > 0 && b.ByteLength <= 1<<20 && b.SourceRevision > 0 && scriptDigest(b.TargetDigest)
}

func (b ScriptBinding) ContentEqual(other ScriptBinding) bool {
	return b.ScopeName == other.ScopeName && b.ResourceID == other.ResourceID && b.ContentFormat == other.ContentFormat && b.Digest == other.Digest
}

func ScriptBindingKey(binding ScriptBinding) string {
	return binding.ScopeName + "\x00" + binding.ContentFormat + "\x00" + binding.Digest
}

func ValidScriptBindingKey(key string) bool {
	fields := strings.Split(key, "\x00")
	return len(fields) == 3 && strings.HasPrefix(fields[0], "script.") && canonicalScriptID(strings.TrimPrefix(fields[0], "script.")) && fields[1] == "json" && scriptDigest(fields[2])
}

type ScriptBindingPage struct {
	Bindings   []ScriptBinding
	NextCursor string
}

func ContainsScriptBinding(bindings []ScriptBinding, binding ScriptBinding) bool {
	for _, current := range bindings {
		if current.ContentEqual(binding) {
			return true
		}
	}
	return false
}

func ScriptBindingsForScopes(bindings []ScriptBinding, scopes []string) []ScriptBinding {
	out := make([]ScriptBinding, 0, len(bindings))
	for _, b := range bindings {
		if Contains(scopes, b.ScopeName) {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScopeName < out[j].ScopeName })
	return out
}

// ValidScriptBindings is a bounded structural check. The trusted provider and
// Auth registration checks supply the approval and provenance authority.
func ValidScriptBindings(bindings []ScriptBinding, scopes []string) bool {
	if len(bindings) > 16 || !ValidScopes(scopes) {
		return false
	}
	seen := map[string]bool{}
	for _, b := range bindings {
		if !b.Valid() || seen[b.ScopeName] || !Contains(scopes, b.ScopeName) {
			return false
		}
		seen[b.ScopeName] = true
	}
	for _, name := range scopes {
		if ScriptScopeName(name) && !seen[name] {
			return false
		}
	}
	return true
}

// ScriptBindingsDigest includes exact run targets and accepted source evidence.
// Consent identity deliberately uses ContentEqual instead of this digest.
func ScriptBindingsDigest(bindings []ScriptBinding) string {
	ordered := append([]ScriptBinding(nil), bindings...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ScopeName < ordered[j].ScopeName })
	h := sha256.New()
	writePresentationField(h, "iwut-script-runtime-bindings-v1")
	for _, b := range ordered {
		for _, field := range []string{b.ScopeName, b.ResourceID, b.VersionID, b.ContentFormat, b.Digest, strconv.FormatInt(b.ByteLength, 10), strconv.FormatInt(b.SourceRevision, 10), b.TargetDigest} {
			writePresentationField(h, field)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
