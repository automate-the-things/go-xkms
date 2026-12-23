package tlog

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// The logs of the entry kinds the layers above go-xkms append, one per
// family (docs/SPEC.md, transparency-log).
const (
	LogExternal           = "external"
	LogManifest           = "manifest"
	LogValidationRegistry = "validation-registry"
)

// The entry kinds the layers above go-xkms append, each under the caller's
// SPIFFE ID. Every one carries the SHA-256 of its document, never the
// document.
const (
	KindExternal                   = "external"
	KindManifestHead               = "manifest-head"
	KindManifestHeadRevoked        = "manifest-head-revoked"
	KindManifestDeclaration        = "manifest-declaration"
	KindManifestDeclarationRevoked = "manifest-declaration-revoked"
	KindRegistryRevision           = "validation-registry-revision"
)

// maxEventLength bounds an External entry's event name.
const maxEventLength = 64

// The reasons an entry is refused before it is encoded.
var (
	ErrDigestInvalid   = errors.New("digest is not a lower-case hex SHA-256")
	ErrSPIFFEIDInvalid = errors.New("caller SPIFFE ID is not a canonical SPIFFE ID")
	ErrEventInvalid    = errors.New("event is empty, longer than 64 bytes or not lower-case letters, digits and '-'")
	ErrReasonEmpty     = errors.New("revocation reason is empty")
)

// InvalidEntryError reports an entry field that fails its check; the entry
// is not encoded, so it is never appended.
type InvalidEntryError struct {
	Kind  string
	Field string
	Err   error
}

func (e *InvalidEntryError) Error() string {
	return fmt.Sprintf("transparency log entry %q: field %s: %v", e.Kind, e.Field, e.Err)
}

// Unwrap returns the cause.
func (e *InvalidEntryError) Unwrap() error { return e.Err }

// External records an event a layer above go-xkms appends, such as a
// go-quicbaas admission, deployment or policy change. Event names it,
// SHA256 is the hex SHA-256 of its document and SPIFFEID is the caller's.
type External struct {
	Event    string `json:"event"`
	SHA256   string `json:"sha256"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindExternal.
func (External) Kind() string { return KindExternal }

// Log returns LogExternal.
func (External) Log() string { return LogExternal }

// Validate refuses an empty or malformed event, digest or SPIFFE ID.
func (e External) Validate() error {
	if err := checkEvent(e.Event); err != nil {
		return &InvalidEntryError{Kind: KindExternal, Field: "event", Err: err}
	}
	return checkDocument(KindExternal, e.SHA256, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e External) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields External
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindExternal, fields(e)})
}

// ManifestHead records a service's manifest head: the hex SHA-256 of the
// head document and the SPIFFE ID of the caller that appended it.
type ManifestHead struct {
	SHA256   string `json:"sha256"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindManifestHead.
func (ManifestHead) Kind() string { return KindManifestHead }

// Log returns LogManifest.
func (ManifestHead) Log() string { return LogManifest }

// Validate refuses an empty or malformed digest or SPIFFE ID.
func (e ManifestHead) Validate() error {
	return checkDocument(KindManifestHead, e.SHA256, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e ManifestHead) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields ManifestHead
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindManifestHead, fields(e)})
}

// ManifestHeadRevoked records the revocation of a manifest head: the hex
// SHA-256 of the revoked head, the reason and the caller's SPIFFE ID.
type ManifestHeadRevoked struct {
	SHA256   string `json:"sha256"`
	Reason   string `json:"reason"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindManifestHeadRevoked.
func (ManifestHeadRevoked) Kind() string { return KindManifestHeadRevoked }

// Log returns LogManifest.
func (ManifestHeadRevoked) Log() string { return LogManifest }

// Validate refuses an empty reason and an empty or malformed digest or
// SPIFFE ID.
func (e ManifestHeadRevoked) Validate() error {
	return checkRevocation(KindManifestHeadRevoked, e.SHA256, e.Reason, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e ManifestHeadRevoked) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields ManifestHeadRevoked
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindManifestHeadRevoked, fields(e)})
}

// ManifestDeclaration records a manifest declaration: the hex SHA-256 of
// the declaration document and the caller's SPIFFE ID.
type ManifestDeclaration struct {
	SHA256   string `json:"sha256"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindManifestDeclaration.
func (ManifestDeclaration) Kind() string { return KindManifestDeclaration }

// Log returns LogManifest.
func (ManifestDeclaration) Log() string { return LogManifest }

// Validate refuses an empty or malformed digest or SPIFFE ID.
func (e ManifestDeclaration) Validate() error {
	return checkDocument(KindManifestDeclaration, e.SHA256, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e ManifestDeclaration) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields ManifestDeclaration
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindManifestDeclaration, fields(e)})
}

// ManifestDeclarationRevoked records the revocation of a manifest
// declaration: the hex SHA-256 of the revoked declaration, the reason and
// the caller's SPIFFE ID.
type ManifestDeclarationRevoked struct {
	SHA256   string `json:"sha256"`
	Reason   string `json:"reason"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindManifestDeclarationRevoked.
func (ManifestDeclarationRevoked) Kind() string { return KindManifestDeclarationRevoked }

// Log returns LogManifest.
func (ManifestDeclarationRevoked) Log() string { return LogManifest }

// Validate refuses an empty reason and an empty or malformed digest or
// SPIFFE ID.
func (e ManifestDeclarationRevoked) Validate() error {
	return checkRevocation(KindManifestDeclarationRevoked, e.SHA256, e.Reason, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e ManifestDeclarationRevoked) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields ManifestDeclarationRevoked
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindManifestDeclarationRevoked, fields(e)})
}

// RegistryRevision records a validation-registry revision: the hex SHA-256
// of the registry document at that revision and the caller's SPIFFE ID.
type RegistryRevision struct {
	SHA256   string `json:"sha256"`
	SPIFFEID string `json:"spiffe_id"`
}

// Kind returns KindRegistryRevision.
func (RegistryRevision) Kind() string { return KindRegistryRevision }

// Log returns LogValidationRegistry.
func (RegistryRevision) Log() string { return LogValidationRegistry }

// Validate refuses an empty or malformed digest or SPIFFE ID.
func (e RegistryRevision) Validate() error {
	return checkDocument(KindRegistryRevision, e.SHA256, e.SPIFFEID)
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e RegistryRevision) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields RegistryRevision
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindRegistryRevision, fields(e)})
}

// checkDocument refuses a digest that is not 64 lower-case hex characters
// and a SPIFFE ID that does not parse or is not in canonical form.
func checkDocument(kind, digest, id string) error {
	if err := checkSHA256(digest); err != nil {
		return &InvalidEntryError{Kind: kind, Field: "sha256", Err: err}
	}
	if err := checkSPIFFEID(id); err != nil {
		return &InvalidEntryError{Kind: kind, Field: "spiffe_id", Err: err}
	}
	return nil
}

// checkRevocation is checkDocument plus a non-empty reason.
func checkRevocation(kind, digest, reason, id string) error {
	if strings.TrimSpace(reason) == "" {
		return &InvalidEntryError{Kind: kind, Field: "reason", Err: ErrReasonEmpty}
	}
	return checkDocument(kind, digest, id)
}

func checkSHA256(digest string) error {
	if len(digest) != 2*32 || strings.ToLower(digest) != digest {
		return ErrDigestInvalid
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return fmt.Errorf("%w: %v", ErrDigestInvalid, err)
	}
	return nil
}

func checkSPIFFEID(id string) error {
	parsed, err := spiffe.ParseWorkloadID(id)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSPIFFEIDInvalid, err)
	}
	if parsed.String() != id {
		return fmt.Errorf("%w: %q is not in canonical form %q", ErrSPIFFEIDInvalid, id, parsed.String())
	}
	return nil
}

func checkEvent(event string) error {
	if event == "" || len(event) > maxEventLength {
		return ErrEventInvalid
	}
	for _, r := range event {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return ErrEventInvalid
		}
	}
	return nil
}
