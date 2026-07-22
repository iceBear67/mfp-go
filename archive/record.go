package archive

import (
	"errors"
	"fmt"
	"regexp"
)

// Record is a single namespace entry in a player's archive.
type Record struct {
	// Data is the raw uploaded payload (typically escaped JSON text).
	Data string `json:"data"`
	// Signature is the uploader's signature over Data.
	Signature string `json:"signature"`
	// ModifiedAt is the UNIX time the record was last modified.
	ModifiedAt int64 `json:"modified_at"`
}

// ReservedNamespaces are the namespace prefixes reserved by the specification.
var ReservedNamespaces = []string{"federation", "mcfp"}

var (
	uuidPattern      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	namespacePattern = regexp.MustCompile(`^[a-z0-9._-]+:[a-z0-9._/]+$`)
)

// Validation errors.
var (
	// ErrInvalidUUID means a UUID is not in 8-4-4-4-12 hyphenated hex form.
	ErrInvalidUUID = errors.New("archive: invalid UUID")
	// ErrInvalidNamespace means a namespace does not match namespace:value.
	ErrInvalidNamespace = errors.New("archive: invalid namespace")
)

// ValidateUUID reports whether uuid has the required hyphenated form.
func ValidateUUID(uuid string) error {
	if !uuidPattern.MatchString(uuid) {
		return fmt.Errorf("%w: %q", ErrInvalidUUID, uuid)
	}
	return nil
}

// ValidateNamespace reports whether namespace matches the required pattern.
func ValidateNamespace(namespace string) error {
	if !namespacePattern.MatchString(namespace) {
		return fmt.Errorf("%w: %q", ErrInvalidNamespace, namespace)
	}
	return nil
}
