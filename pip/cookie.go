package pip

import (
	"errors"
	"fmt"
	"regexp"
)

// Cookie channel constants.
const (
	// SegmentSize is the data payload carried by each cookie (5118 bytes), so
	// that magic (2) + payload equals 5120 bytes (5 KiB).
	SegmentSize = 5118
	// MaxAssembledSize is the default cap on assembled data when no context
	// size is known (0.5 MiB).
	MaxAssembledSize = 524288
)

// Cookie magic numbers.
var (
	// MagicLast (CA FE) marks the final (or only) segment.
	MagicLast = [2]byte{0xCA, 0xFE}
	// MagicMore (CA AC) marks a segment followed by more.
	MagicMore = [2]byte{0xCA, 0xAC}
)

// cookieIDPattern is the required id format namespace:value. The value part
// excludes '-', which is reserved for the segment suffix.
var cookieIDPattern = regexp.MustCompile(`^[a-z0-9._-]+:[a-z0-9._/]+$`)

// Cookie channel errors.
var (
	// ErrCookieID means an id does not match namespace:value.
	ErrCookieID = errors.New("pip: invalid cookie id")
	// ErrCookieMissing means a required segment cookie was not supplied.
	ErrCookieMissing = errors.New("pip: missing cookie segment")
	// ErrCookieMagic means a segment had an unrecognized magic number.
	ErrCookieMagic = errors.New("pip: invalid cookie magic")
	// ErrCookieShort means a segment was shorter than its magic number.
	ErrCookieShort = errors.New("pip: cookie segment too short")
	// ErrCookieSize means the assembled data was smaller than the requested size.
	ErrCookieSize = errors.New("pip: assembled data shorter than expected")
)

// ValidateCookieID reports whether id matches the required namespace:value form.
func ValidateCookieID(id string) error {
	if !cookieIDPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrCookieID, id)
	}
	return nil
}

// SegmentName returns the cookie name for segment i of id: id for i == 0, and
// "id-i" otherwise.
func SegmentName(id string, i int) string {
	if i == 0 {
		return id
	}
	return fmt.Sprintf("%s-%d", id, i)
}

// Chunk splits data into cookie segments keyed by name. Every segment's payload
// is padded with zeros to [SegmentSize] so each cookie is exactly 5 KiB; the
// final segment carries [MagicLast] and the rest carry [MagicMore].
func Chunk(id string, data []byte) (map[string][]byte, error) {
	if err := ValidateCookieID(id); err != nil {
		return nil, err
	}
	segments := (len(data) + SegmentSize - 1) / SegmentSize
	if segments == 0 {
		segments = 1
	}
	out := make(map[string][]byte, segments)
	for i := 0; i < segments; i++ {
		start := i * SegmentSize
		end := start + SegmentSize
		if end > len(data) {
			end = len(data)
		}
		cookie := make([]byte, 2+SegmentSize) // magic + padded payload
		magic := MagicMore
		if i == segments-1 {
			magic = MagicLast
		}
		cookie[0], cookie[1] = magic[0], magic[1]
		copy(cookie[2:], data[start:end]) // remaining bytes stay zero (padding)
		out[SegmentName(id, i)] = cookie
	}
	return out, nil
}

// Fetcher retrieves a cookie by name, reporting whether it exists. It models
// the Minecraft Cookie Request round-trip.
type Fetcher func(name string) ([]byte, bool)

// Assemble reconstructs data written by [Chunk]. It walks segments via fetch
// until a [MagicLast] segment is seen. When size >= 0 the result is trimmed to
// exactly size bytes (and it is an error to assemble fewer); when size < 0 the
// full assembled payload — including any trailing zero padding — is returned,
// capped at [MaxAssembledSize].
func Assemble(id string, size int, fetch Fetcher) ([]byte, error) {
	if err := ValidateCookieID(id); err != nil {
		return nil, err
	}
	limit := MaxAssembledSize
	if size >= 0 {
		limit = size
	}
	var out []byte
	for i := 0; ; i++ {
		name := SegmentName(id, i)
		cookie, ok := fetch(name)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrCookieMissing, name)
		}
		if len(cookie) < 2 {
			return nil, fmt.Errorf("%w: %q", ErrCookieShort, name)
		}
		magic := [2]byte{cookie[0], cookie[1]}
		out = append(out, cookie[2:]...)
		if len(out) > limit+SegmentSize {
			// Bound runaway growth even before we hit the final segment.
			out = out[:limit+SegmentSize]
		}
		switch magic {
		case MagicLast:
			if size >= 0 {
				if len(out) < size {
					return nil, fmt.Errorf("%w: have %d, want %d", ErrCookieSize, len(out), size)
				}
				return out[:size], nil
			}
			if len(out) > MaxAssembledSize {
				return out[:MaxAssembledSize], nil
			}
			return out, nil
		case MagicMore:
			continue
		default:
			return nil, fmt.Errorf("%w: %q has 0x%02x%02x", ErrCookieMagic, name, magic[0], magic[1])
		}
	}
}

// FetcherFromMap adapts a name->cookie map to a [Fetcher], convenient for tests
// and for callers that have already downloaded every cookie.
func FetcherFromMap(m map[string][]byte) Fetcher {
	return func(name string) ([]byte, bool) {
		b, ok := m[name]
		return b, ok
	}
}
