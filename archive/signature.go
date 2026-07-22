package archive

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/icebear67/mfp-go"
)

// DefaultMaxSkew bounds how far an X-Signature timestamp may deviate from the
// verifier's clock when none is specified.
const DefaultMaxSkew = 5 * time.Minute

// Signature errors.
var (
	// ErrSignatureFormat means the X-Signature header was not the expected
	// three dash-separated fields.
	ErrSignatureFormat = errors.New("archive: malformed X-Signature")
	// ErrSignatureInvalid means the signature did not verify against the data.
	ErrSignatureInvalid = errors.New("archive: invalid X-Signature")
	// ErrSignatureStale means the X-Signature timestamp was outside the allowed
	// skew.
	ErrSignatureStale = errors.New("archive: X-Signature timestamp out of range")
	// ErrSignatureUnknownKey means the signing key is not a known federation key.
	ErrSignatureUnknownKey = errors.New("archive: X-Signature from unknown key")
)

// signedMessage is now(8-byte big-endian) || data.
func signedMessage(unix int64, data []byte) []byte {
	msg := make([]byte, 8, 8+len(data))
	binary.BigEndian.PutUint64(msg, uint64(unix))
	return append(msg, data...)
}

// BuildXSignature produces the X-Signature header value for data, of the form
//
//	<now>-<base64(signature)>-<base64(publicKey)>
//
// where the signature covers now(8-byte big-endian) || data.
func BuildXSignature(identity *mfp.Identity, data []byte, now time.Time) string {
	unix := now.Unix()
	sig := identity.Sign(signedMessage(unix, data))
	return fmt.Sprintf("%d-%s-%s",
		unix,
		base64.StdEncoding.EncodeToString(sig),
		base64.StdEncoding.EncodeToString(identity.Public()),
	)
}

// XSignature is a parsed X-Signature header.
type XSignature struct {
	Time      int64
	Signature []byte
	PublicKey mfp.PublicKey
}

// ParseXSignature splits and base64-decodes an X-Signature header. It does not
// verify the signature; call [XSignature.Verify].
func ParseXSignature(header string) (*XSignature, error) {
	parts := strings.SplitN(header, "-", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 fields", ErrSignatureFormat)
	}
	unix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: bad timestamp: %v", ErrSignatureFormat, err)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature b64: %v", ErrSignatureFormat, err)
	}
	pub, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: bad public key b64: %v", ErrSignatureFormat, err)
	}
	return &XSignature{Time: unix, Signature: sig, PublicKey: pub}, nil
}

// Verify checks the signature over data and the timestamp freshness. When known
// is non-nil the signing key must be a member. A zero maxSkew uses
// [DefaultMaxSkew].
func (x *XSignature) Verify(data []byte, known *mfp.KeySet, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	if known != nil && !known.Contains(x.PublicKey) {
		return ErrSignatureUnknownKey
	}
	skew := now.Unix() - x.Time
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(maxSkew/time.Second) {
		return ErrSignatureStale
	}
	ok, err := mfp.Verify(x.PublicKey, signedMessage(x.Time, data), x.Signature)
	if err != nil {
		return err
	}
	if !ok {
		return ErrSignatureInvalid
	}
	return nil
}

// VerifyUpload is a server-side convenience: it parses header and verifies it
// against body. Returns the parsed signature on success.
func VerifyUpload(header string, body []byte, known *mfp.KeySet, now time.Time, maxSkew time.Duration) (*XSignature, error) {
	x, err := ParseXSignature(header)
	if err != nil {
		return nil, err
	}
	if err := x.Verify(body, known, now, maxSkew); err != nil {
		return nil, err
	}
	return x, nil
}
