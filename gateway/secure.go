package gateway

import (
	"errors"
	"fmt"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/internal/wire"
)

// VerifyTokenMagic is the constant magic number at the head of a secure-connection
// Verify Token.
const VerifyTokenMagic int32 = 18108736

// Secure-connection errors.
var (
	// ErrVerifyTokenMagic means the Verify Token magic number was wrong.
	ErrVerifyTokenMagic = errors.New("gateway: bad verify token magic")
	// ErrVerifyTokenSignature means the signature over the RSA public key did
	// not verify.
	ErrVerifyTokenSignature = errors.New("gateway: verify token signature invalid")
	// ErrServerKeyUnknown means the federation key in the Verify Token was not
	// among the keys sent via gateway_server_keys.
	ErrServerKeyUnknown = errors.New("gateway: verify token server key not in federation list")
)

// VerifyToken is the payload embedded in an [EncryptionRequest]'s Verify Token
// field by the secure-connection extension. It proves that the RSA key in the
// Encryption Request belongs to the named federation server.
type VerifyToken struct {
	// ServerKey is the ed25519 public key of the federation server the client
	// is connecting to.
	ServerKey mfp.PublicKey
	// Signature is that server's ed25519 signature over the RSA public key.
	Signature []byte
}

// BuildVerifyToken signs rsaPublicKey with identity and returns the serialized
// Verify Token bytes (magic || server key || prefixed signature).
func BuildVerifyToken(identity *mfp.Identity, rsaPublicKey []byte) []byte {
	sig := identity.Sign(rsaPublicKey)
	w := wire.NewWriter()
	w.Int32(VerifyTokenMagic)
	w.Raw(identity.Public())
	w.PrefixedBytes(sig)
	return w.Bytes()
}

// ParseVerifyToken decodes a serialized Verify Token and checks its magic.
func ParseVerifyToken(b []byte) (*VerifyToken, error) {
	r := wire.NewReader(b)
	magic, err := r.Int32()
	if err != nil {
		return nil, err
	}
	if magic != VerifyTokenMagic {
		return nil, fmt.Errorf("%w: got 0x%08x", ErrVerifyTokenMagic, uint32(magic))
	}
	serverKey, err := r.Bytes(mfp.PublicKeySize)
	if err != nil {
		return nil, err
	}
	sig, err := r.PrefixedBytes()
	if err != nil {
		return nil, err
	}
	return &VerifyToken{ServerKey: serverKey, Signature: sig}, nil
}

// Verify checks that the token's signature covers rsaPublicKey and, when
// federation is non-nil, that the token's server key is a known federation key.
func (t *VerifyToken) Verify(rsaPublicKey []byte, federation *mfp.KeySet) error {
	if federation != nil && !federation.Contains(t.ServerKey) {
		return ErrServerKeyUnknown
	}
	ok, err := mfp.Verify(t.ServerKey, rsaPublicKey, t.Signature)
	if err != nil {
		return err
	}
	if !ok {
		return ErrVerifyTokenSignature
	}
	return nil
}

// EncryptionRequest holds the secure-connection-relevant fields of a Login
// Encryption Request. Server Id is always empty and Should Authenticate is
// always false, so they are not stored.
type EncryptionRequest struct {
	// PublicKey is the server's RSA public key (the "sk1" of the spec).
	PublicKey []byte
	// VerifyToken is the serialized [VerifyToken].
	VerifyToken []byte
}

// BuildEncryptionRequest constructs a secure-connection Encryption Request:
// it signs rsaPublicKey with identity to form the Verify Token.
func BuildEncryptionRequest(identity *mfp.Identity, rsaPublicKey []byte) EncryptionRequest {
	return EncryptionRequest{
		PublicKey:   rsaPublicKey,
		VerifyToken: BuildVerifyToken(identity, rsaPublicKey),
	}
}

// Marshal encodes the Encryption Request packet body:
// Server Id (empty String) || Public Key || Verify Token || Should Authenticate (false).
func (r EncryptionRequest) Marshal() []byte {
	w := wire.NewWriter()
	w.String("") // Server Id: always empty
	w.PrefixedBytes(r.PublicKey)
	w.PrefixedBytes(r.VerifyToken)
	w.Bool(false) // Should Authenticate: always false
	return w.Bytes()
}

// ParseEncryptionRequest decodes an Encryption Request packet body.
func ParseEncryptionRequest(b []byte) (*EncryptionRequest, error) {
	r := wire.NewReader(b)
	if _, err := r.String(); err != nil { // Server Id (ignored)
		return nil, err
	}
	pub, err := r.PrefixedBytes()
	if err != nil {
		return nil, err
	}
	token, err := r.PrefixedBytes()
	if err != nil {
		return nil, err
	}
	if _, err := r.Bool(); err != nil { // Should Authenticate (ignored)
		return nil, err
	}
	return &EncryptionRequest{PublicKey: pub, VerifyToken: token}, nil
}

// VerifySecureConnection performs the client-side check: it parses the Verify
// Token, checks the magic, verifies the signature over the request's RSA public
// key, and confirms the server key is in the federation list. It returns the
// parsed token on success.
func VerifySecureConnection(req *EncryptionRequest, federation *mfp.KeySet) (*VerifyToken, error) {
	token, err := ParseVerifyToken(req.VerifyToken)
	if err != nil {
		return nil, err
	}
	if err := token.Verify(req.PublicKey, federation); err != nil {
		return nil, err
	}
	return token, nil
}
