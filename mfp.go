package mfp

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
)

// ODPVersion is the constant value carried in the ODP packet "version" field.
// The specification currently fixes it at 1.
const ODPVersion uint8 = 1

// Sizes of the ed25519 primitives used throughout MCFP, re-exported for callers
// that validate lengths without importing crypto/ed25519.
const (
	// PublicKeySize is the length in bytes of a federation ed25519 public key.
	PublicKeySize = ed25519.PublicKeySize // 32
	// SeedSize is the length in bytes of the private seed defined by the spec
	// ("32 字节的 ed25519 私钥").
	SeedSize = ed25519.SeedSize // 32
	// SignatureSize is the length in bytes of an ed25519 signature.
	SignatureSize = ed25519.SignatureSize // 64
)

// PublicKey is a federation server's 32-byte ed25519 public key. It aliases
// [ed25519.PublicKey] so it can be passed directly to the standard library.
type PublicKey = ed25519.PublicKey

var (
	// ErrKeySize is returned when a key or seed has the wrong length.
	ErrKeySize = errors.New("mfp: invalid key size")
	// ErrSignatureSize is returned when a signature has the wrong length.
	ErrSignatureSize = errors.New("mfp: invalid signature size")
)

// Identity is a federation server's long-term ed25519 key pair. It is used to
// sign ODP packets, RTDP handshakes and Profile Store uploads.
//
// An Identity is safe for concurrent use; it holds only immutable key material.
type Identity struct {
	PrivateKey ed25519.PrivateKey
}

// RandomIdentity generates a fresh random Identity using crypto/rand.
func RandomIdentity() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{PrivateKey: priv}, nil
}

// IdentityFromSeed builds an Identity from a 32-byte ed25519 seed, matching the
// specification's notion of a server's private key. It returns [ErrKeySize] if
// seed is not exactly [SeedSize] bytes.
func IdentityFromSeed(seed []byte) (*Identity, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: seed is %d bytes, want %d", ErrKeySize, len(seed), SeedSize)
	}
	return &Identity{PrivateKey: ed25519.NewKeyFromSeed(seed)}, nil
}

// Public returns the federation public key derived from this Identity.
func (id *Identity) Public() PublicKey {
	return id.PrivateKey.Public().(ed25519.PublicKey)
}

// Seed returns the 32-byte seed backing this Identity. Treat it as secret.
func (id *Identity) Seed() []byte {
	return id.PrivateKey.Seed()
}

// Sign produces an ed25519 signature over message as described in
// RFC 8032 §5.1.6. The returned slice is always [SignatureSize] bytes.
func (id *Identity) Sign(message []byte) []byte {
	return ed25519.Sign(id.PrivateKey, message)
}

// Verify checks an ed25519 signature (RFC 8032 §5.1.7) of message against pub.
// It reports whether the signature is valid, returning an error only when the
// inputs are malformed (wrong key or signature length).
func Verify(pub PublicKey, message, signature []byte) (bool, error) {
	if len(pub) != PublicKeySize {
		return false, fmt.Errorf("%w: public key is %d bytes, want %d", ErrKeySize, len(pub), PublicKeySize)
	}
	if len(signature) != SignatureSize {
		return false, fmt.Errorf("%w: signature is %d bytes, want %d", ErrSignatureSize, len(signature), SignatureSize)
	}
	return ed25519.Verify(pub, message, signature), nil
}

// KeySet is the registry of known federation public keys. Verification routines
// use it to decide whether an issuer or peer "可以关联到对应被授权联邦服务器"
// (can be associated with an authorized federation server).
//
// The zero value is not usable; construct one with [NewKeySet]. A KeySet is not
// safe for concurrent mutation, but concurrent reads (Contains) are fine once
// it is populated.
type KeySet struct {
	keys map[string]PublicKey
}

// NewKeySet returns a KeySet seeded with the given public keys. Keys that are
// not [PublicKeySize] bytes are ignored.
func NewKeySet(keys ...PublicKey) *KeySet {
	s := &KeySet{keys: make(map[string]PublicKey, len(keys))}
	for _, k := range keys {
		s.Add(k)
	}
	return s
}

// Add inserts a public key into the set. Keys of the wrong length are ignored.
func (s *KeySet) Add(k PublicKey) {
	if len(k) != PublicKeySize {
		return
	}
	s.keys[string(k)] = k
}

// Remove deletes a public key from the set.
func (s *KeySet) Remove(k PublicKey) {
	delete(s.keys, string(k))
}

// Contains reports whether k is a known federation public key.
func (s *KeySet) Contains(k PublicKey) bool {
	if s == nil {
		return false
	}
	_, ok := s.keys[string(k)]
	return ok
}

// Len returns the number of keys in the set.
func (s *KeySet) Len() int { return len(s.keys) }

// Keys returns a copy of the public keys in the set, in unspecified order.
func (s *KeySet) Keys() []PublicKey {
	out := make([]PublicKey, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	return out
}
