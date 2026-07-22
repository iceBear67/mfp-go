package rtdp

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// Sizes of the derived key material.
const (
	aesKeySize   = 32 // AES-256
	ivPrefixSize = 8  // per-direction nonce prefix
	seqSize      = 4  // Int32 sequence number appended to the nonce
	nonceSize    = ivPrefixSize + seqSize
	tagSize      = 16 // AES-GCM authentication tag
	expandLen    = aesKeySize + ivPrefixSize
)

// HKDF info strings, one per direction, exactly as in the specification.
var (
	infoClient = []byte("rdp client")
	infoServer = []byte("rdp server")
)

// DirectionKeys holds the AES-256 key and IV prefix for one direction of a
// session. The client encrypts with the client keys and decrypts the server
// keys; the server does the reverse.
type DirectionKeys struct {
	AESKey   []byte // 32 bytes
	IVPrefix []byte // 8 bytes
}

// SessionKeys is the full set of keys derived from a shared secret.
type SessionKeys struct {
	Client DirectionKeys
	Server DirectionKeys
}

// DeriveKeys derives the per-direction AES-256-GCM keys from an X25519 shared
// secret using HKDF-SHA-256, as documented in the package overview:
//
//	PRK = HKDF-Extract(salt=0, sharedSecret)
//	client_AES_key(32) || client_IV_prefix(8) = HKDF-Expand(PRK, "rdp client", 40)
//	server_AES_key(32) || server_IV_prefix(8) = HKDF-Expand(PRK, "rdp server", 40)
func DeriveKeys(sharedSecret []byte) (SessionKeys, error) {
	prk, err := hkdf.Extract(sha256.New, sharedSecret, nil)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("rtdp: hkdf extract: %w", err)
	}
	client, err := hkdf.Expand(sha256.New, prk, string(infoClient), expandLen)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("rtdp: hkdf expand client: %w", err)
	}
	server, err := hkdf.Expand(sha256.New, prk, string(infoServer), expandLen)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("rtdp: hkdf expand server: %w", err)
	}
	return SessionKeys{
		Client: DirectionKeys{AESKey: client[:aesKeySize], IVPrefix: client[aesKeySize:expandLen]},
		Server: DirectionKeys{AESKey: server[:aesKeySize], IVPrefix: server[aesKeySize:expandLen]},
	}, nil
}

// generateEphemeral returns a fresh X25519 ephemeral key pair. The public key
// bytes equal X25519(private, 9) per RFC 7748.
func generateEphemeral() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// ecdhShared computes the X25519 shared secret between our ephemeral private
// key and the peer's ephemeral public key bytes.
func ecdhShared(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("rtdp: invalid peer ephemeral key: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("rtdp: ecdh: %w", err)
	}
	return secret, nil
}
