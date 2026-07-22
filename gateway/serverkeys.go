package gateway

import (
	"errors"
	"fmt"

	"github.com/icebear67/mfp-go"
)

// ServerKeysChannel is the Clientbound Plugin Message channel (Configuration)
// used to send the list of federation server public keys to a client.
const ServerKeysChannel = "mcfp:gateway_server_keys"

// ErrServerKeysLength means a gateway_server_keys payload length is not a
// multiple of the 32-byte key size.
var ErrServerKeysLength = errors.New("gateway: server keys payload length not a multiple of 32")

// EncodeServerKeys concatenates the federation public keys into a
// gateway_server_keys payload. Every key must be [mfp.PublicKeySize] bytes.
func EncodeServerKeys(keys []mfp.PublicKey) ([]byte, error) {
	out := make([]byte, 0, len(keys)*mfp.PublicKeySize)
	for i, k := range keys {
		if len(k) != mfp.PublicKeySize {
			return nil, fmt.Errorf("%w: key %d is %d bytes", mfp.ErrKeySize, i, len(k))
		}
		out = append(out, k...)
	}
	return out, nil
}

// DecodeServerKeys splits a gateway_server_keys payload into 32-byte public
// keys. An empty payload yields no keys; a length that is not a multiple of 32
// is rejected with [ErrServerKeysLength].
func DecodeServerKeys(payload []byte) ([]mfp.PublicKey, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	if len(payload)%mfp.PublicKeySize != 0 {
		return nil, fmt.Errorf("%w: %d bytes", ErrServerKeysLength, len(payload))
	}
	n := len(payload) / mfp.PublicKeySize
	keys := make([]mfp.PublicKey, n)
	for i := 0; i < n; i++ {
		key := make([]byte, mfp.PublicKeySize)
		copy(key, payload[i*mfp.PublicKeySize:(i+1)*mfp.PublicKeySize])
		keys[i] = key
	}
	return keys, nil
}
