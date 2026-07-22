package gateway_test

import (
	"bytes"
	"fmt"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/gateway"
)

// A federation server builds a secure-connection Encryption Request; a client
// Mod that received the gateway_server_keys list verifies it.
func Example() {
	server, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{3}, mfp.SeedSize))
	rsaPublicKey := []byte("DER-encoded-RSA-public-key")

	// Client learned the federation keys via mcfp:gateway_server_keys.
	payload, _ := gateway.EncodeServerKeys([]mfp.PublicKey{server.Public()})
	federationKeys, _ := gateway.DecodeServerKeys(payload)
	federation := mfp.NewKeySet(federationKeys...)

	// Server side.
	request := gateway.BuildEncryptionRequest(server, rsaPublicKey)

	// Client side.
	token, err := gateway.VerifySecureConnection(&request, federation)

	fmt.Println("verify:", err)
	fmt.Println("server key matches:", bytes.Equal(token.ServerKey, server.Public()))
	// Output:
	// verify: <nil>
	// server key matches: true
}
