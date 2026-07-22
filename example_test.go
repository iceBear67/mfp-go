package mfp_test

import (
	"bytes"
	"fmt"

	"github.com/icebear67/mfp-go"
)

// Identities sign and verify; a KeySet answers "is this a known federation
// server?".
func Example() {
	server, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{1}, mfp.SeedSize))
	msg := []byte("hello federation")
	sig := server.Sign(msg)

	known := mfp.NewKeySet(server.Public())
	ok, _ := mfp.Verify(server.Public(), msg, sig)

	fmt.Println("public key bytes:", len(server.Public()))
	fmt.Println("signature bytes:", len(sig))
	fmt.Println("known member:", known.Contains(server.Public()))
	fmt.Println("verified:", ok)
	// Output:
	// public key bytes: 32
	// signature bytes: 64
	// known member: true
	// verified: true
}
