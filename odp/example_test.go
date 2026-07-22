package odp_test

import (
	"bytes"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/odp"
)

// Seal an ODP packet, encode it, then decode and verify it. A second
// verification with the same replay guard is rejected because ODP packets are
// single-use.
func Example() {
	issuer, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{1}, mfp.SeedSize))
	recipient, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{2}, mfp.SeedSize))
	now := time.Unix(1_700_000_000, 0)

	packet, _ := odp.Seal(issuer, odp.Content{
		Target:  recipient.Public(),
		Time:    now.Add(-time.Minute),
		Until:   now.Add(time.Hour),
		Action:  "ticket",
		Subject: []byte("player-uuid"),
		Data:    []byte("payload"),
	})

	wire, _ := packet.Marshal()
	decoded, _ := odp.Unmarshal(wire)

	opts := odp.VerifyOptions{
		Known:     mfp.NewKeySet(issuer.Public()),
		Replay:    odp.NewMemoryReplayGuard(),
		Recipient: recipient.Public(),
		Now:       func() time.Time { return now },
	}
	fmt.Println("action:", decoded.Action)
	fmt.Println("first verify:", decoded.Verify(opts))
	fmt.Println("second verify:", decoded.Verify(opts))
	// Output:
	// action: ticket
	// first verify: <nil>
	// second verify: odp: replayed packet
}
