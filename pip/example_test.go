package pip_test

import (
	"bytes"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/pip"
)

// Issue a Redirection Token, carry it through the Cookie channel, then assemble,
// parse and verify it on the destination server.
func Example() {
	gateway, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{7}, mfp.SeedSize))
	destination, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{8}, mfp.SeedSize))
	now := time.Unix(1_700_000_000, 0)

	token, _ := pip.Issue(gateway, pip.TokenParams{
		Target:  destination.Public(),
		Subject: []byte("player-uuid"),
		Profile: &pip.PlayerProfile{Name: "Steve"},
		Time:    now.Add(-time.Minute),
		Until:   now.Add(time.Minute),
	})

	// Source server: encode the token and split it across client cookies.
	encoded, _ := token.Marshal()
	cookies, _ := pip.Chunk("pip:redirect", encoded)

	// Destination server: reassemble the cookies and verify the token.
	assembled, _ := pip.Assemble("pip:redirect", -1, pip.FetcherFromMap(cookies))
	parsed, _ := pip.Parse(assembled)
	err := parsed.Verify(pip.VerifyParams{
		Recipient: destination,
		Known:     mfp.NewKeySet(gateway.Public()),
		Now:       func() time.Time { return now },
	})

	fmt.Println("cookies:", len(cookies))
	fmt.Println("player:", parsed.Profile.Name)
	fmt.Println("verify:", err)
	// Output:
	// cookies: 1
	// player: Steve
	// verify: <nil>
}
