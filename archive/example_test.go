package archive_test

import (
	"bytes"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/archive"
)

// Build an X-Signature for an upload body and verify it as the server would.
func ExampleBuildXSignature() {
	uploader, _ := mfp.IdentityFromSeed(bytes.Repeat([]byte{9}, mfp.SeedSize))
	body := []byte(`{"server":"survival-1"}`)
	now := time.Unix(1_700_000_000, 0)

	header := archive.BuildXSignature(uploader, body, now)

	// Server side: parse and verify against the request body.
	sig, err := archive.VerifyUpload(header, body, mfp.NewKeySet(uploader.Public()), now, time.Minute)

	fmt.Println("timestamp:", sig.Time)
	fmt.Println("verify:", err)
	// Output:
	// timestamp: 1700000000
	// verify: <nil>
}
