package pip_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/odp"
	"github.com/icebear67/mfp-go/pip"
)

func TestProfileRoundTrip(t *testing.T) {
	guarantor, _ := mfp.RandomIdentity()
	extData := bytes.Repeat([]byte{0x11}, 4096)
	prof := &pip.PlayerProfile{
		Name:    "Notch",
		Texture: []byte("skin"),
		Extensions: map[string]pip.ExtensionSignature{
			"pip:inventory": pip.SignExtension(guarantor, extData),
		},
	}
	raw, err := prof.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := pip.ParsePlayerProfile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Notch" || !bytes.Equal(got.Texture, []byte("skin")) || got.Cape != nil {
		t.Fatalf("profile mismatch: %+v", got)
	}
	ext, ok := got.Extensions["pip:inventory"]
	if !ok {
		t.Fatal("missing extension")
	}
	if err := ext.Verify(extData, mfp.NewKeySet(guarantor.Public())); err != nil {
		t.Fatalf("ext verify: %v", err)
	}
	// Tampered data must fail.
	if err := ext.Verify(append(extData, 0), mfp.NewKeySet(guarantor.Public())); !errors.Is(err, pip.ErrExtSize) {
		t.Fatalf("want ErrExtSize, got %v", err)
	}
}

func TestMarshalDeterministic(t *testing.T) {
	g, _ := mfp.RandomIdentity()
	prof := &pip.PlayerProfile{
		Name: "A",
		Extensions: map[string]pip.ExtensionSignature{
			"z:one": pip.SignExtension(g, []byte("1")),
			"a:two": pip.SignExtension(g, []byte("2")),
		},
	}
	a, _ := prof.Marshal()
	b, _ := prof.Marshal()
	if !bytes.Equal(a, b) {
		t.Fatal("encoding not deterministic")
	}
}

func TestRedirectionTokenIssueVerify(t *testing.T) {
	gateway, _ := mfp.RandomIdentity()
	dest, _ := mfp.RandomIdentity()
	now := time.Unix(1_700_000_000, 0)

	tok, err := pip.Issue(gateway, pip.TokenParams{
		Target:  dest.Public(),
		Subject: []byte("uuid-bytes-16..."),
		Profile: &pip.PlayerProfile{Name: "Steve"},
		Time:    now.Add(-time.Minute),
		Until:   now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tok.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := pip.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Profile.Name != "Steve" {
		t.Fatalf("profile name = %q", parsed.Profile.Name)
	}

	params := pip.VerifyParams{
		Recipient: dest,
		Known:     mfp.NewKeySet(gateway.Public()),
		Replay:    odp.NewMemoryReplayGuard(),
		Now:       func() time.Time { return now },
	}
	if err := parsed.Verify(params); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Wrong recipient must fail the target check.
	other, _ := mfp.RandomIdentity()
	if err := parsed.Verify(pip.VerifyParams{
		Recipient: other,
		Known:     mfp.NewKeySet(gateway.Public()),
		Now:       func() time.Time { return now },
	}); !errors.Is(err, odp.ErrWrongTarget) {
		t.Fatalf("want ErrWrongTarget, got %v", err)
	}
	// Missing recipient is a usage error.
	if err := parsed.Verify(pip.VerifyParams{Known: mfp.NewKeySet(gateway.Public())}); !errors.Is(err, pip.ErrNoRecipient) {
		t.Fatalf("want ErrNoRecipient, got %v", err)
	}
}

func TestCookieChunkAssemble(t *testing.T) {
	for _, size := range []int{0, 1, 100, pip.SegmentSize, pip.SegmentSize + 1, 3*pip.SegmentSize - 7} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i%251 + 1) // avoid zero so padding is distinguishable
		}
		cookies, err := pip.Chunk("pip:inventory", data)
		if err != nil {
			t.Fatalf("chunk size %d: %v", size, err)
		}
		// Every cookie must be exactly 5 KiB.
		for name, c := range cookies {
			if len(c) != 2+pip.SegmentSize {
				t.Fatalf("cookie %q size = %d, want %d", name, len(c), 2+pip.SegmentSize)
			}
		}
		got, err := pip.Assemble("pip:inventory", size, pip.FetcherFromMap(cookies))
		if err != nil {
			t.Fatalf("assemble size %d: %v", size, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("assemble size %d mismatch: got %d bytes", size, len(got))
		}
	}
}

func TestCookieIDValidation(t *testing.T) {
	valid := []string{"pip:texture", "ns.sub:a/b_c", "a-b:c"}
	for _, id := range valid {
		if err := pip.ValidateCookieID(id); err != nil {
			t.Errorf("expected %q valid: %v", id, err)
		}
	}
	invalid := []string{"nocolon", "UP:low", "ns:has-dash", "ns:", ":val"}
	for _, id := range invalid {
		if err := pip.ValidateCookieID(id); err == nil {
			t.Errorf("expected %q invalid", id)
		}
	}
}

func TestAssembleUnknownSizeSelfTerminating(t *testing.T) {
	// A profile encoded then padded through cookies should decode back even
	// without a known size, because MessagePack is self-terminating.
	prof := &pip.PlayerProfile{Name: "Alex", Cape: []byte("cape-data")}
	raw, _ := prof.Marshal()
	cookies, _ := pip.Chunk("pip:profile", raw)
	assembled, err := pip.Assemble("pip:profile", -1, pip.FetcherFromMap(cookies))
	if err != nil {
		t.Fatal(err)
	}
	got, err := pip.ParsePlayerProfile(assembled)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Alex" || !bytes.Equal(got.Cape, []byte("cape-data")) {
		t.Fatalf("decoded profile mismatch: %+v", got)
	}
}
