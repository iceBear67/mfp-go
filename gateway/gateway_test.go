package gateway_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/gateway"
)

func TestServerKeysRoundTrip(t *testing.T) {
	var ids []mfp.PublicKey
	for i := 0; i < 3; i++ {
		id, _ := mfp.RandomIdentity()
		ids = append(ids, id.Public())
	}
	payload, err := gateway.EncodeServerKeys(ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload)%32 != 0 || len(payload) != 96 {
		t.Fatalf("payload len %d", len(payload))
	}
	got, err := gateway.DecodeServerKeys(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("decoded %d keys", len(got))
	}
	for i := range ids {
		if !bytes.Equal(got[i], ids[i]) {
			t.Fatalf("key %d mismatch", i)
		}
	}

	if _, err := gateway.DecodeServerKeys([]byte{1, 2, 3}); !errors.Is(err, gateway.ErrServerKeysLength) {
		t.Fatalf("want ErrServerKeysLength, got %v", err)
	}
	if keys, err := gateway.DecodeServerKeys(nil); err != nil || keys != nil {
		t.Fatalf("empty payload: keys=%v err=%v", keys, err)
	}
}

func TestSecureConnectionRoundTrip(t *testing.T) {
	server, _ := mfp.RandomIdentity()
	rsaPub := bytes.Repeat([]byte{0xAB}, 162) // stand-in for a DER RSA public key

	req := gateway.BuildEncryptionRequest(server, rsaPub)
	raw := req.Marshal()

	parsed, err := gateway.ParseEncryptionRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.PublicKey, rsaPub) {
		t.Fatal("public key mismatch")
	}

	federation := mfp.NewKeySet(server.Public())
	token, err := gateway.VerifySecureConnection(parsed, federation)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !bytes.Equal(token.ServerKey, server.Public()) {
		t.Fatal("server key mismatch")
	}

	// Server key not in federation list.
	if _, err := gateway.VerifySecureConnection(parsed, mfp.NewKeySet()); !errors.Is(err, gateway.ErrServerKeyUnknown) {
		t.Fatalf("want ErrServerKeyUnknown, got %v", err)
	}

	// Tampered RSA key breaks the signature.
	tampered := &gateway.EncryptionRequest{PublicKey: append(bytes.Clone(rsaPub), 0), VerifyToken: parsed.VerifyToken}
	if _, err := gateway.VerifySecureConnection(tampered, federation); !errors.Is(err, gateway.ErrVerifyTokenSignature) {
		t.Fatalf("want ErrVerifyTokenSignature, got %v", err)
	}

	// Corrupted magic.
	bad := bytes.Clone(parsed.VerifyToken)
	bad[0] ^= 0xFF
	if _, err := gateway.ParseVerifyToken(bad); !errors.Is(err, gateway.ErrVerifyTokenMagic) {
		t.Fatalf("want ErrVerifyTokenMagic, got %v", err)
	}
}

func TestGatewayProfileJSON(t *testing.T) {
	ts := int64(1_700_000_000)
	p := gateway.GatewayProfile{LastJoinedAt: &ts, Server: "survival-1"}
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := gateway.ParseGatewayProfile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastJoinedAt == nil || *got.LastJoinedAt != ts || got.Server != "survival-1" {
		t.Fatalf("profile mismatch: %+v", got)
	}
	// Empty profile omits both fields.
	empty, _ := gateway.GatewayProfile{}.Marshal()
	if string(empty) != "{}" {
		t.Fatalf("empty profile = %s", empty)
	}
}
