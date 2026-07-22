package wire

import (
	"bytes"
	"testing"
)

func TestVarIntKnownVectors(t *testing.T) {
	// Vectors from the Minecraft protocol documentation.
	cases := []struct {
		v   int32
		enc []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{127, []byte{0x7f}},
		{128, []byte{0x80, 0x01}},
		{255, []byte{0xff, 0x01}},
		{25565, []byte{0xdd, 0xc7, 0x01}},
		{2147483647, []byte{0xff, 0xff, 0xff, 0xff, 0x07}},
		{-1, []byte{0xff, 0xff, 0xff, 0xff, 0x0f}},
		{-2147483648, []byte{0x80, 0x80, 0x80, 0x80, 0x08}},
	}
	for _, c := range cases {
		got := AppendVarInt(nil, c.v)
		if !bytes.Equal(got, c.enc) {
			t.Errorf("AppendVarInt(%d) = % x, want % x", c.v, got, c.enc)
		}
		r := NewReader(got)
		if v, err := r.VarInt(); err != nil || v != c.v {
			t.Errorf("VarInt round-trip %d: got %d err %v", c.v, v, err)
		}
		if v, err := ReadVarInt(bytes.NewReader(got)); err != nil || v != c.v {
			t.Errorf("ReadVarInt stream %d: got %d err %v", c.v, v, err)
		}
	}
}

func TestVarInt64RoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 2147483647, 9223372036854775807, -1, -9223372036854775808} {
		got := AppendVarInt64(nil, v)
		r := NewReader(got)
		if x, err := r.VarInt64(); err != nil || x != v {
			t.Errorf("VarInt64 round-trip %d: got %d err %v", v, x, err)
		}
	}
}

func TestWriterReaderRoundTrip(t *testing.T) {
	w := NewWriter()
	w.String("redirect")
	w.PrefixedBytes([]byte{1, 2, 3, 4})
	w.VarInt(42)
	w.Int32(-7)
	w.Int64(1 << 40)
	w.Uint16(0xbeef)
	w.Bool(true)
	w.Raw([]byte{0xaa, 0xbb})

	r := NewReader(w.Bytes())
	if s, _ := r.String(); s != "redirect" {
		t.Fatalf("string mismatch: %q", s)
	}
	if b, _ := r.PrefixedBytes(); !bytes.Equal(b, []byte{1, 2, 3, 4}) {
		t.Fatalf("prefixed bytes mismatch: % x", b)
	}
	if v, _ := r.VarInt(); v != 42 {
		t.Fatalf("varint mismatch: %d", v)
	}
	if v, _ := r.Int32(); v != -7 {
		t.Fatalf("int32 mismatch: %d", v)
	}
	if v, _ := r.Int64(); v != 1<<40 {
		t.Fatalf("int64 mismatch: %d", v)
	}
	if v, _ := r.Uint16(); v != 0xbeef {
		t.Fatalf("uint16 mismatch: %x", v)
	}
	if v, _ := r.Bool(); !v {
		t.Fatalf("bool mismatch")
	}
	if b := r.Rest(); !bytes.Equal(b, []byte{0xaa, 0xbb}) {
		t.Fatalf("rest mismatch: % x", b)
	}
}

func TestShortReads(t *testing.T) {
	r := NewReader([]byte{0x02, 0x01}) // says 2 bytes, only 1 present
	if _, err := r.PrefixedBytes(); err != ErrShortBuffer {
		t.Fatalf("want ErrShortBuffer, got %v", err)
	}
}
