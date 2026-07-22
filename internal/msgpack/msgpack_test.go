package msgpack

import (
	"bytes"
	"testing"
)

func enc(fn func(e *Encoder)) []byte {
	var b bytes.Buffer
	e := NewEncoder(&b)
	fn(e)
	if e.Err() != nil {
		panic(e.Err())
	}
	return b.Bytes()
}

func TestUintCanonicalWidths(t *testing.T) {
	cases := []struct {
		v    uint64
		want []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0xcc, 0x80}},
		{255, []byte{0xcc, 0xff}},
		{256, []byte{0xcd, 0x01, 0x00}},
		{65535, []byte{0xcd, 0xff, 0xff}},
		{65536, []byte{0xce, 0x00, 0x01, 0x00, 0x00}},
		{1 << 32, []byte{0xcf, 0, 0, 0, 1, 0, 0, 0, 0}},
	}
	for _, c := range cases {
		got := enc(func(e *Encoder) { e.EncodeUint(c.v) })
		if !bytes.Equal(got, c.want) {
			t.Errorf("EncodeUint(%d) = % x, want % x", c.v, got, c.want)
		}
		d := NewDecoder(got)
		if u, err := d.DecodeUint(); err != nil || u != c.v {
			t.Errorf("DecodeUint round-trip %d: got %d err %v", c.v, u, err)
		}
	}
}

func TestIntNegative(t *testing.T) {
	for _, v := range []int64{-1, -32, -33, -128, -129, -32768, -32769, -2147483648, -2147483649} {
		got := enc(func(e *Encoder) { e.EncodeInt(v) })
		d := NewDecoder(got)
		if x, err := d.DecodeInt(); err != nil || x != v {
			t.Errorf("Int round-trip %d: got %d err %v", v, x, err)
		}
	}
}

func TestStrBinRoundTrip(t *testing.T) {
	strs := []string{"", "a", "redirect", string(make([]byte, 40)), string(make([]byte, 1000))}
	for _, s := range strs {
		got := enc(func(e *Encoder) { e.EncodeStr(s) })
		d := NewDecoder(got)
		if x, err := d.DecodeStr(); err != nil || x != s {
			t.Errorf("Str round-trip len %d: err %v", len(s), err)
		}
	}
	bins := [][]byte{{}, {1, 2, 3}, make([]byte, 300), make([]byte, 70000)}
	for _, b := range bins {
		got := enc(func(e *Encoder) { e.EncodeBin(b) })
		d := NewDecoder(got)
		if x, err := d.DecodeBin(); err != nil || !bytes.Equal(x, b) {
			t.Errorf("Bin round-trip len %d: err %v", len(b), err)
		}
	}
}

func TestMapRoundTrip(t *testing.T) {
	got := enc(func(e *Encoder) {
		e.EncodeMapLen(2)
		e.EncodeStr("version")
		e.EncodeUint(1)
		e.EncodeStr("action")
		e.EncodeStr("redirect")
	})
	d := NewDecoder(got)
	n, err := d.DecodeMapLen()
	if err != nil || n != 2 {
		t.Fatalf("map len = %d err %v", n, err)
	}
	k1, _ := d.DecodeStr()
	v1, _ := d.DecodeUint()
	k2, _ := d.DecodeStr()
	v2, _ := d.DecodeStr()
	if k1 != "version" || v1 != 1 || k2 != "action" || v2 != "redirect" {
		t.Fatalf("unexpected decode: %q=%d %q=%q", k1, v1, k2, v2)
	}
	if d.Remaining() != 0 {
		t.Fatalf("remaining %d", d.Remaining())
	}
}

func TestTypeAndSkip(t *testing.T) {
	got := enc(func(e *Encoder) {
		e.EncodeMapLen(1)
		e.EncodeStr("k")
		e.EncodeArrayLen(2)
		e.EncodeBool(true)
		e.EncodeNil()
	})
	d := NewDecoder(got)
	if err := d.Skip(); err != nil {
		t.Fatalf("skip: %v", err)
	}
	if d.Remaining() != 0 {
		t.Fatalf("remaining after skip: %d", d.Remaining())
	}
}

func TestShortBuffer(t *testing.T) {
	d := NewDecoder([]byte{0xcc}) // uint8 prefix but no payload
	if _, err := d.DecodeUint(); err != ErrShortBuffer {
		t.Fatalf("want ErrShortBuffer, got %v", err)
	}
}
