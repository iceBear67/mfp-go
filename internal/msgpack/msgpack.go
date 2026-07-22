// Package msgpack implements the small, canonical subset of MessagePack that the
// MCFP specification relies on: nil, booleans, unsigned/signed integers, str,
// bin, arrays and maps.
//
// It is intentionally not a general-purpose library. Two properties matter for
// the protocol and are guaranteed here:
//
//   - Encoding is canonical: integers are written with the smallest format that
//     represents them (positive fixint, then uint8/16/32/64, likewise for
//     negatives). This is what mainstream MessagePack libraries emit by default,
//     which keeps signatures over encoded structures (e.g. a PlayerProfile)
//     reproducible across implementations.
//   - Decoding is permissive about integer width (a value encoded as uint32 by a
//     peer decodes fine even where the spec table names uint8), because the
//     MessagePack wire type carries the width.
package msgpack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Type classifies the next value in a decoder stream.
type Type int

const (
	Invalid Type = iota
	Nil
	Bool
	Uint // non-negative integer
	Int  // negative integer
	Str
	Bin
	Array
	Map
)

func (t Type) String() string {
	switch t {
	case Nil:
		return "nil"
	case Bool:
		return "bool"
	case Uint:
		return "uint"
	case Int:
		return "int"
	case Str:
		return "str"
	case Bin:
		return "bin"
	case Array:
		return "array"
	case Map:
		return "map"
	default:
		return "invalid"
	}
}

// ErrShortBuffer is returned by the decoder when the input ends prematurely.
var ErrShortBuffer = errors.New("msgpack: unexpected end of input")

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

// Encoder writes canonical MessagePack to an underlying writer, remembering the
// first error encountered so call sites can batch writes and check once.
type Encoder struct {
	w   io.Writer
	err error
	buf [9]byte
}

// NewEncoder returns an Encoder writing to w.
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w} }

// Err returns the first error encountered while encoding, if any.
func (e *Encoder) Err() error { return e.err }

func (e *Encoder) emit(b []byte) {
	if e.err != nil {
		return
	}
	_, e.err = e.w.Write(b)
}

func (e *Encoder) emitByte(b byte) {
	e.buf[0] = b
	e.emit(e.buf[:1])
}

// EncodeNil writes a nil.
func (e *Encoder) EncodeNil() { e.emitByte(0xc0) }

// EncodeBool writes a boolean.
func (e *Encoder) EncodeBool(v bool) {
	if v {
		e.emitByte(0xc3)
	} else {
		e.emitByte(0xc2)
	}
}

// EncodeUint writes a non-negative integer using the smallest format.
func (e *Encoder) EncodeUint(v uint64) {
	switch {
	case v <= 0x7f:
		e.emitByte(byte(v))
	case v <= 0xff:
		e.buf[0], e.buf[1] = 0xcc, byte(v)
		e.emit(e.buf[:2])
	case v <= 0xffff:
		e.buf[0] = 0xcd
		binary.BigEndian.PutUint16(e.buf[1:], uint16(v))
		e.emit(e.buf[:3])
	case v <= 0xffffffff:
		e.buf[0] = 0xce
		binary.BigEndian.PutUint32(e.buf[1:], uint32(v))
		e.emit(e.buf[:5])
	default:
		e.buf[0] = 0xcf
		binary.BigEndian.PutUint64(e.buf[1:], v)
		e.emit(e.buf[:9])
	}
}

// EncodeInt writes a signed integer using the smallest format. Non-negative
// values are delegated to [Encoder.EncodeUint].
func (e *Encoder) EncodeInt(v int64) {
	if v >= 0 {
		e.EncodeUint(uint64(v))
		return
	}
	switch {
	case v >= -32:
		e.emitByte(byte(0xe0 | (v + 32)))
	case v >= -128:
		e.buf[0], e.buf[1] = 0xd0, byte(int8(v))
		e.emit(e.buf[:2])
	case v >= -32768:
		e.buf[0] = 0xd1
		binary.BigEndian.PutUint16(e.buf[1:], uint16(int16(v)))
		e.emit(e.buf[:3])
	case v >= -2147483648:
		e.buf[0] = 0xd2
		binary.BigEndian.PutUint32(e.buf[1:], uint32(int32(v)))
		e.emit(e.buf[:5])
	default:
		e.buf[0] = 0xd3
		binary.BigEndian.PutUint64(e.buf[1:], uint64(v))
		e.emit(e.buf[:9])
	}
}

// EncodeStr writes a UTF-8 string.
func (e *Encoder) EncodeStr(s string) {
	n := len(s)
	switch {
	case n <= 31:
		e.emitByte(byte(0xa0 | n))
	case n <= 0xff:
		e.buf[0], e.buf[1] = 0xd9, byte(n)
		e.emit(e.buf[:2])
	case n <= 0xffff:
		e.buf[0] = 0xda
		binary.BigEndian.PutUint16(e.buf[1:], uint16(n))
		e.emit(e.buf[:3])
	default:
		e.buf[0] = 0xdb
		binary.BigEndian.PutUint32(e.buf[1:], uint32(n))
		e.emit(e.buf[:5])
	}
	e.emit([]byte(s))
}

// EncodeBin writes a binary blob (bin family).
func (e *Encoder) EncodeBin(b []byte) {
	n := len(b)
	switch {
	case n <= 0xff:
		e.buf[0], e.buf[1] = 0xc4, byte(n)
		e.emit(e.buf[:2])
	case n <= 0xffff:
		e.buf[0] = 0xc5
		binary.BigEndian.PutUint16(e.buf[1:], uint16(n))
		e.emit(e.buf[:3])
	default:
		e.buf[0] = 0xc6
		binary.BigEndian.PutUint32(e.buf[1:], uint32(n))
		e.emit(e.buf[:5])
	}
	e.emit(b)
}

// EncodeArrayLen writes an array header announcing n elements.
func (e *Encoder) EncodeArrayLen(n int) {
	switch {
	case n <= 15:
		e.emitByte(byte(0x90 | n))
	case n <= 0xffff:
		e.buf[0] = 0xdc
		binary.BigEndian.PutUint16(e.buf[1:], uint16(n))
		e.emit(e.buf[:3])
	default:
		e.buf[0] = 0xdd
		binary.BigEndian.PutUint32(e.buf[1:], uint32(n))
		e.emit(e.buf[:5])
	}
}

// EncodeMapLen writes a map header announcing n key/value pairs.
func (e *Encoder) EncodeMapLen(n int) {
	switch {
	case n <= 15:
		e.emitByte(byte(0x80 | n))
	case n <= 0xffff:
		e.buf[0] = 0xde
		binary.BigEndian.PutUint16(e.buf[1:], uint16(n))
		e.emit(e.buf[:3])
	default:
		e.buf[0] = 0xdf
		binary.BigEndian.PutUint32(e.buf[1:], uint32(n))
		e.emit(e.buf[:5])
	}
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

// Decoder reads MessagePack values from an in-memory buffer.
type Decoder struct {
	data []byte
	pos  int
}

// NewDecoder returns a Decoder over data.
func NewDecoder(data []byte) *Decoder { return &Decoder{data: data} }

// Pos reports how many bytes have been consumed.
func (d *Decoder) Pos() int { return d.pos }

// Remaining reports how many bytes are left unread.
func (d *Decoder) Remaining() int { return len(d.data) - d.pos }

func (d *Decoder) peekByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, ErrShortBuffer
	}
	return d.data[d.pos], nil
}

func (d *Decoder) take(n int) ([]byte, error) {
	if n < 0 || d.pos+n > len(d.data) {
		return nil, ErrShortBuffer
	}
	b := d.data[d.pos : d.pos+n]
	d.pos += n
	return b, nil
}

// Type reports the type of the next value without consuming it.
func (d *Decoder) Type() (Type, error) {
	c, err := d.peekByte()
	if err != nil {
		return Invalid, err
	}
	switch {
	case c <= 0x7f: // positive fixint
		return Uint, nil
	case c >= 0xe0: // negative fixint
		return Int, nil
	case c >= 0x80 && c <= 0x8f: // fixmap
		return Map, nil
	case c >= 0x90 && c <= 0x9f: // fixarray
		return Array, nil
	case c >= 0xa0 && c <= 0xbf: // fixstr
		return Str, nil
	}
	switch c {
	case 0xc0:
		return Nil, nil
	case 0xc2, 0xc3:
		return Bool, nil
	case 0xc4, 0xc5, 0xc6:
		return Bin, nil
	case 0xcc, 0xcd, 0xce, 0xcf:
		return Uint, nil
	case 0xd0, 0xd1, 0xd2, 0xd3:
		return Int, nil
	case 0xd9, 0xda, 0xdb:
		return Str, nil
	case 0xdc, 0xdd:
		return Array, nil
	case 0xde, 0xdf:
		return Map, nil
	default:
		return Invalid, fmt.Errorf("msgpack: unsupported prefix 0x%02x", c)
	}
}

// DecodeNil consumes a nil value.
func (d *Decoder) DecodeNil() error {
	c, err := d.take(1)
	if err != nil {
		return err
	}
	if c[0] != 0xc0 {
		return fmt.Errorf("msgpack: expected nil, got 0x%02x", c[0])
	}
	return nil
}

// DecodeBool consumes a boolean.
func (d *Decoder) DecodeBool() (bool, error) {
	c, err := d.take(1)
	if err != nil {
		return false, err
	}
	switch c[0] {
	case 0xc2:
		return false, nil
	case 0xc3:
		return true, nil
	default:
		return false, fmt.Errorf("msgpack: expected bool, got 0x%02x", c[0])
	}
}

// DecodeUint consumes a non-negative integer.
func (d *Decoder) DecodeUint() (uint64, error) {
	c, err := d.take(1)
	if err != nil {
		return 0, err
	}
	switch b := c[0]; {
	case b <= 0x7f:
		return uint64(b), nil
	case b == 0xcc:
		v, err := d.take(1)
		if err != nil {
			return 0, err
		}
		return uint64(v[0]), nil
	case b == 0xcd:
		v, err := d.take(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(v)), nil
	case b == 0xce:
		v, err := d.take(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(v)), nil
	case b == 0xcf:
		v, err := d.take(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(v), nil
	default:
		return 0, fmt.Errorf("msgpack: expected uint, got 0x%02x", b)
	}
}

// DecodeInt consumes a signed integer (accepting the unsigned encodings too).
func (d *Decoder) DecodeInt() (int64, error) {
	t, err := d.Type()
	if err != nil {
		return 0, err
	}
	if t == Uint {
		u, err := d.DecodeUint()
		if err != nil {
			return 0, err
		}
		return int64(u), nil
	}
	c, err := d.take(1)
	if err != nil {
		return 0, err
	}
	switch b := c[0]; {
	case b >= 0xe0:
		return int64(int8(b)), nil
	case b == 0xd0:
		v, err := d.take(1)
		if err != nil {
			return 0, err
		}
		return int64(int8(v[0])), nil
	case b == 0xd1:
		v, err := d.take(2)
		if err != nil {
			return 0, err
		}
		return int64(int16(binary.BigEndian.Uint16(v))), nil
	case b == 0xd2:
		v, err := d.take(4)
		if err != nil {
			return 0, err
		}
		return int64(int32(binary.BigEndian.Uint32(v))), nil
	case b == 0xd3:
		v, err := d.take(8)
		if err != nil {
			return 0, err
		}
		return int64(binary.BigEndian.Uint64(v)), nil
	default:
		return 0, fmt.Errorf("msgpack: expected int, got 0x%02x", b)
	}
}

// readLen decodes a length prefix. short/mid/long are the 8/16/32-bit format
// bytes (-1 when that width does not exist for this family); fixLo/fixHi bound
// the fixed-form range (-1 when there is no fixed form).
func (d *Decoder) readLen(short, mid, long, fixLo, fixHi int) (int, error) {
	c, err := d.take(1)
	if err != nil {
		return 0, err
	}
	b := int(c[0])
	if fixLo >= 0 && b >= fixLo && b <= fixHi {
		return b - fixLo, nil
	}
	switch b {
	case short:
		v, err := d.take(1)
		if err != nil {
			return 0, err
		}
		return int(v[0]), nil
	case mid:
		v, err := d.take(2)
		if err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(v)), nil
	case long:
		v, err := d.take(4)
		if err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint32(v)), nil
	default:
		return 0, fmt.Errorf("msgpack: unexpected length prefix 0x%02x", b)
	}
}

// DecodeStr consumes a string.
func (d *Decoder) DecodeStr() (string, error) {
	n, err := d.readLen(0xd9, 0xda, 0xdb, 0xa0, 0xbf)
	if err != nil {
		return "", err
	}
	b, err := d.take(n)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DecodeBin consumes a binary blob and returns a copy.
func (d *Decoder) DecodeBin() ([]byte, error) {
	n, err := d.readLen(0xc4, 0xc5, 0xc6, -1, -1)
	if err != nil {
		return nil, err
	}
	b, err := d.take(n)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out, nil
}

// DecodeArrayLen consumes an array header and returns the element count.
func (d *Decoder) DecodeArrayLen() (int, error) {
	return d.readLen(-1, 0xdc, 0xdd, 0x90, 0x9f)
}

// DecodeMapLen consumes a map header and returns the pair count.
func (d *Decoder) DecodeMapLen() (int, error) {
	return d.readLen(-1, 0xde, 0xdf, 0x80, 0x8f)
}

// Skip consumes and discards the next value (including nested containers).
func (d *Decoder) Skip() error {
	t, err := d.Type()
	if err != nil {
		return err
	}
	switch t {
	case Nil:
		return d.DecodeNil()
	case Bool:
		_, err = d.DecodeBool()
	case Uint:
		_, err = d.DecodeUint()
	case Int:
		_, err = d.DecodeInt()
	case Str:
		_, err = d.DecodeStr()
	case Bin:
		_, err = d.DecodeBin()
	case Array:
		n, e := d.DecodeArrayLen()
		if e != nil {
			return e
		}
		for i := 0; i < n; i++ {
			if err = d.Skip(); err != nil {
				return err
			}
		}
	case Map:
		n, e := d.DecodeMapLen()
		if e != nil {
			return e
		}
		for i := 0; i < 2*n; i++ {
			if err = d.Skip(); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("msgpack: cannot skip %s", t)
	}
	return err
}
