// Package wire implements the RTDP wire data types described in
// INTERCONNECTION.md: VarInt/VarInt64 (Minecraft base-128 varints) plus the
// big-endian fixed types, ByteArray, Prefixed ByteArray and String.
//
// Two shapes are provided:
//
//   - [Reader] and [Writer] parse and build a packet payload held entirely in
//     memory (RTDP frames are bounded, so the transport reads a whole frame
//     before parsing it).
//   - [ReadVarInt] reads a length prefix directly from an [io.Reader], which the
//     RTDP transport uses to split frames out of a byte stream.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxPacketSize is the largest allowed RTDP frame payload (everything after the
// length field): 5 MiB, per the specification.
const MaxPacketSize = 5 * 1024 * 1024

var (
	// ErrShortBuffer is returned when a Reader runs out of bytes.
	ErrShortBuffer = errors.New("wire: unexpected end of buffer")
	// ErrVarIntTooLong is returned when a varint exceeds its byte budget.
	ErrVarIntTooLong = errors.New("wire: varint too long")
)

// AppendVarInt appends the Minecraft VarInt encoding of v (a signed 32-bit
// integer, non-zigzag) to dst and returns the extended slice.
func AppendVarInt(dst []byte, v int32) []byte {
	u := uint32(v)
	for {
		if u&^0x7f == 0 {
			return append(dst, byte(u))
		}
		dst = append(dst, byte(u&0x7f|0x80))
		u >>= 7
	}
}

// AppendVarInt64 appends the Minecraft VarInt64 encoding of v to dst.
func AppendVarInt64(dst []byte, v int64) []byte {
	u := uint64(v)
	for {
		if u&^uint64(0x7f) == 0 {
			return append(dst, byte(u))
		}
		dst = append(dst, byte(u&0x7f|0x80))
		u >>= 7
	}
}

// ReadVarInt reads a VarInt from r one byte at a time. It is used by the RTDP
// transport to read a frame's length prefix without over-reading the stream.
func ReadVarInt(r io.Reader) (int32, error) {
	var (
		result uint32
		shift  uint
		buf    [1]byte
	)
	for i := 0; i < 5; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		b := buf[0]
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return int32(result), nil
		}
		shift += 7
	}
	return 0, ErrVarIntTooLong
}

// Writer builds a packet payload in memory.
type Writer struct {
	buf []byte
}

// NewWriter returns an empty Writer.
func NewWriter() *Writer { return &Writer{} }

// Bytes returns the accumulated payload. The slice aliases internal storage.
func (w *Writer) Bytes() []byte { return w.buf }

// Len returns the number of bytes written so far.
func (w *Writer) Len() int { return len(w.buf) }

// VarInt writes a VarInt.
func (w *Writer) VarInt(v int32) { w.buf = AppendVarInt(w.buf, v) }

// VarInt64 writes a VarInt64.
func (w *Writer) VarInt64(v int64) { w.buf = AppendVarInt64(w.buf, v) }

// Raw writes b verbatim (a fixed-length ByteArray whose length is known from
// context).
func (w *Writer) Raw(b []byte) { w.buf = append(w.buf, b...) }

// PrefixedBytes writes a Prefixed ByteArray: a VarInt length followed by b.
func (w *Writer) PrefixedBytes(b []byte) {
	w.VarInt(int32(len(b)))
	w.buf = append(w.buf, b...)
}

// String writes a length-prefixed UTF-8 string.
func (w *Writer) String(s string) { w.PrefixedBytes([]byte(s)) }

// Uint16 writes a big-endian unsigned 16-bit integer.
func (w *Writer) Uint16(v uint16) {
	w.buf = binary.BigEndian.AppendUint16(w.buf, v)
}

// Int32 writes a big-endian signed 32-bit integer.
func (w *Writer) Int32(v int32) {
	w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(v))
}

// Int64 writes a big-endian signed 64-bit integer.
func (w *Writer) Int64(v int64) {
	w.buf = binary.BigEndian.AppendUint64(w.buf, uint64(v))
}

// Bool writes a single-byte boolean (0 or 1).
func (w *Writer) Bool(v bool) {
	if v {
		w.buf = append(w.buf, 1)
	} else {
		w.buf = append(w.buf, 0)
	}
}

// Reader parses a packet payload held in memory.
type Reader struct {
	data []byte
	pos  int
}

// NewReader returns a Reader over data.
func NewReader(data []byte) *Reader { return &Reader{data: data} }

// Remaining reports how many unread bytes are left.
func (r *Reader) Remaining() int { return len(r.data) - r.pos }

// Rest returns the unread remainder without copying and advances to the end.
func (r *Reader) Rest() []byte {
	b := r.data[r.pos:]
	r.pos = len(r.data)
	return b
}

func (r *Reader) take(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, ErrShortBuffer
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

// VarInt reads a VarInt.
func (r *Reader) VarInt() (int32, error) {
	var (
		result uint32
		shift  uint
	)
	for i := 0; i < 5; i++ {
		b, err := r.take(1)
		if err != nil {
			return 0, err
		}
		result |= uint32(b[0]&0x7f) << shift
		if b[0]&0x80 == 0 {
			return int32(result), nil
		}
		shift += 7
	}
	return 0, ErrVarIntTooLong
}

// VarInt64 reads a VarInt64.
func (r *Reader) VarInt64() (int64, error) {
	var (
		result uint64
		shift  uint
	)
	for i := 0; i < 10; i++ {
		b, err := r.take(1)
		if err != nil {
			return 0, err
		}
		result |= uint64(b[0]&0x7f) << shift
		if b[0]&0x80 == 0 {
			return int64(result), nil
		}
		shift += 7
	}
	return 0, ErrVarIntTooLong
}

// Bytes reads exactly n bytes and returns a copy.
func (r *Reader) Bytes(n int) ([]byte, error) {
	b, err := r.take(n)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, b)
	return out, nil
}

// PrefixedBytes reads a Prefixed ByteArray and returns a copy of its contents.
func (r *Reader) PrefixedBytes() ([]byte, error) {
	n, err := r.VarInt()
	if err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, fmt.Errorf("wire: negative prefixed length %d", n)
	}
	return r.Bytes(int(n))
}

// String reads a length-prefixed UTF-8 string.
func (r *Reader) String() (string, error) {
	b, err := r.PrefixedBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Uint16 reads a big-endian unsigned 16-bit integer.
func (r *Reader) Uint16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// Int32 reads a big-endian signed 32-bit integer.
func (r *Reader) Int32() (int32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return int32(binary.BigEndian.Uint32(b)), nil
}

// Int64 reads a big-endian signed 64-bit integer.
func (r *Reader) Int64() (int64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

// Bool reads a single-byte boolean. Any non-zero byte reads as true.
func (r *Reader) Bool() (bool, error) {
	b, err := r.take(1)
	if err != nil {
		return false, err
	}
	return b[0] != 0, nil
}
