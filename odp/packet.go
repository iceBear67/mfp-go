package odp

import (
	"bytes"
	"crypto/sha3"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/internal/msgpack"
	"github.com/icebear67/mfp-go/internal/wire"
)

// Envelope field names, as used as MessagePack map keys.
const (
	FieldVersion   = "version"
	FieldIssuer    = "issuer"
	FieldTarget    = "target"
	FieldTime      = "time"
	FieldUntil     = "until"
	FieldAction    = "action"
	FieldSubject   = "subject"
	FieldData      = "data"
	FieldSignature = "signature"
)

// Packet is a decoded ODP envelope. Times are stored with second precision, as
// on the wire (UNIX seconds).
//
// Subject and Data are optional: a nil slice is absent, a non-nil slice is
// present (see the package documentation).
type Packet struct {
	Version   uint8         // constant [mfp.ODPVersion]
	Issuer    mfp.PublicKey // signer's ed25519 public key (32 bytes)
	Target    mfp.PublicKey // recipient's ed25519 public key (32 bytes)
	Time      time.Time     // issued-at
	Until     time.Time     // expiry
	Action    string        // purpose, e.g. "redirect"
	Subject   []byte        // optional; typically a player UUID
	Data      []byte        // optional; action-specific payload
	Signature []byte        // ed25519 signature (64 bytes)
}

// Content is the caller-supplied part of a packet, before it is signed by
// [Seal]. Version, Issuer and Signature are filled in by Seal.
type Content struct {
	Target  mfp.PublicKey
	Time    time.Time
	Until   time.Time
	Action  string
	Subject []byte // optional (nil = absent)
	Data    []byte // optional (nil = absent)
}

// SigningMessage builds the message M whose ed25519 signature is stored in
// Signature, exactly as specified in INTERCONNECTION.md.
func (p *Packet) SigningMessage() ([]byte, error) {
	if len(p.Target) != mfp.PublicKeySize {
		return nil, fmt.Errorf("%w: target is %d bytes, want %d", mfp.ErrKeySize, len(p.Target), mfp.PublicKeySize)
	}
	if p.Time.Unix() < 0 || p.Until.Unix() < 0 {
		return nil, fmt.Errorf("odp: timestamps must be non-negative UNIX seconds")
	}
	w := wire.NewWriter()
	w.Raw([]byte{p.Version})
	w.VarInt(int32(len(p.Target)))
	w.Raw(p.Target)
	w.Int64(p.Time.Unix())
	w.Int64(p.Until.Unix())
	w.VarInt(int32(len(p.Action)))
	w.Raw([]byte(p.Action))
	if p.Subject != nil {
		w.VarInt(int32(len(p.Subject)))
		w.Raw(p.Subject)
	}
	if p.Data != nil {
		h := sha3.Sum224(p.Data)
		w.Raw(h[:])
	}
	return w.Bytes(), nil
}

// Marshal encodes the packet as a MessagePack envelope. Absent optional fields
// (nil Subject/Data) are omitted from the map.
func (p *Packet) Marshal() ([]byte, error) {
	if len(p.Issuer) != mfp.PublicKeySize {
		return nil, fmt.Errorf("%w: issuer is %d bytes, want %d", mfp.ErrKeySize, len(p.Issuer), mfp.PublicKeySize)
	}
	if len(p.Target) != mfp.PublicKeySize {
		return nil, fmt.Errorf("%w: target is %d bytes, want %d", mfp.ErrKeySize, len(p.Target), mfp.PublicKeySize)
	}
	if len(p.Signature) != mfp.SignatureSize {
		return nil, fmt.Errorf("%w: signature is %d bytes, want %d", mfp.ErrSignatureSize, len(p.Signature), mfp.SignatureSize)
	}
	if p.Time.Unix() < 0 || p.Until.Unix() < 0 {
		return nil, fmt.Errorf("odp: timestamps must be non-negative UNIX seconds")
	}

	n := 7 // version, issuer, target, time, until, action, signature
	if p.Subject != nil {
		n++
	}
	if p.Data != nil {
		n++
	}

	var buf bytes.Buffer
	e := msgpack.NewEncoder(&buf)
	e.EncodeMapLen(n)
	e.EncodeStr(FieldVersion)
	e.EncodeUint(uint64(p.Version))
	e.EncodeStr(FieldIssuer)
	e.EncodeBin(p.Issuer)
	e.EncodeStr(FieldTarget)
	e.EncodeBin(p.Target)
	e.EncodeStr(FieldTime)
	e.EncodeUint(uint64(p.Time.Unix()))
	e.EncodeStr(FieldUntil)
	e.EncodeUint(uint64(p.Until.Unix()))
	e.EncodeStr(FieldAction)
	e.EncodeStr(p.Action)
	if p.Subject != nil {
		e.EncodeStr(FieldSubject)
		e.EncodeBin(p.Subject)
	}
	if p.Data != nil {
		e.EncodeStr(FieldData)
		e.EncodeBin(p.Data)
	}
	e.EncodeStr(FieldSignature)
	e.EncodeBin(p.Signature)
	if e.Err() != nil {
		return nil, e.Err()
	}
	return buf.Bytes(), nil
}

// Unmarshal decodes a MessagePack ODP envelope. It validates only structural
// well-formedness; call [Packet.Verify] to authenticate the packet.
func Unmarshal(data []byte) (*Packet, error) {
	d := msgpack.NewDecoder(data)
	n, err := d.DecodeMapLen()
	if err != nil {
		return nil, fmt.Errorf("odp: decoding envelope: %w", err)
	}
	var (
		p    Packet
		seen = map[string]bool{}
	)
	for i := 0; i < n; i++ {
		key, err := d.DecodeStr()
		if err != nil {
			return nil, fmt.Errorf("odp: decoding field key: %w", err)
		}
		seen[key] = true
		switch key {
		case FieldVersion:
			v, err := d.DecodeUint()
			if err != nil {
				return nil, fmt.Errorf("odp: field version: %w", err)
			}
			p.Version = uint8(v)
		case FieldIssuer:
			if p.Issuer, err = d.DecodeBin(); err != nil {
				return nil, fmt.Errorf("odp: field issuer: %w", err)
			}
		case FieldTarget:
			if p.Target, err = d.DecodeBin(); err != nil {
				return nil, fmt.Errorf("odp: field target: %w", err)
			}
		case FieldTime:
			v, err := d.DecodeUint()
			if err != nil {
				return nil, fmt.Errorf("odp: field time: %w", err)
			}
			p.Time = time.Unix(int64(v), 0)
		case FieldUntil:
			v, err := d.DecodeUint()
			if err != nil {
				return nil, fmt.Errorf("odp: field until: %w", err)
			}
			p.Until = time.Unix(int64(v), 0)
		case FieldAction:
			if p.Action, err = d.DecodeStr(); err != nil {
				return nil, fmt.Errorf("odp: field action: %w", err)
			}
		case FieldSubject:
			if p.Subject, err = d.DecodeBin(); err != nil {
				return nil, fmt.Errorf("odp: field subject: %w", err)
			}
		case FieldData:
			if p.Data, err = d.DecodeBin(); err != nil {
				return nil, fmt.Errorf("odp: field data: %w", err)
			}
		case FieldSignature:
			if p.Signature, err = d.DecodeBin(); err != nil {
				return nil, fmt.Errorf("odp: field signature: %w", err)
			}
		default:
			// Unknown field: skip for forward compatibility.
			if err := d.Skip(); err != nil {
				return nil, fmt.Errorf("odp: skipping field %q: %w", key, err)
			}
		}
	}
	for _, req := range []string{FieldVersion, FieldIssuer, FieldTarget, FieldTime, FieldUntil, FieldAction, FieldSignature} {
		if !seen[req] {
			return nil, fmt.Errorf("%w: %s", ErrMissingField, req)
		}
	}
	return &p, nil
}
