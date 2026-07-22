package pip

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"fmt"
	"sort"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/internal/msgpack"
)

// PlayerProfile field names (MessagePack map keys).
const (
	fieldName    = "name"
	fieldTexture = "texture"
	fieldCape    = "cape"
	fieldExtsign = "extsign"
)

// ExtensionSignature field names.
const (
	fieldIssuer = "issuer"
	fieldSign   = "sign"
	fieldSize   = "size"
)

// Profile / extension errors.
var (
	// ErrProfileField means a required profile field is missing or malformed.
	ErrProfileField = errors.New("pip: invalid player profile")
	// ErrUnknownExtIssuer means an extension's issuer is not a known key.
	ErrUnknownExtIssuer = errors.New("pip: unknown extension issuer")
	// ErrExtSize means the extension data length does not match its declared size.
	ErrExtSize = errors.New("pip: extension size mismatch")
	// ErrExtSignature means an extension signature did not verify.
	ErrExtSignature = errors.New("pip: invalid extension signature")
)

// ExtensionSignature vouches for an out-of-band extension datum D. The signature
// is Sign_issuer(SHA3-224(D)).
type ExtensionSignature struct {
	Issuer mfp.PublicKey // guarantor's ed25519 public key
	Sign   []byte        // ed25519 signature over SHA3-224(D)
	Size   uint32        // byte length of D
}

// SignExtension produces an [ExtensionSignature] for data.
func SignExtension(issuer *mfp.Identity, data []byte) ExtensionSignature {
	h := sha3.Sum224(data)
	return ExtensionSignature{
		Issuer: issuer.Public(),
		Sign:   issuer.Sign(h[:]),
		Size:   uint32(len(data)),
	}
}

// Verify checks the extension signature against data. When known is non-nil the
// issuer must be a member.
func (e ExtensionSignature) Verify(data []byte, known *mfp.KeySet) error {
	if known != nil && !known.Contains(e.Issuer) {
		return ErrUnknownExtIssuer
	}
	if uint32(len(data)) != e.Size {
		return fmt.Errorf("%w: have %d, want %d", ErrExtSize, len(data), e.Size)
	}
	h := sha3.Sum224(data)
	ok, err := mfp.Verify(e.Issuer, h[:], e.Sign)
	if err != nil {
		return err
	}
	if !ok {
		return ErrExtSignature
	}
	return nil
}

func (e ExtensionSignature) encode(enc *msgpack.Encoder) {
	enc.EncodeMapLen(3)
	enc.EncodeStr(fieldIssuer)
	enc.EncodeBin(e.Issuer)
	enc.EncodeStr(fieldSign)
	enc.EncodeBin(e.Sign)
	enc.EncodeStr(fieldSize)
	enc.EncodeUint(uint64(e.Size))
}

func decodeExtensionSignature(d *msgpack.Decoder) (ExtensionSignature, error) {
	n, err := d.DecodeMapLen()
	if err != nil {
		return ExtensionSignature{}, err
	}
	var e ExtensionSignature
	for i := 0; i < n; i++ {
		key, err := d.DecodeStr()
		if err != nil {
			return ExtensionSignature{}, err
		}
		switch key {
		case fieldIssuer:
			e.Issuer, err = d.DecodeBin()
		case fieldSign:
			e.Sign, err = d.DecodeBin()
		case fieldSize:
			var v uint64
			v, err = d.DecodeUint()
			e.Size = uint32(v)
		default:
			err = d.Skip()
		}
		if err != nil {
			return ExtensionSignature{}, err
		}
	}
	return e, nil
}

// PlayerProfile is the "data" payload of a Redirection Token. Texture, Cape and
// Extensions are optional; a nil slice or empty map means the field is omitted
// from the encoding.
type PlayerProfile struct {
	Name       string                        // in-game name (not the UUID)
	Texture    []byte                        // optional skin data
	Cape       []byte                        // optional cape data
	Extensions map[string]ExtensionSignature // optional; keyed by cookie-channel id
}

// Marshal encodes the profile as MessagePack. Extension keys are sorted so the
// output is deterministic.
func (p *PlayerProfile) Marshal() ([]byte, error) {
	if p.Name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrProfileField)
	}
	n := 1 // name
	if p.Texture != nil {
		n++
	}
	if p.Cape != nil {
		n++
	}
	if len(p.Extensions) > 0 {
		n++
	}

	var buf bytes.Buffer
	e := msgpack.NewEncoder(&buf)
	e.EncodeMapLen(n)
	e.EncodeStr(fieldName)
	e.EncodeStr(p.Name)
	if p.Texture != nil {
		e.EncodeStr(fieldTexture)
		e.EncodeBin(p.Texture)
	}
	if p.Cape != nil {
		e.EncodeStr(fieldCape)
		e.EncodeBin(p.Cape)
	}
	if len(p.Extensions) > 0 {
		e.EncodeStr(fieldExtsign)
		e.EncodeMapLen(len(p.Extensions))
		keys := make([]string, 0, len(p.Extensions))
		for k := range p.Extensions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e.EncodeStr(k)
			p.Extensions[k].encode(e)
		}
	}
	if e.Err() != nil {
		return nil, e.Err()
	}
	return buf.Bytes(), nil
}

// ParsePlayerProfile decodes a MessagePack-encoded profile. Trailing bytes
// after the map (e.g. cookie-channel zero padding) are ignored.
func ParsePlayerProfile(data []byte) (*PlayerProfile, error) {
	d := msgpack.NewDecoder(data)
	n, err := d.DecodeMapLen()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfileField, err)
	}
	var (
		p        PlayerProfile
		haveName bool
	)
	for i := 0; i < n; i++ {
		key, err := d.DecodeStr()
		if err != nil {
			return nil, err
		}
		switch key {
		case fieldName:
			p.Name, err = d.DecodeStr()
			haveName = true
		case fieldTexture:
			p.Texture, err = d.DecodeBin()
		case fieldCape:
			p.Cape, err = d.DecodeBin()
		case fieldExtsign:
			var m int
			m, err = d.DecodeMapLen()
			if err != nil {
				break
			}
			p.Extensions = make(map[string]ExtensionSignature, m)
			for j := 0; j < m; j++ {
				var ek string
				ek, err = d.DecodeStr()
				if err != nil {
					break
				}
				var es ExtensionSignature
				es, err = decodeExtensionSignature(d)
				if err != nil {
					break
				}
				p.Extensions[ek] = es
			}
		default:
			err = d.Skip()
		}
		if err != nil {
			return nil, err
		}
	}
	if !haveName {
		return nil, fmt.Errorf("%w: missing name", ErrProfileField)
	}
	return &p, nil
}
