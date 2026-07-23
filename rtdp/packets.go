package rtdp

import (
	"fmt"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/internal/wire"
)

// PacketID identifies an RTDP packet type.
type PacketID int32

// RTDP packet type identifiers.
const (
	IDPeerAuthHello   PacketID = 0x00
	IDPeerPing        PacketID = 0x01
	IDPeerPong        PacketID = 0x02
	IDPeerPayload     PacketID = 0x03
	IDPeerAcknowledge PacketID = 0x04
	IDPeerDisconnect  PacketID = 0x05
)

// EphemeralKeySize is the length of an X25519 public key.
const EphemeralKeySize = 32

// Packet is implemented by every RTDP packet type.
type Packet interface {
	// ID returns the packet's type identifier.
	ID() PacketID
	// marshalPayload serialises the packet's fields (everything after the
	// packet-ID in a frame; for encrypted packets this is the plaintext that
	// gets sealed).
	marshalPayload() ([]byte, error)
}

// PeerAuthHello (0x00) is the clear-text handshake packet. It carries the
// sender's signed ephemeral X25519 public key.
type PeerAuthHello struct {
	LocalKey       mfp.PublicKey // sender's ed25519 identity key (32 bytes)
	TargetKey      mfp.PublicKey // intended recipient's ed25519 key (32 bytes)
	LocalEphemeral []byte        // sender's ephemeral X25519 public key (32 bytes)
	UnixTime       int64         // sender's current UNIX time in seconds (> 0)
	Signature      []byte        // ed25519 signature over the signing message (64 bytes)
}

func (*PeerAuthHello) ID() PacketID { return IDPeerAuthHello }

// signingMessage is M = TargetKey || LocalEphemeral || UnixTime(Int64, BE).
func (p *PeerAuthHello) signingMessage() []byte {
	w := wire.NewWriter()
	w.Raw(p.TargetKey)
	w.Raw(p.LocalEphemeral)
	w.Int64(p.UnixTime)
	return w.Bytes()
}

func (p *PeerAuthHello) marshalPayload() ([]byte, error) {
	if len(p.LocalKey) != mfp.PublicKeySize || len(p.TargetKey) != mfp.PublicKeySize {
		return nil, fmt.Errorf("%w: auth hello keys must be %d bytes", mfp.ErrKeySize, mfp.PublicKeySize)
	}
	if len(p.LocalEphemeral) != EphemeralKeySize {
		return nil, fmt.Errorf("%w: ephemeral key must be %d bytes", mfp.ErrKeySize, EphemeralKeySize)
	}
	if len(p.Signature) != mfp.SignatureSize {
		return nil, fmt.Errorf("%w: auth hello signature must be %d bytes", mfp.ErrSignatureSize, mfp.SignatureSize)
	}
	w := wire.NewWriter()
	w.Raw([]byte{109, 102, 112})
	w.Raw(p.LocalKey)
	w.Raw(p.TargetKey)
	w.Raw(p.LocalEphemeral)
	w.Int64(p.UnixTime)
	w.Raw(p.Signature)
	return w.Bytes(), nil
}

func parsePeerAuthHello(b []byte) (*PeerAuthHello, error) {
	r := wire.NewReader(b)
	var p PeerAuthHello
	var err error
	var magicNum []byte
	if magicNum, err = r.Bytes(3); err != nil ||
		(magicNum[0] != 109 && magicNum[1] != 102 && magicNum[2] != 112) {
		return nil, err
	}
	if p.LocalKey, err = r.Bytes(mfp.PublicKeySize); err != nil {
		return nil, err
	}
	if p.TargetKey, err = r.Bytes(mfp.PublicKeySize); err != nil {
		return nil, err
	}
	if p.LocalEphemeral, err = r.Bytes(EphemeralKeySize); err != nil {
		return nil, err
	}
	if p.UnixTime, err = r.Int64(); err != nil {
		return nil, err
	}
	if p.Signature, err = r.Bytes(mfp.SignatureSize); err != nil {
		return nil, err
	}
	return &p, nil
}

// PeerPing (0x01) is an encrypted keep-alive request. The recipient must reply
// with a [PeerPong].
type PeerPing struct{}

func (*PeerPing) ID() PacketID                    { return IDPeerPing }
func (*PeerPing) marshalPayload() ([]byte, error) { return nil, nil }

// PeerPong (0x02) is the encrypted reply to a [PeerPing].
type PeerPong struct{}

func (*PeerPong) ID() PacketID                    { return IDPeerPong }
func (*PeerPong) marshalPayload() ([]byte, error) { return nil, nil }

// PeerPayload (0x03) is the encrypted data-carrying packet. Action and Subject
// carry the same meaning as in ODP. A non-zero TransactionID obliges the
// recipient to reply with a [PeerAcknowledge].
type PeerPayload struct {
	Action        string
	Subject       []byte
	TransactionID int32
	Data          []byte
}

func (*PeerPayload) ID() PacketID { return IDPeerPayload }

func (p *PeerPayload) marshalPayload() ([]byte, error) {
	w := wire.NewWriter()
	w.String(p.Action)
	w.PrefixedBytes(p.Subject)
	w.VarInt(p.TransactionID)
	w.PrefixedBytes(p.Data)
	return w.Bytes(), nil
}

func parsePeerPayload(b []byte) (*PeerPayload, error) {
	r := wire.NewReader(b)
	var p PeerPayload
	var err error
	if p.Action, err = r.String(); err != nil {
		return nil, err
	}
	if p.Subject, err = r.PrefixedBytes(); err != nil {
		return nil, err
	}
	if p.TransactionID, err = r.VarInt(); err != nil {
		return nil, err
	}
	if p.Data, err = r.PrefixedBytes(); err != nil {
		return nil, err
	}
	return &p, nil
}

// PeerAcknowledge (0x04) acknowledges a [PeerPayload]. TransactionID echoes the
// payload's; Error is empty on success.
type PeerAcknowledge struct {
	TransactionID int32
	Error         string
}

func (*PeerAcknowledge) ID() PacketID { return IDPeerAcknowledge }

func (p *PeerAcknowledge) marshalPayload() ([]byte, error) {
	w := wire.NewWriter()
	w.VarInt(p.TransactionID)
	w.String(p.Error)
	return w.Bytes(), nil
}

func parsePeerAcknowledge(b []byte) (*PeerAcknowledge, error) {
	r := wire.NewReader(b)
	var p PeerAcknowledge
	var err error
	if p.TransactionID, err = r.VarInt(); err != nil {
		return nil, err
	}
	if p.Error, err = r.String(); err != nil {
		return nil, err
	}
	return &p, nil
}

// DisconnectReason values carried by [PeerDisconnect].
const (
	// DisconnectGeneric is any reason other than a rekey.
	DisconnectGeneric int32 = 0
	// DisconnectRekey signals that the sender is renegotiating keys; the
	// acceptor should await a fresh connection.
	DisconnectRekey int32 = 1
)

// PeerDisconnect (0x05) is the encrypted goodbye. After sending it, close the
// connection. Reason [DisconnectRekey] means the sender is renegotiating keys.
type PeerDisconnect struct {
	Reason  int32
	Message string
}

func (*PeerDisconnect) ID() PacketID { return IDPeerDisconnect }

func (p *PeerDisconnect) marshalPayload() ([]byte, error) {
	w := wire.NewWriter()
	w.VarInt(p.Reason)
	w.String(p.Message)
	return w.Bytes(), nil
}

func parsePeerDisconnect(b []byte) (*PeerDisconnect, error) {
	r := wire.NewReader(b)
	var p PeerDisconnect
	var err error
	if p.Reason, err = r.VarInt(); err != nil {
		return nil, err
	}
	if p.Message, err = r.String(); err != nil {
		return nil, err
	}
	return &p, nil
}

// parseEncryptedPacket decodes a decrypted payload for the given packet ID.
func parseEncryptedPacket(id PacketID, payload []byte) (Packet, error) {
	switch id {
	case IDPeerPing:
		return &PeerPing{}, nil
	case IDPeerPong:
		return &PeerPong{}, nil
	case IDPeerPayload:
		return parsePeerPayload(payload)
	case IDPeerAcknowledge:
		return parsePeerAcknowledge(payload)
	case IDPeerDisconnect:
		return parsePeerDisconnect(payload)
	default:
		return nil, fmt.Errorf("rtdp: unexpected encrypted packet id 0x%02x", id)
	}
}
