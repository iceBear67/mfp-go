package rtdp

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/icebear67/mfp-go"
)

// DefaultMaxClockSkew is the tolerance applied to a peer's PeerAuthHello
// timestamp when none is configured.
const DefaultMaxClockSkew = 30 * time.Second

// Handshake errors.
var (
	// ErrConfig indicates a missing or invalid [Config] field.
	ErrConfig = errors.New("rtdp: invalid config")
	// ErrHelloTime means the peer's handshake timestamp was non-positive or
	// outside the allowed clock skew.
	ErrHelloTime = errors.New("rtdp: handshake timestamp out of range")
	// ErrHelloTarget means the peer addressed the handshake to a different key.
	ErrHelloTarget = errors.New("rtdp: handshake target is not our key")
	// ErrHelloUnknownPeer means the peer's identity key is not in the key set.
	ErrHelloUnknownPeer = errors.New("rtdp: handshake from unknown peer")
	// ErrHelloSignature means the handshake signature did not verify.
	ErrHelloSignature = errors.New("rtdp: handshake signature invalid")
	// ErrPeerMismatch means the authenticated peer differs from the expected
	// Config.Peer.
	ErrPeerMismatch = errors.New("rtdp: peer key does not match expected")
	// ErrHandshake is returned when an unexpected packet arrives during the
	// ping/pong handshake exchange.
	ErrHandshake = errors.New("rtdp: unexpected packet during handshake")
)

// Config configures a handshake. Identity and Known are always required; Peer
// is required for [Dial] (the target's key) and optional for [Accept] (an
// allow-list of one).
type Config struct {
	// Identity is this server's long-term ed25519 key pair.
	Identity *mfp.Identity
	// Known is the registry of authorized federation peer keys.
	Known *mfp.KeySet
	// Peer is the expected remote identity key. Required by Dial; when set on
	// Accept, the incoming peer must match it.
	Peer mfp.PublicKey
	// MaxClockSkew bounds the accepted difference between the peer's handshake
	// timestamp and local time. Defaults to [DefaultMaxClockSkew].
	MaxClockSkew time.Duration
	// Now overrides the clock. Defaults to time.Now.
	Now func() time.Time
	// STARTRTD, when non-nil, enables the STARTRTD port-multiplexing extension:
	// Dial sends a Minecraft handshake (Intent 127) first, and Accept expects
	// and consumes one before the RTDP handshake.
	STARTRTD *STARTRTDOptions
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) skew() time.Duration {
	if c.MaxClockSkew > 0 {
		return c.MaxClockSkew
	}
	return DefaultMaxClockSkew
}

func (c *Config) verifyHello(h *PeerAuthHello, ourKey mfp.PublicKey) error {
	if len(h.LocalEphemeral) != EphemeralKeySize {
		return fmt.Errorf("%w: ephemeral key size", ErrHelloSignature)
	}
	if h.UnixTime <= 0 {
		return fmt.Errorf("%w: non-positive timestamp", ErrHelloTime)
	}
	now := c.now().Unix()
	skew := int64(c.skew() / time.Second)
	if h.UnixTime < now-skew || h.UnixTime > now+skew {
		return fmt.Errorf("%w: %d not within %ds of %d", ErrHelloTime, h.UnixTime, skew, now)
	}
	if !bytes.Equal(h.TargetKey, ourKey) {
		return ErrHelloTarget
	}
	if !c.Known.Contains(h.LocalKey) {
		return ErrHelloUnknownPeer
	}
	ok, err := mfp.Verify(h.LocalKey, h.signingMessage(), h.Signature)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHelloSignature
	}
	return nil
}

func writeHello(conn io.Writer, h *PeerAuthHello) error {
	payload, err := h.marshalPayload()
	if err != nil {
		return err
	}
	return writeFrame(conn, IDPeerAuthHello, payload)
}

func readHello(conn io.Reader) (*PeerAuthHello, error) {
	id, payload, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	if id != IDPeerAuthHello {
		return nil, fmt.Errorf("%w: expected PeerAuthHello, got 0x%02x", ErrHandshake, id)
	}
	return parsePeerAuthHello(payload)
}

func (c *Config) makeHello(target, ephemeralPub []byte) *PeerAuthHello {
	h := &PeerAuthHello{
		LocalKey:       c.Identity.Public(),
		TargetKey:      target,
		LocalEphemeral: ephemeralPub,
		UnixTime:       c.now().Unix(),
	}
	h.Signature = c.Identity.Sign(h.signingMessage())
	return h
}

// Dial performs the client side of the RTDP handshake over conn and returns a
// ready [Session]. Config.Peer must be the target server's ed25519 key. On any
// error the connection is closed.
func Dial(conn io.ReadWriteCloser, cfg Config) (sess *Session, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	if cfg.Identity == nil || cfg.Known == nil {
		return nil, fmt.Errorf("%w: Identity and Known are required", ErrConfig)
	}
	if len(cfg.Peer) != mfp.PublicKeySize {
		return nil, fmt.Errorf("%w: Dial requires the target Peer key", ErrConfig)
	}

	if cfg.STARTRTD != nil {
		if err := writeMinecraftHandshake(conn, *cfg.STARTRTD); err != nil {
			return nil, err
		}
	}

	eph, err := generateEphemeral()
	if err != nil {
		return nil, err
	}
	if err := writeHello(conn, cfg.makeHello(cfg.Peer, eph.PublicKey().Bytes())); err != nil {
		return nil, err
	}

	serverHello, err := readHello(conn)
	if err != nil {
		return nil, err
	}
	if err := cfg.verifyHello(serverHello, cfg.Identity.Public()); err != nil {
		return nil, err
	}
	if !bytes.Equal(serverHello.LocalKey, cfg.Peer) {
		return nil, ErrPeerMismatch
	}

	sess, err = completeHandshake(conn, true, eph, serverHello)
	if err != nil {
		return nil, err
	}
	// 4. C -> S PeerPing; 5. S -> C PeerPong.
	if err := sess.Ping(); err != nil {
		return nil, err
	}
	pkt, err := sess.ReadPacket()
	if err != nil {
		return nil, err
	}
	if _, ok := pkt.(*PeerPong); !ok {
		return nil, fmt.Errorf("%w: expected PeerPong", ErrHandshake)
	}
	return sess, nil
}

// Accept performs the server side of the RTDP handshake over conn and returns a
// ready [Session]. On any error the connection is closed.
func Accept(conn io.ReadWriteCloser, cfg Config) (sess *Session, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	if cfg.Identity == nil || cfg.Known == nil {
		return nil, fmt.Errorf("%w: Identity and Known are required", ErrConfig)
	}

	if cfg.STARTRTD != nil {
		if err := readMinecraftHandshake(conn); err != nil {
			return nil, err
		}
	}

	clientHello, err := readHello(conn)
	if err != nil {
		return nil, err
	}
	if err := cfg.verifyHello(clientHello, cfg.Identity.Public()); err != nil {
		return nil, err
	}
	if len(cfg.Peer) == mfp.PublicKeySize && !bytes.Equal(clientHello.LocalKey, cfg.Peer) {
		return nil, ErrPeerMismatch
	}

	eph, err := generateEphemeral()
	if err != nil {
		return nil, err
	}
	if err := writeHello(conn, cfg.makeHello(clientHello.LocalKey, eph.PublicKey().Bytes())); err != nil {
		return nil, err
	}

	sess, err = completeHandshake(conn, false, eph, clientHello)
	if err != nil {
		return nil, err
	}
	// 4. C -> S PeerPing; 5. S -> C PeerPong.
	pkt, err := sess.ReadPacket()
	if err != nil {
		return nil, err
	}
	if _, ok := pkt.(*PeerPing); !ok {
		return nil, fmt.Errorf("%w: expected PeerPing", ErrHandshake)
	}
	if err := sess.Pong(); err != nil {
		return nil, err
	}
	return sess, nil
}

func completeHandshake(conn io.ReadWriteCloser, isClient bool, eph *ecdh.PrivateKey, peerHello *PeerAuthHello) (*Session, error) {
	shared, err := ecdhShared(eph, peerHello.LocalEphemeral)
	if err != nil {
		return nil, err
	}
	keys, err := DeriveKeys(shared)
	if err != nil {
		return nil, err
	}
	return newSession(conn, isClient, peerHello.LocalKey, keys)
}
