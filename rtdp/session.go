package rtdp

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/internal/wire"
)

// maxSeq is the inclusive upper bound of the sequence space, 2^31 - 1.
const maxSeq = int32(1<<31 - 1)

// Session and transport errors.
var (
	// ErrSequence means a received packet's sequence number was not the
	// expected successor; per spec the connection must be dropped.
	ErrSequence = errors.New("rtdp: out-of-order packet sequence")
	// ErrDecrypt means AEAD decryption or authentication failed.
	ErrDecrypt = errors.New("rtdp: AEAD open failed")
	// ErrRekeyRequired means the send sequence space is exhausted; the caller
	// must renegotiate keys (send a rekey [PeerDisconnect] and reconnect)
	// instead of letting the sequence wrap.
	ErrRekeyRequired = errors.New("rtdp: sequence space exhausted, rekey required")
	// ErrPlaintextAfterHandshake means a clear-text packet arrived on an
	// established session.
	ErrPlaintextAfterHandshake = errors.New("rtdp: unexpected plaintext packet")
	// ErrCannotEncrypt means [PeerAuthHello] was passed to WritePacket; it is
	// only ever sent in the clear during the handshake.
	ErrCannotEncrypt = errors.New("rtdp: PeerAuthHello cannot be sent encrypted")
)

// Session is an established, encrypted RTDP channel. It is safe to call
// [Session.ReadPacket] and [Session.WritePacket] from different goroutines
// concurrently; each direction is independently serialized.
type Session struct {
	conn     io.ReadWriteCloser
	isClient bool
	peer     mfp.PublicKey

	sendMu  sync.Mutex
	sendGCM cipher.AEAD
	sendIV  []byte
	sendSeq int32

	recvMu  sync.Mutex
	recvGCM cipher.AEAD
	recvIV  []byte
	recvR   int32
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newSession(conn io.ReadWriteCloser, isClient bool, peer mfp.PublicKey, keys SessionKeys) (*Session, error) {
	send, recv := keys.Server, keys.Client
	if isClient {
		send, recv = keys.Client, keys.Server
	}
	sendGCM, err := newGCM(send.AESKey)
	if err != nil {
		return nil, err
	}
	recvGCM, err := newGCM(recv.AESKey)
	if err != nil {
		return nil, err
	}
	return &Session{
		conn:     conn,
		isClient: isClient,
		peer:     peer,
		sendGCM:  sendGCM,
		sendIV:   send.IVPrefix,
		sendSeq:  0,
		recvGCM:  recvGCM,
		recvIV:   recv.IVPrefix,
		recvR:    maxSeq, // so the first expected sequence is 0
	}, nil
}

func makeNonce(ivPrefix []byte, seq int32) []byte {
	n := make([]byte, nonceSize)
	copy(n, ivPrefix)
	binary.BigEndian.PutUint32(n[ivPrefixSize:], uint32(seq))
	return n
}

// Peer returns the authenticated ed25519 public key of the remote server.
func (s *Session) Peer() mfp.PublicKey { return s.peer }

// IsClient reports whether this side initiated the connection.
func (s *Session) IsClient() bool { return s.isClient }

// SendSequence returns the sequence number that the next sent packet will use.
// Monitor it to renegotiate keys before it approaches [MaxSequence].
func (s *Session) SendSequence() int32 {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.sendSeq
}

// MaxSequence is the largest usable sequence number (2^31 - 1).
const MaxSequence = int32(1<<31 - 1)

// WritePacket encrypts and sends any packet except [PeerAuthHello]. It advances
// the send sequence. When the sequence space is exhausted it returns
// [ErrRekeyRequired] for every packet other than a [PeerDisconnect] (so the
// rekey signal can still be delivered).
func (s *Session) WritePacket(p Packet) error {
	if p.ID() == IDPeerAuthHello {
		return ErrCannotEncrypt
	}
	payload, err := p.marshalPayload()
	if err != nil {
		return err
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	if s.sendSeq >= maxSeq && p.ID() != IDPeerDisconnect {
		return ErrRekeyRequired
	}
	seq := s.sendSeq
	nonce := makeNonce(s.sendIV, seq)
	sealed := s.sendGCM.Seal(nil, nonce, payload, nil)
	ct, tag := sealed[:len(sealed)-tagSize], sealed[len(sealed)-tagSize:]

	w := wire.NewWriter()
	w.Int32(seq)
	w.PrefixedBytes(tag)
	w.Raw(ct)
	if err := writeFrame(s.conn, p.ID(), w.Bytes()); err != nil {
		return err
	}

	if seq == maxSeq {
		s.sendSeq = 0
	} else {
		s.sendSeq = seq + 1
	}
	return nil
}

// ReadPacket reads, decrypts and parses the next packet. A sequence-number
// mismatch returns [ErrSequence] and an AEAD failure returns [ErrDecrypt]; per
// the specification the caller must then disconnect (see [Session.Disconnect]).
func (s *Session) ReadPacket() (Packet, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	id, payload, err := readFrame(s.conn)
	if err != nil {
		return nil, err
	}
	if id == IDPeerAuthHello {
		return nil, ErrPlaintextAfterHandshake
	}

	r := wire.NewReader(payload)
	seq, err := r.Int32()
	if err != nil {
		return nil, err
	}
	tag, err := r.PrefixedBytes()
	if err != nil {
		return nil, err
	}
	ct := r.Rest()

	want := int32(0)
	if s.recvR != maxSeq {
		want = s.recvR + 1
	}
	if seq != want {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrSequence, seq, want)
	}
	if len(tag) != tagSize {
		return nil, fmt.Errorf("rtdp: invalid AEAD tag length %d", len(tag))
	}

	sealed := make([]byte, 0, len(ct)+len(tag))
	sealed = append(sealed, ct...)
	sealed = append(sealed, tag...)
	nonce := makeNonce(s.recvIV, seq)
	plain, err := s.recvGCM.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	s.recvR = seq
	return parseEncryptedPacket(id, plain)
}

// Ping sends a [PeerPing].
func (s *Session) Ping() error { return s.WritePacket(&PeerPing{}) }

// Pong sends a [PeerPong].
func (s *Session) Pong() error { return s.WritePacket(&PeerPong{}) }

// SendPayload sends a [PeerPayload].
func (s *Session) SendPayload(p *PeerPayload) error { return s.WritePacket(p) }

// Acknowledge sends a [PeerAcknowledge] for transactionID; errMsg is empty on
// success.
func (s *Session) Acknowledge(transactionID int32, errMsg string) error {
	return s.WritePacket(&PeerAcknowledge{TransactionID: transactionID, Error: errMsg})
}

// Disconnect sends a [PeerDisconnect] and then closes the underlying
// connection, as the specification requires.
func (s *Session) Disconnect(reason int32, message string) error {
	werr := s.WritePacket(&PeerDisconnect{Reason: reason, Message: message})
	cerr := s.conn.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Close closes the underlying connection without sending a [PeerDisconnect].
func (s *Session) Close() error { return s.conn.Close() }
