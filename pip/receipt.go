package pip

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/icebear67/mfp-go/rtdp"
)

// Redirection-receipt ODP/RTDP actions.
const (
	// ActionArrive is the action of a PlayerRedirectionArrived payload.
	ActionArrive = "arrive"
	// ActionCommit is the action of a PlayerRedirectionCommitted payload.
	ActionCommit = "commit"
)

// Receipt errors.
var (
	// ErrReceiptRejected means the source server acknowledged the arrival with
	// a non-empty error message.
	ErrReceiptRejected = errors.New("pip: source rejected redirection arrival")
	// ErrReceiptUnexpected means an unexpected packet arrived during the receipt
	// handshake.
	ErrReceiptUnexpected = errors.New("pip: unexpected packet during receipt")
)

// NewTransactionID returns a random non-zero transaction id for use with
// [Arrived]. A non-zero id obliges the peer to acknowledge.
func NewTransactionID() (int32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		// Keep it a non-negative, non-zero VarInt.
		v := int32(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
		if v != 0 {
			return v, nil
		}
	}
}

// Arrived builds a PlayerRedirectionArrived payload: action "arrive", the
// player's UUID as subject, the given transaction id, and the token signature
// (the RT's ODP signature) as data.
func Arrived(subject []byte, transactionID int32, tokenSignature []byte) *rtdp.PeerPayload {
	return &rtdp.PeerPayload{
		Action:        ActionArrive,
		Subject:       subject,
		TransactionID: transactionID,
		Data:          tokenSignature,
	}
}

// Committed builds a PlayerRedirectionCommitted payload: action "commit", the
// player's UUID as subject, the matching transaction id, and no data.
func Committed(subject []byte, transactionID int32) *rtdp.PeerPayload {
	return &rtdp.PeerPayload{
		Action:        ActionCommit,
		Subject:       subject,
		TransactionID: transactionID,
	}
}

// SendReceipt drives the destination-server side of the receipt handshake over
// an established session with the source server:
//
//  1. send PlayerRedirectionArrived (action "arrive");
//  2. await the source server's [rtdp.PeerAcknowledge] for the same id and fail
//     if it carries an error;
//  3. send PlayerRedirectionCommitted (action "commit").
//
// On success the player may be released. The source server does not acknowledge
// the commit, per PLAYER_IDENTITY.md.
func SendReceipt(sess *rtdp.Session, subject []byte, tokenSignature []byte) error {
	txID, err := NewTransactionID()
	if err != nil {
		return err
	}
	if err := sess.SendPayload(Arrived(subject, txID, tokenSignature)); err != nil {
		return err
	}
	pkt, err := sess.ReadPacket()
	if err != nil {
		return err
	}
	ack, ok := pkt.(*rtdp.PeerAcknowledge)
	if !ok {
		return fmt.Errorf("%w: expected PeerAcknowledge, got %T", ErrReceiptUnexpected, pkt)
	}
	if ack.TransactionID != txID {
		return fmt.Errorf("%w: acknowledge id %d != %d", ErrReceiptUnexpected, ack.TransactionID, txID)
	}
	if ack.Error != "" {
		return fmt.Errorf("%w: %s", ErrReceiptRejected, ack.Error)
	}
	return sess.SendPayload(Committed(subject, txID))
}
