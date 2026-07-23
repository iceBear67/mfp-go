package pip_test

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/pip"
	"github.com/icebear67/mfp-go/rtdp"
)

func TestReceiptHandshake(t *testing.T) {
	// dest is the destination server (drives the receipt); src is the source.
	destID, _ := mfp.RandomIdentity()
	srcID, _ := mfp.RandomIdentity()
	known := mfp.NewKeySet(destID.Public(), srcID.Public())
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }

	c, s := net.Pipe()
	type res struct {
		sess *rtdp.Session
		err  error
	}
	sch := make(chan res, 1)
	go func() {
		sess, err := rtdp.Accept(s, rtdp.Config{Identity: srcID, Known: known, Now: now})
		sch <- res{sess, err}
	}()
	destSess, err := rtdp.Dial(c, rtdp.Config{Identity: destID, Known: known, Peer: srcID.Public(), Now: now})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sr := <-sch
	if sr.err != nil {
		t.Fatalf("accept: %v", sr.err)
	}
	srcSess := sr.sess
	defer destSess.Close()
	defer srcSess.Close()

	subject := []byte("player-uuid")
	tokenSig := bytes.Repeat([]byte{0x5a}, mfp.SignatureSize)

	// Source-server side: read arrive, ack ok, read commit.
	srcErr := make(chan error, 1)
	go func() {
		arrived, err := srcSess.ReadPacket()
		if err != nil {
			srcErr <- err
			return
		}
		pp := arrived.(*rtdp.PeerPayload)
		if pp.Action != pip.ActionArrive || !bytes.Equal(pp.Data, tokenSig) {
			srcErr <- errRcpt("bad arrive payload")
			return
		}
		if err := srcSess.Acknowledge(pp.TransactionID, ""); err != nil {
			srcErr <- err
			return
		}
		committed, err := srcSess.ReadPacket()
		if err != nil {
			srcErr <- err
			return
		}
		cp := committed.(*rtdp.PeerPayload)
		if cp.Action != pip.ActionCommit || cp.TransactionID != pp.TransactionID {
			srcErr <- errRcpt("bad commit payload")
			return
		}
		srcErr <- nil
	}()

	if err := pip.SendReceipt(destSess, subject, tokenSig); err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	if err := <-srcErr; err != nil {
		t.Fatalf("source side: %v", err)
	}
}

type rcptErr string

func (e rcptErr) Error() string { return string(e) }
func errRcpt(s string) error    { return rcptErr(s) }
