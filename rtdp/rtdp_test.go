package rtdp_test

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/rtdp"
)

func fixedNow() time.Time { return time.Unix(1_700_000_000, 0) }

func handshakePair(t *testing.T, cfgMut func(client, server *rtdp.Config)) (*rtdp.Session, *rtdp.Session, *mfp.Identity, *mfp.Identity) {
	t.Helper()
	clientID, err := mfp.RandomIdentity()
	if err != nil {
		t.Fatal(err)
	}
	serverID, err := mfp.RandomIdentity()
	if err != nil {
		t.Fatal(err)
	}
	known := mfp.NewKeySet(clientID.Public(), serverID.Public())

	c, s := net.Pipe()
	clientCfg := rtdp.Config{Identity: clientID, Known: known, Peer: serverID.Public(), Now: fixedNow}
	serverCfg := rtdp.Config{Identity: serverID, Known: known, Now: fixedNow}
	if cfgMut != nil {
		cfgMut(&clientCfg, &serverCfg)
	}

	type res struct {
		sess *rtdp.Session
		err  error
	}
	sch := make(chan res, 1)
	go func() {
		sess, err := rtdp.Accept(s, serverCfg)
		sch <- res{sess, err}
	}()
	cs, err := rtdp.Dial(c, clientCfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sr := <-sch
	if sr.err != nil {
		t.Fatalf("accept: %v", sr.err)
	}
	return cs, sr.sess, clientID, serverID
}

func TestHandshakePayloadAck(t *testing.T) {
	cs, ss, clientID, serverID := handshakePair(t, nil)
	defer cs.Close()
	defer ss.Close()

	if !bytes.Equal(cs.Peer(), serverID.Public()) {
		t.Fatal("client peer mismatch")
	}
	if !bytes.Equal(ss.Peer(), clientID.Public()) {
		t.Fatal("server peer mismatch")
	}

	errc := make(chan error, 1)
	go func() {
		pkt, err := ss.ReadPacket()
		if err != nil {
			errc <- err
			return
		}
		pp, ok := pkt.(*rtdp.PeerPayload)
		if !ok {
			errc <- errors.New("server: expected PeerPayload")
			return
		}
		if pp.Action != "arrive" || pp.TransactionID != 7 || !bytes.Equal(pp.Data, []byte("hi")) {
			errc <- errors.New("server: payload fields mismatch")
			return
		}
		errc <- ss.Acknowledge(pp.TransactionID, "")
	}()

	if err := cs.SendPayload(&rtdp.PeerPayload{
		Action: "arrive", Subject: []byte("uuid"), TransactionID: 7, Data: []byte("hi"),
	}); err != nil {
		t.Fatalf("send payload: %v", err)
	}
	ack, err := cs.ReadPacket()
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	pa, ok := ack.(*rtdp.PeerAcknowledge)
	if !ok || pa.TransactionID != 7 || pa.Error != "" {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server goroutine: %v", err)
	}
}

func TestHandshakeWithSTARTRTD(t *testing.T) {
	cs, ss, _, _ := handshakePair(t, func(client, server *rtdp.Config) {
		client.STARTRTD = &rtdp.STARTRTDOptions{Host: "mc.example", Port: 25565}
		server.STARTRTD = &rtdp.STARTRTDOptions{}
	})
	defer cs.Close()
	defer ss.Close()

	errc := make(chan error, 1)
	go func() {
		pkt, err := ss.ReadPacket()
		if err != nil {
			errc <- err
			return
		}
		if _, ok := pkt.(*rtdp.PeerPing); !ok {
			errc <- errors.New("expected ping")
			return
		}
		errc <- ss.Pong()
	}()
	if err := cs.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if pkt, err := cs.ReadPacket(); err != nil {
		t.Fatalf("read pong: %v", err)
	} else if _, ok := pkt.(*rtdp.PeerPong); !ok {
		t.Fatalf("expected pong, got %T", pkt)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestDeriveKeysDeterministicAndDirectional(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	a, err := rtdp.DeriveKeys(secret)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rtdp.DeriveKeys(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Client.AESKey, b.Client.AESKey) || !bytes.Equal(a.Server.IVPrefix, b.Server.IVPrefix) {
		t.Fatal("derivation not deterministic")
	}
	if bytes.Equal(a.Client.AESKey, a.Server.AESKey) {
		t.Fatal("client and server keys must differ")
	}
	if len(a.Client.AESKey) != 32 || len(a.Client.IVPrefix) != 8 {
		t.Fatal("unexpected key sizes")
	}
}

func TestHandshakeRejectsUnknownPeer(t *testing.T) {
	clientID, _ := mfp.RandomIdentity()
	serverID, _ := mfp.RandomIdentity()
	// Server does not know the client.
	serverKnown := mfp.NewKeySet(serverID.Public())
	clientKnown := mfp.NewKeySet(clientID.Public(), serverID.Public())

	c, s := net.Pipe()
	sch := make(chan error, 1)
	go func() {
		_, err := rtdp.Accept(s, rtdp.Config{Identity: serverID, Known: serverKnown, Now: fixedNow})
		sch <- err
	}()
	_, err := rtdp.Dial(c, rtdp.Config{Identity: clientID, Known: clientKnown, Peer: serverID.Public(), Now: fixedNow})
	if err == nil {
		t.Fatal("dial should fail when server rejects client")
	}
	if serr := <-sch; !errors.Is(serr, rtdp.ErrHelloUnknownPeer) {
		t.Fatalf("want ErrHelloUnknownPeer, got %v", serr)
	}
}
