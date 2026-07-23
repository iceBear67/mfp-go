// Command rtdp-session demonstrates a full RTDP session over a real TCP
// connection: a server accepts, a client dials, they perform the encrypted
// handshake and exchange a PeerPayload / PeerAcknowledge, then disconnect.
//
//	go run ./examples/rtdp-session
package main

import (
	"errors"
	"log"
	"net"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/rtdp"
)

func main() {
	log.SetFlags(0)

	clientID, err := mfp.RandomIdentity()
	must(err)
	serverID, err := mfp.RandomIdentity()
	must(err)
	// Both servers know each other's public keys (the federation membership).
	known := mfp.NewKeySet(clientID.Public(), serverID.Public())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer ln.Close()

	// Server: accept one connection and echo payloads back as acknowledgements.
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := rtdp.Accept(conn, rtdp.Config{Identity: serverID, Known: known})
		if err != nil {
			log.Printf("server: handshake failed: %v", err)
			return
		}
		log.Printf("server: session established with %x", sess.Peer()[:4])
		for {
			pkt, err := sess.ReadPacket()
			if err != nil {
				return
			}
			switch p := pkt.(type) {
			case *rtdp.PeerPayload:
				log.Printf("server: payload action=%q data=%q", p.Action, p.Data)
				if p.TransactionID != 0 {
					_ = sess.Acknowledge(p.TransactionID, "")
				}
			case *rtdp.PeerPing:
				_ = sess.Pong()
			case *rtdp.PeerDisconnect:
				log.Printf("server: peer disconnected: %q", p.Message)
				return
			}
		}
	}()

	// Client: dial, send one payload, wait for its acknowledgement, disconnect.
	conn, err := net.Dial("tcp", ln.Addr().String())
	must(err)
	sess, err := rtdp.Dial(conn, rtdp.Config{
		Identity: clientID,
		Known:    known,
		Peer:     serverID.Public(),
	})
	must(err)
	log.Printf("client: session established with %x", sess.Peer()[:4])

	must(sess.SendPayload(&rtdp.PeerPayload{
		Action:        "greet",
		Subject:       []byte("player-uuid"),
		TransactionID: 1,
		Data:          []byte("hello federation"),
	}))

	pkt, err := sess.ReadPacket()
	must(err)
	if ack, ok := pkt.(*rtdp.PeerAcknowledge); ok {
		log.Printf("client: acknowledged transaction %d (error=%q)", ack.TransactionID, ack.Error)
	}

	if err := sess.Disconnect(rtdp.DisconnectGeneric, "done"); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("client: disconnect: %v", err)
	}
	log.Println("done")
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
