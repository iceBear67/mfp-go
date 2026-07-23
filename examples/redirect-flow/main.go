// Command redirect-flow walks the end-to-end player-redirection flow:
//
//  1. a gateway issues a Redirection Token (PIP over ODP) for a player;
//
//  2. the token is carried to the destination through the Cookie channel;
//
//  3. the destination reassembles, parses and verifies the token;
//
//  4. the destination sends a redirection receipt to the source over RTDP,
//     and the source acknowledges and commits.
//
//     go run ./examples/redirect-flow
package main

import (
	"log"
	"net"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/odp"
	"github.com/icebear67/mfp-go/pip"
	"github.com/icebear67/mfp-go/rtdp"
)

func main() {
	log.SetFlags(0)

	gateway, _ := mfp.RandomIdentity()     // signs redirection tokens
	source, _ := mfp.RandomIdentity()      // where the player is coming from
	destination, _ := mfp.RandomIdentity() // where the player is going
	known := mfp.NewKeySet(gateway.Public(), source.Public(), destination.Public())

	// 1. Gateway issues a Redirection Token addressed to the destination.
	now := time.Now()
	token, err := pip.Issue(gateway, pip.TokenParams{
		Target:  destination.Public(),
		Subject: []byte("player-uuid"),
		Profile: &pip.PlayerProfile{Name: "Steve", Texture: []byte("skin-bytes")},
		Time:    now.Add(-30 * time.Second),
		Until:   now.Add(2 * time.Minute),
	})
	must(err)

	// 2. Carry the token through the Cookie channel (as stored on the client).
	encoded, err := token.Marshal()
	must(err)
	cookies, err := pip.Chunk("pip:redirect", encoded)
	must(err)
	log.Printf("token encoded into %d cookie segment(s)", len(cookies))

	// 3. Destination reassembles and verifies the token.
	assembled, err := pip.Assemble("pip:redirect", -1, pip.FetcherFromMap(cookies))
	must(err)
	received, err := pip.Parse(assembled)
	must(err)
	must(received.Verify(pip.VerifyParams{
		Recipient: destination,
		Known:     known,
		Replay:    odp.NewMemoryReplayGuard(),
	}))
	log.Printf("destination verified token for player %q", received.Profile.Name)

	// 4. Destination sends a receipt to the source over an RTDP session.
	runReceipt(source, destination, known, received)
	log.Println("done")
}

// runReceipt establishes an RTDP session between the destination (dialer) and
// source (acceptor) and runs the receipt handshake.
func runReceipt(source, destination *mfp.Identity, known *mfp.KeySet, token *pip.RedirectionToken) {
	c, s := net.Pipe()
	sourceDone := make(chan struct{})

	go func() {
		defer close(sourceDone)
		sess, err := rtdp.Accept(s, rtdp.Config{Identity: source, Known: known})
		if err != nil {
			log.Printf("source: accept: %v", err)
			return
		}
		// Receive PlayerRedirectionArrived, acknowledge, receive commit.
		arrived, err := sess.ReadPacket()
		if err != nil {
			return
		}
		if p, ok := arrived.(*rtdp.PeerPayload); ok {
			log.Printf("source: player arrived (tx=%d); freezing data", p.TransactionID)
			_ = sess.Acknowledge(p.TransactionID, "")
		}
		if committed, err := sess.ReadPacket(); err == nil {
			if p, ok := committed.(*rtdp.PeerPayload); ok && p.Action == pip.ActionCommit {
				log.Printf("source: received commit; releasing player")
			}
		}
	}()

	sess, err := rtdp.Dial(c, rtdp.Config{Identity: destination, Known: known, Peer: source.Public()})
	must(err)

	if err := pip.SendReceipt(sess, token.Packet.Subject, token.Signature()); err != nil {
		log.Printf("destination: receipt failed: %v", err)
		return
	}
	log.Println("destination: receipt acknowledged and committed")

	<-sourceDone // let the source finish logging before returning
	_ = sess.Close()
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
