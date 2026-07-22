package rtdp

import (
	"fmt"
	"io"

	"github.com/icebear67/mfp-go/internal/wire"
)

// STARTRTDIntent is the Minecraft handshake Intent value that signals the start
// of an RTDP session over a shared game port.
const STARTRTDIntent int32 = 127

// Default STARTRTD Minecraft handshake field values.
const (
	defaultSTARTRTDHost = "localhost"
	defaultSTARTRTDPort = 25565
)

// STARTRTDOptions configures the Minecraft handshake ("ServerboundHandshake",
// packet 0x00) that the STARTRTD extension sends before the RTDP handshake. The
// zero value is valid; empty fields take sensible defaults.
type STARTRTDOptions struct {
	// ProtocolVersion is the Minecraft protocol version field (unused by RTDP).
	ProtocolVersion int32
	// Host is the server address field. Defaults to "localhost".
	Host string
	// Port is the server port field. Defaults to 25565.
	Port uint16
}

func (o STARTRTDOptions) host() string {
	if o.Host != "" {
		return o.Host
	}
	return defaultSTARTRTDHost
}

func (o STARTRTDOptions) port() uint16 {
	if o.Port != 0 {
		return o.Port
	}
	return defaultSTARTRTDPort
}

// writeMinecraftHandshake sends a ServerboundHandshake with Intent 127.
func writeMinecraftHandshake(conn io.Writer, o STARTRTDOptions) error {
	w := wire.NewWriter()
	w.VarInt(o.ProtocolVersion)
	w.String(o.host())
	w.Uint16(o.port())
	w.VarInt(STARTRTDIntent)
	return writeFrame(conn, IDPeerAuthHello, w.Bytes()) // Minecraft handshake id is 0x00
}

// readMinecraftHandshake consumes a ServerboundHandshake and verifies its
// Intent is 127.
func readMinecraftHandshake(conn io.Reader) error {
	id, payload, err := readFrame(conn)
	if err != nil {
		return err
	}
	if id != 0x00 {
		return fmt.Errorf("rtdp/startrtd: expected handshake id 0x00, got 0x%02x", id)
	}
	r := wire.NewReader(payload)
	if _, err := r.VarInt(); err != nil { // protocol version
		return err
	}
	if _, err := r.String(); err != nil { // server address
		return err
	}
	if _, err := r.Uint16(); err != nil { // server port
		return err
	}
	intent, err := r.VarInt()
	if err != nil {
		return err
	}
	if intent != STARTRTDIntent {
		return fmt.Errorf("rtdp/startrtd: expected intent %d, got %d", STARTRTDIntent, intent)
	}
	return nil
}
