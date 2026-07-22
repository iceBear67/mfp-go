package rtdp

import (
	"fmt"
	"io"

	"github.com/icebear67/mfp-go/internal/wire"
)

// writeFrame writes a single RTDP frame: VarInt length || VarInt id || payload.
func writeFrame(w io.Writer, id PacketID, payload []byte) error {
	body := wire.AppendVarInt(nil, int32(id))
	body = append(body, payload...)
	if len(body) > wire.MaxPacketSize {
		return fmt.Errorf("rtdp: frame payload %d exceeds max %d", len(body), wire.MaxPacketSize)
	}
	frame := wire.AppendVarInt(nil, int32(len(body)))
	frame = append(frame, body...)
	if _, err := w.Write(frame); err != nil {
		return err
	}
	return nil
}

// readFrame reads a single RTDP frame and returns its packet ID and the raw
// payload (everything after the packet ID).
func readFrame(r io.Reader) (PacketID, []byte, error) {
	length, err := wire.ReadVarInt(r)
	if err != nil {
		return 0, nil, err
	}
	if length < 0 || int(length) > wire.MaxPacketSize {
		return 0, nil, fmt.Errorf("rtdp: invalid frame length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	br := wire.NewReader(body)
	id, err := br.VarInt()
	if err != nil {
		return 0, nil, fmt.Errorf("rtdp: reading packet id: %w", err)
	}
	return PacketID(id), br.Rest(), nil
}
