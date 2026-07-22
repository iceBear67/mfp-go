// Package odp implements the Offline Delivery Protocol (ODP) from
// INTERCONNECTION.md.
//
// ODP wraps each datum ("packet") sent from a source server to a target server
// in a signed, MessagePack-encoded envelope. It does not define transport: an
// ODP packet is a self-contained, one-time-use token that can be handed through
// any channel (a Minecraft cookie, an HTTP body, a file …) and independently
// verified by the recipient.
//
// # Signing
//
// The ed25519 signature covers a purpose-built message, not the MessagePack
// envelope:
//
//	M = version || len(target) || target || time || until ||
//	    len(action) || action || len(subject) || subject || SHA3-224(data)
//
// where len(x) is the VarInt-encoded byte length of x, integers are big-endian,
// and absent optional fields (a nil Subject or Data) are skipped together with
// their length prefix. See [Packet.SigningMessage].
//
// # Optional fields
//
// Subject and Data are optional. A nil slice means "absent" (the field is
// omitted from the envelope and skipped while signing); a non-nil slice — even
// an empty one — means "present".
//
// # Verifying and replay
//
// [Packet.Verify] performs every check the specification mandates, including
// rejecting replays. Because ODP packets are single-use, verification requires
// a [ReplayGuard] whose record must outlive the packet's expiry and survive
// restarts. [MemoryReplayGuard] is provided for tests and single-process use;
// production deployments should back the guard with durable storage.
//
// # MessagePack canonicalization
//
// The specification names MessagePack as the envelope format but does not pin a
// canonical form. Two consequences, and this package's choices:
//
//   - The signature covers M (above), not the MessagePack bytes, so re-encoding
//     the envelope cannot invalidate a packet.
//   - The one place the encoding itself is hashed is SHA-224(data): for a
//     Redirection Token, data is the MessagePack-encoded PlayerProfile. Verify
//     hashes the bytes as received (it never re-encodes), so a Go issuer and a
//     Go verifier always agree regardless of encoder details. For cross-language
//     interoperability, this library encodes integers with the smallest format
//     that fits (canonical minimal width) — the default of mainstream
//     MessagePack libraries — so an issuer on another platform that does the
//     same produces byte-identical data. See internal/msgpack.
package odp
