// Package rtdp implements the RealTime Delivery Protocol (RTDP) from
// INTERCONNECTION.md.
//
// RTDP turns any ordered, reliable byte stream (TCP by default) into an
// authenticated, confidential channel between two federation servers. After a
// short handshake the peers derive per-direction AES-256-GCM keys and exchange
// framed packets without re-signing every message.
//
// # Handshake
//
// The dialer and acceptor exchange a signed [PeerAuthHello] carrying an
// ephemeral X25519 public key, perform an X25519 ECDH, and derive keys with
// HKDF (see [DeriveKeys]). They then exchange an encrypted [PeerPing] /
// [PeerPong]. [Dial] and [Accept] drive the whole flow and return a ready
// [Session].
//
// # Framing
//
// Every packet is framed as VarInt length || VarInt packet-ID || data.
// [PeerAuthHello] (0x00) is sent in the clear; every other packet type is
// encrypted, with data laid out as Int32 sequence || Prefixed AEAD-tag ||
// ciphertext. Sequence numbers increase per direction modulo 2^31; the peer
// rejects any out-of-order packet.
//
// # Specification ambiguities and interoperability
//
// The specification leaves a few details under-specified. Where it does, this
// package makes an explicit, documented choice; any interoperating
// implementation must make the same one.
//
//   - HKDF hash and salt. The spec pins X25519, HKDF and AES-256-GCM but does
//     not name the HKDF hash or the exact Extract salt ("salt=0"). This package
//     uses HKDF-SHA-256 with a zero-length salt — equivalent to RFC 5869's "no
//     salt", i.e. HashLen zero bytes — and the info strings "rdp client" /
//     "rdp server". See [DeriveKeys].
//   - Nonce and tag. Each direction's 12-byte GCM nonce is IV_prefix(8) ||
//     sequence(Int32, big-endian, 4); the AEAD tag is 16 bytes; no additional
//     authenticated data is used. These follow directly from the spec and are
//     fixed here for completeness.
//   - Packet framing of encrypted packets. The packet-ID travels in the clear
//     ahead of the encrypted section (Int32 sequence || Prefixed AEAD-tag ||
//     ciphertext), matching the spec's "the data differs between plaintext and
//     ciphertext packets" wording.
package rtdp
