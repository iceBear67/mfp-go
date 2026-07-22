// Package pip implements the Player Identity Protocol (PIP) from
// PLAYER_IDENTITY.md.
//
// PIP builds decentralized player authentication on top of ODP. A player's
// identity travels with them as a Redirection Token (RT) — an ODP packet whose
// action is "redirect", whose subject is the player's UUID and whose data is a
// MessagePack-encoded [PlayerProfile]. Bulky profile fields can be carried out
// of band and vouched for with an [ExtensionSignature].
//
// The package covers four concerns:
//
//   - Profiles: [PlayerProfile] and [ExtensionSignature] with their MessagePack
//     encoding and extension signing/verification.
//   - Redirection Tokens: [Issue], [Parse] and [RedirectionToken.Verify].
//   - The Cookie transport channel: [Chunk] and [Assemble] split a blob across
//     5 KiB Minecraft cookies with the CA FE / CA AC framing.
//   - The redirection receipt handshake: [Arrived], [Committed] and
//     [SendReceipt] over an RTDP session.
//
// # Specification ambiguities and interoperability
//
// The Cookie channel description leaves the exact padding and segment length
// slightly open; this package resolves it as follows, and interoperating
// implementations must match:
//
//   - Every cookie's data section is exactly [SegmentSize] (5118) bytes, so a
//     cookie is 2-byte magic + 5118-byte payload = 5120 bytes = 5 KiB. This is
//     the reading consistent with both "read the 5118 bytes after the magic"
//     and "pad segments to 5 KiB alignment". The final (or only) segment is
//     zero-padded up to 5118 bytes; this applies to single-cookie tokens too,
//     not just multi-segment ones. See [Chunk].
//   - Reassembly returns the padding as-is. Callers strip it using a
//     context-supplied length ([ExtensionSignature.Size], or the size argument
//     to [Assemble]); when no length is known the payload is self-delimiting
//     (MessagePack ignores trailing zero padding) and capped at
//     [MaxAssembledSize].
//
// Redirection Tokens embed the [PlayerProfile] as the ODP data field, so the
// profile's MessagePack encoding is what ODP hashes and signs. See the
// odp package's "MessagePack canonicalization" note for the encoding rules.
package pip
