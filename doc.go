// Package mfp implements the Minecraft: Java Edition Federation Protocol (MCFP).
//
// MCFP describes how a federation of Minecraft: Java Edition servers exchange
// data, authenticate one another, and let players move between servers without
// a central authority. This module provides an idiomatic Go implementation of
// every wire format and cryptographic construction defined by the specification
// in the minecraft-federation-protocol repository.
//
// # Layout
//
// The module is split into focused sub-packages, one per sub-protocol:
//
//   - [github.com/icebear67/mfp-go/odp]: the Offline Delivery Protocol (ODP) —
//     MessagePack packets signed with ed25519, with replay protection.
//   - [github.com/icebear67/mfp-go/rtdp]: the RealTime Delivery Protocol (RTDP) —
//     an X25519 + HKDF + AES-256-GCM encrypted session over an ordered stream
//     (TCP), plus the STARTRTD port-multiplexing extension.
//   - [github.com/icebear67/mfp-go/pip]: the Player Identity Protocol (PIP) —
//     Redirection Tokens, player profiles, the Cookie transport channel and the
//     redirection receipt handshake.
//   - [github.com/icebear67/mfp-go/gateway]: authentication-gateway building
//     blocks — the secure-connection Verify Token, the gateway_server_keys
//     plugin message and the gateway player profile.
//   - [github.com/icebear67/mfp-go/archive]: a client and signing helpers for
//     the Profile Store ("档案馆") HTTP API.
//
// The root package holds the primitives shared across sub-protocols: the
// federation [Identity] (an ed25519 key pair), the [PublicKey] type and the
// [KeySet] registry used to decide whether a peer is a known federation member.
package mfp
