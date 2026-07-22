# mfp-go

A Go implementation of the **Minecraft: Java Edition Federation Protocol
(MCFP)** — the decentralized protocol by which a federation of Minecraft
servers exchange data, authenticate each other, and let players move between
servers without a central authority.

This library covers every wire format and cryptographic construction in the
[`minecraft-federation-protocol`](https://github.com/iceBear67/minecraft-federation-protocol) specification
and exposes an idiomatic, package-per-sub-protocol API.

```
import "github.com/icebear67/mfp-go"
```

> Status: tracks the **draft** specification. Requires **Go 1.24+** (for
> `crypto/sha3`, `crypto/hkdf` and `crypto/ecdh`). No third-party dependencies.

## Packages

| Package | Specification | What it gives you |
| --- | --- | --- |
| [`mfp`](.) | Common definitions | [`Identity`](./mfp.go) (ed25519 key pair), [`PublicKey`], [`KeySet`] federation registry, `Sign`/`Verify` |
| [`odp`](./odp) | INTERCONNECTION.md — Offline Delivery Protocol | Signed MessagePack packets: `Seal`, `Marshal`/`Unmarshal`, `Verify`, replay guard |
| [`rtdp`](./rtdp) | INTERCONNECTION.md — RealTime Delivery Protocol | X25519 + HKDF + AES-256-GCM sessions: `Dial`/`Accept`, `Session`, all packet types, STARTRTD |
| [`pip`](./pip) | PLAYER_IDENTITY.md — Player Identity Protocol | Redirection Tokens, `PlayerProfile`, the Cookie channel, the receipt handshake |
| [`gateway`](./gateway) | GATEWAY.md — Authentication gateway | Secure-connection Verify Token, `gateway_server_keys`, gateway profile |
| [`archive`](./archive) | GATEWAY.md — Profile Store | HTTP `Client`, `X-Signature` build/verify |

The `internal/msgpack` and `internal/wire` packages hold the canonical
MessagePack subset and the Minecraft VarInt / big-endian wire types the protocol
builds on.

## Core concepts

Every server has an **[`Identity`]** — a 32-byte ed25519 seed and the key pair
derived from it. A **[`KeySet`]** is the registry of public keys a server trusts
as federation members; verification routines consult it to answer "is this peer
authorized?".

```go
server, _ := mfp.NewIdentity()                 // or mfp.IdentityFromSeed(seed)
federation := mfp.NewKeySet(server.Public())   // known federation members
```

## ODP — sign a one-time token

```go
packet, _ := odp.Seal(issuer, odp.Content{
    Target:  recipient.Public(),
    Time:    now.Add(-time.Minute),
    Until:   now.Add(time.Hour),
    Action:  "ticket",
    Subject: []byte("player-uuid"),
    Data:    []byte("payload"),
})
wire, _ := packet.Marshal()          // MessagePack envelope

decoded, _ := odp.Unmarshal(wire)
err := decoded.Verify(odp.VerifyOptions{
    Known:     federation,
    Replay:    odp.NewMemoryReplayGuard(), // durable in production
    Recipient: recipient.Public(),
    Now:       time.Now,
})
```

ODP packets are single-use. `Verify` runs all six specification checks including
replay rejection; supply a **persistent** [`odp.ReplayGuard`] in production — the
in-memory one is for tests and single-process use.

## RTDP — an encrypted session

```go
// Server
sess, err := rtdp.Accept(conn, rtdp.Config{Identity: serverID, Known: federation})

// Client
sess, err := rtdp.Dial(conn, rtdp.Config{
    Identity: clientID, Known: federation, Peer: serverID.Public(),
})

sess.SendPayload(&rtdp.PeerPayload{Action: "greet", TransactionID: 1, Data: []byte("hi")})
pkt, _ := sess.ReadPacket() // *rtdp.PeerAcknowledge, *rtdp.PeerPayload, ...
```

`Dial`/`Accept` perform the signed X25519 handshake and the `PeerPing`/`PeerPong`
exchange, returning a ready [`rtdp.Session`] whose reads and writes are safe to
run from separate goroutines. Set `Config.STARTRTD` to multiplex over a Minecraft
game port. See [`examples/rtdp-session`](./examples/rtdp-session).

> **Interoperability note.** The spec pins X25519, HKDF and AES-256-GCM but not
> the HKDF hash or Extract salt. This library uses **HKDF-SHA-256** with a
> **zero-length salt** and info strings `"rdp client"` / `"rdp server"`. Peers
> must match these choices.

## PIP — redirection tokens & the cookie channel

```go
token, _ := pip.Issue(gateway, pip.TokenParams{
    Target:  destination.Public(),
    Subject: []byte("player-uuid"),
    Profile: &pip.PlayerProfile{Name: "Steve", Texture: skinBytes},
    Time:    now, Until: now.Add(2 * time.Minute),
})

encoded, _ := token.Marshal()
cookies, _ := pip.Chunk("pip:redirect", encoded)      // 5 KiB CA FE / CA AC segments

assembled, _ := pip.Assemble("pip:redirect", -1, pip.FetcherFromMap(cookies))
received, _ := pip.Parse(assembled)
err := received.Verify(pip.VerifyParams{Recipient: destination, Known: federation})
```

The receipt handshake (destination → source) is driven by `pip.SendReceipt` over
an RTDP session. The full journey — issue, cookie transport, verify, receipt — is
in [`examples/redirect-flow`](./examples/redirect-flow).

## Gateway — secure connection

```go
request := gateway.BuildEncryptionRequest(server, rsaPublicKey) // server side
token, err := gateway.VerifySecureConnection(&request, federation) // client Mod side
```

`gateway.EncodeServerKeys` / `DecodeServerKeys` handle the
`mcfp:gateway_server_keys` plugin-message payload, and `gateway.GatewayProfile`
models the `mcfp:gateway_profile` archive record.

## Archive — the Profile Store

```go
client := &archive.Client{BaseURL: "https://archive.example.com", Identity: server}

_ = client.Put(ctx, uuid, "mcfp:gateway_profile", data, nil) // signs with X-Signature
rec, ok, _, _ := client.Get(ctx, uuid, "mcfp:gateway_profile")
```

Writes are authenticated with the `X-Signature` scheme
(`archive.BuildXSignature` / `archive.VerifyUpload`) and support the
`If-Modified-Since` / `If-Unmodified-Since` preconditions via `archive.PutOptions`.

## Examples & tests

```bash
go test ./...                    # unit tests + verified doc examples
go run ./examples/rtdp-session   # encrypted session over TCP
go run ./examples/redirect-flow  # full player-redirection flow
```

Each package also ships runnable Go
[example functions](https://pkg.go.dev/testing#hdr-Examples) visible in `go doc`.

## Module path

The module is declared as `github.com/icebear67/mfp-go`. To relocate it, run
`go mod edit -module <new/path>` and update imports accordingly.
```
