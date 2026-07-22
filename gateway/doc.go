// Package gateway provides the data structures and cryptographic building
// blocks defined by GATEWAY.md, the authentication-gateway specification.
//
// It does not implement a full Minecraft server; instead it supplies the pieces
// a gateway or a federation server needs to interoperate:
//
//   - Secure connection: the modified Login Encryption Request and its
//     [VerifyToken], letting a client Mod confirm it is talking to a genuine
//     federation server. See [BuildEncryptionRequest] and [VerifySecureConnection].
//   - Server-key distribution: the mcfp:gateway_server_keys plugin message.
//     See [EncodeServerKeys] and [DecodeServerKeys].
//   - The gateway player profile stored in the archive under
//     mcfp:gateway_profile. See [GatewayProfile].
package gateway
