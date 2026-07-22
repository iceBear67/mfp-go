// Package archive is a client for the MCFP Profile Store ("档案馆") HTTP API
// defined in GATEWAY.md, together with the X-Signature scheme used to
// authenticate uploads.
//
// The Profile Store keeps, per player UUID, a set of namespaced records. Each
// record bundles opaque data, the uploader's signature over that data, and a
// modification time. Reads are unauthenticated; writes carry an X-Signature
// header proving the uploader's ed25519 identity and guarding against replay.
//
// [Client] wraps the three endpoints (GET all, GET one, PUT/DELETE one) with
// optimistic-concurrency preconditions. [BuildXSignature] and [VerifyUpload]
// implement the signature scheme for callers writing the server side.
package archive
