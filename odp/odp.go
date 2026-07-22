package odp

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
)

// Verification errors. Use [errors.Is] to test for a specific cause.
var (
	// ErrVersion means the version field is not [mfp.ODPVersion].
	ErrVersion = errors.New("odp: unsupported version")
	// ErrMissingField means a required field is absent.
	ErrMissingField = errors.New("odp: missing required field")
	// ErrTimeRange means time >= until (the validity window is empty).
	ErrTimeRange = errors.New("odp: time is not before until")
	// ErrNotYetValid means the current time is before the packet's time.
	ErrNotYetValid = errors.New("odp: packet not yet valid")
	// ErrExpired means the current time is at or after the packet's until.
	ErrExpired = errors.New("odp: packet expired")
	// ErrUnknownIssuer means the issuer is not in the known key set.
	ErrUnknownIssuer = errors.New("odp: unknown issuer")
	// ErrWrongTarget means the packet's target is not the expected recipient.
	ErrWrongTarget = errors.New("odp: packet addressed to a different target")
	// ErrBadSignature means the ed25519 signature did not verify.
	ErrBadSignature = errors.New("odp: invalid signature")
	// ErrReplay means the signature was already recorded by the replay guard.
	ErrReplay = errors.New("odp: replayed packet")
)

// Seal fills in Version, Issuer and Signature for the given content and returns
// the finished packet. It requires content.Time < content.Until.
func Seal(issuer *mfp.Identity, content Content) (*Packet, error) {
	if !content.Time.Before(content.Until) {
		return nil, ErrTimeRange
	}
	p := &Packet{
		Version: mfp.ODPVersion,
		Issuer:  issuer.Public(),
		Target:  content.Target,
		Time:    content.Time,
		Until:   content.Until,
		Action:  content.Action,
		Subject: content.Subject,
		Data:    content.Data,
	}
	msg, err := p.SigningMessage()
	if err != nil {
		return nil, err
	}
	p.Signature = issuer.Sign(msg)
	return p, nil
}

// VerifyOptions configures [Packet.Verify].
type VerifyOptions struct {
	// Known is the registry of authorized federation public keys. The issuer
	// must be a member. Required.
	Known *mfp.KeySet

	// Replay records accepted signatures and rejects repeats. If nil, the
	// single-use replay check (step 6) is skipped — verification then only
	// proves authenticity, not freshness, and the caller is responsible for
	// preventing reuse. For spec compliance, supply a durable guard.
	Replay ReplayGuard

	// Recipient, when non-nil, additionally requires the packet's Target to
	// equal it. Base ODP does not mandate this, but recipients almost always
	// want it (and PIP requires it for Redirection Tokens).
	Recipient mfp.PublicKey

	// Now overrides the clock used for the validity-window check. Defaults to
	// time.Now.
	Now func() time.Time
}

func (o VerifyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Verify runs every check ODP mandates before a packet may be trusted:
//
//  1. version == [mfp.ODPVersion];
//  2. time < until and time < now < until;
//  3. all required fields are present and well-formed;
//  4. issuer is a known federation key;
//  5. the signature over M verifies against issuer;
//  6. the signature has not been seen before (when a [ReplayGuard] is given).
//
// On success with a guard, the signature is atomically recorded as used.
func (p *Packet) Verify(opts VerifyOptions) error {
	// (1) version
	if p.Version != mfp.ODPVersion {
		return fmt.Errorf("%w: got %d", ErrVersion, p.Version)
	}
	// (3) structural presence / shape of required fields
	if len(p.Issuer) != mfp.PublicKeySize {
		return fmt.Errorf("%w: issuer", ErrMissingField)
	}
	if len(p.Target) != mfp.PublicKeySize {
		return fmt.Errorf("%w: target", ErrMissingField)
	}
	if len(p.Signature) != mfp.SignatureSize {
		return fmt.Errorf("%w: signature", ErrMissingField)
	}
	// (2) validity window
	if !p.Time.Before(p.Until) {
		return ErrTimeRange
	}
	now := opts.now()
	if !now.After(p.Time) {
		return ErrNotYetValid
	}
	if !now.Before(p.Until) {
		return ErrExpired
	}
	// (4) known issuer
	if !opts.Known.Contains(p.Issuer) {
		return ErrUnknownIssuer
	}
	// optional recipient binding
	if opts.Recipient != nil && !bytes.Equal(p.Target, opts.Recipient) {
		return ErrWrongTarget
	}
	// (5) signature
	msg, err := p.SigningMessage()
	if err != nil {
		return err
	}
	ok, err := mfp.Verify(p.Issuer, msg, p.Signature)
	if err != nil {
		return err
	}
	if !ok {
		return ErrBadSignature
	}
	// (6) replay
	if opts.Replay != nil {
		seen, err := opts.Replay.Seen(p.Signature, p.Until)
		if err != nil {
			return fmt.Errorf("odp: replay guard: %w", err)
		}
		if seen {
			return ErrReplay
		}
	}
	return nil
}
