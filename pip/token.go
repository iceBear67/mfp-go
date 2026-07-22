package pip

import (
	"errors"
	"fmt"
	"time"

	"github.com/icebear67/mfp-go"
	"github.com/icebear67/mfp-go/odp"
)

// ActionRedirect is the fixed ODP action of a Redirection Token.
const ActionRedirect = "redirect"

// Conventional cookie-channel ids for profile fields lifted into extensions,
// per PLAYER_IDENTITY.md.
const (
	ExtTexture = "pip:texture"
	ExtCape    = "pip:cape"
)

// Token errors.
var (
	// ErrNotRedirect means the ODP packet's action is not "redirect".
	ErrNotRedirect = errors.New("pip: token action is not redirect")
	// ErrNoRecipient means Verify was called without a recipient identity, so
	// the mandatory target check could not be performed.
	ErrNoRecipient = errors.New("pip: recipient identity required to verify a token")
)

// RedirectionToken is a decoded RT: its ODP envelope plus the decoded profile.
type RedirectionToken struct {
	Packet  *odp.Packet
	Profile *PlayerProfile
}

// TokenParams describes a Redirection Token to be issued.
type TokenParams struct {
	// Target is the destination server's public key.
	Target mfp.PublicKey
	// Subject is the player's UUID.
	Subject []byte
	// Profile is the player's profile data.
	Profile *PlayerProfile
	// Time and Until bound the token's validity.
	Time  time.Time
	Until time.Time
}

// Issue builds and signs a Redirection Token.
func Issue(issuer *mfp.Identity, params TokenParams) (*RedirectionToken, error) {
	if params.Profile == nil {
		return nil, fmt.Errorf("%w: profile is required", ErrProfileField)
	}
	data, err := params.Profile.Marshal()
	if err != nil {
		return nil, err
	}
	pkt, err := odp.Seal(issuer, odp.Content{
		Target:  params.Target,
		Time:    params.Time,
		Until:   params.Until,
		Action:  ActionRedirect,
		Subject: params.Subject,
		Data:    data,
	})
	if err != nil {
		return nil, err
	}
	return &RedirectionToken{Packet: pkt, Profile: params.Profile}, nil
}

// Marshal encodes the token as an ODP envelope (MessagePack).
func (t *RedirectionToken) Marshal() ([]byte, error) { return t.Packet.Marshal() }

// Signature returns the token's ODP signature, which doubles as its unique id
// (used, for example, as the payload of a redirection receipt).
func (t *RedirectionToken) Signature() []byte { return t.Packet.Signature }

// Parse decodes an ODP envelope as a Redirection Token, decoding the embedded
// profile. It does not verify signatures; call [RedirectionToken.Verify].
func Parse(data []byte) (*RedirectionToken, error) {
	pkt, err := odp.Unmarshal(data)
	if err != nil {
		return nil, err
	}
	if pkt.Action != ActionRedirect {
		return nil, fmt.Errorf("%w: %q", ErrNotRedirect, pkt.Action)
	}
	profile, err := ParsePlayerProfile(pkt.Data)
	if err != nil {
		return nil, err
	}
	return &RedirectionToken{Packet: pkt, Profile: profile}, nil
}

// VerifyParams configures [RedirectionToken.Verify].
type VerifyParams struct {
	// Recipient is this server's identity. The token's target must equal its
	// public key (PIP mandates this check). Required.
	Recipient *mfp.Identity
	// Known is the set of authorized issuer keys.
	Known *mfp.KeySet
	// Replay records used token signatures. See [odp.ReplayGuard].
	Replay odp.ReplayGuard
	// Now overrides the clock (defaults to time.Now).
	Now func() time.Time
}

// Verify authenticates the token: it enforces the ODP checks and additionally
// requires the action to be "redirect" and the target to be the recipient.
func (t *RedirectionToken) Verify(params VerifyParams) error {
	if params.Recipient == nil {
		return ErrNoRecipient
	}
	if t.Packet.Action != ActionRedirect {
		return fmt.Errorf("%w: %q", ErrNotRedirect, t.Packet.Action)
	}
	return t.Packet.Verify(odp.VerifyOptions{
		Known:     params.Known,
		Replay:    params.Replay,
		Recipient: params.Recipient.Public(),
		Now:       params.Now,
	})
}
