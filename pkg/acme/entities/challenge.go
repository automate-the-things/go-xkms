// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package entities

// ACMEChallenge represents an ACME challenge as defined in RFC 8555.
// A challenge is a task that the client must complete to prove control
// over an identifier.
type ACMEChallenge struct {
	ID              uint64 `yaml:"id" json:"id"`
	Type            string `yaml:"type" json:"type"`
	URL             string `yaml:"url" json:"url"`
	Status          string `yaml:"status" json:"status"`
	Token           string `yaml:"token" json:"token"`
	Validated       string `yaml:"validated" json:"validated,omitempty"`
	Error           *Error `yaml:"error" json:"error,omitempty"`
	AccountID       uint64 `yaml:"account-id" json:"account_id" index:"true"`
	AuthorizationID uint64 `yaml:"authorization-id" json:"authorization_id" index:"true"`

	// DeviceAttestation carries the attested key and device identity a
	// validated device-attest-01 challenge established, or the endorsement
	// key and activation key a validated enroll-01 challenge activated, kept
	// so finalization can bind the request to them. Nil for every other
	// challenge type, and nil until this challenge has validated.
	DeviceAttestation *DeviceAttestation `yaml:"device-attestation,omitempty" json:"device_attestation,omitempty"`

	// Nonce is the base64url one-time nonce an endorse-01 challenge carries.
	// Hardware evidence answering the challenge must bind it; the server
	// clears it on the first answer, so it is never accepted twice.
	Nonce string `yaml:"nonce,omitempty" json:"nonce,omitempty"`

	// EKActivationID is, for endorse-01, the CA's id of the EK credential
	// challenge the begin step started on this ACME challenge, and
	// EKActivationExpires (RFC 3339) when it lapses (#2875). Only a
	// completion naming this id can validate the challenge, and no second
	// activation starts on it while this one is live. Server-side records:
	// authorization responses omit them (see publicChallenges).
	EKActivationID      string `yaml:"ek-activation-id,omitempty" json:"ek_activation_id,omitempty"`
	EKActivationExpires string `yaml:"ek-activation-expires,omitempty" json:"ek_activation_expires,omitempty"`

	// ClaimExpires (RFC 3339) is, for an endorse-01 challenge an answer moved
	// to "processing", when that claim lapses. An answer whose outcome was not
	// stored by then has none: the next request for the challenge puts it back
	// to pending. Empty in every other status.
	ClaimExpires string `yaml:"claim-expires,omitempty" json:"claim_expires,omitempty"`
}

// SetEntityID sets the unique identifier for the challenge.
func (challenge *ACMEChallenge) SetEntityID(id uint64) {
	challenge.ID = id
}

// EntityID returns the unique identifier for the challenge.
func (challenge *ACMEChallenge) EntityID() uint64 {
	return challenge.ID
}
