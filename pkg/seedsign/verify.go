// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package seedsign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/image"
)

// Pin is a public key a seed may be signed by.
type Pin struct {
	Ref KeyRef
	Key crypto.PublicKey
}

// pinned is a pin's key and the allowed schemes it can produce.
type pinned struct {
	key     crypto.PublicKey
	schemes cryptoagility.Set
}

// Verifier verifies seeds under pinned public keys and its own scheme
// policy. It does not change after NewVerifier and is safe for concurrent
// use. The zero value refuses every seed.
type Verifier struct {
	pins    map[KeyRef]pinned
	allowed cryptoagility.Set
}

// NewVerifier returns a verifier of the pins that accepts the allowed
// schemes only. It refuses an empty pin list, an empty allowed set, a pin
// that holds a private key and two pins of one key reference.
func NewVerifier(pins []Pin, allowed cryptoagility.Set) (*Verifier, error) {
	if len(pins) == 0 {
		return nil, &errs.Detail{Err: ErrInvalidPin, Detail: "no pins"}
	}
	if len(allowed) == 0 {
		return nil, &errs.Detail{Err: cryptoagility.ErrNoAllowedAlgorithm, Detail: "seed verifier"}
	}
	v := &Verifier{pins: make(map[KeyRef]pinned, len(pins)), allowed: make(cryptoagility.Set, len(allowed))}
	for name := range allowed {
		v.allowed[name] = struct{}{}
	}
	for _, pin := range pins {
		if _, err := ParseKeyRef(pin.Ref.String()); err != nil {
			return nil, &errs.Joined{Lead: ErrInvalidPin, Cause: err}
		}
		if _, dup := v.pins[pin.Ref]; dup {
			return nil, &errs.Detail{Err: ErrInvalidPin, Detail: pin.Ref.String() + " twice"}
		}
		// Every private key of the standard library has Public.
		if _, private := pin.Key.(interface{ Public() crypto.PublicKey }); private {
			return nil, &errs.Detail{Err: ErrPrivateKeyPin, Detail: pin.Ref.String()}
		}
		if key, ok := pin.Key.(ed25519.PublicKey); ok && len(key) != ed25519.PublicKeySize {
			return nil, &errs.Detail{Err: ErrInvalidPin, Detail: pin.Ref.String() + ": Ed25519 key size " + strconv.Itoa(len(key))}
		}
		rated, err := cryptoagility.KeyFromPublic(pin.Key)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrInvalidPin, Cause: err}
		}
		schemes, err := usableSchemes(v.allowed, rated)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrInvalidPin, Cause: err}
		}
		v.pins[pin.Ref] = pinned{key: pin.Key, schemes: schemes}
	}
	return v, nil
}

// Schemes returns the allowed names, sorted.
func (v *Verifier) Schemes() []string {
	if v == nil {
		return nil
	}
	names := make([]string, 0, len(v.allowed))
	for name := range v.allowed {
		names = append(names, string(name))
	}
	slices.Sort(names)
	return names
}

// VerifyPAE returns nil when one of sigs is by a pinned key over pae, the
// pre-authentication encoding of a seed, with the scheme the signed payload
// names. The scheme is checked against the policy before any signature.
func (v *Verifier) VerifyPAE(ctx context.Context, schemeName string, pae []byte, sigs []Signature) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := cryptoagility.Name(schemeName)
	how, known := dsseSchemes[name]
	if v == nil || !v.allowed.Contains(name) || !known {
		return &errs.Detail{Err: ErrSchemeRefused, Detail: strconv.Quote(schemeName)}
	}
	if !bytes.HasPrefix(pae, paePrefix) {
		return &errs.Detail{Err: ErrInvalidEnvelope, Detail: "not the encoding of a seed"}
	}
	var failures []error
	mismatched := ""
	for _, sig := range sigs {
		ref, err := ParseKeyRef(sig.KeyID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		pin, ok := v.pins[ref]
		if !ok {
			failures = append(failures, &errs.Detail{Err: ErrNoPinnedSignature, Detail: strconv.Quote(sig.KeyID) + " is not pinned"})
			continue
		}
		if !pin.schemes.Contains(name) {
			mismatched = sig.KeyID
			continue
		}
		err = how.verifySignature(pin.key, pae, sig.Sig)
		if err == nil {
			return nil
		}
		failures = append(failures, err)
	}
	if mismatched != "" {
		return &errs.Detail{Err: ErrSchemeKeyMismatch, Detail: strconv.Quote(schemeName) + " with key " + strconv.Quote(mismatched)}
	}
	if len(failures) == 0 {
		return ErrNoPinnedSignature
	}
	return &errs.Joined{Lead: ErrNoPinnedSignature, Cause: errors.Join(failures...)}
}

// paePrefix is what the encoding of every seed starts with; the payload's
// length and bytes follow.
var paePrefix = bytes.TrimSuffix(image.PAE(PayloadType, nil), []byte("0 "))

// Verify verifies a seed envelope and returns its payload. The scheme is the
// one the signed payload names.
func (v *Verifier) Verify(ctx context.Context, envelope []byte) ([]byte, error) {
	env, err := Unmarshal(envelope)
	if err != nil {
		return nil, err
	}
	_, named, err := documentFields(env.Payload)
	if err != nil {
		return nil, err
	}
	if named == "" {
		return nil, &errs.Detail{Err: ErrSchemeMismatch, Detail: "no " + schemeField}
	}
	if err := v.VerifyPAE(ctx, named, image.PAE(env.PayloadType, env.Payload), env.Signatures); err != nil {
		return nil, err
	}
	return env.Payload, nil
}
