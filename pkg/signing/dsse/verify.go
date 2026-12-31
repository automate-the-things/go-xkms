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

package dsse

import (
	"crypto"
	"errors"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// VerifyOptions says what Verify accepts.
type VerifyOptions struct {
	// Use is what the document is, for the policies. It is required.
	Use cryptoagility.Use

	// Operator and Tenant are the crypto policies in force; a nil one
	// limits nothing.
	Operator, Tenant *cryptoagility.Policy

	// Unnamed are the algorithms tried for a payload that has no member
	// signatureAlgorithm, such as one cosign wrote or one made before the
	// member existed. One for a key of another type is passed over; an
	// unknown name is an error. With none that fits the key such a payload
	// is refused. A payload that has the member is never judged by them. A
	// name that is repeated counts once.
	Unnamed []cryptoagility.Name
}

// Verify returns the first of env's signatures that verifies under
// publicKey; its KeyID says which key and version the envelope claims. The
// algorithm is the one the payload names, never one the key suggests, and it
// is checked against the key and the policies before any signature is.
//
// A payload that names an algorithm that does not fit publicKey, or that
// names none when no Unnamed algorithm fits it, matches ErrSignatureInvalid
// and ErrAlgorithm. When the policies permit no
// algorithm the refusal is returned and nothing is verified. Once a
// signature was tried the error is ErrSignatureInvalid, and the refusal of
// another of the Unnamed algorithms is only in its text.
func Verify(env *Envelope, publicKey crypto.PublicKey, opts VerifyOptions) (Signature, error) {
	if env == nil || len(env.Signatures) == 0 {
		return Signature{}, ErrUnsigned
	}
	publicKey, err := standardKey(publicKey)
	if err != nil {
		return Signature{}, err
	}
	if _, err := keyAlgorithm(publicKey); err != nil {
		return Signature{}, err
	}
	name, named, err := namedAlgorithm(env.Payload)
	if err != nil {
		return Signature{}, &errs.Joined{Lead: ErrSignatureInvalid, Cause: err}
	}
	names := opts.Unnamed
	if named {
		names = []cryptoagility.Name{name}
	}
	if len(names) == 0 {
		return Signature{}, &errs.Joined{Lead: ErrSignatureInvalid, Cause: &errs.Detail{Err: ErrAlgorithm, Detail: "payload has no member " + algorithmMember}}
	}

	// Each name is judged by the policies on its own, and once however
	// often the caller repeats it.
	now := time.Now()
	judged := make([]cryptoagility.Name, 0, len(names))
	permitted := make([]algorithm, 0, len(names))
	var misfits, refusals []error
	for _, name := range names {
		if slices.Contains(judged, name) {
			continue
		}
		judged = append(judged, name)
		alg, err := algorithmFor(name, publicKey)
		if _, known := algorithms[name]; err != nil && known && !named {
			// One of the caller's algorithms, for a key of another type.
			misfits = append(misfits, err)
			continue
		}
		if err != nil {
			return Signature{}, &errs.Joined{Lead: ErrSignatureInvalid, Cause: err}
		}
		if err := permit(opts.Use, name, publicKey, now, opts.Operator, opts.Tenant); err != nil {
			refusals = append(refusals, err)
			continue
		}
		permitted = append(permitted, alg)
	}
	if len(misfits) == len(judged) {
		return Signature{}, &errs.Joined{Lead: ErrSignatureInvalid, Cause: errors.Join(misfits...)}
	}
	refused := errors.Join(refusals...)
	if len(permitted) == 0 {
		return Signature{}, refused
	}

	// The payload is hashed once for each algorithm, however many
	// signatures the envelope carries.
	message := PAE(env.PayloadType, env.Payload)
	digests := make([][]byte, len(permitted))
	for i, alg := range permitted {
		digests[i] = alg.digest(message)
	}
	var failures []error
	for _, signature := range env.Signatures {
		for i, alg := range permitted {
			err := alg.verify(publicKey, digests[i], signature.Sig)
			if err == nil {
				return signature, nil
			}
			failures = append(failures, err)
		}
	}
	detail := ""
	if refused != nil {
		detail = refused.Error()
	}
	return Signature{}, &errs.Joined{Lead: ErrSignatureInvalid, Detail: detail, Cause: errors.Join(failures...)}
}
