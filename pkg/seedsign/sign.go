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
	"context"
	"encoding/json"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/image"
)

// SignFunc signs pae, the DSSE pre-authentication encoding (not its digest),
// with the scheme. The key stays in its key store.
type SignFunc func(ctx context.Context, pae []byte, scheme cryptoagility.Name) ([]byte, error)

// Sign returns the envelope of document signed with the key ref names. It
// sets the document's signature_scheme to scheme, so the signature covers
// the name, and refuses a document that already names another.
func Sign(ctx context.Context, document []byte, scheme cryptoagility.Name, ref KeyRef, sign SignFunc) ([]byte, error) {
	if _, err := HashFor(scheme); err != nil {
		return nil, err
	}
	if _, err := ParseKeyRef(ref.String()); err != nil {
		return nil, err
	}
	fields, named, err := documentFields(document)
	if err != nil {
		return nil, err
	}
	if named != "" && named != string(scheme) {
		return nil, &errs.Detail{
			Err:    ErrSchemeMismatch,
			Detail: "document names " + strconv.Quote(named) + ", signing with " + strconv.Quote(string(scheme)),
		}
	}
	value, err := json.Marshal(string(scheme))
	if err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
	}
	fields[schemeField] = value
	payload, err := json.Marshal(fields)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
	}
	sig, err := sign(ctx, image.PAE(PayloadType, payload), scheme)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrSignFailed, Cause: err}
	}
	if len(sig) == 0 {
		return nil, &errs.Detail{Err: ErrSignFailed, Detail: "empty signature"}
	}
	return Marshal(&Envelope{
		PayloadType: PayloadType,
		Payload:     payload,
		Signatures:  []Signature{{KeyID: ref.String(), Sig: sig}},
	})
}
