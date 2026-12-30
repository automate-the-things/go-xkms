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
	"encoding/json"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// PayloadTypeInToto is the DSSE payload type of an in-toto statement.
	PayloadTypeInToto = "application/vnd.in-toto+json"

	// StatementTypeV1 is the type of an in-toto v1 statement.
	StatementTypeV1 = "https://in-toto.io/Statement/v1"
)

// Statement is an in-toto attestation statement.
type Statement struct {
	// Type is the statement type, StatementTypeV1 in a new statement.
	Type string `json:"_type"`

	// Subject names the artifacts the statement is about.
	Subject []Subject `json:"subject"`

	// PredicateType identifies the predicate's schema.
	PredicateType string `json:"predicateType"`

	// SignatureAlgorithm names the algorithm the statement is signed with.
	// Signer.SignStatement writes it. It is empty in a statement that names
	// none: cosign's, and those made before the member existed.
	SignatureAlgorithm cryptoagility.Name `json:"signatureAlgorithm,omitempty"`

	// Predicate is the statement's content.
	Predicate json.RawMessage `json:"predicate"`
}

// Subject is one artifact an in-toto statement is about.
type Subject struct {
	// Name is the artifact's name.
	Name string `json:"name"`

	// Digest maps digest algorithm names to hex digests.
	Digest map[string]string `json:"digest"`
}

// ParseStatement decodes the in-toto statement of a verified envelope. The
// statement is of type StatementTypeV1, or of one of the older types the
// caller names.
func ParseStatement(payload []byte, older ...string) (*Statement, error) {
	var statement Statement
	if err := json.Unmarshal(payload, &statement); err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidStatement, Cause: err}
	}
	if statement.Type != StatementTypeV1 && !slices.Contains(older, statement.Type) {
		return nil, &errs.Detail{Err: ErrInvalidStatement, Detail: "type " + strconv.Quote(statement.Type)}
	}
	if len(statement.Subject) == 0 {
		return nil, &errs.Detail{Err: ErrInvalidStatement, Detail: "no subject"}
	}
	if statement.PredicateType == "" {
		return nil, &errs.Detail{Err: ErrInvalidStatement, Detail: "no predicate type"}
	}
	return &statement, nil
}
