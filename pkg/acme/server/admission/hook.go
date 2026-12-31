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

package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// Point is where in an order's life a hook is asked.
type Point string

const (
	// PointNewOrder is the creation of an order.
	PointNewOrder Point = "new-order"

	// PointAttestationChallenge is the validation of an attestation challenge
	// (enroll-01, endorse-01 or device-attest-01).
	PointAttestationChallenge Point = "attestation-challenge"

	// PointFinalize is the finalize request, before anything is signed.
	PointFinalize Point = "finalize"
)

// valid reports whether p is one of the three points.
func (p Point) valid() bool {
	return p == PointNewOrder || p == PointAttestationChallenge || p == PointFinalize
}

// Answer is what a hook says about an order. The zero Answer is none of the
// four and refuses the order.
type Answer int

const (
	// Allow admits the order at the point asked.
	Allow Answer = iota + 1

	// Deny refuses the order.
	Deny

	// Pending leaves the order waiting.
	Pending

	// NoDecision leaves the order to the next hook.
	NoDecision
)

// String returns the answer as the audit trail records it.
func (a Answer) String() string {
	switch a {
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case Pending:
		return "pending"
	case NoDecision:
		return "no-decision"
	default:
		return fmt.Sprintf("invalid(%d)", int(a))
	}
}

// Decision is a hook's answer about one order.
type Decision struct {
	// Answer is one of the four answers.
	Answer Answer

	// Problem is the problem document a Deny sends to the client; it is
	// ignored with any other answer. What it leaves out is filled in: the type
	// "unauthorized", HTTP status 403 and a general detail. A nil Problem is
	// all three.
	Problem *entities.Error
}

// ValidatedChallenge is a challenge that validated one of the order's
// authorizations.
type ValidatedChallenge struct {
	// Type is the challenge type, for example "device-attest-01".
	Type string

	// Identifier is the identifier the challenge authorized.
	Identifier entities.ACMEIdentifier

	// Device is what the challenge proved about the device. It is nil for a
	// challenge that proves nothing about one. A hook never sees its
	// EKActivation, the CA's single-use token.
	Device *entities.DeviceAttestation
}

// Request is the order a hook is asked about. Each hook gets its own copy, so
// what a hook changes reaches neither the server nor the next hook.
type Request struct {
	// Point is where the hook is asked.
	Point Point

	// Order is the order, with its identifiers in Order.Identifiers. At
	// PointNewOrder it may not be stored yet.
	Order *entities.ACMEOrder

	// Account is the account that placed the order. Account.TenantID is its
	// tenant; empty is the default tenant.
	Account *entities.ACMEAccount

	// ValidatedChallenges are the challenges validated for the order so far.
	// At PointAttestationChallenge they include the one just validated.
	ValidatedChallenges []ValidatedChallenge
}

// Hook decides which orders a host admits. It is called from several
// goroutines at once.
type Hook interface {
	// Name identifies the hook: an order names the hook it requires by it. It
	// is read once, when the hook is registered.
	Name() string

	// Version is the version of the hook's rules, recorded with each decision.
	// It is read once, when the hook is registered.
	Version() string

	// Admit answers for the order at req.Point. A hook answers NoDecision for
	// an order that is not its own. An error refuses the order, whatever the
	// decision beside it.
	Admit(ctx context.Context, req Request) (Decision, error)
}

// clone returns a copy of r for one hook. The error wraps ErrInvalidRequest.
func (r Request) clone() (Request, error) {
	binding, err := cloneBinding(r.Account.ExternalAccountBinding)
	if err != nil {
		return Request{}, err
	}
	r.Order = cloneOrder(r.Order)

	account := *r.Account
	account.Contact = slices.Clone(account.Contact)
	account.ExternalAccountBinding = binding
	r.Account = &account

	r.ValidatedChallenges = slices.Clone(r.ValidatedChallenges)
	for i := range r.ValidatedChallenges {
		r.ValidatedChallenges[i].Device = cloneDevice(r.ValidatedChallenges[i].Device)
	}
	return r, nil
}

// cloneOrder returns a deep copy of order.
func cloneOrder(order *entities.ACMEOrder) *entities.ACMEOrder {
	if order == nil {
		return nil
	}
	c := *order
	c.Identifiers = slices.Clone(order.Identifiers)
	c.Authorizations = slices.Clone(order.Authorizations)
	c.Error = cloneProblem(order.Error)
	c.XSignedOrder = cloneOrder(order.XSignedOrder)
	if match := order.DeviceConfiguration; match != nil {
		m := *match
		m.EKDigest = bytes.Clone(match.EKDigest)
		c.DeviceConfiguration = &m
	}
	return &c
}

// cloneProblem returns a deep copy of problem.
func cloneProblem(problem *entities.Error) *entities.Error {
	if problem == nil {
		return nil
	}
	c := *problem
	c.Identifier = cloneIdentifier(problem.Identifier)
	c.SubProblems = slices.Clone(problem.SubProblems)
	for i := range c.SubProblems {
		c.SubProblems[i].Identifier = cloneIdentifier(c.SubProblems[i].Identifier)
	}
	return &c
}

// cloneIdentifier returns a copy of identifier.
func cloneIdentifier(identifier *entities.ACMEIdentifier) *entities.ACMEIdentifier {
	if identifier == nil {
		return nil
	}
	c := *identifier
	return &c
}

// cloneDevice returns a deep copy of device without its EKActivation: the
// token makes the CA issue an EK certificate, and a hook only decides.
func cloneDevice(device *entities.DeviceAttestation) *entities.DeviceAttestation {
	if device == nil {
		return nil
	}
	c := *device
	c.EKActivation = ""
	c.LeafDER = bytes.Clone(device.LeafDER)
	c.CertInfo = bytes.Clone(device.CertInfo)
	c.Signature = bytes.Clone(device.Signature)
	c.PubArea = bytes.Clone(device.PubArea)
	c.AttestedSPKI = bytes.Clone(device.AttestedSPKI)
	c.SecurityEventDigest = bytes.Clone(device.SecurityEventDigest)
	return &c
}

// cloneBinding returns a deep copy of an account's external account binding.
// The field has no type of its own, so the types it can hold are listed here:
// decoded JSON, which the server stores, raw JSON, the JWS a client sends and
// the binding an administrator created. Any other is refused, because a copy
// could share data the server still uses.
func cloneBinding(binding any) (any, error) {
	switch b := binding.(type) {
	case json.RawMessage:
		return slices.Clone(b), nil
	case entities.ExternalAccountBindingJWS:
		return b, nil // it holds only strings
	case *entities.ExternalAccountBindingJWS:
		return clonePointer(b), nil
	case entities.ExternalAccountBinding:
		return cloneStoredBinding(b), nil
	case *entities.ExternalAccountBinding:
		if b == nil {
			return binding, nil
		}
		c := cloneStoredBinding(*b)
		return &c, nil
	default:
		return jsonCloner{}.clone(b)
	}
}

// cloneStoredBinding returns a deep copy of b.
func cloneStoredBinding(b entities.ExternalAccountBinding) entities.ExternalAccountBinding {
	b.Contact = slices.Clone(b.Contact)
	b.UsedAt = clonePointer(b.UsedAt)
	b.ExpiresAt = clonePointer(b.ExpiresAt)
	b.Metadata = maps.Clone(b.Metadata)
	b.DeviceInfo = clonePointer(b.DeviceInfo)
	if b.DeviceInfo != nil {
		b.DeviceInfo.Metadata = maps.Clone(b.DeviceInfo.Metadata)
	}
	return b
}

// clonePointer returns a pointer to a copy of *p, or nil.
func clonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// jsonContainer identifies an object or a list: where its data is and, for a
// list, how long it is. An object has the length -1.
type jsonContainer struct {
	data   uintptr
	length int
}

// jsonCloner copies decoded JSON. It holds the containers around the value
// being copied, so that one that contains itself is found.
type jsonCloner map[jsonContainer]struct{}

// enter adds c to the containers around the next value. It returns an error
// when c is one of them already.
func (j jsonCloner) enter(c jsonContainer) error {
	if _, inside := j[c]; inside {
		return fmt.Errorf("%w: external account binding contains itself", ErrInvalidRequest)
	}
	j[c] = struct{}{}
	return nil
}

// clone returns a deep copy of value, which holds only what encoding/json
// decodes into an any.
func (j jsonCloner) clone(value any) (any, error) {
	switch v := value.(type) {
	case nil, bool, float64, string, json.Number:
		return v, nil
	case map[string]any:
		if v == nil {
			return value, nil
		}
		self := jsonContainer{data: reflect.ValueOf(v).Pointer(), length: -1}
		if err := j.enter(self); err != nil {
			return nil, err
		}
		defer delete(j, self)
		c := make(map[string]any, len(v))
		for key, member := range v {
			copied, err := j.clone(member)
			if err != nil {
				return nil, err
			}
			c[key] = copied
		}
		return c, nil
	case []any:
		if len(v) == 0 {
			return slices.Clone(v), nil
		}
		self := jsonContainer{data: reflect.ValueOf(v).Pointer(), length: len(v)}
		if err := j.enter(self); err != nil {
			return nil, err
		}
		defer delete(j, self)
		c := make([]any, len(v))
		for i, element := range v {
			copied, err := j.clone(element)
			if err != nil {
				return nil, err
			}
			c[i] = copied
		}
		return c, nil
	default:
		return nil, fmt.Errorf("%w: external account binding holds a %T", ErrInvalidRequest, v)
	}
}
