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
	"fmt"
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

// clone returns a copy of r for one hook.
func (r Request) clone() Request {
	r.Order = cloneOrder(r.Order)

	account := *r.Account
	account.Contact = slices.Clone(account.Contact)
	account.ExternalAccountBinding = cloneBinding(account.ExternalAccountBinding)
	r.Account = &account

	r.ValidatedChallenges = slices.Clone(r.ValidatedChallenges)
	for i := range r.ValidatedChallenges {
		r.ValidatedChallenges[i].Device = cloneDevice(r.ValidatedChallenges[i].Device)
	}
	return r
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

// cloneBinding returns a deep copy of an account's external account binding,
// which has no fixed type: decoded JSON, raw JSON or a struct.
func cloneBinding(binding any) any {
	if binding == nil {
		return nil
	}
	return cloneValue(reflect.ValueOf(binding)).Interface()
}

// cloneValue returns a deep copy of v. Unexported struct fields are copied as
// they are: a hook cannot reach them.
func cloneValue(v reflect.Value) reflect.Value {
	c := reflect.New(v.Type()).Elem()
	c.Set(v)
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			c.Set(cloneValue(v.Elem()))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			c.Set(reflect.New(v.Type().Elem()))
			c.Elem().Set(cloneValue(v.Elem()))
		}
	case reflect.Slice:
		if !v.IsNil() {
			c.Set(reflect.MakeSlice(v.Type(), v.Len(), v.Len()))
		}
		for i := range v.Len() {
			c.Index(i).Set(cloneValue(v.Index(i)))
		}
	case reflect.Array:
		for i := range v.Len() {
			c.Index(i).Set(cloneValue(v.Index(i)))
		}
	case reflect.Map:
		if !v.IsNil() {
			c.Set(reflect.MakeMapWithSize(v.Type(), v.Len()))
		}
		for _, key := range v.MapKeys() {
			c.SetMapIndex(key, cloneValue(v.MapIndex(key)))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				c.Field(i).Set(cloneValue(v.Field(i)))
			}
		}
	}
	return c
}
