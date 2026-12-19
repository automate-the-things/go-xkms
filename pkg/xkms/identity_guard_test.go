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

package xkms

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// identityOpenMethods lists the service methods that serve a request with no
// caller identity on purpose. Every other exported method of *XKMSService
// that takes a context.Context first refuses such a request with
// auth.ErrUnauthenticated before it reads its request or any dependency.
var identityOpenMethods = map[string]string{
	"ActivateInvitePIV":              "invite: the invite token is the credential; the invitee has no identity yet",
	"Algorithms":                     "lists the algorithms the server supports; no tenant data",
	"BeginAuthentication":            "FIDO2 sign-in ceremony: the caller is signing in and has no identity yet",
	"BeginInviteRegistration":        "invite: the invite token is the credential; the invitee has no identity yet",
	"BeginRegistration":              "FIDO2 registration ceremony: the caller has no credential yet",
	"ClusterLeaderEndpoint":          "server-internal: the transports' error mappers ask it for the leader address; no transport serves it",
	"FinishAuthentication":           "FIDO2 sign-in ceremony: the caller is signing in and has no identity yet",
	"FinishInviteRegistration":       "invite: the invite token is the credential; the invitee has no identity yet",
	"FinishRegistration":             "FIDO2 registration ceremony: the caller has no credential yet",
	"GenerateRandom":                 "returns random bytes from the server's RNG; no key or tenant data",
	"GetBackend":                     "describes one configured backend; no tenant data",
	"GetInvite":                      "invite: the invite token is the credential; the invitee has no identity yet",
	"Hash":                           "hashes the caller's own input; no key or tenant data",
	"Health":                         "liveness probe; answers before a caller signs in",
	"ListBackends":                   "lists the configured backend names and capabilities; no tenant data",
	"PeerAttestationChallenge":       "peer attestation: the peer proves itself by attestation, not by a caller identity",
	"PurgeAllDueKeys":                "server-internal: the key-policy scheduler's sweep over every tenant; no transport serves it",
	"RepositorySigner":               "server-internal: the image repository's platform signer; no transport serves it",
	"RotateAllDueKeys":               "server-internal: the rotation scheduler's sweep over every tenant; no transport serves it",
	"SigningPublicKey":               "server-internal: the attestation appraiser's own key lookup; no transport serves it",
	"TenantEndorsementIntermediates": "server-internal: the attestation appraiser's resolver of a tenant's TPM endorsement intermediates (public CA certificates); no transport serves it",
	"SubmitPeerAttestation":          "peer attestation: the peer proves itself by attestation, not by a caller identity",
	"SystemKeySigner":                "server-internal: the attestation appraiser's platform signer; no transport serves it",
	"WebAuthnTenantExists":           "server-internal: the sign-in token issuer asks it before an identity exists; no transport serves it",
}

var (
	ctxType   = reflect.TypeOf((*context.Context)(nil)).Elem()
	errorType = reflect.TypeOf((*error)(nil)).Elem()
)

// serviceRequestMethods returns the exported methods of typ that serve a
// request: the first argument is a context.Context and the last result an
// error.
func serviceRequestMethods(typ reflect.Type) []reflect.Method {
	var out []reflect.Method
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		mt := m.Type // receiver is In(0)
		if mt.NumIn() < 2 || mt.In(1) != ctxType {
			continue
		}
		if mt.NumOut() == 0 || mt.Out(mt.NumOut()-1) != errorType {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// callWithoutIdentity calls m on recv with an identity-free context and
// zero-valued arguments (a pointer argument gets a pointer to a zero value so
// a method that reads its request before its guard reaches it). A panic is
// reported as an error: a guarded method returns before it touches anything.
func callWithoutIdentity(recv reflect.Value, m reflect.Method) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked: %v", r)
		}
	}()
	mt := m.Type
	args := []reflect.Value{recv, reflect.ValueOf(context.Background())}
	for i := 2; i < mt.NumIn(); i++ {
		in := mt.In(i)
		if mt.IsVariadic() && i == mt.NumIn()-1 {
			args = append(args, reflect.Zero(in))
			continue
		}
		if in.Kind() == reflect.Pointer {
			args = append(args, reflect.New(in.Elem()))
			continue
		}
		args = append(args, reflect.Zero(in))
	}
	var outs []reflect.Value
	if mt.IsVariadic() {
		outs = m.Func.CallSlice(args)
	} else {
		outs = m.Func.Call(args)
	}
	last := outs[len(outs)-1]
	if last.IsNil() {
		return nil
	}
	return last.Interface().(error)
}

// assertEveryMethodGuarded walks every request method of recv and requires
// auth.ErrUnauthenticated from each one not in open. recv carries no
// dependency, so a method that reads its datastore, backend, CA, escrow
// registry, password store or user client before its guard answers
// "not configured" or panics instead, and fails.
func assertEveryMethodGuarded(t *testing.T, recv any, open map[string]string) {
	t.Helper()
	v := reflect.ValueOf(recv)
	seen := map[string]bool{}
	for _, m := range serviceRequestMethods(v.Type()) {
		seen[m.Name] = true
		if _, ok := open[m.Name]; ok {
			continue
		}
		err := callWithoutIdentity(v, m)
		if !errors.Is(err, auth.ErrUnauthenticated) {
			t.Errorf("%s served a request with no identity: err = %v", m.Name, err)
		}
	}
	for name := range open {
		if !seen[name] {
			t.Errorf("allowlist names %s, which is not a request method", name)
		}
	}
}

// TestIdentityGuard_EveryServiceMethod requires every request method of the
// service to refuse a context with no identity first. A new method that is
// neither guarded nor listed in identityOpenMethods fails here.
func TestIdentityGuard_EveryServiceMethod(t *testing.T) {
	assertEveryMethodGuarded(t, &XKMSService{}, identityOpenMethods)
}
