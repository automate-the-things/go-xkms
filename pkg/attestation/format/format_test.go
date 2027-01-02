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

package format_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// entry returns a valid test entry whose verifier returns produced.
func entry(name format.Name, class string, produced map[string]claims.Class) format.Entry {
	return format.Entry{
		Name:         name,
		Class:        class,
		RootPurposes: []string{"ak-root"},
		Claims:       map[string]claims.Class{"ak_certificate_pem": claims.ClassEndorsed, "pcrs": claims.ClassMeasured},
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return &format.Result{Claims: produced, Detail: "ok"}, nil
		}),
	}
}

// requireNamed asserts err is a *format.Error wrapping want and naming name.
func requireNamed(t *testing.T, err error, want error, name format.Name) {
	t.Helper()
	require.ErrorIs(t, err, want)
	var fe *format.Error
	require.True(t, errors.As(err, &fe), "%v is not a *format.Error", err)
	assert.Equal(t, name, fe.Format)
	assert.Contains(t, err.Error(), string(name))
}

func TestRegistry_UnknownFormatIsNamed(t *testing.T) {
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(entry("test/known", "tpm", nil)))

	_, err := reg.Lookup("test/edgelock")
	requireNamed(t, err, format.ErrUnknownFormat, "test/edgelock")

	_, err = reg.Verify(context.Background(), format.Evidence{Format: "test/edgelock"})
	requireNamed(t, err, format.ErrUnknownFormat, "test/edgelock")

	_, ok := reg.Class("test/edgelock")
	assert.False(t, ok)

	// An empty registry accepts nothing: a build without a format refuses it.
	_, err = format.NewRegistry().Verify(context.Background(), format.Evidence{Format: "test/known"})
	requireNamed(t, err, format.ErrUnknownFormat, "test/known")

	// A nil registry refuses, never panics or accepts.
	var none *format.Registry
	_, err = none.Lookup("test/known")
	requireNamed(t, err, format.ErrUnknownFormat, "test/known")
}

func TestRegistry_RefusesSecondClassForAFormat(t *testing.T) {
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(entry("test/report", "sev-snp", nil)))

	err := reg.Register(entry("test/report", "tdx", nil))
	requireNamed(t, err, format.ErrClassConflict, "test/report")

	err = reg.Register(entry("test/report", "sev-snp", nil))
	requireNamed(t, err, format.ErrDuplicateFormat, "test/report")

	class, ok := reg.Class("test/report")
	require.True(t, ok)
	assert.Equal(t, "sev-snp", class, "the first registration stands")
	first, err := reg.Lookup("test/report")
	require.NoError(t, err)
	assert.False(t, first.ReleaseTarget, "a format is a release target only when its entry says so")

	// A repeat that differs in what the registry cannot compare, or in the
	// release-target declaration, changes nothing.
	repeat := entry("test/report", "sev-snp", nil)
	repeat.ReleaseTarget = true
	requireNamed(t, reg.Register(repeat), format.ErrDuplicateFormat, "test/report")
	first, err = reg.Lookup("test/report")
	require.NoError(t, err)
	assert.False(t, first.ReleaseTarget, "the first registration stands")
}

func TestRegistry_RefusesEntryWithoutClaimDeclarations(t *testing.T) {
	reg := format.NewRegistry()
	e := entry("test/bare", "tpm", nil)
	e.Claims = nil
	requireNamed(t, reg.Register(e), format.ErrNoClaimDeclarations, "test/bare")
	e.Claims = map[string]claims.Class{}
	requireNamed(t, reg.Register(e), format.ErrNoClaimDeclarations, "test/bare")
	_, err := reg.Lookup("test/bare")
	requireNamed(t, err, format.ErrUnknownFormat, "test/bare")
}

func TestRegistry_RefusesInvalidEntry(t *testing.T) {
	cases := map[string]func(*format.Entry){
		"blank name":        func(e *format.Entry) { e.Name = " " },
		"blank class":       func(e *format.Entry) { e.Class = "" },
		"unknown claim":     func(e *format.Entry) { e.Claims["no_such_claim"] = claims.ClassMeasured },
		"class not allowed": func(e *format.Entry) { e.Claims["pcrs"] = claims.ClassEndorsed },
		"blank purpose":     func(e *format.Entry) { e.RootPurposes = []string{""} },
		"reference signer":  func(e *format.Entry) { e.RootPurposes = []string{"ak-root", "reference-signer"} },
		"target unverified": func(e *format.Entry) { e.ReleaseTarget, e.Verifier = true, nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			reg := format.NewRegistry()
			e := entry("test/x", "tpm", nil)
			mutate(&e)
			require.ErrorIs(t, reg.Register(e), format.ErrInvalidEntry)
			assert.Empty(t, reg.Names())
		})
	}
}

// pointerVerifier is a verifier with a pointer receiver.
type pointerVerifier struct{ detail string }

func (p *pointerVerifier) Verify(context.Context, format.Evidence) (*format.Result, error) {
	return &format.Result{Detail: p.detail}, nil
}

// A nil function or a nil pointer is a non-nil Verifier that would panic on
// the first evidence, so no entry may carry one, release target or not.
func TestRegistry_RefusesNilVerifierValue(t *testing.T) {
	cases := map[string]struct{ unusable, usable format.Verifier }{
		"function": {format.VerifierFunc(nil), entry("test/x", "tpm", nil).Verifier},
		"pointer":  {(*pointerVerifier)(nil), &pointerVerifier{detail: "ok"}},
	}
	for name, tc := range cases {
		for _, target := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/target=%t", name, target), func(t *testing.T) {
				reg := format.NewRegistry()
				e := entry("test/x", "tpm", nil)
				e.ReleaseTarget = target
				e.Verifier = tc.unusable
				requireNamed(t, reg.Register(e), format.ErrInvalidEntry, "test/x")
				assert.Empty(t, reg.Names())

				e.Verifier = tc.usable
				require.NoError(t, reg.Register(e))
				res, err := reg.Verify(context.Background(), format.Evidence{Format: "test/x"})
				require.NoError(t, err)
				assert.Equal(t, "ok", res.Detail)
			})
		}
	}
}

func TestRegistry_UndeclaredClaimIsRefused(t *testing.T) {
	ctx := context.Background()
	cases := map[string]map[string]claims.Class{
		"a claim not declared":        {"pcrs": claims.ClassMeasured, "boot_state": claims.ClassMeasured},
		"a claim under another class": {"ak_certificate_pem": claims.ClassVerified},
	}
	for name, produced := range cases {
		t.Run(name, func(t *testing.T) {
			reg := format.NewRegistry()
			require.NoError(t, reg.Register(entry("test/quote", "tpm", produced)))
			res, err := reg.Verify(ctx, format.Evidence{Format: "test/quote"})
			requireNamed(t, err, format.ErrUndeclaredClaim, "test/quote")
			assert.Nil(t, res)
		})
	}

	t.Run("declared claims pass", func(t *testing.T) {
		reg := format.NewRegistry()
		produced := map[string]claims.Class{"pcrs": claims.ClassMeasured}
		require.NoError(t, reg.Register(entry("test/quote", "tpm", produced)))
		res, err := reg.Verify(ctx, format.Evidence{Format: "test/quote"})
		require.NoError(t, err)
		assert.Equal(t, "ok", res.Detail)
	})
}

func TestRegistry_VerifierRefusals(t *testing.T) {
	ctx := context.Background()
	reg := format.NewRegistry()

	noVerifier := entry("test/nover", "android", nil)
	noVerifier.Verifier = nil
	require.NoError(t, reg.Register(noVerifier))
	_, err := reg.Verify(ctx, format.Evidence{Format: "test/nover"})
	requireNamed(t, err, format.ErrNoVerifier, "test/nover")

	nilResult := entry("test/nilres", "tpm", nil)
	nilResult.Verifier = format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) { return nil, nil })
	require.NoError(t, reg.Register(nilResult))
	_, err = reg.Verify(ctx, format.Evidence{Format: "test/nilres"})
	requireNamed(t, err, format.ErrNoResult, "test/nilres")

	sentinel := errors.New("bad evidence")
	failing := entry("test/fail", "tpm", nil)
	var seen format.Evidence
	failing.Verifier = format.VerifierFunc(func(_ context.Context, ev format.Evidence) (*format.Result, error) {
		seen = ev
		return nil, sentinel
	})
	require.NoError(t, reg.Register(failing))
	_, err = reg.Verify(ctx, format.Evidence{Format: "test/fail", Nonce: []byte{1, 2}, Body: "body"})
	require.ErrorIs(t, err, sentinel, "the verifier's own error is kept")
	assert.Equal(t, []byte{1, 2}, seen.Nonce)
	assert.Equal(t, "body", seen.Body)
}

func TestRegistry_ExceptionRecordingIsDeclared(t *testing.T) {
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(appraisal.LaunchLogEntry()))

	assert.True(t, reg.StartsAtBoot(appraisal.LaunchLogFormat))
	assert.True(t, reg.RecordsExceptions(appraisal.LaunchLogFormat))

	// A format that declares nothing is read as not recording them.
	require.NoError(t, reg.Register(entry("test/silent-log", "tpm", nil)))
	assert.False(t, reg.StartsAtBoot("test/silent-log"))
	assert.False(t, reg.RecordsExceptions("test/silent-log"))
	assert.False(t, reg.RecordsExceptions("test/unregistered"))
	assert.False(t, reg.RecordsExceptions(""))
}

func TestRegistry_NamesAndRootPurposes(t *testing.T) {
	reg := format.NewRegistry()
	a := entry("test/b", "tpm", nil)
	a.RootPurposes = []string{"ek-root", "ak-root"}
	b := entry("test/a", "dice", nil)
	b.RootPurposes = []string{"ak-root"}
	require.NoError(t, reg.Register(a))
	require.NoError(t, reg.Register(b))
	assert.Equal(t, []format.Name{"test/a", "test/b"}, reg.Names())
	assert.Equal(t, []string{"ak-root", "ek-root"}, reg.RootPurposes())

	// The registry keeps its own copy of an entry.
	got, err := reg.Lookup("test/b")
	require.NoError(t, err)
	got.Claims["boot_state"] = claims.ClassMeasured
	got.RootPurposes[0] = "changed"
	assert.Equal(t, []string{"ak-root", "ek-root"}, reg.RootPurposes())
	again, err := reg.Lookup("test/b")
	require.NoError(t, err)
	assert.NotContains(t, again.Claims, "boot_state")
}

// Given platform classes, RootPurposes answers for the entries that carry
// evidence of one of them: neither a log format nor a format of another class
// adds a purpose.
func TestRegistry_RootPurposesOfEvidence(t *testing.T) {
	verifier := format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) { return nil, nil })
	reg := format.NewRegistry()
	for _, e := range []struct {
		name     format.Name
		class    string
		purpose  string
		verifier format.Verifier
	}{
		{"test/quote", "tpm", "ak-root", verifier},
		{"test/log", "tpm", "ek-root", nil},
		{"test/tee", "tee", "tee-root", verifier},
	} {
		in := entry(e.name, e.class, nil)
		in.RootPurposes, in.Verifier = []string{e.purpose}, e.verifier
		require.NoError(t, reg.Register(in))
	}
	assert.Equal(t, []string{"ak-root", "ek-root", "tee-root"}, reg.RootPurposes())
	assert.Equal(t, []string{"ak-root"}, reg.RootPurposes("tpm"))
	assert.Equal(t, []string{"ak-root", "tee-root"}, reg.RootPurposes("tpm", "tee"))
	assert.Empty(t, reg.RootPurposes("test/quote"))
}

func TestRegistry_ConcurrentUse(t *testing.T) {
	reg := format.NewRegistry()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = reg.Register(entry(format.Name("test/"+string(rune('a'+i))), "tpm", nil))
			_, _ = reg.Verify(context.Background(), format.Evidence{Format: "test/a"})
			_ = reg.Names()
		}()
	}
	wg.Wait()
	assert.Len(t, reg.Names(), 8)
}
