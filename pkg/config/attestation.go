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

package config

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/peergate"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Attestation configuration errors.
var (
	// ErrAttestationFormatEmpty indicates an attestation format key is blank.
	ErrAttestationFormatEmpty = errors.New("attestation: empty format identifier")

	// errAttestationFormatDuplicate indicates two attestation format keys
	// that name one format once trimmed and lowercased.
	errAttestationFormatDuplicate = errors.New("attestation: format named more than once")

	// ErrAttestationTrustStoreMissing indicates an attestation format was
	// declared without a trust store, which would leave it unanchored.
	ErrAttestationTrustStoreMissing = errors.New("attestation: trust store required for format")

	// ErrAttestationTrustStoreEmpty indicates an attestation format's trust
	// store loaded successfully but contains no root certificates.
	ErrAttestationTrustStoreEmpty = errors.New("attestation: trust store contains no roots for format")
)

// AttestationConfig configures the hardware-attestation trust anchors used to
// verify the attestation certificate chain a client presents alongside a CSR.
//
// Anchors are declared per attestation format so that a chain can only be
// validated by anchors belonging to that format's device vendor: a YubiKey PIV
// chain must terminate at the Yubico PIV Root CA, a TPM 2.0 chain at the TPM
// manufacturer root. A format with no declared anchors is refused at the gate.
type AttestationConfig struct {
	// Formats maps an attestation format identifier as it appears on the wire
	// ("tpm2", "yubikey-piv") to the trust store holding that format's root
	// certificates. Format keys are matched case-insensitively, without
	// surrounding spaces; two keys that name one format are refused.
	Formats map[string]*truststore.Config `yaml:"formats"`

	// PeerGate is the attested-caller gate's mode (pkg/attestation/peergate):
	// "off" or unset installs nothing; "optional" or "required" installs the
	// gate on the embedded qrdb node. The quote policy it verifies under is
	// the embedder's (server.WithAttestedCallerPolicy); go-xkms ships no
	// reference values.
	PeerGate string `yaml:"peer_gate,omitempty"`

	// Results configures the signed per-layer attestation results the
	// Verifier issues after each appraisal. When nil, appraisals issue none.
	Results *AttestationResultsConfig `yaml:"results,omitempty"`
}

// PeerGateMode is the configured attested-caller gate mode. A nil config is
// peergate.ModeOff; an unknown value is a *peergate.ModeError.
func (a *AttestationConfig) PeerGateMode() (peergate.Mode, error) {
	if a == nil {
		return peergate.ModeOff, nil
	}
	return peergate.ParseMode(a.PeerGate)
}

// Verifiers builds the per-format attestation verifiers described by the
// configuration. Every declared format must resolve to at least one root
// certificate; a format that would produce an anchorless verifier is a
// configuration error rather than a permissive default.
//
// roots is the persisted, purpose-classified trust-root store; when non-nil
// every verifier appraises over it (Verifier.BuildTrustPool), so a root
// installed through the trust_roots verbs is trusted without a config edit.
// A nil roots leaves the purpose-pooled checks failing closed. When roots
// is writable (truststore.DAOStore), the config-file roots of a format with
// a chain purpose are imported into it once (an existing entry, and its
// quarantine, is kept) and chain appraisal anchors on the store alone.
func (c *AttestationConfig) Verifiers(roots truststore.PurposeLister) (map[string]*attestation.Verifier, error) {
	if c == nil {
		return nil, nil
	}

	// The whole configuration is validated before anything is written:
	// a format that fails to load leaves the shared store unchanged.
	type planned struct {
		key     string
		anchors []*x509.Certificate
		purpose truststore.CertPurpose
		live    bool
	}
	plan := make([]planned, 0, len(c.Formats))
	named := make(map[string]struct{}, len(c.Formats))
	var seed []truststore.ConfigRoot
	for format, storeConfig := range c.Formats {
		key := strings.ToLower(strings.TrimSpace(format))
		if key == "" {
			return nil, ErrAttestationFormatEmpty
		}
		// Two keys for one format would replace each other in map order,
		// so the trusted roots could differ from one start to the next.
		if _, ok := named[key]; ok {
			return nil, &errs.Detail{Err: errAttestationFormatDuplicate, Detail: key}
		}
		named[key] = struct{}{}
		// A format always needs its trust store block; an empty block is
		// enough when the store holds the format's chain purpose.
		if storeConfig == nil {
			return nil, &errs.Detail{Err: ErrAttestationTrustStoreMissing, Detail: key}
		}
		purpose, live := formatChainPurpose(key)
		// A format whose chain purpose the store holds has a live anchor
		// source: its pool may start empty and fill on the first import.
		live = live && roots != nil

		store, err := truststore.New(storeConfig)
		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("attestation: trust store for format %q", key), Err: err}
		}
		anchors, err := store.Certificates()
		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("attestation: trust store for format %q", key), Err: err}
		}
		if len(anchors) == 0 && !live {
			return nil, &errs.Detail{Err: ErrAttestationTrustStoreEmpty, Detail: key}
		}
		if live {
			for _, anchor := range anchors {
				seed = append(seed, truststore.ConfigRoot{Cert: anchor, Purpose: purpose})
			}
		}
		plan = append(plan, planned{key: key, anchors: anchors, purpose: purpose, live: live})
	}

	// Seeding is optional and separate from anchor selection: a store that
	// can take the config roots gets them in one seed, which publishes all
	// of them or none.
	if seeder, ok := roots.(configRootSeeder); ok && len(seed) > 0 {
		if err := seeder.SeedConfig(context.Background(), seed); err != nil {
			return nil, &errs.Wrapped{Msg: "attestation: import config roots", Err: err}
		}
	}

	verifiers := make(map[string]*attestation.Verifier, len(plan))
	for _, p := range plan {
		anchors := p.anchors
		var opts []attestation.VerifierOption
		if roots != nil {
			opts = append(opts, attestation.WithTrustStore(roots, nil))
		}
		if p.live {
			// The store is authoritative: a config root anchors only
			// through its live store entry, so a quarantine or removal
			// there takes effect, whatever kind of store this is.
			opts = append(opts, attestation.WithChainPurpose(p.purpose))
			anchors = nil
		}
		verifiers[p.key] = attestation.NewVerifier(anchors, opts...)
	}

	return verifiers, nil
}

// formatChainPurpose names the persisted trust-root purpose whose roots anchor
// a format's attestation chains. Formats without one anchor at their
// configured roots only.
func formatChainPurpose(format string) (truststore.CertPurpose, bool) {
	// Only the supported identifiers and their aliases map: a custom
	// format (say "android-test") keeps its own pool and never seeds, or
	// reads, a production format's anchors.
	switch format {
	case "tpm", attestation.FormatTPM2:
		return truststore.PurposeTPMManufacturer, true
	case attestation.FormatAndroidKey:
		return truststore.PurposeAndroidHardware, true
	}
	return "", false
}

// configRootSeeder is the writable trust-root store Verifiers seeds the
// config-file roots into (truststore.DAOStore.SeedConfig). A root the store
// already holds keeps its entry and purpose, so an earlier quarantine
// (PurposeSynced) survives a restart, and a removed config root's tombstone
// keeps it removed.
type configRootSeeder interface {
	SeedConfig(ctx context.Context, roots []truststore.ConfigRoot) error
}
