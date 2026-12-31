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

package register

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// FormatTPM is the evidence format of the tpm backend: a TPM2_Quote.
const FormatTPM format.Name = "tpm"

const (
	// lastStaticPCR is the last PCR that only a platform reset clears. PCR
	// 16 and 23 can be reset by any process, PCR 17 to 22 by a dynamic
	// launch, so none of them can hold a launch.
	lastStaticPCR = 15
	// lastPCR is the last PCR a PC Client TPM implements.
	lastPCR = 23
	// quoteAttempts bounds how often evidence is taken again when a quoted
	// PCR is extended between the quote and the read of its value.
	quoteAttempts = 3
)

// TPMDevice is the part of a TPM the tpm backend drives. *tpm2.TPM2 is one.
type TPMDevice interface {
	// ExtendPCR hashes data with hashAlg and extends the PCR of that bank.
	ExtendPCR(pcrIndex int, hashAlg string, data []byte) error
	// ReadPCRs returns the values of the PCRs in every bank the TPM has.
	ReadPCRs(pcrs []uint) ([]tpm2.PCRBank, error)
	// Quote quotes the PCRs with the attestation key over nonce.
	Quote(pcrs []uint, nonce []byte) (tpm2.Quote, error)
	// IAKAttributes describes the attestation key Quote signs with.
	IAKAttributes() (*types.KeyAttributes, error)
	// IAKCertificate returns the attestation key's certificate. A key that
	// has none is tpm2.ErrIAKCertNotFound, and only that error gives evidence
	// without a certificate: any other one refuses the evidence.
	IAKCertificate() (*x509.Certificate, error)
}

// TPMConfig configures the tpm backend. It holds no class and no boundary:
// the backend is host-owned whatever TPM the host has.
type TPMConfig struct {
	// Device is the TPM. The caller opens and closes it.
	Device TPMDevice
	// PCR is the register, 0 to 15. A higher PCR can be reset while the
	// platform runs and is refused.
	PCR uint
	// AlsoQuoted lists further PCRs the evidence covers, for example the
	// firmware's. The register never extends them.
	AlsoQuoted []uint
}

// tpmBackend opens a PCR of a TPM device.
type tpmBackend struct {
	device TPMDevice
	pcr    uint
	quoted []uint
}

// NewTPMBackend returns the tpm backend over a TPM device. It refuses a
// missing device, a register PCR that can be reset while the platform runs,
// and a quoted PCR that is listed twice or does not exist, with
// ErrInvalidConfig.
func NewTPMBackend(cfg TPMConfig) (Backend, error) {
	if cfg.Device == nil {
		return nil, tpmError(ErrInvalidConfig, "no TPM device", nil)
	}
	if cfg.PCR > lastStaticPCR {
		return nil, tpmError(ErrInvalidConfig, "PCR "+formatPCR(cfg.PCR)+" can be reset while the platform runs", nil)
	}
	quoted := append([]uint{cfg.PCR}, cfg.AlsoQuoted...)
	slices.Sort(quoted)
	for i, pcr := range quoted {
		if pcr > lastPCR {
			return nil, tpmError(ErrInvalidConfig, "PCR "+formatPCR(pcr)+" does not exist", nil)
		}
		if i > 0 && quoted[i-1] == pcr {
			return nil, tpmError(ErrInvalidConfig, "PCR "+formatPCR(pcr)+" is listed twice", nil)
		}
	}
	return &tpmBackend{device: cfg.Device, pcr: cfg.PCR, quoted: quoted}, nil
}

// Class implements Backend.
func (*tpmBackend) Class() Class { return ClassTPM }

// Boundary implements Backend.
func (*tpmBackend) Boundary() Boundary { return boundaries[ClassTPM] }

// Open implements Backend. The register's one bank is the bank the
// attestation key quotes: a value in any other bank could not be evidenced.
// A TPM without that bank, or a key that quotes a bank the Verifier does not
// accept (SHA-1), is refused.
func (b *tpmBackend) Open(ctx context.Context) (Register, error) {
	if err := ctx.Err(); err != nil {
		return nil, tpmError(ErrDevice, "open", err)
	}
	attrs, err := b.device.IAKAttributes()
	if err != nil {
		return nil, tpmError(ErrDevice, "read the attestation key", err)
	}
	if attrs == nil || attrs.TPMAttributes == nil {
		return nil, tpmError(ErrDevice, "the TPM has no attestation key", nil)
	}
	alg := attrs.TPMAttributes.HashAlg
	if _, ok := evidence.BankDigestSize(alg); !ok {
		return nil, tpmError(ErrUnknownBank, "the attestation key quotes a bank that is not accepted, 0x"+strconv.FormatUint(uint64(alg), 16), nil)
	}
	bank, err := alg.Hash()
	if err != nil {
		return nil, tpmError(ErrUnknownBank, "the attestation key's bank", err)
	}
	r := &tpmRegister{device: b.device, pcr: b.pcr, quoted: b.quoted, bank: bank}
	if _, err := r.read([]uint{r.pcr}); err != nil {
		return nil, err
	}
	return r, nil
}

// tpmRegister is a PCR in the bank its attestation key quotes.
type tpmRegister struct {
	device TPMDevice
	pcr    uint
	quoted []uint
	bank   crypto.Hash

	// mu keeps the register's own extends out of the time between a quote
	// and the read of the quoted values.
	mu sync.Mutex
}

// Class implements Register.
func (*tpmRegister) Class() Class { return ClassTPM }

// Boundary implements Register.
func (*tpmRegister) Boundary() Boundary { return boundaries[ClassTPM] }

// Banks implements Register.
func (r *tpmRegister) Banks() []crypto.Hash { return []crypto.Hash{r.bank} }

// Read implements Register.
func (r *tpmRegister) Read(ctx context.Context, bank crypto.Hash) ([]byte, error) {
	if bank != r.bank {
		return nil, tpmError(ErrUnknownBank, bank.String(), nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, tpmError(ErrDevice, "read PCR "+formatPCR(r.pcr), err)
	}
	values, err := r.read([]uint{r.pcr})
	if err != nil {
		return nil, err
	}
	return values[int(r.pcr)], nil
}

// Extend implements Register.
func (r *tpmRegister) Extend(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return tpmError(ErrNoData, "", nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return tpmError(ErrDevice, "extend PCR "+formatPCR(r.pcr), err)
	}
	if err := r.device.ExtendPCR(int(r.pcr), bankName(r.bank), data); err != nil {
		return tpmError(ErrDevice, "extend PCR "+formatPCR(r.pcr), err)
	}
	return nil
}

// Evidence implements Register. The values are returned only once they hash
// to the digest the TPM signed. When another process extends a quoted PCR
// between the quote and the read, the quote is taken again.
func (r *tpmRegister) Evidence(ctx context.Context, nonce []byte) (*Evidence, error) {
	if len(nonce) == 0 {
		return nil, tpmError(ErrNoNonce, "", nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var raced error
	for range quoteAttempts {
		if err := ctx.Err(); err != nil {
			return nil, tpmError(ErrDevice, "quote", err)
		}
		var ev *Evidence
		var err error
		ev, raced, err = r.quote(nonce)
		if err != nil {
			return nil, err
		}
		if raced == nil {
			if ev.Certificates, err = r.certificates(ev, nonce); err != nil {
				return nil, err
			}
			return ev, nil
		}
	}
	return nil, tpmError(ErrEvidence, "the PCRs kept changing between the quote and the read", raced)
}

// quote takes one quote over nonce. Values that do not hash to the signed
// digest are returned as raced, so the caller can quote again; every other
// failure is err.
func (r *tpmRegister) quote(nonce []byte) (ev *Evidence, raced, err error) {
	quoted, err := r.device.Quote(slices.Clone(r.quoted), nonce)
	if err != nil {
		return nil, nil, tpmError(ErrDevice, "quote", err)
	}
	parsed, err := evidence.ParseQuote(quoted.Quoted)
	if err != nil {
		return nil, nil, tpmError(ErrEvidence, "the quote does not parse", err)
	}
	if len(quoted.Signature) == 0 {
		return nil, nil, tpmError(ErrEvidence, "the quote is not signed", nil)
	}
	if err := parsed.VerifyQualifyingData(nonce); err != nil {
		return nil, nil, tpmError(ErrEvidence, "the quote is not over the nonce", err)
	}
	if bank, err := parsed.Bank.Hash(); err != nil || bank != r.bank {
		return nil, nil, tpmError(ErrEvidence, "the quote selects another bank than "+r.bank.String(), err)
	}
	if !slices.EqualFunc(parsed.Selected, r.quoted, func(got int, want uint) bool { return got == int(want) }) {
		return nil, nil, tpmError(ErrEvidence, "the quote selects PCR "+evidence.FormatIndices(parsed.Selected), nil)
	}
	banks, err := tpm2.DecodePCRs(quoted.PCRs)
	if err != nil {
		return nil, nil, tpmError(ErrEvidence, "the PCR values do not decode", err)
	}
	values, err := r.selectValues(banks, r.quoted)
	if err != nil {
		return nil, nil, err
	}
	if err := parsed.VerifyPCRValues(values); err != nil {
		return nil, err, nil
	}
	// Selected equals r.quoted, so the register has the same place in both.
	place := slices.Index(r.quoted, r.pcr)
	if place < 0 {
		return nil, nil, tpmError(ErrEvidence, "the quote does not cover PCR "+formatPCR(r.pcr), nil)
	}
	index := parsed.Selected[place]
	return &Evidence{
		Class:     r.Class(),
		Boundary:  r.Boundary(),
		Format:    FormatTPM,
		Body:      bytes.Clone(quoted.Quoted),
		Signature: bytes.Clone(quoted.Signature),
		Bank:      r.bank,
		Values:    values,
		Index:     &index,
		EventLog:  bytes.Clone(quoted.EventLog),
	}, nil, nil
}

// certificates returns the certificate of the key that signed ev, DER, or
// none when the attestation key was never given one. A certificate that
// cannot be read, or whose key did not sign the quote, is refused.
func (r *tpmRegister) certificates(ev *Evidence, nonce []byte) ([][]byte, error) {
	cert, err := r.device.IAKCertificate()
	if errors.Is(err, tpm2.ErrIAKCertNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, tpmError(ErrDevice, "read the attestation key's certificate", err)
	}
	if cert == nil {
		return nil, tpmError(ErrDevice, "the TPM returned no certificate for the attestation key", nil)
	}
	// The key is taken from the bytes that are returned, and the quote says
	// whether it is the signer's: the device could describe another key by now.
	der := bytes.Clone(cert.Raw)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, tpmError(ErrEvidence, "the attestation key's certificate does not parse", err)
	}
	if _, err := evidence.VerifyQuote(evidence.QuoteInput{
		Attest:         ev.Body,
		Signature:      ev.Signature,
		Key:            leaf.PublicKey,
		QualifyingData: nonce,
		PCRs:           ev.Values,
	}); err != nil {
		return nil, tpmError(ErrEvidence, "the quote does not verify under the certificate's key", err)
	}
	return [][]byte{der}, nil
}

// read returns the values of pcrs in the register's bank.
func (r *tpmRegister) read(pcrs []uint) (map[int][]byte, error) {
	banks, err := r.device.ReadPCRs(pcrs)
	if err != nil {
		return nil, tpmError(ErrDevice, "read PCRs", err)
	}
	return r.selectValues(banks, pcrs)
}

// selectValues returns the values of pcrs in the register's bank, and
// refuses banks that lack the bank, a PCR, or a whole digest for one.
func (r *tpmRegister) selectValues(banks []tpm2.PCRBank, pcrs []uint) (map[int][]byte, error) {
	i := slices.IndexFunc(banks, func(b tpm2.PCRBank) bool {
		return strings.EqualFold(b.Algorithm, bankName(r.bank))
	})
	if i < 0 {
		return nil, tpmError(ErrUnknownBank, "the TPM has no "+r.bank.String()+" bank", nil)
	}
	values := make(map[int][]byte, len(pcrs))
	for _, pcr := range pcrs {
		j := slices.IndexFunc(banks[i].PCRs, func(p tpm2.PCR) bool { return int(p.ID) == int(pcr) })
		if j < 0 || len(banks[i].PCRs[j].Value) != r.bank.Size() {
			return nil, tpmError(ErrDevice, "the TPM reported no "+r.bank.String()+" value for PCR "+formatPCR(pcr), nil)
		}
		values[int(pcr)] = bytes.Clone(banks[i].PCRs[j].Value)
	}
	return values, nil
}

// bankName is the name pkg/tpm2 gives the bank of h: "sha256" for SHA-256.
func bankName(h crypto.Hash) string {
	return strings.ToLower(strings.ReplaceAll(h.String(), "-", ""))
}

// formatPCR renders a PCR index.
func formatPCR(pcr uint) string { return strconv.FormatUint(uint64(pcr), 10) }

// tpmError is a refusal or failure of the tpm backend.
func tpmError(sentinel error, detail string, cause error) error {
	return &Error{Class: ClassTPM, Err: sentinel, Detail: detail, Cause: cause}
}
