package vtpmappraisal

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// launchPCR is the register the VM's launches are measured into.
const launchPCR = 16

// newLogWorld is a world whose quote appraiser proves launches from
// launchPCR and keeps its appraisals in the returned store.
func newLogWorld(t *testing.T) (*world, *appraisal.Results) {
	t.Helper()
	kept, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	return newWorldIn(t, testTenant, appraisal.WithResults(kept), appraisal.WithLaunchRegisters(launchPCR)), kept
}

// quoteVM makes the VM quote pcrs, which the VM's reference values list.
func (w *world) quoteVM(pcrs map[uint32][]byte) {
	w.t.Helper()
	w.vmPCRs = pcrs
	w.ev.ReferenceValues = "vm-golden-logs"
	w.putReferenceValues(testTenant, w.ev.ReferenceValues, pcrs)
	w.ev.Quote = pcrMap(w.t, w.vtpmAK, w.ev.Nonce, pcrs)
}

// bootLog is a boot event log over registers 0, 4 and 7 whose register 4
// event measures loader, and the register values it replays to.
func bootLog(loader string) ([]byte, map[uint32][]byte) {
	values := appraisaltest.PCRValues(0, 7)
	measured := sha256.Sum256([]byte(loader))
	return appraisaltest.BootEventLog([]appraisaltest.LogEvent{
		{PCR: 0, Digest: values[0]},
		{PCR: 4, Digest: measured[:]},
		{PCR: 7, Digest: values[7]},
	})
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// launchLog is a measurement log of one launch of image, and the value of
// launchPCR it replays to.
func launchLog(t *testing.T, image string) ([]appraisal.MeasurementLogEntry, []byte) {
	t.Helper()
	policy := appraisal.LaunchPolicy{TrustLevel: appraisal.TrustLevelMeasured, MeasurementPCR: launchPCR, MeasurementBank: "sha256"}
	imageDigest, configDigest := digestOf(image), digestOf(image+" config")
	entry := appraisal.MeasurementLogEntry{
		Image:        "registry.example/app@" + imageDigest,
		ImageDigest:  imageDigest,
		ConfigDigest: configDigest,
		PolicyDigest: policy.Digest(),
		TrustLabel:   "web",
		PCR:          launchPCR,
		Bank:         "sha256",
		Measurement:  appraisal.LaunchMeasurementRecord(imageDigest, configDigest, policy.Digest(), "web"),
	}
	reset := make([]byte, sha256.Size)
	log := appraisal.NewMeasurementLog()
	if _, err := log.Record(entry, func() ([]byte, error) { return reset, nil }, func() error { return nil }); err != nil {
		t.Fatalf("record launch: %v", err)
	}
	measured := sha256.Sum256(entry.Measurement)
	return log.Entries(), appraisaltest.ExtendSHA256(reset, measured[:])
}

func TestAppraise_VMEventLogReplays(t *testing.T) {
	w, kept := newLogWorld(t)
	log, pcrs := bootLog("loader")
	w.quoteVM(pcrs)
	w.ev.EventLog, w.ev.PCRBank = log, "sha256"
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	quote, found, err := kept.Get(w.ctx, testTenant, r.AppraisalID)
	if err != nil || !found {
		t.Fatalf("quote appraisal %q: found %v, %v", r.AppraisalID, found, err)
	}
	if !passed(quote.Checks, appraisal.AppraisalCheckEventLog) {
		t.Fatalf("checks = %+v, want the VM's event log replayed", quote.Checks)
	}
}

// A boot of two images leaves the second one's event in register 4 without a
// place: the quote verifies against its signed final values, its boot layer
// warns, and so does the vm result.
func TestAppraise_VMUnclassifiedBootImageWarns(t *testing.T) {
	image := appraisaltest.DescribedEvent(crypto.SHA256, 4, appraisaltest.EventEFIBootApplication, []byte("a second boot image"), []byte(`\EFI\second.efi`))
	for name, tc := range map[string]struct {
		events []appraisaltest.LogEvent
		want   results.Tier
	}{
		"one boot image":  {appraisaltest.PCBoot(crypto.SHA256), results.TierAffirming},
		"two boot images": {append(appraisaltest.PCBoot(crypto.SHA256), image), results.TierWarning},
	} {
		t.Run(name, func(t *testing.T) {
			w, kept := newLogWorld(t)
			log, pcrs := appraisaltest.BootEventLog(tc.events)
			w.quoteVM(pcrs)
			w.ev.EventLog, w.ev.PCRBank = log, "sha256"
			r, err := w.appraise()
			if err != nil {
				t.Fatalf("Appraise: %v", err)
			}
			quote, found, err := kept.Get(w.ctx, testTenant, r.AppraisalID)
			if err != nil || !found {
				t.Fatalf("quote appraisal %q: found %v, %v", r.AppraisalID, found, err)
			}
			if !quote.Verified || quote.UEFIBoot.Affirms() != (tc.want == results.TierAffirming) {
				t.Fatalf("quote appraisal verified %v, boot claims %+v", quote.Verified, quote.UEFIBoot)
			}
			signed, err := results.Verify(r.Token, &w.resultKey.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), w.now)
			if err != nil {
				t.Fatalf("verify the vm result: %v", err)
			}
			if r.Status != tc.want || signed.Status != tc.want || signed.TrustVector.Executables.Tier() != tc.want {
				t.Fatalf("status %q, signed %q with vector %+v, want %q", r.Status, signed.Status, signed.TrustVector, tc.want)
			}
			if signed.TrustVector.Configuration != results.ValueAffirming || signed.TrustVector.InstanceIdentity != results.ValueAffirming {
				t.Fatalf("trust vector = %+v, want configuration and instance identity affirming", signed.TrustVector)
			}
		})
	}
}

// signedLayers is a quote appraiser's result issuer whose signed layers are
// the given tokens, whatever the checks say.
type signedLayers []string

func (l signedLayers) IssueResults(string, *appraisal.AttestationResult) ([]string, error) {
	return l, nil
}

// signedVector is a signed boot layer whose payload is claims.
func signedVector(claims string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"ES256"}`)) + "." + encode([]byte(claims)) + "." + encode([]byte("sig"))
}

// The quote appraiser's own issuer may judge a layer more strictly than the
// checks, which all pass here. The vm result is never above what it signed.
func TestAppraise_VMTakesTheSignedLayerClaims(t *testing.T) {
	const affirming = `{"layer":"boot","trust-vector":{"executables":2,"configuration":2}}`
	for name, tc := range map[string]struct {
		layers                     []string
		executables, configuration results.Value
	}{
		"affirming":                      {[]string{affirming}, results.ValueAffirming, results.ValueAffirming},
		"executables warn":               {[]string{affirming, `{"trust-vector":{"executables":32,"configuration":2}}`}, results.ValueWarning, results.ValueAffirming},
		"configuration warns":            {[]string{`{"trust-vector":{"executables":2,"configuration":33}}`, affirming}, results.ValueAffirming, 33},
		"no claim changes none":          {[]string{`{"trust-vector":{}}`}, results.ValueAffirming, results.ValueAffirming},
		"negative claim contraindicates": {[]string{`{"trust-vector":{"executables":-1}}`}, results.ValueContraindicated, results.ValueAffirming},
	} {
		t.Run(name, func(t *testing.T) {
			var tokens signedLayers
			for _, claims := range tc.layers {
				tokens = append(tokens, signedVector(claims))
			}
			w := newWorldIn(t, testTenant, appraisal.WithResultIssuer(tokens))
			r, err := w.appraise()
			if err != nil {
				t.Fatalf("Appraise: %v", err)
			}
			signed, err := results.Verify(r.Token, &w.resultKey.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), w.now)
			if err != nil {
				t.Fatalf("verify the vm result: %v", err)
			}
			if v := signed.TrustVector; v.Executables != tc.executables || v.Configuration != tc.configuration {
				t.Fatalf("trust vector = %+v, want executables %d and configuration %d", v, tc.executables, tc.configuration)
			}
			if want := max(tc.executables, tc.configuration).Tier(); signed.Status != want || r.Status != want {
				t.Fatalf("status %q, signed %q, want %q", r.Status, signed.Status, want)
			}
		})
	}
}

func TestAppraise_VMUnreadableSignedLayerRefused(t *testing.T) {
	for name, token := range map[string]string{
		"not a JWS":       "token",
		"payload":         "e30.!.c2ln",
		"no trust vector": signedVector(`{"layer":"boot","status":"warning"}`),
		"out of range":    signedVector(`{"trust-vector":{"executables":300}}`),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldIn(t, testTenant, appraisal.WithResultIssuer(signedLayers{token}))
			w.refused(ErrVMQuoteRefused)
		})
	}
}

func TestAppraise_VMEventLogThatDoesNotReplayRefused(t *testing.T) {
	other, _ := bootLog("another loader")
	unquoted, _ := appraisaltest.BootEventLog([]appraisaltest.LogEvent{{PCR: 5, Digest: appraisaltest.PCRValues(5)[5]}})
	for name, log := range map[string][]byte{
		"another boot":           other,
		"not an event log":       []byte("not an event log"),
		"no register it records": unquoted,
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := newLogWorld(t)
			_, pcrs := bootLog("loader")
			w.quoteVM(pcrs)
			w.ev.EventLog = log
			w.refused(ErrVMQuoteRefused)
		})
	}
}

// The signed references list the files the kernel's list measures and not
// register 10, which the list itself replays to.
func TestAppraise_VMIMALogReplays(t *testing.T) {
	w, kept := newLogWorld(t)
	boot := appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	const path = "/usr/bin/app"
	content := []byte("the app")
	list, pcr10 := appraisaltest.IMAList(appraisaltest.IMABootAggregate(boot), appraisaltest.IMAFile(path, content))
	signerCert, signerKey, err := appraisaltest.SignerUnder(w.rvCA)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	corim, err := appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(boot),
		[]appraisaltest.FileDigest{appraisaltest.FileFor(path, content)}, nil, signerKey, []*x509.Certificate{signerCert})
	if err != nil {
		t.Fatalf("sign CoRIM: %v", err)
	}
	w.ev.ReferenceValues = "vm-golden-files"
	if _, err := w.quotes.PutReferenceValues(w.ctx, testTenant, &appraisal.PutReferenceValuesRequest{Name: w.ev.ReferenceValues, SignedCoRIM: corim}); err != nil {
		t.Fatalf("reference values: %v", err)
	}
	quoted := maps.Clone(boot)
	quoted[10] = pcr10
	w.ev.Quote = pcrMap(t, w.vtpmAK, w.ev.Nonce, quoted)
	w.ev.IMALog, w.ev.PCRBank = list, "sha256"
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.Status != results.TierAffirming {
		t.Fatalf("status %q, want affirming", r.Status)
	}
	quote, found, err := kept.Get(w.ctx, testTenant, r.AppraisalID)
	if err != nil || !found {
		t.Fatalf("quote appraisal %q: found %v, %v", r.AppraisalID, found, err)
	}
	if !passed(quote.Checks, appraisal.AppraisalCheckIMALog) {
		t.Fatalf("checks = %+v, want the VM's IMA list judged", quote.Checks)
	}
}

func TestAppraise_VMIMALogThatDoesNotReplayRefused(t *testing.T) {
	w, _ := newLogWorld(t)
	w.ev.IMALog = []byte("not an IMA log")
	w.refused(ErrVMQuoteRefused)
}

func TestAppraise_VMMeasurementLogGivesLogEntries(t *testing.T) {
	w, kept := newLogWorld(t)
	log, value := launchLog(t, "app")
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	pcrs[launchPCR] = value
	w.quoteVM(pcrs)
	w.ev.MeasurementLog, w.ev.PCRBank = log, "sha256"
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	quote, found, err := kept.Get(w.ctx, testTenant, r.AppraisalID)
	if err != nil || !found {
		t.Fatalf("quote appraisal %q: found %v, %v", r.AppraisalID, found, err)
	}
	if len(quote.LaunchEntries) != 1 {
		t.Fatalf("log entries = %+v, want the one launch", quote.LaunchEntries)
	}
	if e := quote.LaunchEntries[0]; e.ImageDigest != digestOf("app") || e.TrustLabel != "web" || e.PCR != launchPCR || e.Bank != "sha256" {
		t.Fatalf("log entry = %+v, want the launch the log records", e)
	}
}

func TestAppraise_VMMeasurementLogThatDoesNotReplayRefused(t *testing.T) {
	other, _ := launchLog(t, "another app")
	for name, log := range map[string][]appraisal.MeasurementLogEntry{
		"another launch": other,
		// Empty and not nil claims that nothing was launched.
		"no launch": {},
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := newLogWorld(t)
			quoted, value := launchLog(t, "app")
			pcrs := appraisaltest.PCRValues(0, 4, 7)
			pcrs[launchPCR] = value
			w.quoteVM(pcrs)
			w.ev.MeasurementLog, w.ev.PCRBank = quoted, "sha256"
			if _, err := w.appraise(); err != nil {
				t.Fatalf("Appraise with the log of the quoted launch: %v", err)
			}
			w.ev.MeasurementLog = log
			w.refused(ErrVMQuoteRefused)
		})
	}
}

// The appraiser replays a measurement log to its configured launch registers
// only. A log that also records another quoted register is refused, whatever
// value the reference values admit for that register.
func TestAppraise_VMMeasurementLogReplaysEveryQuotedRegister(t *testing.T) {
	const second = launchPCR + 1
	log := appraisal.NewMeasurementLog()
	values := map[uint32][]byte{}
	for _, pcr := range []int{launchPCR, second} {
		launches, _ := launchLog(t, "app")
		entry := launches[len(launches)-1] // after the register's anchor
		policy := appraisal.LaunchPolicy{TrustLevel: appraisal.TrustLevelMeasured, MeasurementPCR: pcr, MeasurementBank: "sha256"}
		entry.PCR, entry.PolicyDigest = pcr, policy.Digest()
		entry.Measurement = appraisal.LaunchMeasurementRecord(entry.ImageDigest, entry.ConfigDigest, entry.PolicyDigest, entry.TrustLabel)
		reset := make([]byte, sha256.Size)
		if _, err := log.Record(entry, func() ([]byte, error) { return reset, nil }, func() error { return nil }); err != nil {
			t.Fatalf("record launch: %v", err)
		}
		measured := sha256.Sum256(entry.Measurement)
		values[uint32(pcr)] = appraisaltest.ExtendSHA256(reset, measured[:])
	}
	other := sha256.Sum256([]byte("another history"))
	for name, tc := range map[string]struct {
		configured []uint32
		second     []byte
		refused    bool
	}{
		"second register disagrees":     {[]uint32{launchPCR}, other[:], true},
		"second register not replayed":  {[]uint32{launchPCR}, values[second], true},
		"second register not quoted":    {[]uint32{launchPCR}, nil, false},
		"both registers configured":     {[]uint32{launchPCR, second}, values[second], false},
		"no launch register configured": {nil, values[second], false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldIn(t, testTenant, appraisal.WithLaunchRegisters(tc.configured...))
			pcrs := appraisaltest.PCRValues(0, 4, 7)
			pcrs[launchPCR] = values[launchPCR]
			if tc.second != nil {
				pcrs[second] = tc.second
			}
			w.quoteVM(pcrs)
			w.ev.MeasurementLog, w.ev.PCRBank = log.Entries(), "sha256"
			if !tc.refused {
				if _, err := w.appraise(); err != nil {
					t.Fatalf("Appraise: %v", err)
				}
				return
			}
			w.refused(ErrVMQuoteRefused)
			if _, err := w.appraise(); !strings.Contains(err.Error(), "register 17, which was not replayed") {
				t.Fatalf("err = %v, want the register that was not replayed", err)
			}
		})
	}
}

// A quote of the launch register alone covers no register of the boot event
// log, so a log beside it is not replayed.
func TestAppraise_VMEventLogOfUnquotedRegistersRefused(t *testing.T) {
	w, _ := newLogWorld(t)
	launches, value := launchLog(t, "app")
	w.quoteVM(map[uint32][]byte{launchPCR: value})
	w.ev.MeasurementLog, w.ev.PCRBank = launches, "sha256"
	if _, err := w.appraise(); err != nil {
		t.Fatalf("Appraise with the launch log alone: %v", err)
	}
	w.ev.EventLog, _ = bootLog("loader")
	w.refused(ErrVMQuoteRefused)
}

func TestAppraise_ResultCarriesTheJudgedBinding(t *testing.T) {
	w := newWorld(t)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	want, err := keyrelease.VTPMBindingDigest(w.ev.Params, w.ev.Nonce, w.ev.VTPMAKCertificate.RawSubjectPublicKeyInfo)
	if err != nil {
		t.Fatalf("binding digest: %v", err)
	}
	if !bytes.Equal(r.BindingDigest, want) {
		t.Fatalf("binding digest = %x, want %x", r.BindingDigest, want)
	}
	ak, ok := r.VTPMAttestationKey.(*ecdsa.PublicKey)
	if !ok || !ak.Equal(&w.vtpmAK.Key.PublicKey) {
		t.Fatalf("vTPM attestation key = %+v, want the key of the vTPM's AK certificate", r.VTPMAttestationKey)
	}
	if r.HostResultID != w.record.ID || r.HostRootClass != claims.RootHardwareRooted {
		t.Fatalf("host result %q of root class %q, want %q, %q", r.HostResultID, r.HostRootClass, w.record.ID, claims.RootHardwareRooted)
	}

	// The fields stay in the process: the JSON is what it is without them.
	got, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	for _, name := range []string{"BindingDigest", "VTPMAttestationKey", "HostResultID", "HostRootClass"} {
		if strings.Contains(string(got), name) {
			t.Errorf("the result's JSON carries %s: %s", name, got)
		}
	}
	bare := *r
	bare.BindingDigest, bare.VTPMAttestationKey, bare.HostResultID, bare.HostRootClass = nil, nil, "", ""
	without, err := json.Marshal(&bare)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	if !bytes.Equal(got, without) {
		t.Fatalf("the result's JSON depends on its in-process fields: %s, %s", got, without)
	}
}
