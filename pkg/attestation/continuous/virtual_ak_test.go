package continuous

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// The engine has no binding quote of a host, so a device quoted with the key of
// a virtual TPM never gets a verified verdict, even when the device is enrolled
// with that key and its PCRs match the baseline.
func TestEngine_VirtualTPMQuoteIsUnverified(t *testing.T) {
	for name, virtual := range map[string]bool{"platform TPM": false, "virtual TPM": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			// local-keygen-ok: a TPM key of the test, made per test.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(time.Now().UnixNano()),
				Subject:      pkix.Name{CommonName: "attestation key"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				Policies:     []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
			}
			if virtual {
				tmpl.Policies = append(tmpl.Policies, evidence.OIDVirtualTPMPolicy)
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, w.akCA.Certificate, &key.PublicKey, w.akCA.Key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			w.source.ak = &appraisaltest.AttestationKey{Certificate: cert, Key: key}
			w.keys.enrol("dev", key.Public())

			store := newTestStore(t)
			engine := newEngine(t, w, Config{Store: store})
			verdict, err := engine.Reattest(context.Background(), w.tenant, "dev")
			if err != nil {
				t.Fatalf("Reattest: %v", err)
			}
			latest, err := store.LatestVerdict(context.Background(), w.tenant, "dev")
			if err != nil {
				t.Fatalf("LatestVerdict: %v", err)
			}
			for which, v := range map[string]Verdict{"returned": verdict, "stored": *latest} {
				if v.Verified == virtual || v.Result == nil || v.Result.Verified == virtual || (v.Cause != "") != virtual {
					t.Errorf("%s verdict = %+v, want verified %v", which, v, !virtual)
				}
				if virtual && v.Result != nil && v.Result.RootClass != claims.RootVirtual {
					t.Errorf("%s verdict: root class = %q, want %q", which, v.Result.RootClass, claims.RootVirtual)
				}
			}
		})
	}
}
