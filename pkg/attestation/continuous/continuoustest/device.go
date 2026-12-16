// Package continuoustest holds fixtures for continuous attestation engine
// fakes: one attestation key whose certificate a fake evidence source
// returns and whose public key a fake enrolment record names.
package continuoustest

import (
	"context"
	"crypto"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

var (
	once   sync.Once
	device *appraisaltest.AttestationKey
	err    error
)

func key() (*appraisaltest.AttestationKey, error) {
	once.Do(func() {
		var ca *appraisaltest.Authority
		ca, err = appraisaltest.NewAuthority("continuoustest AK CA")
		if err != nil {
			return
		}
		device, err = appraisaltest.IssueAttestationKey(ca, true)
	})
	return device, err
}

// CertificatePEM is the AK certificate a fake evidence source returns for
// every device. It panics if the fixture cannot be issued.
func CertificatePEM() []byte {
	k, err := key()
	if err != nil {
		panic(err)
	}
	return k.CertificatePEM()
}

// EnrolledKeys is an enrolment record that names the CertificatePEM key for
// every device.
type EnrolledKeys struct{}

// AttestationKey returns the fixture AK's public key.
func (EnrolledKeys) AttestationKey(context.Context, string, string) (crypto.PublicKey, error) {
	k, err := key()
	if err != nil {
		return nil, err
	}
	return k.Key.Public(), nil
}

// ReferenceValuesName is the baseline EnrolledKeys names for every device.
const ReferenceValuesName = "golden"

// ReferenceValues names ReferenceValuesName for every device.
func (EnrolledKeys) ReferenceValues(context.Context, string, string) (string, error) {
	return ReferenceValuesName, nil
}
