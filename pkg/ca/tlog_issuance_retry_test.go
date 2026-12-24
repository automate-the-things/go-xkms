package ca

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
)

// TestTlogHook_IssuanceRetryAfterAppendFailure checks that a certificate
// issuance whose transparency-log append fails stays recoverable: the retry
// of the same common name issues the certificate, stores it and logs it.
func TestTlogHook_IssuanceRetryAfterAppendFailure(t *testing.T) {
	fl := &flakyTlog{}
	c := newTlogHookCA(t, fl)
	request := &CertificateRequest{
		TenantID: "acme",
		Subject:  Subject{CommonName: "retry-issue.example.com", Organization: "Test"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"retry-issue.example.com"}},
		Valid:    365,
	}

	fl.down = true
	_, err := c.IssueCertificateWithProfile(context.Background(), request, "")
	var ae *tlog.AppendError
	require.ErrorAs(t, err, &ae)

	fl.down = false
	issued, err := c.IssueCertificateWithProfile(context.Background(), request, "")
	require.NoError(t, err, "a retry after a failed log append issues the certificate")

	stored, err := c.CertStore().GetCertificate("retry-issue.example.com")
	require.NoError(t, err)
	require.Equal(t, issued.SerialNumber, stored.SerialNumber)

	serial := issued.SerialNumber.Text(16)
	found := false
	for _, e := range fl.rec.entries {
		if e["serial"] == serial {
			found = true
		}
	}
	require.True(t, found, "the stored certificate has its issuance log entry")
}
