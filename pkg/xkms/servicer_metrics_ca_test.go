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

package xkms

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

func TestServiceBoundary_IssueCertificate_RecordsOperation(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{issueSerial: "abcdef01"})
	requireOperationRecorded(t, metrics.OpIssueCert, caMetricsBackend, func() error {
		_, err := svc.IssueCertificate(context.Background(), &transport.IssueCertificateRequest{CommonName: "test.example.com"})
		return err
	})
}

func TestServiceBoundary_IssueCertificate_RecordsError(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{issueErr: ErrOperationFailed})
	requireOperationErrorRecorded(t, metrics.OpIssueCert, caMetricsBackend, func() error {
		_, err := svc.IssueCertificate(context.Background(), &transport.IssueCertificateRequest{CommonName: "test.example.com"})
		return err
	})
}

func TestServiceBoundary_RevokeCertificate_RecordsOperation(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{})
	requireOperationRecorded(t, metrics.OpRevokeCert, caMetricsBackend, func() error {
		_, err := svc.RevokeCertificate(systemCtx(), &transport.RevokeCertificateRequest{SerialNumber: "abcdef01", Reason: 1})
		return err
	})
}

func TestServiceBoundary_RevokeCertificate_RecordsError(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{revokeErr: ErrOperationFailed})
	requireOperationErrorRecorded(t, metrics.OpRevokeCert, caMetricsBackend, func() error {
		_, err := svc.RevokeCertificate(systemCtx(), &transport.RevokeCertificateRequest{SerialNumber: "abcdef01", Reason: 1})
		return err
	})
}

func TestServiceBoundary_GenerateCRL_RecordsOperation(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{crlDER: []byte("crl")})
	requireOperationRecorded(t, metrics.OpGenerateCRL, caMetricsBackend, func() error {
		_, err := svc.GenerateCRL(context.Background(), &transport.GenerateCRLRequest{})
		return err
	})
}

func TestServiceBoundary_GenerateCRL_RecordsError(t *testing.T) {
	svc := setupServiceWithCA(t, &mockCA{crlErr: ErrOperationFailed})
	requireOperationErrorRecorded(t, metrics.OpGenerateCRL, caMetricsBackend, func() error {
		_, err := svc.GenerateCRL(context.Background(), &transport.GenerateCRLRequest{})
		return err
	})
}
