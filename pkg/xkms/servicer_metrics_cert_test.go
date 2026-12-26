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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// metricsCertService returns a service whose software backend holds one
// certificate under the id "metrics-cert", and that backend.
func metricsCertService(t *testing.T) (*XKMSService, *mockKeyStore) {
	t.Helper()
	software, _ := setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	certPEM, _ := testCertPEM(t)
	require.NoError(t, svc.SaveCertificate(context.Background(), &transport.SaveCertificateRequest{
		Backend: "software", KeyID: "metrics-cert", CertificatePEM: certPEM,
	}))
	return svc, software
}

func TestServiceBoundary_GetCertificate_RecordsOperation(t *testing.T) {
	svc, _ := metricsCertService(t)
	requireOperationRecorded(t, metrics.OpGet, "software", func() error {
		_, err := svc.GetCertificate(context.Background(), "software", "metrics-cert")
		return err
	})
}

func TestServiceBoundary_GetCertificate_RecordsError(t *testing.T) {
	svc, _ := metricsCertService(t)
	requireOperationErrorRecorded(t, metrics.OpGet, "software", func() error {
		_, err := svc.GetCertificate(context.Background(), "software", "absent")
		return err
	})
}

func TestServiceBoundary_DeleteCertificate_RecordsOperation(t *testing.T) {
	svc, _ := metricsCertService(t)
	requireOperationRecorded(t, metrics.OpDelete, "software", func() error {
		return svc.DeleteCertificate(context.Background(), "software", "metrics-cert")
	})
}

func TestServiceBoundary_DeleteCertificate_RecordsError(t *testing.T) {
	svc, _ := metricsCertService(t)
	requireOperationErrorRecorded(t, metrics.OpDelete, "software", func() error {
		return svc.DeleteCertificate(context.Background(), "software", "absent")
	})
}

func TestServiceBoundary_ListCertificates_RecordsOperation(t *testing.T) {
	svc, _ := metricsCertService(t)
	requireOperationRecorded(t, metrics.OpList, "software", func() error {
		_, err := svc.ListCertificates(context.Background(), "software")
		return err
	})
}

func TestServiceBoundary_ListCertificates_RecordsError(t *testing.T) {
	svc, software := metricsCertService(t)
	software.listCertsErr = ErrOperationFailed
	requireOperationErrorRecorded(t, metrics.OpList, "software", func() error {
		_, err := svc.ListCertificates(context.Background(), "software")
		return err
	})
}
