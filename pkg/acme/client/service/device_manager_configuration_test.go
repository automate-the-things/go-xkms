//go:build tpm_simulator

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

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	testutil "github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
)

// deviceConfigTestMAC is the MAC the specs below name, and
// deviceConfigTestMACOther a MAC no configuration is defined for.
const (
	deviceConfigTestMAC      = "02:00:5e:10:00:01"
	deviceConfigTestMACOther = "02:00:5e:10:00:99"
)

// newDeviceConfigTestServer starts a fake ACME directory that issues the
// device under test an IAK certificate for its real IAK key; with mac set
// it holds template as that device's configuration.
func newDeviceConfigTestServer(t *testing.T, mac string, template []byte) *testutil.FakeACMEDirectory {
	t.Helper()
	idevid := selfSignedTestCert(t, "test-idevid")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"}, nil)
	server.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		iakDER, err := iakCertDERFromCSR(csr)
		if err != nil {
			return nil, err
		}
		return [][]byte{iakDER, idevid}, nil
	})
	if mac != "" {
		require.NoError(t, server.SetDeviceConfiguration(mac, template))
	}
	return server
}

func deviceConfigTestSpec(mac string) *DeviceSpec {
	return &DeviceSpec{
		Account:    "acct",
		CommonName: "device-under-test",
		Identifier: "device-under-test",
		MAC:        mac,
		// Port 0 on loopback: the kernel assigns a free port when
		// enrollment binds, so no port is chosen first and released for
		// another process to take. The fake ACME server never dials it.
		Challenge: DeviceChallengeConfig{ListenHost: "127.0.0.1", Port: "0", Timeout: 30 * time.Second},
	}
}

// TestDeviceConfigTestSpec_ChallengePortAssignedAtBind pins that the device
// configuration tests never pick a challenge port ahead of enrollment: a
// port chosen by listening and closing is free only until another process
// takes it, so enrollment's bind could fail with "address already in use".
func TestDeviceConfigTestSpec_ChallengePortAssignedAtBind(t *testing.T) {
	spec := deviceConfigTestSpec(deviceConfigTestMAC)
	if spec.Challenge.Port != "0" || spec.Challenge.ListenHost != "127.0.0.1" {
		t.Fatalf("challenge listen = %q:%q, want 127.0.0.1:0", spec.Challenge.ListenHost, spec.Challenge.Port)
	}
}

// TestDeviceManager_Enroll_DownloadsTheDeviceConfiguration: a spec naming
// the device's MAC carries it to EnrollDevice, and the template the server
// matched reaches DeviceEnrollResult and the managed device's record.
func TestDeviceManager_Enroll_DownloadsTheDeviceConfiguration(t *testing.T) {
	template := []byte("hostname: device-under-test\n")
	server := newDeviceConfigTestServer(t, deviceConfigTestMAC, template)
	// Another spelling of the same MAC.
	dm := newDeviceTestManager(t, server.DirectoryURL(), deviceConfigTestSpec("02-00-5E-10-00-01"))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := dm.Enroll(ctx, "dev1")
	require.NoError(t, err)
	require.NotNil(t, result.IDevIDCertificate)
	require.Equal(t, template, result.DeviceConfiguration)

	info, err := dm.Show(context.Background(), "dev1")
	require.NoError(t, err)
	require.Equal(t, template, info.Enrollment.DeviceConfiguration)
}

// TestDeviceManager_Enroll_NoDeviceConfigurationIssuesNothing: a device
// the server holds no configuration for is issued nothing: Enroll returns
// no result and the typed error naming endorse-01, and the device is not
// recorded as enrolled.
func TestDeviceManager_Enroll_NoDeviceConfigurationIssuesNothing(t *testing.T) {
	server := newDeviceConfigTestServer(t, deviceConfigTestMACOther, []byte("other device"))
	dm := newDeviceTestManager(t, server.DirectoryURL(), deviceConfigTestSpec(deviceConfigTestMAC))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := dm.Enroll(ctx, "dev1")
	require.Nil(t, result)
	require.ErrorIs(t, err, client.ErrNoDeviceConfiguration)
	var noCfg *client.NoDeviceConfigurationError
	require.True(t, errors.As(err, &noCfg), "want *client.NoDeviceConfigurationError, got %v", err)

	_, err = dm.Show(context.Background(), "dev1")
	var notEnrolled ErrDeviceNotEnrolled
	require.True(t, errors.As(err, &notEnrolled), "want ErrDeviceNotEnrolled, got %v", err)
}

// TestDeviceManager_Enroll_DownloadFailureKeepsTheCertificates: when the
// configuration is gone between the check and the download, the device is
// enrolled without it: Enroll returns the issued certificates with the
// error, and the device is recorded as enrolled.
func TestDeviceManager_Enroll_DownloadFailureKeepsTheCertificates(t *testing.T) {
	server := newDeviceConfigTestServer(t, deviceConfigTestMAC, []byte("template"))
	idevid := selfSignedTestCert(t, "test-idevid")
	server.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		iakDER, err := iakCertDERFromCSR(csr)
		if err != nil {
			return nil, err
		}
		// The configuration moves to another device at finalize, after the
		// check that let the device finalize.
		if err := server.SetDeviceConfiguration(deviceConfigTestMACOther, []byte("template")); err != nil {
			return nil, err
		}
		return [][]byte{iakDER, idevid}, nil
	})
	dm := newDeviceTestManager(t, server.DirectoryURL(), deviceConfigTestSpec(deviceConfigTestMAC))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := dm.Enroll(ctx, "dev1")
	require.Error(t, err)
	require.ErrorIs(t, err, client.ErrNoDeviceConfiguration)
	require.NotNil(t, result, "the issued certificates are returned with the error")
	require.NotNil(t, result.IDevIDCertificate)
	require.Nil(t, result.DeviceConfiguration)

	info, err := dm.Show(context.Background(), "dev1")
	require.NoError(t, err)
	require.NotNil(t, info.EnrolledAt)
}
