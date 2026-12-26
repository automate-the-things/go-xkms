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

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// operationErrors returns the error counts of one operation on one backend,
// by error type.
func operationErrors(t *testing.T, op, backendName string) map[string]float64 {
	t.Helper()
	collected := make(chan prometheus.Metric)
	go func() {
		metrics.ErrorsTotal.Collect(collected)
		close(collected)
	}()
	counts := make(map[string]float64)
	for metric := range collected {
		var m dto.Metric
		if !assert.NoError(t, metric.Write(&m)) {
			continue
		}
		labels := make(map[string]string)
		for _, pair := range m.GetLabel() {
			labels[pair.GetName()] = pair.GetValue()
		}
		if labels[metrics.LabelOperation] == op && labels[metrics.LabelBackend] == backendName {
			counts[labels[metrics.LabelErrorType]] = m.GetCounter().GetValue()
		}
	}
	return counts
}

// operationRecord is what the metrics hold for one operation on one backend.
type operationRecord struct {
	succeeded float64
	failed    float64
	durations uint64
	errors    map[string]float64
}

func readOperationRecord(t *testing.T, op, backendName string) operationRecord {
	t.Helper()
	return operationRecord{
		succeeded: counterValue(t, metrics.OperationsTotal, op, backendName, metrics.StatusSuccess),
		failed:    counterValue(t, metrics.OperationsTotal, op, backendName, metrics.StatusError),
		durations: histogramSampleCount(t, metrics.OperationDuration, op, backendName),
		errors:    operationErrors(t, op, backendName),
	}
}

// requireOperationRecorded runs call, which must succeed, and requires that it
// moved the operation's success count and its duration once and no error count.
func requireOperationRecorded(t *testing.T, op, backendName string, call func() error) {
	t.Helper()
	metrics.Enable()
	want := readOperationRecord(t, op, backendName)
	want.succeeded++
	want.durations++

	require.NoError(t, call())
	require.Equal(t, want, readOperationRecord(t, op, backendName))
}

// requireOperationErrorRecorded runs call, which must fail, and requires that
// it moved the operation's error status, its duration and the count of the
// returned error's type once and no success count.
func requireOperationErrorRecorded(t *testing.T, op, backendName string, call func() error) {
	t.Helper()
	metrics.Enable()
	want := readOperationRecord(t, op, backendName)
	want.failed++
	want.durations++

	err := call()
	require.Error(t, err)
	want.errors[errorTypeLabel(err)]++
	require.Equal(t, want, readOperationRecord(t, op, backendName))
}

func TestServiceBoundary_Verify_RecordsOperation(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	ctx := context.Background()

	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "metrics-verify", Algorithm: "ecdsa"})
	require.NoError(t, err)
	data := []byte("signed data")
	signed, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "metrics-verify", Data: data, Hash: "SHA-256"})
	require.NoError(t, err)

	requireOperationRecorded(t, metrics.OpVerify, "software", func() error {
		resp, err := svc.Verify(ctx, &transport.VerifyRequest{
			Backend: "software", KeyID: "metrics-verify", Data: data, Signature: signed.Signature, Hash: "SHA-256",
		})
		if err == nil {
			assert.True(t, resp.Valid)
		}
		return err
	})
}

func TestServiceBoundary_Verify_RecordsError(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationErrorRecorded(t, metrics.OpVerify, "software", func() error {
		_, err := svc.Verify(context.Background(), &transport.VerifyRequest{
			Backend: "software", KeyID: "absent", Data: []byte("data"), Signature: []byte("signature"), Hash: "SHA-256",
		})
		return err
	})
}

func TestServiceBoundary_Encrypt_RecordsOperation(t *testing.T) {
	newCBCTestBackend(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationRecorded(t, metrics.OpEncrypt, "software", func() error {
		_, err := svc.Encrypt(context.Background(), &transport.EncryptRequest{
			Backend: "software", KeyID: "cbc-key", Plaintext: []byte("secret"),
		})
		return err
	})
}

func TestServiceBoundary_Encrypt_RecordsError(t *testing.T) {
	newCBCTestBackend(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationErrorRecorded(t, metrics.OpEncrypt, "software", func() error {
		_, err := svc.Encrypt(context.Background(), &transport.EncryptRequest{
			Backend: "software", KeyID: "absent", Plaintext: []byte("secret"),
		})
		return err
	})
}

func TestServiceBoundary_Decrypt_RecordsOperation(t *testing.T) {
	software, _ := setupService(t)
	svc, err := Get()
	require.NoError(t, err)
	ctx := context.Background()

	newOAEPTestKey(t, software, "metrics-decrypt")
	sealed, err := svc.EncryptAsym(ctx, &transport.EncryptAsymRequest{
		Backend: "software", KeyID: "metrics-decrypt", Plaintext: []byte("secret"),
	})
	require.NoError(t, err)

	requireOperationRecorded(t, metrics.OpDecrypt, "software", func() error {
		resp, err := svc.Decrypt(ctx, &transport.DecryptRequest{
			Backend: "software", KeyID: "metrics-decrypt", Ciphertext: sealed.Ciphertext, Padding: "oaep",
		})
		if err == nil {
			assert.Equal(t, []byte("secret"), resp.Plaintext)
		}
		return err
	})
}

func TestServiceBoundary_Decrypt_RecordsError(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationErrorRecorded(t, metrics.OpDecrypt, "software", func() error {
		_, err := svc.Decrypt(context.Background(), &transport.DecryptRequest{
			Backend: "software", KeyID: "absent", Ciphertext: []byte("ciphertext"),
		})
		return err
	})
}

func TestServiceBoundary_EncryptAsym_RecordsOperation(t *testing.T) {
	software, _ := setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	newOAEPTestKey(t, software, "metrics-encrypt-asym")
	requireOperationRecorded(t, metrics.OpEncrypt, "software", func() error {
		_, err := svc.EncryptAsym(context.Background(), &transport.EncryptAsymRequest{
			Backend: "software", KeyID: "metrics-encrypt-asym", Plaintext: []byte("secret"),
		})
		return err
	})
}

func TestServiceBoundary_EncryptAsym_RecordsError(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	requireOperationErrorRecorded(t, metrics.OpEncrypt, "software", func() error {
		_, err := svc.EncryptAsym(context.Background(), &transport.EncryptAsymRequest{
			Backend: "software", KeyID: "absent", Plaintext: []byte("secret"),
		})
		return err
	})
}
