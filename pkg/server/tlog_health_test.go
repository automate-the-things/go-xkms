package server

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
)

type fixedKeyType struct {
	typ qrdbsdk.HeadSignatureType
	err error
}

func (f fixedKeyType) KeyType(context.Context) (qrdbsdk.HeadSignatureType, error) {
	return f.typ, f.err
}

// TestTransparencyLogHealth_UnsupportedKeyDegrades checks that a CA key no
// log checkpoint can be signed with shows in the health output as a
// degraded node, and that every other state stays healthy.
func TestTransparencyLogHealth_UnsupportedKeyDegrades(t *testing.T) {
	ctx := context.Background()

	res := transparencyLogHealth(ctx, fixedKeyType{err: &tlog.UnsupportedKeyError{Key: "RSA-2048"}})
	assert.Equal(t, TransparencyLogHealthCheck, res.Name)
	assert.Equal(t, qrdbsdk.HealthCheckStatusDegraded, res.Status)
	assert.Contains(t, res.Message, "Transparency log off")
	assert.Contains(t, res.Error, "RSA-2048")

	for name, keys := range map[string]tlog.KeyTypeSource{
		"no log":         nil,
		"supported key":  fixedKeyType{},
		"unbound signer": fixedKeyType{err: errors.New("not bound")},
	} {
		t.Run(name, func(t *testing.T) {
			res := transparencyLogHealth(ctx, keys)
			assert.Equal(t, qrdbsdk.HealthCheckStatusHealthy, res.Status)
			assert.Empty(t, res.Error)
		})
	}
}
