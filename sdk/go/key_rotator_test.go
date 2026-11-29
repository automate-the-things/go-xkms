package xkms

import (
	"testing"

	"github.com/stretchr/testify/require"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func TestKeyRotatorAliases(t *testing.T) {
	var _ *pkgxkms.KeyRotator = (*KeyRotator)(nil)
	var _ *pkgxkms.KeyRotationTick = (*KeyRotationTick)(nil)
	var _ pkgxkms.KeyRotatorResult = KeyRotatorResult{}
	var ctor func(*pkgxkms.XKMSService) *pkgxkms.KeyRotator = NewKeyRotator
	require.NotNil(t, ctor)
	require.NotNil(t, NewKeyRotator(&XKMSService{}))
	require.Equal(t, pkgxkms.SkipReasonRotationClaimed, SkipReasonRotationClaimed)
}
