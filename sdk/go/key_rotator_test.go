package xkms

import (
	"testing"

	"github.com/stretchr/testify/require"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func TestKeyRotatorAliases(t *testing.T) {
	// Each argument compiles only if the sdk name is the pkg/xkms type.
	sameTypes := func(*pkgxkms.KeyRotator, *pkgxkms.KeyRotationTick, pkgxkms.KeyRotatorResult, func(*pkgxkms.XKMSService) *pkgxkms.KeyRotator) {
	}
	sameTypes((*KeyRotator)(nil), (*KeyRotationTick)(nil), KeyRotatorResult{}, NewKeyRotator)
	require.NotNil(t, NewKeyRotator)
	require.NotNil(t, NewKeyRotator(&XKMSService{}))
	require.Equal(t, pkgxkms.SkipReasonRotationClaimed, SkipReasonRotationClaimed)
}
