//go:build !linux || android

package pkcs11

import "runtime"

// module is a PKCS#11 module, which this platform cannot load.
type module struct{}

func (*module) call(function, ...uintptr) ulong { return ckrCryptokiNotInitialized }

func (*module) close() error { return nil }

// openModule refuses every path on Android and on a platform other
// than Linux.
func openModule(string) (*module, error) {
	return nil, &PlatformError{GOOS: runtime.GOOS}
}
