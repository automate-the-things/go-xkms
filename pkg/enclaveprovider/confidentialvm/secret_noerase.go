//go:build !(goexperiment.runtimesecret && linux && !android && (amd64 || arm64))

package confidentialvm

// secretErasure is false: this platform or build has no runtime/secret
// erasure, so the AES-GCM state built from the derived key would outlive each
// operation in ordinary heap memory, and NewKeyProtector refuses.
const secretErasure = false

// secretDo runs f; this platform or build has no runtime/secret erasure.
func secretDo(f func()) { f() }
