//go:build goexperiment.runtimesecret && linux && !android && (amd64 || arm64)

package confidentialvm

import "runtime/secret"

// secretErasure is true: runtime/secret.Do erases the AES-GCM state built
// from the derived key when each operation returns.
const secretErasure = true

// secretDo runs f in runtime/secret.Do, which erases what f leaves behind.
func secretDo(f func()) { secret.Do(f) }
