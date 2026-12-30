// Package pkcs11 is the base of an enclave provider that keeps the sealer's
// keys under a secure element or an HSM through PKCS#11.
//
// It holds the loader: a PKCS#11 module is loaded by its absolute path into
// the process, without cgo and without a helper process, and called through
// the function list that C_GetFunctionList returns. The provider over it, the
// sealer's key protector, is not part of the package yet (docs/plans/4157.md),
// so the package exports only the errors a module is refused with.
//
// # The module
//
// Loading a module runs its code in the process. The operator names it by an
// absolute path; no search path and no environment variable does. It is
// refused when it does not load, gives no function list, or cannot use the
// operating system's locks, since a provider is called from several
// goroutines.
//
// A module is initialized once in the process and finalized by its last user,
// and only if this package initialized it: another part of the program may
// use the same module, and finalizing it would end that use too. A module
// that was loaded stays mapped until the process ends.
//
// Everything handed to a module lies in locked memory outside the Go heap.
//
// # The programs that import it
//
// The loader is github.com/ebitengine/purego. A program that imports this
// package is linked against the C library's loader, also with CGO_ENABLED=0,
// and is no longer static. No program of go-xkms imports it, and a build gate
// holds that.
//
// The provider needs Linux and glibc. Elsewhere than on Linux the package
// compiles and opens no module ([ErrUnsupportedPlatform]). What was tried with
// Go 1.27.5 and CGO_ENABLED=0:
//
//   - The linker accepts the loader for linux/amd64 and linux/arm64, and go vet
//     accepts the way the function list is read.
//   - Such a program names glibc's loader as its interpreter:
//     /lib64/ld-linux-x86-64.so.2 or /lib/ld-linux-aarch64.so.1. A system whose
//     C library is musl does not have that file (Alpine 3.22 was looked at, for
//     amd64), and a program whose interpreter is missing does not start.
//   - Linked with -ldflags "-I /lib/ld-musl-x86_64.so.1", which names musl's
//     loader instead, the program started and this package's tests passed on
//     amd64. No CI job repeats that, so musl is not supported.
package pkcs11
