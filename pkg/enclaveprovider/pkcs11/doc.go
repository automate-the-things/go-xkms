// Package pkcs11 is an enclave provider that keeps the sealer's keys under a
// secure element or an HSM through PKCS#11.
//
// It holds the loader: a PKCS#11 module is loaded by its absolute path into
// the process, without cgo and without a helper process, and called through
// the function list that C_GetFunctionList returns. Over it, [Open] finds a
// token, logs in and checks the key it is to use. [Token.KeyProtector] serves
// [enclave.ModePerOperation], and [Token.RootUnsealer], with a root that
// [Token.ProvisionRoot] made, [enclave.ModeRootKey].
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
// # The token and its key
//
// The token is named by its label, its serial number or both, and exactly one
// must match. The key is named by its CKA_ID, and exactly one secret key must
// have it. The operator makes the key; the package never makes or changes one.
// It has to be an AES key of the configured size and a private token object,
// sensitive and not extractable, that encrypts and decrypts. An attribute the
// token does not disclose counts as not met. A public object is refused because
// it can be used without the login. An imported key is accepted when it meets
// the conditions now, and its value may exist outside the token.
//
// A login belongs to the process and not to its caller. [Open] accepts one
// that another part of the program made, and [Token.Close] does not log out.
// A refused Open ends the login only if it made it. The Opens of this package
// wait for one another, so none ends a login that another one accepted. Nothing
// holds back the rest of the program: a part of it that logs in to the same
// token through the same module, after the C_Login of an Open that is then
// refused, is told that the user is logged in already, and loses that login at
// the C_Logout.
//
// The PIN is given to the token once at most, since a wrong one counts against
// the token's limit, and is destroyed whatever Open answers. A token with a
// protected authentication path takes its PIN itself, and refuses to be given
// one.
//
// The calls share a bounded number of sessions, no more than the token allows.
// A call waits for a free one until its context ends. A session whose call
// failed is replaced.
//
// # Sealing
//
// The token seals with AES-GCM and a nonce of 96 random bits. A blob names its
// key by CKA_ID, so it opens after [Open] was given another key, for as long
// as its own is in the token and passes the checks. The purpose of a blob, a
// protected key or a root, is part of what is authenticated.
//
// No more than 2^32 values may be sealed under one key (NIST SP 800-38D,
// section 8.2.2), by all its users together. The package keeps no count. Each
// Open seals one value too, to see that the token takes the nonce.
//
// Only what is about the blob matches [enclave.ErrSealedAuthentication]: its
// form, the key it names, and the three answers of C_Decrypt that name the
// ciphertext. SoftHSM before 2.7.0 answers CKR_GENERAL_ERROR to an altered
// ciphertext, which is a [TokenError] here.
//
// A login that is gone is not made again, since the PIN is destroyed: every
// later call answers [ErrLoginLost] and the program calls Open anew.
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
