// Package pkcs11 is the base of an enclave provider that keeps the sealer's
// keys under a secure element or an HSM through PKCS#11.
//
// It holds the loader: a PKCS#11 module is loaded by its absolute path into
// the process, without cgo and without a helper process, and called through
// the function list that C_GetFunctionList returns. Over it, [Open] finds a
// token, logs in and checks the key it is to use. The sealer's key protector
// is not part of the package yet (docs/plans/4157.md), so nothing is sealed.
//
// # The module
//
// Loading a module runs its code in the process. The operator names it by an
// absolute path; no search path and no environment variable does. It is
// refused when it does not load, gives no function list, or cannot use the
// operating system's locks, since a provider is called from several
// goroutines.
//
// A module is initialized once in the process, and one C_Finalize ends it for
// everybody. Its users in go-xkms are therefore counted together, by the
// module's file: this package, the pkcs11 backend, the module manager, the
// PKCS#11 random source and the PIV certificate storage. Whichever came first,
// the last one finalizes the module.
//
// Code outside that count may have initialized the module before all of them.
// Then none of them finalizes it, and since it may not have asked for locks,
// this package calls the module one call at a time. That does not order its
// calls with those of the others. Code outside the count that finalizes the
// module ends it under every user.
//
// A module that this package loaded stays mapped until the process ends.
//
// Everything handed to a module lies in locked memory outside the Go heap.
//
// # The token and its key
//
// The token is named by its label, its serial number or both, and exactly one
// must match. The key is named by its CKA_ID, and exactly one secret key must
// have it. The operator makes the key; the package never makes or changes one.
// It has to be an AES key of the configured size and a token object, sensitive
// and not extractable, that encrypts and decrypts. An attribute the token does
// not disclose counts as not met. CKA_PRIVATE is not looked at: a key without
// it is accepted, and the token may let it be used without the login. An
// imported key is accepted when it meets the conditions now, and its value may
// exist outside the token.
//
// A login belongs to the process and not to its caller. [Open] accepts one
// that another part of the program made. Neither [Token.Close] nor a refused
// Open logs out, since every other user of the token in the process would lose
// the login. The token ends the login itself when the process closes its last
// session with it, so a login that a refused Open made stays for as long as
// another part of the program has a session there.
//
// The PIN is given to the token once at most, since a wrong one counts against
// the token's limit, and is destroyed whatever Open answers. A token with a
// protected authentication path takes its PIN itself, and refuses to be given
// one.
//
// The calls share a bounded number of sessions, no more than the token allows.
// A call waits for a free one until its context ends. A session whose call
// failed is replaced. One that the token does not close is tried again when the
// next is replaced and by [Token.Close], which can be called again after an
// error.
//
// # The programs that import it
//
// The loader is github.com/ebitengine/purego. A program that imports this
// package is linked against the C library's loader, also with CGO_ENABLED=0,
// and is no longer static. No program of go-xkms imports it, and a build gate
// holds that.
//
// The provider needs Linux and glibc. Elsewhere than on Linux, and on Android,
// the package compiles and opens no module ([ErrUnsupportedPlatform]). What was tried with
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
