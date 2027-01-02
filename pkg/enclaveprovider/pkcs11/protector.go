package pkcs11

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"slices"
	"unsafe"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/pkcs11/ckr"
)

var (
	_ enclave.KeyProtector   = (*KeyProtector)(nil)
	_ enclave.HealthReporter = (*KeyProtector)(nil)
)

// KeyProtector seals keys under the token's AES key. It serves
// [enclave.ModePerOperation]: hand it to [enclave.WithKeyProtector]. Its
// methods are safe for concurrent use.
type KeyProtector struct {
	token *Token
}

// KeyProtector is the Token's [enclave.KeyProtector]. It works until the Token
// is closed.
func (t *Token) KeyProtector() *KeyProtector { return &KeyProtector{token: t} }

// Protect seals key, of 1 to 128 bytes, under the key [Open] was given, with a
// random nonce. It keeps no copy of key.
//
// A context that has ended is refused before the token is called. One that
// ends during a call into the token has Protect answer its error once the call
// is over.
func (p *KeyProtector) Protect(ctx context.Context, key []byte) ([]byte, error) {
	return p.token.seal(ctx, purposeKey, key)
}

// Unprotect opens blob into key, which has the length Protect was given. It
// uses the key the blob names, which need not be the one [Open] was given but
// passes the same checks.
//
// The error matches [enclave.ErrSealedAuthentication] where the blob is not
// one of Protect's, the token has no fit key of the blob's CKA_ID, key has
// another length, or the token says that the ciphertext is not authentic. Any
// other failure of the token is a [TokenError], a login that is gone is
// [ErrLoginLost], and a context that ended answers its error; none of these
// says anything about the blob. A refused call leaves no part of the sealed
// key in key.
func (p *KeyProtector) Unprotect(ctx context.Context, blob, key []byte) error {
	return p.token.unseal(ctx, purposeKey, blob, key)
}

// Health answers nil: the sealing key is in the token, and no sweep of this
// process takes it. It does not ask the token.
func (p *KeyProtector) Health() error { return nil }

// seal seals plain for a purpose with a random nonce.
func (t *Token) seal(ctx context.Context, p purpose, plain []byte) ([]byte, error) {
	var nonce [nonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return t.sealWith(ctx, p, nonce, plain)
}

// sealWith is seal with a nonce of the caller, who never gives one twice.
func (t *Token) sealWith(ctx context.Context, p purpose, nonce [nonceBytes]byte, plain []byte) (blob []byte, err error) {
	if err := t.ready(ctx); err != nil {
		return nil, err
	}
	if len(plain) == 0 || len(plain) > maxKeyBytes {
		return nil, &KeySizeError{Len: len(plain)}
	}
	header := blobHeader(t.key.id)
	err = t.withKey(ctx, t.key.id, func(object ulong) error {
		return t.crypt(ctx, encrypting, object, nonce, p.data(header), plain, func(sealed []byte) {
			blob = slices.Concat(header, nonce[:], sealed)
		})
	})
	if err != nil {
		return nil, err
	}
	return blob, nil
}

// unseal opens a blob that was sealed for the purpose into dst.
func (t *Token) unseal(ctx context.Context, p purpose, blob, dst []byte) error {
	if err := t.ready(ctx); err != nil {
		return err
	}
	b, err := parseBlob(blob)
	if err != nil {
		return err
	}
	if len(dst) != b.keyLen() {
		return &authError{reason: "the sealed key has another length than its destination"}
	}
	opened := false
	err = t.withKey(ctx, b.id, func(object ulong) error {
		return t.crypt(ctx, decrypting, object, [nonceBytes]byte(b.nonce), p.data(b.header), b.ciphertext, func(plain []byte) {
			copy(dst, plain)
			opened = true
		})
	})
	if err != nil && opened {
		// The locked memory could not be released. The call is refused, so
		// what it wrote goes too.
		clear(dst)
	}
	return blobVerdict(ctx, err)
}

// blobVerdict has err match [enclave.ErrSealedAuthentication] where it is about
// the blob: the key it names, or its ciphertext.
func blobVerdict(ctx context.Context, err error) error {
	ended := ctx.Err() != nil && errors.Is(err, ctx.Err())
	if err == nil || ended || errors.Is(err, ErrLoginLost) {
		return err
	}
	if keyRefusal(err) {
		return &authError{reason: "the blob names a key that cannot open it", err: err}
	}
	var failed *TokenError
	if errors.As(err, &failed) && failed.Function == functionNames[fnDecrypt] && ckr.NamesCiphertext(failed.Value) {
		return &authError{reason: "the token refused the blob", err: err}
	}
	return err
}

// keyRefusal reports whether err says that the token has no fit key of a
// CKA_ID, and not that the token failed.
func keyRefusal(err error) bool {
	return errors.Is(err, ErrKeyNotFound) || errors.Is(err, ErrKeyAmbiguous) || errors.Is(err, ErrKeyRefused)
}

// direction is the pair of functions that seal or open, and by how much the
// output is longer than the input.
type direction struct {
	init, run function
	grows     int
}

var (
	encrypting = direction{fnEncryptInit, fnEncrypt, tagBytes}
	decrypting = direction{fnDecryptInit, fnDecrypt, -tagBytes}
)

// crypt makes one AES-GCM operation in a session of its own and hands its
// output to take, once it is known to be right. Input and output pass through
// locked memory only, which is wiped on every path.
func (t *Token) crypt(ctx context.Context, d direction, object ulong, nonce [nonceBytes]byte, data, in []byte, take func(out []byte)) error {
	return t.do(ctx, func(session ulong) error {
		return withLocked(func(l *struct {
			mechanism mechanism
			params    gcmParams
			nonce     [nonceBytes]byte
			data      [maxDataBytes]byte
			in, out   [maxKeyBytes + tagBytes]byte
			outLen    ulong
		}) error {
			l.nonce = nonce
			copy(l.data[:], data)
			copy(l.in[:], in)
			// Opening has room for the tag too, which some modules ask for.
			l.outLen = ulong(len(l.out))
			l.params = gcmParams{
				iv: addressOf(&l.nonce), ivLen: nonceBytes, ivBits: nonceBytes * 8,
				aad: addressOf(&l.data), aadLen: ulong(len(data)), tagBits: tagBytes * 8,
			}
			l.mechanism = mechanism{
				mechanism: ckmAESGCM, parameter: addressOf(&l.params), parameterLen: ulong(unsafe.Sizeof(l.params)),
			}
			rv := t.module.call(d.init, uintptr(session), addressOf(&l.mechanism), uintptr(object))
			if err := finished(ctx, d.init, rv); err != nil {
				return err
			}
			rv = t.module.call(d.run, uintptr(session), addressOf(&l.in), uintptr(len(in)), addressOf(&l.out), addressOf(&l.outLen))
			if err := finished(ctx, d.run, rv); err != nil {
				return err
			}
			want := len(in) + d.grows
			switch {
			case l.outLen != ulong(want):
				return &MechanismRefusedError{Reason: "the output has another length than the input and a tag of 16 bytes make"}
			case l.nonce != nonce:
				return &MechanismRefusedError{Reason: "the token put a nonce of its own in place of the given one"}
			}
			take(l.out[:want])
			return nil
		})
	})
}

// finished is the outcome of a call that ran to its end: the context's error
// if ctx ended meanwhile, with the token's beside it, and else the token's.
func finished(ctx context.Context, f function, rv ulong) error {
	err := answered(f, rv)
	if ended := ctx.Err(); ended != nil {
		return errors.Join(ended, err)
	}
	return err
}

// tryMechanism seals and opens a random value, so that a token which insists on
// a nonce of its own or refuses the length of the tag is known before anything
// depends on it.
func (t *Token) tryMechanism(ctx context.Context) error {
	err := withLocked(func(l *struct{ value, opened [enclave.RootKeyBytes]byte }) error {
		if _, err := rand.Read(l.value[:]); err != nil {
			return err
		}
		blob, err := t.seal(ctx, purposeKey, l.value[:])
		if err != nil {
			return err
		}
		if err := t.unseal(ctx, purposeKey, blob, l.opened[:]); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(l.value[:], l.opened[:]) != 1 {
			return &MechanismRefusedError{Reason: "a sealed value did not open to itself"}
		}
		return nil
	})
	var failed *TokenError
	if ctx.Err() != nil || errors.Is(err, ErrLoginLost) || !errors.As(err, &failed) {
		return err
	}
	if !slices.Contains([]string{
		functionNames[fnEncryptInit], functionNames[fnEncrypt], functionNames[fnDecryptInit], functionNames[fnDecrypt],
	}, failed.Function) {
		return err
	}
	// Not err itself: it may match enclave.ErrSealedAuthentication, and no
	// blob of a caller was refused.
	return &MechanismRefusedError{Reason: "the token does not seal and open a value", Err: failed}
}

// ready refuses a call before it reaches the token.
func (t *Token) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.lost.Load() {
		return ErrLoginLost
	}
	return nil
}

// do calls fn with a session no other call uses, and finds out whether a
// failure means that the login is gone. It is not made again: that takes the
// PIN, which is destroyed. A Token that never logged in has nothing to lose and
// goes on once its token is back, with handles that are looked up anew.
func (t *Token) do(ctx context.Context, fn func(session ulong) error) error {
	if err := t.ready(ctx); err != nil {
		return err
	}
	err := t.sessions.use(ctx, fn)
	if errors.Is(err, ErrLoginLost) {
		t.lost.Store(true)
		return err
	}
	removed := failedWith(err, ckrDeviceRemoved) || failedWith(err, ckrTokenNotPresent)
	closed := failedWith(err, ckrSessionHandleInvalid) || failedWith(err, ckrSessionClosed)
	if !t.authenticated {
		if removed || closed {
			t.forgetAll()
		}
		return err
	}
	if closed {
		// One session may end without the login. The state of another one
		// tells. Those that ended too are replaced on the way; if none can be
		// asked, the next call finds out.
		for range cap(t.sessions.free) {
			state := t.sessions.use(ctx, t.loginHolds)
			if errors.Is(state, ErrLoginLost) {
				return t.loseLogin(err)
			}
			if !failedWith(state, ckrSessionHandleInvalid) && !failedWith(state, ckrSessionClosed) {
				break
			}
		}
	}
	if removed || failedWith(err, ckrUserNotLoggedIn) {
		return t.loseLogin(err)
	}
	return err
}

// loseLogin has every later call answer [ErrLoginLost], and answers it with
// what showed it.
func (t *Token) loseLogin(cause error) error {
	t.lost.Store(true)
	return &errs.Joined{Lead: ErrLoginLost, Cause: cause}
}

// loginHolds is [ErrLoginLost] when the user is no longer logged in.
func (t *Token) loginHolds(session ulong) error {
	return withLocked(func(info *sessionInfo) error {
		if err := answered(fnGetSessionInfo, t.module.call(fnGetSessionInfo, uintptr(session), addressOf(info))); err != nil {
			return err
		}
		if info.state != cksROUserFunctions && info.state != cksRWUserFunctions {
			return ErrLoginLost
		}
		return nil
	})
}

// withKey calls fn with the handle of the key id names. A handle the token no
// longer knows is looked up once more: the key may have been deleted, or put
// back since.
func (t *Token) withKey(ctx context.Context, id []byte, fn func(object ulong) error) error {
	object, known := t.handle(id)
	if known {
		err := fn(object)
		if !failedWith(err, ckrKeyHandleInvalid) && !failedWith(err, ckrObjectHandleInvalid) {
			return err
		}
		t.forget(id, object)
	}
	object, err := t.lookUp(ctx, id)
	if err != nil {
		return err
	}
	return fn(object)
}

// lookUp finds the key with [findKey] and keeps its handle. Private keys do not
// show without a login, so a key that is not there is only believed while the
// login holds.
func (t *Token) lookUp(ctx context.Context, id []byte) (ulong, error) {
	var found *key
	var refusal error
	err := t.do(ctx, func(session ulong) error {
		k, err := findKey(t.module, session, id, t.keyBits)
		switch {
		case ctx.Err() != nil:
			return errors.Join(ctx.Err(), err)
		case !keyRefusal(err):
			found = k
			return err
		case t.authenticated:
			if err := t.loginHolds(session); err != nil {
				return err
			}
		}
		refusal = err // the session is sound
		return nil
	})
	if err := errors.Join(err, refusal); err != nil {
		return ckInvalidHandle, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.handles[string(id)] = found.object
	return found.object, nil
}

func (t *Token) handle(id []byte) (object ulong, known bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	object, known = t.handles[string(id)]
	return object, known
}

// forget drops the handle of id, unless another call has looked it up since.
func (t *Token) forget(id []byte, object ulong) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.handles[string(id)] == object {
		delete(t.handles, string(id))
	}
}

func (t *Token) forgetAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.handles)
}
