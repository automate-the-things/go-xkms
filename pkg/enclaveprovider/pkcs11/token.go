package pkcs11

import (
	"bytes"
	"context"
	"errors"
	"unsafe"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	defaultKeyBits  = 256
	defaultSessions = 8
	maxSessions     = 256

	// maxSlots is how many slots with a token a module may have.
	maxSlots = 1024
)

// Config names a token, the key in it, and how to log in.
type Config struct {
	// Module is the absolute path of the token's PKCS#11 module. Loading it
	// runs its code in the process.
	Module string

	// TokenLabel and TokenSerial are the token's label and serial number,
	// without the blanks that pad them. At least one is set, and exactly one
	// token must match what is set.
	TokenLabel  string
	TokenSerial string

	// KeyID is the CKA_ID of the key, 1 to 255 bytes.
	KeyID []byte

	// PIN is the user PIN, or nil for a token that takes none from the
	// program. [Open] takes it over and destroys it, whatever it answers.
	PIN enclave.ByteAccess

	// Mechanism is the CK_MECHANISM_TYPE to seal with. 0 is CKM_AES_GCM, the
	// only one there is today.
	Mechanism uint64

	// KeyBits is the size of the key: 128, 192 or 256. 0 is 256.
	KeyBits int

	// Sessions is how many calls may be in the token at a time, 256 at most. 0
	// is 8. A token that allows fewer sessions gets fewer.
	Sessions int
}

// check refuses a configuration that names no token or key, and fills in the
// defaults.
func (c *Config) check() error {
	if c.Mechanism == 0 {
		c.Mechanism = uint64(ckmAESGCM)
	}
	if c.KeyBits == 0 {
		c.KeyBits = defaultKeyBits
	}
	if c.Sessions == 0 {
		c.Sessions = defaultSessions
	}
	var info tokenInfo
	switch {
	case c.TokenLabel == "" && c.TokenSerial == "":
		return &ConfigError{Field: "TokenLabel", Reason: "neither it nor TokenSerial is set"}
	case len(c.TokenLabel) > len(info.label):
		return &ConfigError{Field: "TokenLabel", Reason: "it is longer than 32 bytes"}
	case len(c.TokenSerial) > len(info.serialNumber):
		return &ConfigError{Field: "TokenSerial", Reason: "it is longer than 16 bytes"}
	case len(c.KeyID) == 0 || len(c.KeyID) > maxKeyID:
		return &ConfigError{Field: "KeyID", Reason: "it is not 1 to 255 bytes long"}
	case c.KeyBits != 128 && c.KeyBits != 192 && c.KeyBits != 256:
		return &ConfigError{Field: "KeyBits", Reason: "it is not 128, 192 or 256"}
	case c.Sessions < 0:
		return &ConfigError{Field: "Sessions", Reason: "it is negative"}
	case c.Sessions > maxSessions:
		return &ConfigError{Field: "Sessions", Reason: "it is more than 256"}
	case c.Mechanism != uint64(ckmAESGCM):
		return &MechanismError{Mechanism: c.Mechanism, KeyBits: c.KeyBits}
	}
	return nil
}

// Token is a PKCS#11 token that is logged in to, with a key in it that passed
// the checks of [Open].
type Token struct {
	module   cryptoki
	slot     ulong
	sessions *sessions
	key      *key
}

// Open loads the module, finds the token, logs in to it and finds the key.
// It never makes a key and never changes one.
//
// It refuses a key that is not an AES key of the configured size, is no token
// object, is extractable or not sensitive, or does not both encrypt and
// decrypt ([KeyRefusedError]). An attribute the token does not
// disclose counts as not met.
//
// It reads the token's label, serial number and login flags again once its
// sessions are open, and refuses a token that changed or was removed since it
// was found ([ErrTokenNotFound]) before the PIN is sent.
//
// It calls C_Login once at most, and never again after a wrong PIN, which
// counts against the token's limit. A process that is logged in already stays
// so, and the PIN is then not compared. The PIN is destroyed on every path.
//
// A refused Open closes its sessions and does not log out, as [Token.Close]
// does not. A call inside the module runs to its end; if ctx has ended by then,
// Open answers its error.
func Open(ctx context.Context, config Config) (*Token, error) {
	return openToken(ctx, config, func(path string) (cryptoki, error) {
		m, err := openModule(path)
		if err != nil {
			return nil, err
		}
		return m, nil
	})
}

func openToken(ctx context.Context, config Config, load func(path string) (cryptoki, error)) (*Token, error) {
	t := &Token{}
	err := t.open(ctx, config, load)
	// The login has the PIN destroyed at once. This is for the refusals
	// before it; a second Destroy does nothing.
	if err = errors.Join(err, destroyPIN(config.PIN)); err != nil {
		return nil, errors.Join(err, t.abandon())
	}
	return t, nil
}

func destroyPIN(pin enclave.ByteAccess) error {
	if pin == nil {
		return nil
	}
	return pin.Destroy()
}

func (t *Token) open(ctx context.Context, config Config, load func(path string) (cryptoki, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.check(); err != nil {
		return err
	}
	module, err := load(config.Module)
	if err != nil {
		return err
	}
	t.module = module
	info, err := t.find(config.TokenLabel, config.TokenSerial)
	if err != nil {
		return err
	}
	if err := t.offers(ulong(config.Mechanism), config.KeyBits); err != nil {
		return err
	}
	ownPath := info.flags&ckfProtectedAuthenticationPath != 0
	switch {
	case ownPath && config.PIN != nil:
		return ErrPINNotAccepted
	case !ownPath && config.PIN == nil && info.flags&ckfLoginRequired != 0:
		return ErrPINRequired
	}
	size := config.Sessions
	if limit := info.maxSessionCount; limit != ckEffectivelyInfinite && limit != ckUnavailableInformation && limit < ulong(size) {
		size = int(limit)
	}
	if t.sessions, err = openSessions(t.module, t.slot, size); err != nil {
		return err
	}
	if err := t.unchanged(info); err != nil {
		return err
	}
	if ownPath || config.PIN != nil {
		if err := t.sessions.use(ctx, func(session ulong) error { return t.login(session, config.PIN) }); err != nil {
			return err
		}
	}
	err = t.sessions.use(ctx, func(session ulong) error {
		t.key, err = findKey(t.module, session, config.KeyID, config.KeyBits)
		return err
	})
	if err != nil {
		return err
	}
	return ctx.Err()
}

// find takes the slot of the one token with the label and the serial number,
// where each is set.
func (t *Token) find(label, serial string) (tokenInfo, error) {
	var slots []ulong
	err := withLocked(func(l *struct {
		slots [maxSlots]ulong
		count ulong
	}) error {
		l.count = maxSlots
		rv := t.module.call(fnGetSlotList, 1, addressOf(&l.slots), addressOf(&l.count))
		if err := answered(fnGetSlotList, rv); err != nil {
			return err
		}
		slots = append(slots, l.slots[:min(l.count, maxSlots)]...)
		return nil
	})
	if err != nil {
		return tokenInfo{}, err
	}
	var match tokenInfo
	matches := 0
	for _, slot := range slots {
		info, err := t.info(slot)
		if failedWith(err, ckrTokenNotPresent) || failedWith(err, ckrTokenNotRecognized) {
			continue // it was removed since, or is no PKCS#11 token
		}
		if err != nil {
			return tokenInfo{}, err
		}
		if (label == "" || padded(info.label[:], label)) && (serial == "" || padded(info.serialNumber[:], serial)) {
			t.slot, match = slot, info
			matches++
		}
	}
	switch matches {
	case 0:
		return tokenInfo{}, &TokenSelectionError{Label: label, Serial: serial, Reason: ErrTokenNotFound}
	case 1:
		return match, nil
	default:
		return tokenInfo{}, &TokenSelectionError{Label: label, Serial: serial, Reason: ErrTokenAmbiguous}
	}
}

// info reads what the token in the slot says of itself.
func (t *Token) info(slot ulong) (info tokenInfo, err error) {
	err = withLocked(func(l *tokenInfo) error {
		rv := t.module.call(fnGetTokenInfo, uintptr(slot), addressOf(l))
		info = *l
		return answered(fnGetTokenInfo, rv)
	})
	return info, err
}

// unchanged refuses the token in the slot when it is not the one found was
// read from, or asks for another login, and a slot that holds none any more.
// Sessions end with the token they were opened with, so what holds while they
// are open holds for the login too.
func (t *Token) unchanged(found tokenInfo) error {
	const login = ckfLoginRequired | ckfProtectedAuthenticationPath
	now, err := t.info(t.slot)
	reason := errTokenChanged
	switch {
	case failedWith(err, ckrTokenNotPresent) || failedWith(err, ckrTokenNotRecognized):
		reason = &errs.Joined{Lead: errTokenGone, Cause: err}
	case err != nil:
		return err
	case now.label == found.label && now.serialNumber == found.serialNumber && now.flags&login == found.flags&login:
		return nil
	}
	return &TokenSelectionError{
		Label:  string(bytes.TrimRight(found.label[:], " ")),
		Serial: string(bytes.TrimRight(found.serialNumber[:], " ")),
		Reason: reason,
	}
}

// padded reports whether field holds text and blanks after it.
func padded(field []byte, text string) bool {
	rest, ok := bytes.CutPrefix(field, []byte(text))
	return ok && len(bytes.TrimRight(rest, " ")) == 0
}

// offers refuses a token that does not offer the mechanism in both directions
// for a key of the size.
func (t *Token) offers(kind ulong, bits int) error {
	return withLocked(func(info *mechanismInfo) error {
		rv := t.module.call(fnGetMechanismInfo, uintptr(t.slot), uintptr(kind), addressOf(info))
		if rv != ckrMechanismInvalid {
			if err := answered(fnGetMechanismInfo, rv); err != nil {
				return err
			}
			// PKCS#11 gives the sizes of AES keys in bytes. Some modules give
			// them in bits, and no range of the one unit is one of the other.
			holds := func(size int) bool { return info.minKeySize <= ulong(size) && ulong(size) <= info.maxKeySize }
			const both = ckfEncrypt | ckfDecrypt
			if info.flags&both == both && (holds(bits/8) || holds(bits)) {
				return nil
			}
		}
		return &MechanismError{Mechanism: uint64(kind), KeyBits: bits}
	})
}

// login makes the one C_Login of this Token and destroys the PIN. pin is nil
// for a token with a protected authentication path.
func (t *Token) login(session ulong, pin enclave.ByteAccess) error {
	login := func(address, size uintptr) error {
		rv := t.module.call(fnLogin, uintptr(session), uintptr(ckuUser), address, size)
		if rv == ckrUserAlreadyLoggedIn {
			return nil
		}
		return answered(fnLogin, rv)
	}
	if pin == nil {
		return login(0, 0)
	}
	err := pin.WithBytes(func(view []byte) error {
		if len(view) == 0 {
			return ErrPINRequired
		}
		return withLockedBytes(uintptr(len(view)), func(locked []byte) error {
			copy(locked, view)
			defer enclave.Wipe(locked)
			return login(addressOf(unsafe.SliceData(locked)), uintptr(len(locked)))
		})
	})
	return errors.Join(err, pin.Destroy())
}

// abandon closes what a refused [Open] opened. No caller can try again, so it
// ends the use of the module also where a session did not close.
func (t *Token) abandon() error {
	err := t.Close()
	if t.module != nil {
		err = errors.Join(err, t.module.close())
	}
	return err
}

// Close waits for the calls that are in the token, closes this Token's
// sessions and ends its use of the module. It does not log out: the login is
// the process's, and other users of the token would lose it.
//
// When a session does not close, Close answers why and keeps its use of the
// module, without which the session could not be closed. Call it again to try
// once more. Where the module answers that it was finalized, its sessions ended
// with that and none is left to close: Close answers so and ends its use of the
// module. Once a Close has ended it, another does nothing. No call gets a
// session once Close was called, whatever it answered.
func (t *Token) Close() error {
	var err error
	if t.sessions != nil {
		if err = t.sessions.close(); !t.sessions.ended() {
			return err
		}
	}
	if t.module != nil {
		err = errors.Join(err, t.module.close())
	}
	return err
}
