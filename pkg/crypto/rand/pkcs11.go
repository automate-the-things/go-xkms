// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build pkcs11

package rand

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/miekg/pkcs11"
)

// pkcs11Resolver uses PKCS#11 hardware security module RNG for random
// number generation. PKCS#11 provides access to certified random number
// generation from HSM devices.
type pkcs11Resolver struct {
	ctx     *pkcs11.Ctx
	hold    *pkcs11module.Hold
	session pkcs11.SessionHandle
	config  *PKCS11Config
	mu      sync.RWMutex
}

var _ Resolver = (*pkcs11Resolver)(nil)

func newPKCS11Resolver(config *PKCS11Config) (Resolver, error) {
	if config == nil {
		return nil, &errs.Message{Msg: "PKCS#11 configuration required"}
	}

	if config.Module == "" {
		return nil, &errs.Message{Msg: "PKCS#11 module path is required"}
	}

	// Initialize PKCS#11 context
	ctx := pkcs11.New(config.Module)
	if ctx == nil {
		return nil, &errs.Message{Msg: fmt.Sprintf("failed to load PKCS#11 module: %s", config.Module)}
	}

	// Other parts of the program may use the same module: the last one to give
	// its hold back finalizes it. Each call below goes through pkcs11module.Call,
	// which keeps the calls apart in a module that wants them one at a time.
	hold, err := pkcs11module.Acquire(config.Module, func() (bool, error) {
		err := ctx.Initialize()
		if errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
			return false, nil
		}
		return err == nil, err
	}, pkcs11module.Finalizer[pkcs11.Error](ctx.Finalize))
	if err != nil {
		ctx.Destroy()
		return nil, &errs.Wrapped{Msg: "failed to initialize PKCS#11", Err: err}
	}

	// Call GetSlotList to activate slots in this context
	// This is required by some PKCS#11 implementations (e.g., YubiKey)
	err = pkcs11module.Call(hold, func() error {
		_, err := ctx.GetSlotList(true)
		return err
	})
	if err != nil {
		releaseErr := hold.Release()
		ctx.Destroy()
		return nil, errors.Join(&errs.Wrapped{Msg: "failed to get PKCS#11 slot list", Err: err}, releaseErr)
	}

	// Open session
	var session pkcs11.SessionHandle
	err = pkcs11module.Call(hold, func() (err error) {
		session, err = ctx.OpenSession(config.SlotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		return err
	})
	if err != nil {
		releaseErr := hold.Release()
		ctx.Destroy()
		return nil, errors.Join(&errs.Wrapped{Msg: "failed to open PKCS#11 session", Err: err}, releaseErr)
	}

	// Login if PIN is required
	if config.PINRequired && config.PIN != nil {
		buf, openErr := config.PIN.Open(context.Background())
		if openErr != nil {
			closeErr := pkcs11module.Call(hold, func() error { return ctx.CloseSession(session) })
			releaseErr := hold.Release()
			ctx.Destroy()
			return nil, errors.Join(&errs.Wrapped{Msg: "failed to open PKCS#11 PIN", Err: openErr}, closeErr, releaseErr)
		}
		// miekg/pkcs11's Login takes a Go string, so this converts the
		// opened buffer into an unwipeable copy for the duration of the
		// call -- an unavoidable copy at that library boundary.
		loginErr := buf.WithBytes(func(pin []byte) error {
			return pkcs11module.Call(hold, func() error {
				return ctx.Login(session, pkcs11.CKU_USER, string(pin))
			})
		})
		buf.Destroy()
		// A login belongs to the process: another user of the token may have
		// made it.
		if loginErr != nil && !errors.Is(loginErr, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
			closeErr := pkcs11module.Call(hold, func() error { return ctx.CloseSession(session) })
			releaseErr := hold.Release()
			ctx.Destroy()
			return nil, errors.Join(&errs.Wrapped{Msg: "failed to authenticate with PKCS#11", Err: loginErr}, closeErr, releaseErr)
		}
	}

	return &pkcs11Resolver{
		ctx:     ctx,
		hold:    hold,
		session: session,
		config:  config,
	}, nil
}

func pkcs11Available() bool {
	return true
}

func (p *pkcs11Resolver) Rand(n int) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ctx == nil {
		return nil, &errs.Message{Msg: "PKCS#11 resolver closed"}
	}

	// Use PKCS#11 GenerateRandom function
	var result []byte
	err := pkcs11module.Call(p.hold, func() (err error) {
		result, err = p.ctx.GenerateRandom(p.session, n)
		return err
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "PKCS#11 random generation failed", Err: err}
	}

	return result, nil
}

// Read implements io.Reader for compatibility with crypto/rand.Reader.
// This allows the PKCS#11 resolver to be used with standard library
// functions that expect an io.Reader for randomness, such as
// rsa.GenerateKey, ecdsa.GenerateKey, and x509.CreateCertificate.
func (p *pkcs11Resolver) Read(b []byte) (n int, err error) {
	data, err := p.Rand(len(b))
	if err != nil {
		return 0, err
	}
	copy(b, data)
	return len(data), nil
}

func (p *pkcs11Resolver) Source() Source {
	return &pkcs11Source{resolver: p}
}

func (p *pkcs11Resolver) Available() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.ctx != nil
}

func (p *pkcs11Resolver) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ctx == nil {
		return nil
	}

	// No logout: it would end the login of every other user of the token. The
	// token ends the login itself with the last session of the process.
	closeErr := pkcs11module.Call(p.hold, func() error { return p.ctx.CloseSession(p.session) })
	releaseErr := p.hold.Release()
	p.ctx.Destroy()
	p.ctx = nil

	return errors.Join(closeErr, releaseErr)
}

type pkcs11Source struct {
	resolver *pkcs11Resolver
}

func (s *pkcs11Source) Rand(n int) ([]byte, error) {
	return s.resolver.Rand(n)
}

func (s *pkcs11Source) Available() bool {
	return s.resolver.Available()
}

func (s *pkcs11Source) Close() error {
	return s.resolver.Close()
}
