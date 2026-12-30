// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cloudidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	lifetime = time.Hour
	margin   = 10 * time.Minute
)

// fakeSource is a Source whose nth exchange (from 1) is answered by answer.
type fakeSource struct {
	calls  atomic.Int32
	answer func(ctx context.Context, n int, scope string) (*Credential, error)
}

func (f *fakeSource) Credential(ctx context.Context, scope string) (*Credential, error) {
	return f.answer(ctx, int(f.calls.Add(1)), scope)
}

// issue returns the credential of the nth exchange, valid for lifetime.
func issue(n int, scope string) *Credential {
	return &Credential{
		Provider: ProviderGCP,
		Account:  "prod",
		Token:    fmt.Appendf(nil, "token-%d-%s", n, scope),
		Expires:  time.Now().Add(lifetime),
	}
}

func issuing() *fakeSource {
	return &fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
		return issue(n, scope), nil
	}}
}

// wantToken asks s for scope and checks the token it serves.
func wantToken(t *testing.T, s Source, scope, want string) {
	t.Helper()
	cred, err := s.Credential(t.Context(), scope)
	if err != nil {
		t.Errorf("Credential(%q): %v", scope, err)
		return
	}
	defer cred.Zero()
	if got := string(cred.Token); got != want {
		t.Errorf("Credential(%q) token = %q, want %q", scope, got, want)
	}
}

func TestCachingSource_RefreshesBeforeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(issuing(), margin)
		wantToken(t, s, "a", "token-1-a")

		time.Sleep(lifetime - margin - time.Second)
		wantToken(t, s, "a", "token-1-a")

		time.Sleep(time.Second) // Expires is now exactly the margin away.
		wantToken(t, s, "a", "token-2-a")
		wantToken(t, s, "a", "token-2-a")
	})
}

func TestCachingSource_ConcurrentCallersOneExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := issuing()
		answer := source.answer
		source.answer = func(ctx context.Context, n int, scope string) (*Credential, error) {
			time.Sleep(time.Second)
			return answer(ctx, n, scope)
		}
		s := NewCachingSource(source, margin)

		// Each caller wipes its credential, which must not reach the others'.
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { wantToken(t, s, "a", "token-1-a") })
		}
		wg.Wait()
		wantToken(t, s, "a", "token-1-a")
		if n := source.calls.Load(); n != 1 {
			t.Errorf("exchanges = %d, want 1", n)
		}
	})
}

func TestCachingSource_ExpiredAndRefused_ReturnsError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(&fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
			if n > 1 {
				return nil, &AuthError{Provider: ProviderGCP, Account: "prod", Err: errors.New("denied")}
			}
			return issue(n, scope), nil
		}}, margin)
		wantToken(t, s, "a", "token-1-a")

		// Within the margin the held credential is still good.
		time.Sleep(lifetime - time.Second)
		wantToken(t, s, "a", "token-1-a")

		time.Sleep(time.Second)
		cred, err := s.Credential(t.Context(), "a")
		var refused *AuthError
		if !errors.As(err, &refused) || refused.Account != "prod" {
			t.Errorf("err = %v, want an *AuthError for prod", err)
		}
		if cred != nil {
			t.Errorf("an expired credential was served: %v", cred)
		}
	})
}

// TestCachingSource_LateCaller holds a caller up between the publication of an
// outcome and its delivery: the outcome is judged when the caller takes it.
func TestCachingSource_LateCaller(t *testing.T) {
	denied := errors.New("denied")
	const left = time.Minute // what remains of the credential at publication

	tests := []struct {
		name   string
		source func() *fakeSource
		before time.Duration // from the first exchange to the second; 0: only one
		want   error         // what a caller that comes too late gets
	}{
		{
			name: "held credential after a failed refresh",
			source: func() *fakeSource {
				return &fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
					if n > 1 {
						return nil, &AuthError{Provider: ProviderGCP, Account: "prod", Err: denied}
					}
					return issue(n, scope), nil
				}}
			},
			before: lifetime - left,
			want:   denied,
		},
		{
			name: "new credential",
			source: func() *fakeSource {
				return &fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
					cred := issue(n, scope)
					cred.Expires = time.Now().Add(left)
					return cred, nil
				}}
			},
			want: errExpired,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := NewCachingSource(tt.source(), margin).(*cachingSource)
				if tt.before > 0 {
					wantToken(t, s, "a", "token-1-a")
					time.Sleep(tt.before)
				}

				// Two callers share the exchange and take its outcome by hand.
				ex := &exchange{done: make(chan struct{}), refs: 2}
				s.inFlight["a"] = ex
				s.run(t.Context(), "a", ex)

				time.Sleep(left - time.Second)
				cred, abandoned, err := s.take(ex)
				if err != nil || abandoned || cred == nil || string(cred.Token) != "token-1-a" {
					t.Errorf("in time: got %v, %t, %v, want the credential", cred, abandoned, err)
				}

				time.Sleep(time.Second)
				cred, abandoned, err = s.take(ex)
				var refused *AuthError
				if !errors.Is(err, tt.want) || !errors.As(err, &refused) || refused.Account != "prod" {
					t.Errorf("too late: err = %v, want an *AuthError for prod caused by %v", err, tt.want)
				}
				if cred != nil || abandoned {
					t.Errorf("too late: got %v, %t, want no credential", cred, abandoned)
				}
			})
		})
	}
}

// The caller that ran the refresh gave up, and the held credential covers its
// waiters only while it lasts: later ones ask again.
func TestCachingSource_LateCaller_AbandonedRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(&fakeSource{answer: func(ctx context.Context, n int, scope string) (*Credential, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return issue(n, scope), nil
		}}, margin).(*cachingSource)
		wantToken(t, s, "a", "token-1-a")
		time.Sleep(lifetime - time.Second)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ex := &exchange{done: make(chan struct{}), refs: 2}
		s.inFlight["a"] = ex
		s.run(ctx, "a", ex)

		if cred, abandoned, err := s.take(ex); cred == nil || abandoned || err != nil {
			t.Errorf("in time: got %v, %t, %v, want the held credential", cred, abandoned, err)
		}
		time.Sleep(time.Second)
		if cred, abandoned, _ := s.take(ex); cred != nil || !abandoned {
			t.Errorf("too late: got %v, %t, want an abandoned exchange", cred, abandoned)
		}
	})
}

func TestCachingSource_ScopesAreSeparate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(issuing(), margin)
		wantToken(t, s, "a", "token-1-a")
		wantToken(t, s, "b", "token-2-b")
		wantToken(t, s, "a", "token-1-a")
	})
}

func TestCachingSource_NoExpiry_NotHeld(t *testing.T) {
	s := NewCachingSource(&fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
		cred := issue(n, scope)
		cred.Expires = time.Time{}
		return cred, nil
	}}, margin)
	wantToken(t, s, "a", "token-1-a")
	wantToken(t, s, "a", "token-2-a")
}

// A negative margin must not serve a credential past its expiry.
func TestCachingSource_NegativeMargin_CountsAsZero(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(issuing(), -lifetime)
		wantToken(t, s, "a", "token-1-a")
		time.Sleep(lifetime)
		wantToken(t, s, "a", "token-2-a")
	})
}

func TestCachingSource_UnusableAnswer_Refused(t *testing.T) {
	tests := []struct {
		name string
		s    Source
		want error
	}{
		{"nil source", NewCachingSource(nil, margin), ErrNoSource},
		{"nil credential", NewCachingSource(&fakeSource{answer: func(context.Context, int, string) (*Credential, error) {
			return nil, nil
		}}, margin), errNoCredential},
		{"expired credential", NewCachingSource(&fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
			cred := issue(n, scope)
			cred.Expires = time.Now().Add(-time.Second)
			return cred, nil
		}}, margin), ErrAuthentication},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cred, err := tt.s.Credential(t.Context(), "a")
			if !errors.Is(err, tt.want) || cred != nil {
				t.Errorf("got %v, %v, want error %v", cred, err, tt.want)
			}
		})
	}
}

func TestCachingSource_CancelledCaller(t *testing.T) {
	// slow answers after a second, or fails when its caller gives up.
	slow := func() *fakeSource {
		return &fakeSource{answer: func(ctx context.Context, n int, scope string) (*Credential, error) {
			select {
			case <-time.After(time.Second):
				return issue(n, scope), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
	}
	// giveUp asks s with a context that ends before the exchange does.
	giveUp := func(t *testing.T, s Source) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		if _, err := s.Credential(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the caller's deadline", err)
		}
	}

	t.Run("the one that runs the exchange", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewCachingSource(slow(), margin)
			var wg sync.WaitGroup
			wg.Go(func() { giveUp(t, s) })
			synctest.Wait()
			// The caller that waited runs an exchange of its own.
			wg.Go(func() { wantToken(t, s, "a", "token-2-a") })
			wg.Wait()
		})
	})
	t.Run("one that waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewCachingSource(slow(), margin)
			var wg sync.WaitGroup
			wg.Go(func() { wantToken(t, s, "a", "token-1-a") })
			synctest.Wait()
			wg.Go(func() { giveUp(t, s) })
			wg.Wait()
		})
	})
	t.Run("before asking", func(t *testing.T) {
		source := slow()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := NewCachingSource(source, margin).Credential(ctx, "a"); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if n := source.calls.Load(); n != 0 {
			t.Errorf("exchanges = %d, want 0", n)
		}
	})
}

func TestCachingSource_PanickingSource_ReleasesWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewCachingSource(&fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
			time.Sleep(time.Second)
			if n == 1 {
				panic("source failed")
			}
			return issue(n, scope), nil
		}}, margin)
		var wg sync.WaitGroup
		wg.Go(func() {
			defer func() {
				if recover() == nil {
					t.Error("the source's panic was swallowed")
				}
			}()
			_, err := s.Credential(t.Context(), "a")
			t.Errorf("the call returned (err = %v), want a panic", err)
		})
		synctest.Wait()
		wg.Go(func() { wantToken(t, s, "a", "token-2-a") })
		wg.Wait()
	})
}

func TestAuthError_NamesAccount(t *testing.T) {
	cause := errors.New("response repeats hunter2")
	err := fmt.Errorf("sign: %w", &AuthError{Provider: ProviderAWS, Account: "prod", Err: cause})

	var refused *AuthError
	if !errors.As(err, &refused) || refused.Provider != ProviderAWS || refused.Account != "prod" {
		t.Errorf("errors.As found %+v", refused)
	}
	if !errors.Is(err, ErrAuthentication) || !errors.Is(err, cause) {
		t.Errorf("%v does not match ErrAuthentication and its cause", err)
	}
	if errors.Is(err, ErrNoSource) {
		t.Errorf("%v matches ErrNoSource", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "aws") || !strings.Contains(msg, `"prod"`) {
		t.Errorf("message %q does not name the provider and the account", msg)
	}
	if strings.Contains(msg, "hunter2") {
		t.Errorf("message %q carries the cause's text", msg)
	}
}

// responseError is a provider error that exports what it was sent.
type responseError struct{ Body string }

func (e *responseError) Error() string { return "refused: " + e.Body }

func TestAuthError_JSONLeavesCauseOut(t *testing.T) {
	err := &AuthError{Provider: ProviderAWS, Account: "prod", Err: &responseError{Body: "hunter2"}}
	encoded, jsonErr := json.Marshal(err)
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	if out := string(encoded); strings.Contains(out, "hunter2") || !strings.Contains(out, `"aws"`) || !strings.Contains(out, `"prod"`) {
		t.Errorf("JSON = %s, want the provider and the account without the cause", out)
	}
	var cause *responseError
	if !errors.As(err, &cause) || cause.Body != "hunter2" {
		t.Errorf("errors.As found %+v, want the cause", cause)
	}
}

func TestCredential_KeepsSecretsOut(t *testing.T) {
	cred := &Credential{Provider: ProviderAWS, Account: "prod", KeyID: "AKID", Secret: []byte("hunter2"), Token: []byte("hunter3")}
	encoded, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprintf("%v %+v %#v %s", cred, cred, cred, cred), string(encoded)} {
		if strings.Contains(out, "hunter") {
			t.Errorf("a secret is printed: %s", out)
		}
		if !strings.Contains(out, "prod") {
			t.Errorf("the account is missing: %s", out)
		}
	}

	secret, token := cred.Secret, cred.Token
	cred.Zero()
	if cred.Secret != nil || cred.Token != nil || strings.Trim(string(secret)+string(token), "\x00") != "" {
		t.Error("Zero left secret material")
	}
	if cred.Account != "prod" {
		t.Errorf("Zero cleared the account: %q", cred.Account)
	}
	(*Credential)(nil).Zero()
}
