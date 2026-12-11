package xkms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbbackend "github.com/jeremyhahn/go-qrdb/sdk/go/backend"
	qrdbstatemachine "github.com/jeremyhahn/go-qrdb/sdk/go/statemachine"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbembedded "github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// loginTestFactorStore holds one enrolled factor for the login resolver.
type loginTestFactorStore struct {
	factor *qrdb.AuthFactor
}

func (s *loginTestFactorStore) LookupByCredentialKey(_ context.Context, ft qrdb.AuthFactorType, key []byte) (*qrdb.AuthFactor, error) {
	if s.factor.Type != ft || !bytes.Equal(s.factor.Credential, key) {
		return nil, errors.New("factor not found")
	}
	f := *s.factor
	return &f, nil
}

func (s *loginTestFactorStore) MarkUsed(context.Context, string, time.Time) error { return nil }

// loginTestUsers resolves the one enrolled user.
type loginTestUsers struct{}

func (loginTestUsers) LookupUser(_ context.Context, id uint64) (*qrdb.Principal, error) {
	if id != 1 {
		return nil, errors.New("user not found")
	}
	return &qrdb.Principal{ID: 1, Username: "alice", Active: true}, nil
}

// recordingIssuer records whether a bearer was ever issued.
type recordingIssuer struct {
	issued atomic.Bool
}

func (r *recordingIssuer) Issue(context.Context, *qrdb.Identity) (string, time.Time, error) {
	r.issued.Store(true)
	return "bearer", time.Now().Add(time.Hour), nil
}

func (r *recordingIssuer) Resolve(context.Context, string) (*qrdb.Identity, error) {
	return nil, &qrdbtransport.InvalidBearerError{}
}

func (r *recordingIssuer) Revoke(context.Context, string) error { return nil }

func TestWithXKMSFactorVerifiers_EmbeddedLoginWithoutProofRefusedAtVerification(t *testing.T) {
	cases := []struct {
		wire   qrdbtransport.FactorType
		domain qrdb.AuthFactorType
	}{
		{qrdbtransport.FactorTypeFIDO2, qrdb.AuthFactorFIDO2},
		{qrdbtransport.FactorTypePIV, qrdb.AuthFactorPIV},
		{qrdbtransport.FactorTypeMTLS, qrdb.AuthFactorMTLS},
	}
	for _, tc := range cases {
		t.Run(string(tc.wire), func(t *testing.T) {
			ctx := context.Background()
			lookup := sha256.Sum256([]byte("enrolled credential " + string(tc.wire)))
			store := &loginTestFactorStore{factor: &qrdb.AuthFactor{
				ID: "factor-" + string(tc.wire), UserID: 1, Type: tc.domain, Credential: lookup[:],
			}}
			issuer := &recordingIssuer{}
			opts := append([]qrdbembedded.Option{
				qrdbembedded.WithLoginResolver(qrdb.NewLoginResolver(store, loginTestUsers{})),
				qrdbembedded.WithSessionIssuer(issuer),
			}, WithXKMSFactorVerifiers(AuthFactorOptions{})...)
			host := qrdbbackend.NewLocalBackend(qrdbstatemachine.NewFastStateMachine(1, 1, qrdbstorage.NewMemoryStorage()))
			tr, err := qrdbembedded.New(qrdb.NewKVService(host, 1), qrdb.NewAdminService(host), opts...)
			if err != nil {
				t.Fatalf("embedded.New: %v", err)
			}
			login := tr.LoginClient()

			begin, err := login.BeginLogin(ctx, qrdbtransport.BeginLoginRequest{Type: tc.wire})
			if err != nil {
				t.Fatalf("BeginLogin: %v", err)
			}
			finish, err := login.FinishLogin(ctx, qrdbtransport.FinishLoginRequest{
				SessionID: begin.SessionID,
				Type:      tc.wire,
				LookupKey: lookup[:],
			})
			if finish != nil && finish.Bearer != "" {
				t.Fatal("a login without proof was issued a bearer")
			}
			var verr *qrdbtransport.FactorVerificationError
			if !errors.As(err, &verr) {
				t.Fatalf("FinishLogin = %v, want *transport.FactorVerificationError", err)
			}
			want := (&FactorVerifierNotConfiguredError{Type: tc.wire}).Error()
			if verr.Reason != want {
				t.Fatalf("verification reason = %q, want %q", verr.Reason, want)
			}
			if verr.FactorID != store.factor.ID {
				t.Fatalf("verification factor = %q, want %q", verr.FactorID, store.factor.ID)
			}
			if issuer.issued.Load() {
				t.Fatal("the session issuer was invoked for a refused login")
			}
		})
	}
}

func TestWithXKMSFactorVerifiers_EmbeddedPKCS11LoginEmptyProofRefused(t *testing.T) {
	ctx := context.Background()
	lookup := sha256.Sum256([]byte("enrolled credential pkcs11"))
	store := &loginTestFactorStore{factor: &qrdb.AuthFactor{
		ID: "factor-pkcs11", UserID: 1, Type: qrdb.AuthFactorPKCS11, Credential: lookup[:],
	}}
	issuer := &recordingIssuer{}
	opts := append([]qrdbembedded.Option{
		qrdbembedded.WithLoginResolver(qrdb.NewLoginResolver(store, loginTestUsers{})),
		qrdbembedded.WithSessionIssuer(issuer),
	}, WithXKMSFactorVerifiers(AuthFactorOptions{})...)
	host := qrdbbackend.NewLocalBackend(qrdbstatemachine.NewFastStateMachine(1, 1, qrdbstorage.NewMemoryStorage()))
	tr, err := qrdbembedded.New(qrdb.NewKVService(host, 1), qrdb.NewAdminService(host), opts...)
	if err != nil {
		t.Fatalf("embedded.New: %v", err)
	}
	login := tr.LoginClient()

	begin, err := login.BeginLogin(ctx, qrdbtransport.BeginLoginRequest{Type: qrdbtransport.FactorTypePKCS11})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	finish, err := login.FinishLogin(ctx, qrdbtransport.FinishLoginRequest{
		SessionID: begin.SessionID,
		Type:      qrdbtransport.FactorTypePKCS11,
		LookupKey: lookup[:],
	})
	if finish != nil && finish.Bearer != "" {
		t.Fatal("a pkcs11 login with an empty proof was issued a bearer")
	}
	var verr *qrdbtransport.FactorVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("FinishLogin = %v, want *transport.FactorVerificationError", err)
	}
	if verr.FactorID != store.factor.ID {
		t.Fatalf("verification factor = %q, want %q", verr.FactorID, store.factor.ID)
	}
	if issuer.issued.Load() {
		t.Fatal("the session issuer was invoked for a refused login")
	}
}
