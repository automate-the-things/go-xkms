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

//go:build kubernetes

package tokensigner_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// swapClient signs with another key when to is set, as a backend does once
// the key was purged and recreated under the same name: the version number
// matches, the key behind it does not.
type swapClient struct {
	transport.Client
	to string
}

func (c *swapClient) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	if c.to != "" {
		swapped := *req
		swapped.KeyID = c.to
		return c.Client.Sign(ctx, &swapped)
	}
	return c.Client.Sign(ctx, req)
}

// A signature by a key other than the one the header names is refused: the
// signer binds each signature to the public key it read with the version,
// whatever the replacement's algorithm.
func TestSign_ReplacedKeyRefused(t *testing.T) {
	for name, replacement := range map[string]transport.GenerateKeyRequest{
		"same algorithm":    {KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-256"},
		"another algorithm": {KeyType: "signing", Algorithm: "rsa", KeySize: 2048},
		"another curve":     {KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-384"},
	} {
		t.Run(name, func(t *testing.T) {
			inner := newKeyService(t)
			generateECDSA(t, inner, "sa-signer", "P-256")
			req := replacement
			req.KeyID = "replacement"
			generateKey(t, inner, &req)
			client := &swapClient{Client: inner}
			svc := newSigner(t, client, "sa-signer")
			payload := claims(t)
			verifyWithFetchedKeys(t, svc, signToken(t, svc, payload), payload)

			client.to = "replacement"
			resp, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: payload})
			if !errors.Is(err, tokensigner.ErrSignatureMismatch) || status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("Sign by a replaced key: %v (code %v), want ErrSignatureMismatch FailedPrecondition", err, status.Code(err))
			}
			if resp != nil {
				t.Fatalf("Sign returned a token %v for a replaced key", resp)
			}
		})
	}
}

// replacingClient signs with the key to names once it is set, as a backend
// does once the key was purged and recreated under the same name, and counts
// the signatures that replacement made.
type replacingClient struct {
	transport.Client
	to     string
	signed atomic.Int32
}

func (c *replacingClient) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	if c.to == "" {
		return c.Client.Sign(ctx, req)
	}
	replaced := *req
	replaced.KeyID = c.to
	resp, err := c.Client.Sign(ctx, &replaced)
	if err == nil {
		c.signed.Add(1)
	}
	return resp, err
}

// A replacement whose algorithm the policy denies signs nothing: the signer
// names the version and scheme it checked, and the key service refuses
// another before it signs, so the denied algorithm is never used.
func TestSign_ReplacementWithADeniedAlgorithmSignsNothing(t *testing.T) {
	ctx := context.Background()
	es256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "ES256")
	if err != nil {
		t.Fatal(err)
	}
	operator := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{es256},
	}}}
	inner := newKeyService(t)
	generateECDSA(t, inner, "sa-signer", "P-256")
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "replacement", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	client := &replacingClient{Client: inner}
	svc, err := tokensigner.New(ctx, &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: time.Hour, OperatorPolicy: operator,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	payload := claims(t)
	verifyWithFetchedKeys(t, svc, signToken(t, svc, payload), payload)

	client.to = "replacement"
	resp, err := svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: payload})
	if err == nil || resp != nil {
		t.Fatalf("Sign by an RS256 replacement under an ES256-only policy: token %v, error %v, want an error and no token", resp, err)
	}
	if n := client.signed.Load(); n != 0 {
		t.Fatalf("the key service signed %d times with the replacement's RS256, which the policy denies; want none", n)
	}
}

// failingSigner refuses every signature, as the key service does for a key
// whose usage is not signing (an AWS ENCRYPT_DECRYPT RSA key).
type failingSigner struct{ transport.Client }

func (failingSigner) Sign(context.Context, *transport.SignRequest) (*transport.SignResponse, error) {
	return nil, status.Error(codes.FailedPrecondition, "key usage is ENCRYPT_DECRYPT")
}

// pssSigner signs RSA-PSS whatever is asked, as a key whose fixed scheme the
// listing does not show (a raw or PSS cloud key reported without one).
type pssSigner struct{ transport.Client }

func (p pssSigner) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	pss := *req
	pss.Padding = "pss"
	return p.Client.Sign(ctx, &pss)
}

// countingSigner counts the signatures it is asked for.
type countingSigner struct {
	transport.Client
	signs atomic.Int32
}

func (c *countingSigner) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	c.signs.Add(1)
	return c.Client.Sign(ctx, req)
}

// New signs nothing: every signature the key service meters is one a token
// request asked for.
func TestNew_SignsNothing(t *testing.T) {
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	client := &countingSigner{Client: inner}
	svc := newSigner(t, client, "rsa")
	if n := client.signs.Load(); n != 0 {
		t.Fatalf("New asked the key service for %d signatures, want none", n)
	}
	payload := claims(t)
	verifyWithFetchedKeys(t, svc, signToken(t, svc, payload), payload)
	if n := client.signs.Load(); n != 1 {
		t.Fatalf("one token cost %d signatures, want 1", n)
	}
}

// A key the service will not sign with, or one whose signature does not
// verify as the published algorithm, signs no token.
func TestSign_KeyThatCannotSignRefused(t *testing.T) {
	ctx := context.Background()
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	payload := claims(t)

	svc := newSigner(t, failingSigner{inner}, "rsa")
	if resp, err := svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: payload}); err == nil || resp != nil {
		t.Fatalf("encrypt-only key: token %v, error %v, want an error and no token", resp, err)
	}

	svc = newSigner(t, pssSigner{inner}, "rsa")
	resp, err := svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: payload})
	if !errors.Is(err, tokensigner.ErrSignatureMismatch) || status.Code(err) != codes.FailedPrecondition || resp != nil {
		t.Fatalf("PSS key listed without a scheme: token %v, error %v (code %v), want ErrSignatureMismatch FailedPrecondition", resp, err, status.Code(err))
	}
}

// An RSA version under 2048 bits is a key the API server does not verify
// RS256 tokens with: New refuses it as current, and FetchKeys and Sign
// refuse a key set that lists one.
func TestRSAModulusUnder2048Refused(t *testing.T) {
	ctx := context.Background()
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	client := &editLister{Client: inner}
	svc := newSigner(t, client, "rsa")

	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&short.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	shortPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	client.edit = func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			resp.Versions[i].PublicKeyPEM = shortPEM
		}
	}
	want := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) || status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("%s with a 1024-bit RSA version: %v (code %v), want ErrAlgorithmUnsupported FailedPrecondition", op, err, status.Code(err))
		}
	}
	_, err = svc.FetchKeys(ctx, &externaljwtv1.FetchKeysRequest{})
	want("FetchKeys", err)
	_, err = svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: claims(t)})
	want("Sign", err)
	_, err = tokensigner.New(ctx, &tokensigner.Config{Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour})
	want("New", err)
}

func ed25519PEM(t *testing.T) string {
	t.Helper()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// Every enabled version must be a key type the API server verifies with
// before anything is signed, at startup and after: otherwise Sign would mint
// tokens FetchKeys then fails to publish keys for.
func TestSign_EveryVersionKeyTypeChecked(t *testing.T) {
	edPEM := ed25519PEM(t)
	edVersion1 := func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].PublicKeyPEM = edPEM
			}
		}
	}

	t.Run("at startup", func(t *testing.T) {
		inner := newKeyService(t)
		generateECDSA(t, inner, "sa-signer", "P-256")
		rotateKey(t, inner, "sa-signer")
		_, err := tokensigner.New(context.Background(), &tokensigner.Config{
			Client: &editLister{Client: inner, edit: edVersion1}, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: time.Hour,
		})
		if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) || status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("New with an Ed25519 version: %v (code %v), want ErrAlgorithmUnsupported FailedPrecondition", err, status.Code(err))
		}
	})

	t.Run("after startup", func(t *testing.T) {
		inner := newKeyService(t)
		generateECDSA(t, inner, "sa-signer", "P-256")
		rotateKey(t, inner, "sa-signer")
		counting := &rotatingClient{Client: inner, t: t}
		client := &editLister{Client: counting}
		svc := newSigner(t, client, "sa-signer")
		counting.signs.Store(0)

		client.edit = edVersion1
		_, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: claims(t)})
		if !errors.Is(err, tokensigner.ErrAlgorithmUnsupported) || status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("Sign with an Ed25519 version: %v (code %v), want ErrAlgorithmUnsupported FailedPrecondition", err, status.Code(err))
		}
		if got := counting.signs.Load(); got != 0 {
			t.Fatalf("%d backend signatures with an unpublishable version, want none", got)
		}
	})
}

// FetchKeys applies the verification policy: a retired algorithm is
// published until its Retirement.VerifyUntil and not after, and not at all
// without a grace period. Sign refuses it throughout.
func TestFetchKeys_RetiredAlgorithmVerifyUntil(t *testing.T) {
	rs256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	retire := func(until time.Time) *cryptoagility.Policy {
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseServiceAccountToken, Retired: []cryptoagility.Retirement{{Name: rs256, VerifyUntil: until}},
		}}}
	}
	deadline := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	newRSA := func(t *testing.T, operator, tenant *cryptoagility.Policy) *tokensigner.Service {
		t.Helper()
		client := newKeyService(t)
		generateKey(t, client, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
		svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
			Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
			OperatorPolicy: operator, TenantPolicy: tenant,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return svc
	}

	t.Run("refresh on both sides of the deadline", func(t *testing.T) {
		svc := newRSA(t, nil, retire(deadline))
		now := deadline.Add(-time.Minute)
		tokensigner.SetNow(svc, func() time.Time { return now })
		if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "rsa/1" {
			t.Fatalf("before the deadline FetchKeys %v, want rsa/1", got)
		}
		if _, err := svc.Sign(context.Background(), &externaljwtv1.SignJWTRequest{Claims: claims(t)}); !errors.Is(err, tokensigner.ErrAlgorithmNotAllowed) {
			t.Fatalf("Sign with a retired algorithm in its grace period: %v, want ErrAlgorithmNotAllowed", err)
		}
		now = deadline
		if got := fetchedKeyIDs(t, svc); len(got) != 0 {
			t.Fatalf("at the deadline FetchKeys %v, want none", got)
		}
		now = deadline.Add(time.Minute)
		if got := fetchedKeyIDs(t, svc); len(got) != 0 {
			t.Fatalf("after the deadline FetchKeys %v, want none", got)
		}
	})

	t.Run("no grace period", func(t *testing.T) {
		svc := newRSA(t, retire(time.Time{}), nil)
		if got := fetchedKeyIDs(t, svc); len(got) != 0 {
			t.Fatalf("FetchKeys %v, want none for a retirement without a grace period", got)
		}
	})

	t.Run("both policies must leave it verifiable", func(t *testing.T) {
		svc := newRSA(t, retire(deadline), retire(time.Time{}))
		tokensigner.SetNow(svc, func() time.Time { return deadline.Add(-time.Hour) })
		if got := fetchedKeyIDs(t, svc); len(got) != 0 {
			t.Fatalf("FetchKeys %v, want none: the tenant retired it with no grace", got)
		}
	})

	t.Run("not retired", func(t *testing.T) {
		svc := newRSA(t, nil, nil)
		if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "rsa/1" {
			t.Fatalf("FetchKeys %v, want rsa/1", got)
		}
	})
}

// A version retired with a grace period stays published until
// Retirement.VerifyUntil even when the policy no longer allows the name
// for new use: an enabled version is never dropped before its grace
// period ends.
func TestFetchKeys_RetiredOutsideAllowListKeptInGrace(t *testing.T) {
	names := func(t *testing.T, jose ...string) []cryptoagility.Name {
		t.Helper()
		out := make([]cryptoagility.Name, 0, len(jose))
		for _, alg := range jose {
			n, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, alg)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	deadline := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use:     cryptoagility.UseServiceAccountToken,
		Allowed: names(t, "ES256"),
		Retired: []cryptoagility.Retirement{{Name: names(t, "RS256")[0], VerifyUntil: deadline}},
	}}}
	client := newKeyService(t)
	generateKey(t, client, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour, OperatorPolicy: policy,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := deadline.Add(-time.Minute)
	tokensigner.SetNow(svc, func() time.Time { return now })
	if got := fetchedKeyIDs(t, svc); strings.Join(got, ",") != "rsa/1" {
		t.Fatalf("in the grace period FetchKeys %v, want rsa/1", got)
	}
	now = deadline
	if got := fetchedKeyIDs(t, svc); len(got) != 0 {
		t.Fatalf("at the deadline FetchKeys %v, want none", got)
	}
}

// The API server verifies a token under an RSA key as RS256, whatever
// scheme the listing records for the version: an RSA version listed as
// PS256 is not published while the policies deny RS256 for verification.
func TestFetchKeys_RSAVersionNotPublishedWhenRS256Denied(t *testing.T) {
	rs256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
		TenantPolicy: &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseServiceAccountToken, Retired: []cryptoagility.Retirement{{Name: rs256}},
		}}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := fetchedKeyIDs(t, svc); len(got) != 0 {
		t.Fatalf("FetchKeys %v, want no RSA version while RS256 is denied", got)
	}
}

// A rotated RSA version listed as PS256 is published while RS256 is
// allowed, but not once a policy retires PS256 with its grace period over:
// the recorded scheme's retirement is checked beside RS256 (finding 3 of
// #3319 round 11).
func TestFetchKeys_RSAVersionWithdrawnWhenRecordedPSSRetired(t *testing.T) {
	ps256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "PS256")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
		OperatorPolicy: &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseServiceAccountToken, Retired: []cryptoagility.Retirement{{Name: ps256, VerifyUntil: deadline}},
		}}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := deadline.Add(-time.Minute)
	tokensigner.SetNow(svc, func() time.Time { return now })
	if got := strings.Join(fetchedKeyIDs(t, svc), ","); !strings.Contains(got, "rsa/1") {
		t.Fatalf("in the PS256 grace period FetchKeys %v, want rsa/1 published", got)
	}
	now = deadline
	if got := fetchedKeyIDs(t, svc); slices.Contains(got, "rsa/1") {
		t.Fatalf("after the PS256 retirement FetchKeys %v, want rsa/1 withdrawn", got)
	}
}

// A rotated RSA version listed as PS256 is withheld under an allow-list
// that names RS256 only, while the RS256 version is published: the
// recorded scheme is held to each policy's allow-list beside RS256
// (finding 1 of #3319 round 12).
func TestFetchKeys_RSAVersionWithheldWhenRecordedPSSOffAllowList(t *testing.T) {
	rs256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
		OperatorPolicy: &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{rs256},
		}}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got := fetchedKeyIDs(t, svc)
	if slices.Contains(got, "rsa/1") {
		t.Fatalf("FetchKeys %v, want the PS256 version rsa/1 withheld under an RS256-only allow-list", got)
	}
	if !slices.Contains(got, "rsa/2") {
		t.Fatalf("FetchKeys %v, want the RS256 version rsa/2 published", got)
	}
}


// A rotated RSA version listed as PS256 is withheld when its recorded
// scheme fails a minimum (a 384-bit hash output) and only RS256 has a
// verification grace period: RS256's grace says nothing of PS256, which
// is rated under the policy's minimums on its own, while the RS256
// version stays published in RS256's grace (finding 6 of #3319 round 16).
func TestFetchKeys_RS256GraceDoesNotPublishRecordedPSSBelowMinimum(t *testing.T) {
	rs256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
		OperatorPolicy: &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseServiceAccountToken, MinHashOutput: 384,
			Retired: []cryptoagility.Retirement{{Name: rs256, VerifyUntil: deadline}},
		}}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := deadline.Add(-time.Minute)
	tokensigner.SetNow(svc, func() time.Time { return now })
	got := fetchedKeyIDs(t, svc)
	if slices.Contains(got, "rsa/1") {
		t.Fatalf("in the RS256 grace period FetchKeys %v, want the PS256 version rsa/1 withheld below the 384-bit hash minimum", got)
	}
	if !slices.Contains(got, "rsa/2") {
		t.Fatalf("in the RS256 grace period FetchKeys %v, want the RS256 version rsa/2 published", got)
	}
}

// A tenant allow-list of RS256 and the PS256 a rotated RSA version
// records, which a tenant must hold to keep that version published, is
// one PutTenant stores (policystore.Within under an operator policy that
// permits everything) and one FetchKeys then publishes both versions
// under (finding 7 of #3319 round 13).
func TestFetchKeys_StoredTenantAllowListKeepsRecordedPSSVersion(t *testing.T) {
	rs256 := cryptoagility.Name(types.SigSHA256WithRSA)
	ps256 := cryptoagility.Name(types.SigSHA256WithRSAPSS)
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{rs256, ps256},
	}}}
	operator := &cryptoagility.Policy{}
	if err := policystore.Within(tenant, operator); err != nil {
		t.Fatalf("Within: %v, want the two-name tenant allow-list storable", err)
	}
	inner := newKeyService(t)
	generateKey(t, inner, &transport.GenerateKeyRequest{KeyID: "rsa", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	rotateKey(t, inner, "rsa")
	client := &editLister{Client: inner, edit: func(resp *transport.ListKeyVersionsResponse) {
		for i := range resp.Versions {
			if resp.Versions[i].Version == 1 {
				resp.Versions[i].SignatureAlgorithm = "SHA256-RSA-PSS"
			}
		}
	}}
	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "rsa", MaxTokenLifetime: time.Hour,
		OperatorPolicy: operator, TenantPolicy: tenant,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got := fetchedKeyIDs(t, svc)
	if !slices.Contains(got, "rsa/1") || !slices.Contains(got, "rsa/2") {
		t.Fatalf("FetchKeys %v, want rsa/1 (PS256) and rsa/2 published under the stored tenant policy", got)
	}
}
