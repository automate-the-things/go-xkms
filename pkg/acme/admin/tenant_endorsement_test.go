//go:build codec_json

package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

// recordingApprovals is an EndorsementApprovalStore that keeps what it is
// given, or refuses every Put with err. onPut, when set, runs first. Every
// call needs a context that is not done and has a deadline.
type recordingApprovals struct {
	puts  []endorsement.Approval
	err   error
	onPut func()
	// commits makes a Put that returns err keep the approval all the same.
	commits bool
	// taken makes an endorse-01 order consume every approval before a read.
	taken bool
	// readErr is what every ApprovalFor fails with; reads counts them.
	readErr error
	reads   int
}

func (s *recordingApprovals) Put(ctx context.Context, a endorsement.Approval) error {
	if s.onPut != nil {
		s.onPut()
	}
	if err := liveAndBounded(ctx); err != nil {
		return err
	}
	if s.err == nil || s.commits {
		s.puts = append(s.puts, a)
	}
	return s.err
}

func (s *recordingApprovals) ApprovalFor(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*endorsement.Approval, error) {
	s.reads++
	if s.taken {
		s.puts = nil
	}
	if err := errors.Join(liveAndBounded(ctx), s.readErr); err != nil {
		return nil, err
	}
	for _, a := range s.puts {
		if a.Tenant == tenant && a.EKSHA256 == ekSHA256 {
			return &a, nil
		}
	}
	return nil, endorsement.ErrNoApproval
}

// liveAndBounded is an error when ctx is done or has no deadline.
func liveAndBounded(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("store call without a deadline")
	}
	return ctx.Err()
}

var endorsementApprovedAt = time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)

// shownEndorsementRequest is the request a device shows in its QR code, and
// its encoding as the admin's scanner reads it.
func shownEndorsementRequest(t *testing.T) (endorsement.Request, string) {
	t.Helper()
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mac, err := net.ParseMAC("02:00:5e:10:26:16")
	require.NoError(t, err)
	req, err := endorsement.NewRequest(&ek.PublicKey, mac, rand.Reader)
	require.NoError(t, err)
	encoded, err := req.Encode()
	require.NoError(t, err)
	return req, encoded
}

func endorsementHandlers(store EndorsementApprovalStore) *TenantHandlers {
	h := NewTenantHandlers(&mockTenantService{}, slog.Default()).WithEndorsementApprovals(store)
	h.now = func() time.Time { return endorsementApprovedAt }
	return h
}

func approveEndorsement(h *TenantHandlers, tenantID, body string, user *AuthenticatedUser) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+tenantID+"/endorsements", bytes.NewBufferString(body))
	req = mux.SetURLVars(req, map[string]string{"id": tenantID})
	if user != nil {
		req = addUserToRequest(req, user)
	}
	w := httptest.NewRecorder()
	h.ApproveTenantEndorsement(w, req)
	return w
}

func approveBody(t *testing.T, encoded string) string {
	t.Helper()
	body, err := json.Marshal(ApproveEndorsementRequest{Request: encoded})
	require.NoError(t, err)
	return string(body)
}

// TestApproveTenantEndorsement_RecordsTheCallerAsEndorser proves an admin who
// approves the request a device shows stores the approval endorse-01
// finalize takes: the request's EK, MAC and nonce, the tenant and the
// approving admin as the endorser.
func TestApproveTenantEndorsement_RecordsTheCallerAsEndorser(t *testing.T) {
	store := &recordingApprovals{}
	shown, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(endorsementHandlers(store), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.Len(t, store.puts, 1)
	approval := store.puts[0]
	assert.Equal(t, "tenant-1", approval.Tenant)
	assert.Equal(t, "admin-user-1", approval.Principal)
	assert.Equal(t, sha256.Sum256(shown.EKPublic), approval.EKSHA256)
	assert.True(t, approval.Matches(shown.EKPublic, shown.MAC, shown.Nonce),
		"the stored approval must match the request the device showed")
	assert.True(t, approval.ApprovedAt.Equal(endorsementApprovedAt))

	var resp EndorsementApprovalResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	digest := sha256.Sum256(shown.EKPublic)
	assert.Equal(t, EndorsementApprovalResponse{
		Tenant:     "tenant-1",
		Principal:  "admin-user-1",
		EKSHA256:   hex.EncodeToString(digest[:]),
		MAC:        shown.MAC.String(),
		Basis:      "endorsed",
		ApprovedAt: endorsementApprovedAt,
	}, resp)
	assert.Equal(t, endorsement.BasisEndorsed, approval.Basis)
}

// TestApproveTenantEndorsement_AcceptsTOFU proves that "basis": "tofu"
// records the EK of a node the caller bootstraps as trust-on-first-use, with
// the caller as the admin who accepted it, and that "endorsed" (or no basis)
// is the endorsement.
func TestApproveTenantEndorsement_AcceptsTOFU(t *testing.T) {
	cases := []struct {
		basis string
		want  endorsement.Basis
		reply string
	}{
		{"tofu", endorsement.BasisTOFU, "tofu"},
		{"endorsed", endorsement.BasisEndorsed, "endorsed"},
		{"", endorsement.BasisEndorsed, "endorsed"},
	}
	for _, tc := range cases {
		t.Run("basis "+tc.reply+"/"+tc.basis, func(t *testing.T) {
			store := &recordingApprovals{}
			shown, encoded := shownEndorsementRequest(t)

			w := approveEndorsement(endorsementHandlers(store), "tenant-1",
				approveBodyBasis(t, encoded, tc.basis), createAdminUser("tenant-1"))

			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			require.Len(t, store.puts, 1)
			approval := store.puts[0]
			assert.Equal(t, tc.want, approval.Basis)
			assert.Equal(t, "admin-user-1", approval.Principal)
			assert.True(t, approval.Matches(shown.EKPublic, shown.MAC, shown.Nonce))

			var resp EndorsementApprovalResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, tc.reply, resp.Basis)
		})
	}
}

func approveBodyBasis(t *testing.T, encoded, basis string) string {
	t.Helper()
	body, err := json.Marshal(ApproveEndorsementRequest{Request: encoded, Basis: basis})
	require.NoError(t, err)
	return string(body)
}

// TestApproveTenantEndorsement_RefusesWithoutStoring proves a request the
// approve route refuses leaves no approval behind.
func TestApproveTenantEndorsement_RefusesWithoutStoring(t *testing.T) {
	_, encoded := shownEndorsementRequest(t)
	cases := []struct {
		name   string
		tenant string
		body   string
		user   *AuthenticatedUser
		want   int
	}{
		{"no caller", "tenant-1", approveBody(t, encoded), nil, http.StatusUnauthorized},
		{"another tenant", "other-tenant", approveBody(t, encoded), createAdminUser("tenant-1"), http.StatusNotFound},
		{"body not JSON", "tenant-1", "{", createAdminUser("tenant-1"), http.StatusBadRequest},
		{"no request", "tenant-1", approveBody(t, ""), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"malformed request", "tenant-1", approveBody(t, encoded[:len(encoded)-4]), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"unknown basis", "tenant-1", approveBodyBasis(t, encoded, "trusted"), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"basis in another case", "tenant-1", approveBodyBasis(t, encoded, "TOFU"), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"basis with whitespace", "tenant-1", approveBodyBasis(t, encoded, " tofu "), createAdminUser("tenant-1"), http.StatusBadRequest},
		{"caller without principal", "tenant-1", approveBody(t, encoded), &AuthenticatedUser{TenantID: "tenant-1"}, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingApprovals{}

			w := approveEndorsement(endorsementHandlers(store), tc.tenant, tc.body, tc.user)

			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Empty(t, store.puts)
		})
	}
}

// TestApproveTenantEndorsement_StoreOutcomes proves the store's refusals
// reach the admin: an EK already approved is a conflict, a failing store an
// internal error, and a host with no approval store does not offer the route.
func TestApproveTenantEndorsement_StoreOutcomes(t *testing.T) {
	_, encoded := shownEndorsementRequest(t)
	cases := []struct {
		name  string
		store EndorsementApprovalStore
		want  int
	}{
		{"already approved", &recordingApprovals{err: endorsement.ErrApprovalExists}, http.StatusConflict},
		{"store fails", &recordingApprovals{err: errors.New("qrdb unavailable")}, http.StatusInternalServerError},
		{"no store", nil, http.StatusNotImplemented},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := approveEndorsement(endorsementHandlers(tc.store), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Equal(t, "application/problem+json", w.Header().Get("Content-Type"))
		})
	}
}
