package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namedRecords answers a lookup with the record stored under the username,
// and records the context of the last call.
type namedRecords struct {
	records map[string]*UserRecord
	lastCtx context.Context
}

func (n *namedRecords) LookupUserRecord(ctx context.Context, _ string, username string) (*UserRecord, error) {
	n.lastCtx = ctx
	return n.records[username], nil
}

func adminRecords() *namedRecords {
	return &namedRecords{records: map[string]*UserRecord{
		"admin": {ID: 1, Username: "admin", TenantID: qrdbsdk.SystemTenantID, RoleIDs: []string{"role-admin"}, Active: true},
		"eve":   {ID: 2, Username: "eve", TenantID: qrdbsdk.SystemTenantID, RoleIDs: []string{"role-viewer"}, Active: true},
	}}
}

func bearerRequest(tok string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	return req
}

// An external IdP's username claim never selects a local account: the token
// gets no role even when the claim names the system admin.
func TestJWTAuthenticator_ExternalIssuerNeverBindsByName(t *testing.T) {
	priv, pub := generateTestKeyPair(t)
	a, err := NewJWTAuthenticator(&JWTConfig{PublicKey: pub, ExternalIssuer: true, Users: adminRecords()})
	require.NoError(t, err)

	tok := createTestToken(t, priv, jwt.MapClaims{
		"sub":       "eve",
		"username":  "admin",
		"tenant_id": qrdbsdk.SystemTenantID,
		"roles":     []string{"role-admin"},
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	id, err := a.AuthenticateHTTP(bearerRequest(tok))
	require.NoError(t, err)
	assert.Equal(t, "eve", id.Subject)
	assert.Empty(t, id.Roles)
}

// A username claim that names another account than the subject is refused,
// with or without a username subject kind.
func TestJWTAuthenticator_UsernameClaimMustMatchSubject(t *testing.T) {
	priv, pub := generateTestKeyPair(t)
	a, err := NewJWTAuthenticator(&JWTConfig{PublicKey: pub, Users: adminRecords()})
	require.NoError(t, err)

	for name, kind := range map[string]string{"no sub_kind": "", "username sub_kind": SubjectKindUsername} {
		t.Run(name, func(t *testing.T) {
			claims := jwt.MapClaims{
				"sub":       "eve",
				"username":  "admin",
				"tenant_id": qrdbsdk.SystemTenantID,
				"exp":       time.Now().Add(time.Hour).Unix(),
			}
			if kind != "" {
				claims[SubjectKindMetadataKey] = kind
			}
			_, err := a.AuthenticateHTTP(bearerRequest(createTestToken(t, priv, claims)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "does not belong to the token subject")
		})
	}

	t.Run("matching username and subject bind", func(t *testing.T) {
		tok := createTestToken(t, priv, jwt.MapClaims{
			"sub":                  "eve",
			"username":             "eve",
			SubjectKindMetadataKey: SubjectKindUsername,
			"exp":                  time.Now().Add(time.Hour).Unix(),
		})
		id, err := a.AuthenticateHTTP(bearerRequest(tok))
		require.NoError(t, err)
		assert.Equal(t, []string{"role-viewer"}, id.Roles)
	})
}

// The user-record lookup runs under the request's context, bounded by
// UserRecordLookupTimeout.
func TestJWTAuthenticator_UserRecordLookupHasDeadline(t *testing.T) {
	priv, pub := generateTestKeyPair(t)
	users := adminRecords()
	a, err := NewJWTAuthenticator(&JWTConfig{PublicKey: pub, Users: users})
	require.NoError(t, err)

	type ctxKey struct{}
	tok := createTestToken(t, priv, jwt.MapClaims{"sub": "eve", "exp": time.Now().Add(time.Hour).Unix()})
	req := bearerRequest(tok)
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, "request"))
	_, err = a.AuthenticateHTTP(req)
	require.NoError(t, err)

	require.NotNil(t, users.lastCtx)
	deadline, ok := users.lastCtx.Deadline()
	require.True(t, ok, "lookup context has no deadline")
	assert.WithinDuration(t, time.Now().Add(UserRecordLookupTimeout), deadline, UserRecordLookupTimeout)
	assert.Equal(t, "request", users.lastCtx.Value(ctxKey{}), "lookup context does not derive from the request")
}
