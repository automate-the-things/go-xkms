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

package signserver

import (
	"context"
	"errors"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/unix"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// recordingAdmission is a qrdbsdk.Authorizer standing in for a go-qrdb
// peer-credential Authorizer: it records what the listener asks and admits
// or refuses every peer.
type recordingAdmission struct {
	mu       sync.Mutex
	admit    bool
	requests []string
}

func (a *recordingAdmission) Authorize(_ context.Context, identity *auth.Identity, resource, action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, identity.Subject+" "+resource+":"+action)
	if !a.admit {
		return errors.New("refused by the admission authorizer")
	}
	return nil
}

func (a *recordingAdmission) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.requests...)
}

// TestSignServerAdmitsPeersThroughPeerAdmission proves Config.PeerAdmission
// is the sign server's whole peer admission: with no uid or gid allowlist,
// an admitting Authorizer lets this process sign and a refusing one cuts it
// off at accept time, and both are asked unix-socket:connect on the peer's
// "uid:<uid>" identity.
func TestSignServerAdmitsPeersThroughPeerAdmission(t *testing.T) {
	want := "uid:" + strconv.Itoa(os.Geteuid()) + " " + unix.PeerAdmissionResource + ":" + unix.PeerAdmissionAction
	for _, admit := range []bool{true, false} {
		t.Run(strconv.FormatBool(admit), func(t *testing.T) {
			ctx := context.Background()
			admission := &recordingAdmission{admit: admit}
			srv, err := New(ctx, Config{
				SocketPath:     socketPath(t),
				PeerAdmission:  admission,
				Backends:       map[string]xkms.Backend{"software": newSoftwareBackend(t)},
				DefaultBackend: "software",
				StateDAOs:      testutil.NewMemoryDAOFactory(),
				Slots:          []Slot{{Token: testToken, Keys: []string{testLabel}}},
				KeyUseAudit:    audittest.Discard{},
			})
			require.NoError(t, err)
			key, err := srv.CreateKey(ctx, KeyRequest{
				Token: testToken, Label: testLabel, ID: []byte{1}, Curve: "P-256", UserPIN: testUserPIN, SOPIN: testSOPIN,
			})
			require.NoError(t, err)
			serve(t, srv)

			_, err = keystoreClient(t, srv).Sign(ctx, &pb.SignRequest{
				KeyId: key.KeyID, Backend: key.Backend, Data: sha256Sum("x"), Hash: "NONE",
			})
			if admit {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, codes.Unavailable, status.Code(err), "a refused peer is cut off at accept time")
			}
			requests := admission.seen()
			require.NotEmpty(t, requests, "the sign server must ask its PeerAdmission Authorizer")
			assert.Equal(t, want, requests[0])
		})
	}
}

// TestNewRefusesPeerAdmissionWithAllowlist proves a Config never names two
// admission decisions: a PeerAdmission Authorizer alongside a uid or gid
// allowlist is refused rather than one silently overriding the other.
func TestNewRefusesPeerAdmissionWithAllowlist(t *testing.T) {
	for name, cfg := range map[string]Config{
		"uids": {AllowedUIDs: []uint32{1000}},
		"gids": {AllowedGIDs: []uint32{1000}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.SocketPath = socketPath(t)
			cfg.PeerAdmission = &recordingAdmission{admit: true}
			cfg.Backends = map[string]xkms.Backend{"software": newSoftwareBackend(t)}
			cfg.StateDAOs = testutil.NewMemoryDAOFactory()
			cfg.Slots = []Slot{{Token: testToken, Keys: []string{testLabel}}}
			_, err := New(context.Background(), cfg)
			require.ErrorIs(t, err, ErrPeerAdmissionConflict)
		})
	}
}
