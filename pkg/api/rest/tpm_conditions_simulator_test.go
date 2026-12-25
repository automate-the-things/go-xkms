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

//go:build tpm_simulator

package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/go-chi/chi/v5"
	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	xkmsgrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/localtpm"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/localtpmtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// conditionPCR is the PCR the tests extend: 16 is the debug PCR.
const conditionPCR = 16

// tpmConditionServers is one XKMS service over the simulator, served by the
// REST, gRPC and MCP servers.
type tpmConditionServers struct {
	host *localtpm.Host
	svc  *xkms.XKMSService
	rest http.Handler
	grpc *xkmsgrpc.Service
	mcp  *mcp.Server
}

// tpmAnswer is what one condition is answered with on every transport.
type tpmAnswer struct {
	rest int
	grpc codes.Code
	// text is a part of the error a client of every transport sees.
	text string
}

func newTPMConditionServers(t *testing.T) *tpmConditionServers {
	t.Helper()
	host := localtpmtest.OpenSimulator(t, t.TempDir(), localtpmtest.MemoryStores)
	b, err := xkms.New(&xkms.BackendConfig{Backend: host.Policies.Backend(), CertStorage: storage.New()})
	require.NoError(t, err)
	svc, err := xkms.NewService(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"tpm2": b},
		DefaultBackend: "tpm2",
	})
	require.NoError(t, err)
	svc.SetTPMPolicyService(host.Service())

	handlers := NewHandlerContext("test")
	handlers.SetXKMSService(svc)
	server := &Server{handlers: handlers, tpmPolicyHandlers: NewTPMPolicyHandlers(svc)}
	router := chi.NewRouter()
	for _, spec := range Routes() {
		switch spec.Pattern {
		case "/api/v1/unseal", "/api/v1/tpm/policies":
			router.Method(spec.Method, spec.Pattern, spec.Handler(server))
		}
	}
	mcpServer, err := mcp.NewServer(&mcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	return &tpmConditionServers{
		host: host, svc: svc, rest: router, grpc: xkmsgrpc.NewService(nil, nil, svc), mcp: mcpServer,
	}
}

// systemCtx is t's context as a system-tenant administrator.
func systemCtx(t *testing.T) context.Context {
	t.Helper()
	return auth.WithIdentity(t.Context(), &auth.Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"},
	})
}

// seal seals a secret under policy and password, either of them empty.
func (s *tpmConditionServers) seal(t *testing.T, name, policy, password string) *transport.SealResponse {
	t.Helper()
	sealed, err := s.svc.Seal(systemCtx(t), &transport.SealRequest{
		Backend: "tpm2", KeyID: name, Data: []byte("secret"), TPMPolicy: policy, Password: []byte(password),
	})
	require.NoError(t, err)
	return sealed
}

// post sends body to a REST route and returns the status and the error text.
func (s *tpmConditionServers) post(t *testing.T, path string, body any) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	s.rest.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)).WithContext(systemCtx(t)))
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	return w.Code, resp.Error
}

// invoke calls an MCP method and returns its error.
func (s *tpmConditionServers) invoke(t *testing.T, method string, params any) error {
	t.Helper()
	raw, err := json.Marshal(params)
	require.NoError(t, err)
	_, err = s.mcp.InvokeMethod(systemCtx(t), method, raw)
	return err
}

// checkUnseal unseals sealed on every transport and checks the answers.
func (s *tpmConditionServers) checkUnseal(t *testing.T, name, password string, sealed *transport.SealResponse, want tpmAnswer) {
	t.Helper()
	httpStatus, text := s.post(t, "/api/v1/unseal", UnsealRequest{
		Backend: "tpm2", KeyID: name, Ciphertext: sealed.Ciphertext, Metadata: sealed.Metadata,
		TPMPublic: sealed.TPMPublic, TPMPrivate: sealed.TPMPrivate, Password: []byte(password),
	})
	_, grpcErr := s.grpc.Unseal(systemCtx(t), &pb.UnsealRequest{
		Backend: "tpm2", KeyId: name, Ciphertext: sealed.Ciphertext,
		TpmPublic: sealed.TPMPublic, TpmPrivate: sealed.TPMPrivate, Password: []byte(password),
	})
	mcpErr := s.invoke(t, "xkms.unseal", mcp.UnsealParams{
		Backend: "tpm2", KeyID: name, Ciphertext: sealed.Ciphertext, Metadata: sealed.Metadata,
		TPMPublic: sealed.TPMPublic, TPMPrivate: sealed.TPMPrivate, Password: []byte(password),
	})
	checkTPMAnswer(t, want, httpStatus, text, grpcErr, mcpErr)
}

func checkTPMAnswer(t *testing.T, want tpmAnswer, httpStatus int, text string, grpcErr, mcpErr error) {
	t.Helper()
	assert.Equal(t, want.rest, httpStatus, "REST: %s", text)
	assert.Contains(t, text, want.text, "REST")
	assert.Equal(t, want.grpc, status.Code(grpcErr), "gRPC: %v", grpcErr)
	assert.ErrorContains(t, grpcErr, want.text, "gRPC")
	// What an MCP client sees: the text of a classified error only.
	_, mcpText := mcp.ClientError(mcpErr)
	assert.Contains(t, mcpText, want.text, "MCP: %v", mcpErr)
	if want.rest == http.StatusInternalServerError {
		assert.Equal(t, mcp.ErrInternal.Error(), mcpText, "MCP: %v", mcpErr)
	}
}

// TestTPMConditions_Lockout proves a TPM in dictionary-attack lockout is
// answered as locked, and that a wrong password before it is not.
func TestTPMConditions_Lockout(t *testing.T) {
	const maxTries = 6
	s := newTPMConditionServers(t)
	sealed := s.seal(t, "pin", "", "right")

	tpm := s.host.Device.TPM().Transport()
	setTries := func(tries uint32) error {
		_, err := gotpm2.DictionaryAttackParameters{
			AuthHandle: gotpm2.AuthHandle{Handle: gotpm2.TPMRHLockout, Auth: gotpm2.PasswordAuth(nil)},
			MaxTries:   tries, RecoveryTime: 3600, LockoutRecovery: 3600,
		}.Execute(tpm)
		return err
	}
	require.NoError(t, setTries(maxTries))
	t.Cleanup(func() {
		// More tries than were failed ends the lockout.
		if err := setTries(10 * maxTries); err != nil {
			t.Errorf("end the lockout: %v", err)
		}
	})

	s.checkUnseal(t, "pin", "wrong", sealed, tpmAnswer{rest: http.StatusInternalServerError, grpc: codes.Internal})
	var err error
	for range maxTries {
		_, err = s.svc.Unseal(systemCtx(t), &transport.UnsealRequest{
			Backend: "tpm2", KeyID: "pin", TPMPublic: sealed.TPMPublic, TPMPrivate: sealed.TPMPrivate, Password: []byte("wrong"),
		})
		require.Error(t, err)
	}
	require.ErrorIs(t, err, gotpm2.TPMRCLockout)
	s.checkUnseal(t, "pin", "right", sealed, tpmAnswer{
		rest: http.StatusLocked, grpc: codes.FailedPrecondition, text: "TPM_RC_LOCKOUT",
	})
}

// TestTPMConditions_PCRMismatchOnUnseal proves an unseal on a machine whose
// PCRs moved since the seal is answered as a conflict, for a named policy
// and for the platform policy.
func TestTPMConditions_PCRMismatchOnUnseal(t *testing.T) {
	s := newTPMConditionServers(t)
	_, err := s.svc.TPMPolicyCreate(systemCtx(t), &transport.TPMPolicyCreateRequest{
		Name:     "boot",
		Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{conditionPCR})},
	})
	require.NoError(t, err)
	named := s.seal(t, "named", "boot", "")
	platform := s.seal(t, "platform-bound", "platform", "")

	for name, sealed := range map[string]*transport.SealResponse{"named": named, "platform-bound": platform} {
		opened, err := s.svc.Unseal(systemCtx(t), &transport.UnsealRequest{
			Backend: "tpm2", KeyID: name, TPMPublic: sealed.TPMPublic, TPMPrivate: sealed.TPMPrivate,
		})
		require.NoError(t, err, "unseal %s before the PCRs move", name)
		require.Equal(t, []byte("secret"), opened.Plaintext)
	}

	// The platform PCRs stay as they are for the named policy: the storage
	// parent is bound to them, and would be refused first.
	extendPCR(t, s.host, conditionPCR)
	s.checkUnseal(t, "named", "", named, tpmAnswer{
		rest: http.StatusConflict, grpc: codes.FailedPrecondition, text: "live PCRs do not match",
	})
	for pcr := range gotpm2.TPMHandle(conditionPCR) {
		extendPCR(t, s.host, pcr)
	}
	s.checkUnseal(t, "platform-bound", "", platform, tpmAnswer{
		rest: http.StatusConflict, grpc: codes.FailedPrecondition, text: "TPM_RC_POLICY_FAIL",
	})

	// The same TPM answer to a seal is not a mismatch on unseal.
	_, err = s.svc.Seal(systemCtx(t), &transport.SealRequest{
		Backend: "tpm2", KeyID: "after", Data: []byte("secret"), TPMPolicy: "platform",
	})
	require.ErrorIs(t, err, gotpm2.TPMRCPolicyFail)
	w := httptest.NewRecorder()
	mapKeyOpError(w, err)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func extendPCR(t *testing.T, host *localtpm.Host, pcr gotpm2.TPMHandle) {
	t.Helper()
	_, err := gotpm2.PCRExtend{
		PCRHandle: gotpm2.AuthHandle{Handle: pcr, Auth: gotpm2.PasswordAuth(nil)},
		Digests: gotpm2.TPMLDigestValues{Digests: []gotpm2.TPMTHA{{
			HashAlg: gotpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{1}, 32),
		}}},
	}.Execute(host.Device.TPM().Transport())
	require.NoError(t, err)
}

// TestTPMConditions_NVSpaceExhausted proves a policy the TPM has no NV space
// left for is answered as storage that is full.
func TestTPMConditions_NVSpaceExhausted(t *testing.T) {
	s := newTPMConditionServers(t)
	fillNV(t, s.host)

	branches := []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{conditionPCR})}
	want := tpmAnswer{rest: http.StatusInsufficientStorage, grpc: codes.ResourceExhausted, text: "NV space exhausted"}
	httpStatus, text := s.post(t, "/api/v1/tpm/policies", transport.TPMPolicyCreateRequest{Name: "rest", Branches: branches})
	_, grpcErr := s.grpc.TPMPolicyCreate(systemCtx(t), &pb.TPMPolicyCreateRequest{
		Name: "grpc",
		Branches: []*pb.TPMPolicyBranch{{Conditions: []*pb.TPMPolicyCondition{{
			Type: transport.TPMPolicyConditionPCR, Bank: "sha256", Pcrs: []uint32{conditionPCR},
		}}}},
	})
	mcpErr := s.invoke(t, "tpm.policy.create", transport.TPMPolicyCreateRequest{Name: "mcp", Branches: branches})
	checkTPMAnswer(t, want, httpStatus, text, grpcErr, mcpErr)
}

// fillNV defines NV indexes, large ones first, until the TPM refuses the
// smallest, and undefines them when the test ends.
func fillNV(t *testing.T, host *localtpm.Host) {
	t.Helper()
	tpm := host.Device.TPM().Transport()
	owner := gotpm2.AuthHandle{Handle: gotpm2.TPMRHOwner, Auth: gotpm2.PasswordAuth(nil)}
	next := gotpm2.TPMHandle(0x01900000)
	for _, size := range []uint16{2048, 256, 32, 1} {
		for {
			index := next
			_, err := gotpm2.NVDefineSpace{
				AuthHandle: owner,
				PublicInfo: gotpm2.New2B(gotpm2.TPMSNVPublic{
					NVIndex: index, NameAlg: gotpm2.TPMAlgSHA256, DataSize: size,
					Attributes: gotpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true},
				}),
			}.Execute(tpm)
			if err != nil {
				require.ErrorIs(t, err, gotpm2.TPMRCNVSpace, fmt.Sprintf("define %#x", index))
				break
			}
			next++
			t.Cleanup(func() {
				name, err := gotpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
				if err != nil {
					t.Errorf("read NV index %#x: %v", index, err)
					return
				}
				if _, err := (gotpm2.NVUndefineSpace{
					AuthHandle: owner, NVIndex: gotpm2.NamedHandle{Handle: index, Name: name.NVName},
				}).Execute(tpm); err != nil {
					t.Errorf("undefine NV index %#x: %v", index, err)
				}
			})
		}
	}
}
