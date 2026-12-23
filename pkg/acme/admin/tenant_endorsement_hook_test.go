//go:build codec_json

package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

// auditRecord is one event the approve route logged.
type auditRecord struct {
	event                   audit.EventType
	actor, resource, action string
	result                  audit.Result
	details                 map[string]interface{}
}

// recordingAudit is an audit trail that keeps what it is given, or fails
// every write with err.
type recordingAudit struct {
	audit.NoOpLogger
	records []auditRecord
	err     error
}

func (l *recordingAudit) LogWithContext(_ context.Context, event audit.EventType, actor, resource, action string, result audit.Result, details map[string]interface{}) error {
	if l.err != nil {
		return l.err
	}
	l.records = append(l.records, auditRecord{event, actor, resource, action, result, details})
	return nil
}

// approvalHost is a host's side of the approve route: its hook's answer, and
// what it was asked and told.
type approvalHost struct {
	store  *recordingApprovals
	trail  *recordingAudit
	answer error
	asked  []endorsement.ApprovalHookRequest
	told   []endorsement.ApprovalEvent
	// storedWhenAsked is how many approvals the store held at each question.
	storedWhenAsked []int
}

func newApprovalHost() *approvalHost {
	return &approvalHost{store: &recordingApprovals{}, trail: &recordingAudit{}}
}

func (a *approvalHost) handlers(t *testing.T) *TenantHandlers {
	t.Helper()
	hooks := endorsement.NewApprovalHooks()
	require.NoError(t, hooks.RegisterHook(func(_ context.Context, req endorsement.ApprovalHookRequest) error {
		a.asked = append(a.asked, req)
		a.storedWhenAsked = append(a.storedWhenAsked, len(a.store.puts))
		return a.answer
	}))
	require.NoError(t, hooks.RegisterObserver(func(_ context.Context, event endorsement.ApprovalEvent) {
		a.told = append(a.told, event)
	}))
	return endorsementHandlers(a.store).WithAuditLogger(a.trail).WithEndorsementApprovalHooks(hooks)
}

func requireProblem(t *testing.T, w *httptest.ResponseRecorder, status int, problemType, detail string) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	assert.Equal(t, "application/problem+json", w.Header().Get("Content-Type"))
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &problem))
	assert.Equal(t, problemType, problem.Type)
	assert.Equal(t, detail, problem.Detail)
}

// An allowed approval: the hook gets the request, the approver and the EK
// before anything is stored, and the audit trail and the event name the
// approver.
func TestApproveTenantEndorsement_HookAllows(t *testing.T) {
	for _, basis := range []endorsement.Basis{endorsement.BasisEndorsed, endorsement.BasisTOFU} {
		t.Run(basis.String(), func(t *testing.T) {
			host := newApprovalHost()
			shown, encoded := shownEndorsementRequest(t)

			w := approveEndorsement(host.handlers(t), "tenant-1", approveBodyBasis(t, encoded, basis.String()), createAdminUser("tenant-1"))

			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			assert.Equal(t, []endorsement.ApprovalHookRequest{{
				Request:  shown,
				Approver: endorsement.Endorser{Tenant: "tenant-1", Principal: "admin-user-1"},
				Basis:    basis,
			}}, host.asked)
			assert.Equal(t, []int{0}, host.storedWhenAsked, "the hook is asked before the approval is stored")

			require.Len(t, host.store.puts, 1)
			assert.Equal(t, []endorsement.ApprovalEvent{{Approval: host.store.puts[0], EKPublic: shown.EKPublic}}, host.told)
			assert.Equal(t, "admin-user-1", host.told[0].Approval.Principal)

			digest := sha256.Sum256(shown.EKPublic)
			ek := hex.EncodeToString(digest[:])
			assert.Equal(t, []auditRecord{{
				event:    audit.EventEndorsementApproved,
				actor:    "admin:admin-user-1",
				resource: "endorsement:" + ek,
				action:   "approve",
				result:   audit.ResultSuccess,
				details: map[string]interface{}{
					"tenant": "tenant-1", "approver": "admin-user-1", "ek_sha256": ek,
					"mac": shown.MAC.String(), "basis": basis.String(),
				},
			}}, host.trail.records)
		})
	}
}

// A hook that denies or fails leaves the request unapproved: nothing is
// stored, audited as approved or told, and the answer is typed.
func TestApproveTenantEndorsement_HookRefuses(t *testing.T) {
	cases := []struct {
		name        string
		answer      error
		status      int
		problemType string
		detail      string
	}{
		{"deny", endorsement.DenyApproval("no free slot"), http.StatusForbidden, problemApprovalDenied,
			"The host denied the endorsement approval: no free slot"},
		{"deny without a reason", endorsement.DenyApproval(""), http.StatusForbidden, problemApprovalDenied,
			"The host denied the endorsement approval"},
		{"hook error", errors.New("inventory db password rejected"), http.StatusInternalServerError, problemInternal,
			"The host could not decide on the endorsement approval"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			host.answer = tc.answer
			_, encoded := shownEndorsementRequest(t)
			h := host.handlers(t)

			w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			requireProblem(t, w, tc.status, tc.problemType, tc.detail)
			require.Len(t, host.asked, 1)
			assert.Empty(t, host.store.puts)
			assert.Empty(t, host.trail.records)
			assert.Empty(t, host.told)

			host.answer = nil
			w = approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))
			assert.Equal(t, http.StatusCreated, w.Code, "the request can still be approved: %s", w.Body.String())
		})
	}
}

// A caller the route refuses is refused before the host hears of it.
func TestApproveTenantEndorsement_HookNotAskedForARefusedCaller(t *testing.T) {
	host := newApprovalHost()
	_, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(host.handlers(t), "other-tenant", approveBody(t, encoded), createAdminUser("tenant-1"))

	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	assert.Empty(t, host.asked)
	assert.Empty(t, host.told)
}

// Without hooks an approval is stored and audited as before the host had any.
func TestApproveTenantEndorsement_NoHook(t *testing.T) {
	for name, hooks := range map[string]*endorsement.ApprovalHooks{"nil": nil, "empty": endorsement.NewApprovalHooks()} {
		t.Run(name, func(t *testing.T) {
			store, trail := &recordingApprovals{}, &recordingAudit{}
			_, encoded := shownEndorsementRequest(t)
			h := endorsementHandlers(store).WithAuditLogger(trail).WithEndorsementApprovalHooks(hooks)

			w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			assert.Len(t, store.puts, 1)
			assert.Len(t, trail.records, 1)
		})
	}
}

// An approval that was not stored is neither told nor audited.
func TestApproveTenantEndorsement_NoEventWithoutAStoredApproval(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"put fails", errors.New("qrdb unavailable"), http.StatusInternalServerError},
		{"approval exists", endorsement.ErrApprovalExists, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			host.store.err = tc.err
			_, encoded := shownEndorsementRequest(t)

			w := approveEndorsement(host.handlers(t), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Len(t, host.asked, 1)
			assert.Empty(t, host.told)
			assert.Empty(t, host.trail.records)
		})
	}
}

// The event carries the configuration the approving tenant holds for the
// device's EK, and only that one.
func TestApproveTenantEndorsement_EventNamesTheDeviceConfiguration(t *testing.T) {
	shown, encoded := shownEndorsementRequest(t)
	_, otherEK := deviceEK(t)
	config := func(tenant string, ek []byte) *deviceconfig.DeviceConfiguration {
		return &deviceconfig.DeviceConfiguration{
			TenantID: tenant, MAC: shown.MAC.String(), EKPublicKey: ek, Template: []byte("template of " + tenant),
		}
	}
	own := config("tenant-1", shown.EKPublic)
	cases := []struct {
		name string
		held []*deviceconfig.DeviceConfiguration
		want *deviceconfig.DeviceConfiguration
	}{
		{"for its EK", []*deviceconfig.DeviceConfiguration{config("tenant-2", shown.EKPublic), own}, own},
		{"another tenant's", []*deviceconfig.DeviceConfiguration{config("tenant-2", shown.EKPublic)}, nil},
		{"another EK's", []*deviceconfig.DeviceConfiguration{config("tenant-1", otherEK)}, nil},
		{"none", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			configs := newDeviceConfigStore(t)
			for _, cfg := range tc.held {
				require.NoError(t, configs.Put(t.Context(), cfg))
			}

			w := approveEndorsement(host.handlers(t).WithDeviceConfigurations(configs), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			require.Len(t, host.told, 1)
			require.NoError(t, host.told[0].DeviceConfigurationErr)
			got := host.told[0].DeviceConfiguration
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.want.TenantID, got.TenantID)
			assert.Equal(t, tc.want.EKPublicKey, got.EKPublicKey)
			assert.Equal(t, tc.want.Template, got.Template)
		})
	}
}

// A configuration that cannot be read does not undo the stored approval, and
// the host is told it is unknown, not that there is none.
func TestApproveTenantEndorsement_EventReportsAnUnreadableConfiguration(t *testing.T) {
	host := newApprovalHost()
	unreadable := errors.New("dao: bucket unreadable")
	_, encoded := shownEndorsementRequest(t)
	h := host.handlers(t).WithDeviceConfigurations(&recordingDeviceConfigurations{err: unreadable})

	w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.Len(t, host.told, 1)
	assert.Nil(t, host.told[0].DeviceConfiguration)
	assert.ErrorIs(t, host.told[0].DeviceConfigurationErr, unreadable)
}

// An approval that cannot be audited is taken back and not told. When it
// cannot be taken back either, the admin still gets an error, not a success.
func TestApproveTenantEndorsement_UnauditedApprovalIsTakenBack(t *testing.T) {
	cases := []struct {
		name    string
		takeErr error
		stored  int
	}{
		{"taken back", nil, 0},
		{"take-back fails", errors.New("qrdb unavailable"), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			host.trail.err = errors.New("audit disk full")
			host.store.takeErr = tc.takeErr
			_, encoded := shownEndorsementRequest(t)

			w := approveEndorsement(host.handlers(t), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			requireProblem(t, w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
			assert.Len(t, host.store.puts, tc.stored)
			assert.Empty(t, host.told)
		})
	}
}

// The host's deny is a response the admin API contract declares.
func TestOpenAPIResponses_EndorsementDeniedByHook(t *testing.T) {
	_, router := loadAdminAPISpecRouter(t)
	host := newApprovalHost()
	host.answer = endorsement.DenyApproval("no free slot")
	_, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(host.handlers(t), "acme-corp", approveBody(t, encoded), createAdminUser("acme-corp"))

	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	requireResponseMatchesSpec(t, router, http.MethodPost, "/api/v1/tenants/acme-corp/endorsements", w)
}
