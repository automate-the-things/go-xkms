//go:build codec_json

package admin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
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

// recordingAudit is an audit trail that keeps what it is given. It fails the
// writes of a result that has an error in errs, those of a caller that hung up,
// and with flushErr every flush.
type recordingAudit struct {
	audit.NoOpLogger
	records  []auditRecord
	errs     map[audit.Result]error
	flushErr error
}

func (l *recordingAudit) Flush() error { return l.flushErr }

func (l *recordingAudit) LogWithContext(ctx context.Context, event audit.EventType, actor, resource, action string, result audit.Result, details map[string]interface{}) error {
	if err := errors.Join(ctx.Err(), l.errs[result]); err != nil {
		return err
	}
	l.records = append(l.records, auditRecord{event, actor, resource, action, result, details})
	return nil
}

// approvalRecord is the audit record of tenant-1's admin approving shown. A
// failed one carries the reason.
func approvalRecord(shown endorsement.Request, basis endorsement.Basis, putErr error) auditRecord {
	digest := sha256.Sum256(shown.EKPublic)
	ek := hex.EncodeToString(digest[:])
	record := auditRecord{
		event:    audit.EventEndorsementApproved,
		actor:    "admin:admin-user-1",
		resource: "endorsement:" + ek,
		action:   "approve",
		result:   audit.ResultSuccess,
		details: map[string]interface{}{
			"tenant": "tenant-1", "approver": "admin-user-1", "ek_sha256": ek,
			"mac": shown.MAC.String(), "basis": basis.String(),
		},
	}
	if putErr != nil {
		record.result = audit.ResultFailure
		record.details["reason"] = putErr.Error()
	}
	return record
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
				Approver: endorsement.Endorser{Tenant: "tenant-1", Principal: "admin-user-1", Basis: basis},
				Basis:    basis,
			}}, host.asked)
			assert.Equal(t, []int{0}, host.storedWhenAsked, "the hook is asked before the approval is stored")

			require.Len(t, host.store.puts, 1)
			assert.Equal(t, []endorsement.ApprovalEvent{{Approval: host.store.puts[0], EKPublic: shown.EKPublic}}, host.told)
			assert.Equal(t, "admin-user-1", host.told[0].Approval.Principal)

			assert.Equal(t, []auditRecord{approvalRecord(shown, basis, nil)}, host.trail.records)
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

// approveWithContext is tenant-1's admin approving over a connection whose
// context is ctx.
func approveWithContext(ctx context.Context, h *TenantHandlers, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/tenants/tenant-1/endorsements", strings.NewReader(body))
	req = addUserToRequest(mux.SetURLVars(req, map[string]string{"id": "tenant-1"}), createAdminUser("tenant-1"))
	w := httptest.NewRecorder()
	h.ApproveTenantEndorsement(w, req)
	return w
}

// An approval is audited before it is stored. One that then is not stored is
// not told, and a second record says it failed, also when the caller hung up
// meanwhile. The answer is the store's, whether or not the second record could
// be written.
func TestApproveTenantEndorsement_NotStored(t *testing.T) {
	const unknown = "It is unknown whether the endorsement approval was stored"
	down := errors.New("qrdb unavailable")
	cases := []struct {
		name   string
		putErr error
		// reason is the second record's.
		reason     error
		failureErr error
		status     int
		problem    string
		detail     string
	}{
		{"put fails", down, approvalUnknown(down, endorsement.ErrNoApproval), nil,
			http.StatusInternalServerError, problemInternal, unknown},
		{"put not applied", qrdbsdk.ErrKVNotApplied, qrdbsdk.ErrKVNotApplied, nil,
			http.StatusInternalServerError, problemInternal, "Failed to store the endorsement approval"},
		{"approval exists", endorsement.ErrApprovalExists, endorsement.ErrApprovalExists, nil, http.StatusConflict, problemConflict,
			"This EK already has an approval waiting for its endorse-01 order"},
		{"failure not audited", down, nil, errors.New("audit disk full"),
			http.StatusInternalServerError, problemInternal, unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			shown, encoded := shownEndorsementRequest(t)
			success := approvalRecord(shown, endorsement.BasisEndorsed, nil)
			want := []auditRecord{success}
			if tc.failureErr == nil {
				want = append(want, approvalRecord(shown, endorsement.BasisEndorsed, tc.reason))
			}
			host.trail.errs = map[audit.Result]error{audit.ResultFailure: tc.failureErr}
			host.store.err = tc.putErr
			ctx, hangUp := context.WithCancel(t.Context())
			defer hangUp()
			puts := 0
			host.store.onPut = func() {
				puts++
				assert.Equal(t, []auditRecord{success}, host.trail.records, "the approval is audited before it is stored")
				hangUp()
			}

			w := approveWithContext(ctx, host.handlers(t), approveBody(t, encoded))

			requireProblem(t, w, tc.status, tc.problem, tc.detail)
			assert.Equal(t, 1, puts)
			assert.Len(t, host.asked, 1)
			assert.Empty(t, host.told)
			assert.Equal(t, want, host.trail.records)
		})
	}
}

// A caller that hangs up while the approval is stored does not end the store's
// call: the approval is stored, and the host is told.
func TestApproveTenantEndorsement_CallerHangsUp(t *testing.T) {
	host := newApprovalHost()
	shown, encoded := shownEndorsementRequest(t)
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	host.store.onPut = hangUp

	w := approveWithContext(ctx, host.handlers(t), approveBody(t, encoded))

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Len(t, host.store.puts, 1)
	assert.Zero(t, host.store.reads, "a stored approval is not read back")
	assert.Len(t, host.told, 1)
	assert.Equal(t, []auditRecord{approvalRecord(shown, endorsement.BasisEndorsed, nil)}, host.trail.records)
}

// putOnlyApprovals is an approval store that cannot be read.
type putOnlyApprovals struct{ EndorsementApprovalStore }

// When the store fails without telling whether it wrote, the approval is read
// back. Found, it is a success. Everything else, also another approval of the
// EK or none, leaves it unknown whether it was stored, and the second record
// and the answer say so: an order may have consumed it before the read.
func TestApproveTenantEndorsement_StoreAnswerLost(t *testing.T) {
	const (
		failed  = "Failed to store the endorsement approval"
		unknown = "It is unknown whether the endorsement approval was stored"
	)
	lost := &endorsement.StoreError{Op: "put", Key: "ek", Err: context.Canceled}
	refused := &endorsement.StoreError{Op: "put", Key: "ek", Err: qrdbsdk.ErrKVNotApplied}
	unreadable := errors.New("qrdb unavailable")
	another := func(change func(*endorsement.Approval)) func(endorsement.Approval) []endorsement.Approval {
		return func(own endorsement.Approval) []endorsement.Approval {
			change(&own)
			return []endorsement.Approval{own}
		}
	}
	gone, replaced := approvalUnknown(lost, endorsement.ErrNoApproval), approvalUnknown(lost, errAnotherApproval)
	cases := []struct {
		name    string
		putErr  error
		commits bool
		taken   bool
		readErr error
		putOnly bool
		// held is what the store holds before, given the approval made.
		held func(own endorsement.Approval) []endorsement.Approval
		// reason is the second record's; nil means the approval is a success.
		reason error
		status int
		detail string
		reads  int
	}{
		{name: "committed", putErr: lost, commits: true, status: http.StatusCreated, reads: 1},
		{name: "not committed", putErr: lost, reason: gone, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "committed and consumed", putErr: lost, commits: true, taken: true,
			reason: gone, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "not applied", putErr: refused, readErr: unreadable, reason: refused, status: http.StatusInternalServerError, detail: failed},
		{name: "read fails", putErr: lost, commits: true, readErr: unreadable,
			reason: approvalUnknown(lost, unreadable), status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "store without a read", putErr: lost, commits: true, putOnly: true,
			reason: approvalUnknown(lost, errNoApprovalRead), status: http.StatusInternalServerError, detail: unknown},
		{name: "another admin's approval", putErr: lost, held: another(func(a *endorsement.Approval) { a.Principal = "admin-user-2" }),
			reason: replaced, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "an earlier approval", putErr: lost, held: another(func(a *endorsement.Approval) { a.ApprovedAt = a.ApprovedAt.Add(-time.Second) }),
			reason: replaced, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "another request's approval", putErr: lost, held: another(func(a *endorsement.Approval) { a.Nonce = []byte("another nonce") }),
			reason: replaced, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "an approval with another basis", putErr: lost, held: another(func(a *endorsement.Approval) { a.Basis = endorsement.BasisTOFU }),
			reason: replaced, status: http.StatusInternalServerError, detail: unknown, reads: 1},
		{name: "another device's approval", putErr: lost, held: another(func(a *endorsement.Approval) { a.MAC = []byte{2, 0, 0, 0, 0, 1} }),
			reason: replaced, status: http.StatusInternalServerError, detail: unknown, reads: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newApprovalHost()
			shown, encoded := shownEndorsementRequest(t)
			own, err := endorsement.Approve(shown, endorsement.Endorser{Tenant: "tenant-1", Principal: "admin-user-1"}, endorsementApprovedAt)
			require.NoError(t, err)
			if tc.held != nil {
				host.store.puts = tc.held(own)
			}
			host.store.err, host.store.commits, host.store.readErr = tc.putErr, tc.commits, tc.readErr
			host.store.taken = tc.taken
			h := host.handlers(t)
			if tc.putOnly {
				h.WithEndorsementApprovals(putOnlyApprovals{host.store})
			}

			w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			assert.Equal(t, tc.reads, host.store.reads)
			want := []auditRecord{approvalRecord(shown, endorsement.BasisEndorsed, nil)}
			if tc.reason == nil {
				require.Equal(t, tc.status, w.Code, w.Body.String())
				assert.Equal(t, want, host.trail.records)
				assert.Equal(t, []endorsement.ApprovalEvent{{Approval: own, EKPublic: shown.EKPublic}}, host.told)
				return
			}
			requireProblem(t, w, tc.status, problemInternal, tc.detail)
			assert.Equal(t, append(want, approvalRecord(shown, endorsement.BasisEndorsed, tc.reason)), host.trail.records)
			assert.Empty(t, host.told)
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

// An approval that cannot be audited is never given to the store, nor told.
func TestApproveTenantEndorsement_UnauditedApprovalIsNotStored(t *testing.T) {
	host := newApprovalHost()
	full := errors.New("audit disk full")
	host.trail.errs = map[audit.Result]error{audit.ResultSuccess: full, audit.ResultFailure: full}
	host.store.onPut = func() { t.Error("an unaudited approval reached the store") }
	_, encoded := shownEndorsementRequest(t)
	h := host.handlers(t)
	var logged bytes.Buffer
	h.logger = slog.New(slog.NewTextHandler(&logged, nil))

	w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	requireProblem(t, w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
	assert.Empty(t, host.store.puts)
	assert.Empty(t, host.trail.records)
	assert.Empty(t, host.told)
	assert.Contains(t, logged.String(), "the failure record of an endorsement approval may be missing")
}

// A success record that is taken but not flushed may still reach the disk, so
// a failure record follows it: the approval was not stored.
func TestApproveTenantEndorsement_UnflushedApprovalIsRecordedAsFailed(t *testing.T) {
	host := newApprovalHost()
	host.trail.flushErr = errors.New("audit disk full")
	host.store.onPut = func() { t.Error("an unaudited approval reached the store") }
	shown, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(host.handlers(t), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	requireProblem(t, w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
	assert.Empty(t, host.store.puts)
	assert.Empty(t, host.told)
	reason := audit.HandleWriteFailure(nil, audit.EventEndorsementApproved, host.trail.flushErr)
	assert.Equal(t, []auditRecord{
		approvalRecord(shown, endorsement.BasisEndorsed, nil),
		approvalRecord(shown, endorsement.BasisEndorsed, reason),
	}, host.trail.records)
	assert.ErrorContains(t, reason, "audit disk full")
}

// fileAudit is the audit trail xkmsd sets, which queues what it is given, and
// the path of its file.
func fileAudit(t *testing.T) (audit.AuditLogger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	trail, err := audit.NewFileAuditLogger(&audit.Config{
		Enabled: true, LogPath: path, MaxSizeMB: 1, Format: "json", BufferSize: 10, FlushIntervalSeconds: 3600,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, trail.Close()) })
	return trail, path
}

// The record is in the audit file when the store is given the approval.
func TestApproveTenantEndorsement_RecordIsWrittenBeforeTheStore(t *testing.T) {
	host := newApprovalHost()
	trail, path := fileAudit(t)
	var written []byte
	host.store.onPut = func() {
		var err error
		written, err = os.ReadFile(path)
		assert.NoError(t, err)
	}
	_, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(host.handlers(t).WithAuditLogger(trail), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Contains(t, string(written), string(audit.EventEndorsementApproved))
}

// A record that is queued and then cannot be written refuses the approval as
// one the audit trail did not take.
func TestApproveTenantEndorsement_LostRecordIsNotStored(t *testing.T) {
	host := newApprovalHost()
	trail, _ := fileAudit(t)
	host.store.onPut = func() { t.Error("an unaudited approval reached the store") }
	_, encoded := shownEndorsementRequest(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-1/endorsements", strings.NewReader(approveBody(t, encoded)))
	// The file takes no write above its size limit, 1 MB.
	req.Header.Set("User-Agent", strings.Repeat("a", 2<<20))
	req = addUserToRequest(mux.SetURLVars(req, map[string]string{"id": "tenant-1"}), createAdminUser("tenant-1"))
	w := httptest.NewRecorder()

	host.handlers(t).WithAuditLogger(trail).ApproveTenantEndorsement(w, req)

	requireProblem(t, w, http.StatusInternalServerError, problemInternal, "Failed to audit the endorsement approval")
	assert.Empty(t, host.store.puts)
	assert.Empty(t, host.told)
}

// A hook that panics is a failed hook: nothing is stored, audited or told.
func TestApproveTenantEndorsement_HookPanics(t *testing.T) {
	for name, value := range map[string]any{"text": "host bug", "abort handler": http.ErrAbortHandler} {
		t.Run(name, func(t *testing.T) {
			store, trail := &recordingApprovals{}, &recordingAudit{}
			hooks := endorsement.NewApprovalHooks()
			require.NoError(t, hooks.RegisterHook(func(context.Context, endorsement.ApprovalHookRequest) error { panic(value) }))
			require.NoError(t, hooks.RegisterObserver(func(context.Context, endorsement.ApprovalEvent) {
				t.Error("an observer was told of a refused approval")
			}))
			_, encoded := shownEndorsementRequest(t)
			h := endorsementHandlers(store).WithAuditLogger(trail).WithEndorsementApprovalHooks(hooks)

			w := approveEndorsement(h, "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

			requireProblem(t, w, http.StatusInternalServerError, problemInternal, "The host could not decide on the endorsement approval")
			assert.Empty(t, store.puts)
			assert.Empty(t, trail.records)
		})
	}
}

// hangingDeviceConfigurations is a DeviceConfigurationStore whose Lookup
// answers only when its context ends.
type hangingDeviceConfigurations struct{ DeviceConfigurationStore }

func (hangingDeviceConfigurations) Lookup(ctx context.Context, _ string, _ crypto.PublicKey, _ net.HardwareAddr) (*deviceconfig.DeviceConfiguration, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Once the approval is stored the host cannot keep the route from answering: a
// configuration lookup that hangs, an observer that waits for the end of its
// context and one that ignores it each use up their time, and the next observer
// is still told.
func TestApproveTenantEndorsement_SlowHostDoesNotHoldTheAnswer(t *testing.T) {
	_, encoded := shownEndorsementRequest(t)
	body := approveBody(t, encoded)
	synctest.Test(t, func(t *testing.T) {
		store := &recordingApprovals{}
		release := make(chan struct{})
		var told []endorsement.ApprovalEvent
		hooks := endorsement.NewApprovalHooks()
		for _, observer := range []endorsement.ApprovalObserver{
			func(ctx context.Context, _ endorsement.ApprovalEvent) { <-ctx.Done() },
			func(context.Context, endorsement.ApprovalEvent) { <-release },
			func(_ context.Context, event endorsement.ApprovalEvent) { told = append(told, event) },
		} {
			require.NoError(t, hooks.RegisterObserver(observer))
		}
		h := endorsementHandlers(store).WithEndorsementApprovalHooks(hooks).WithDeviceConfigurations(hangingDeviceConfigurations{})

		began := time.Now()
		w := approveEndorsement(h, "tenant-1", body, createAdminUser("tenant-1"))

		assert.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		assert.LessOrEqual(t, time.Since(began), time.Minute)
		assert.Len(t, store.puts, 1)
		if assert.Len(t, told, 1) {
			assert.ErrorIs(t, told[0].DeviceConfigurationErr, context.DeadlineExceeded)
		}
		close(release)
	})
}

// An observer that panics does not change the answer of the stored approval.
func TestApproveTenantEndorsement_ObserverPanics(t *testing.T) {
	store := &recordingApprovals{}
	hooks := endorsement.NewApprovalHooks()
	require.NoError(t, hooks.RegisterObserver(func(context.Context, endorsement.ApprovalEvent) { panic("host bug") }))
	_, encoded := shownEndorsementRequest(t)

	w := approveEndorsement(endorsementHandlers(store).WithEndorsementApprovalHooks(hooks), "tenant-1", approveBody(t, encoded), createAdminUser("tenant-1"))

	assert.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Len(t, store.puts, 1)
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
