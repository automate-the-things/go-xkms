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

// Package vtpm runs a per-tenant virtual TPM (swtpm) as a child process of
// the node, for tenants whose tpm.mode is "vtpm".
//
// Each vTPM is a `swtpm socket --tpm2` process with its own state directory
// and command socket. Its state is always encrypted: the AES-256 state key is
// obtained from a StateKeyProvider at every start -- xkms seals it under the
// system scope's "vtpm-state" TPM policy on the physical TPM -- and reaches
// swtpm through an inherited pipe, never a file. The Manager restarts a vTPM
// that exits unexpectedly, and the Transport it hands out reconnects to the
// restarted process.
//
// Named instances run beside the tenant vTPMs, each as its own user, in
// server or QEMU control mode. Every exit of a named instance records its
// generation and state digest, and a start over state that does not match
// the record is refused. See docs/tpm-policies/architecture.md.
package vtpm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
)

// StateKeySize is the size of a vTPM state-encryption key (AES-256).
const StateKeySize = 32

const (
	// defaultBinary is the swtpm executable resolved from PATH.
	defaultBinary = "swtpm"

	// readyTimeout bounds how long Start waits for a new vTPM's socket.
	readyTimeout = 10 * time.Second

	// readyPoll is how often Start probes the socket while waiting.
	readyPoll = 20 * time.Millisecond

	// readyProbeTimeout bounds one readiness probe's connect and round trip,
	// so a probe never holds Start past a process exit or cancellation for
	// longer than this.
	readyProbeTimeout = time.Second

	// stopTimeout is how long Stop waits after SIGTERM before SIGKILL.
	stopTimeout = 5 * time.Second

	// killTimeout is how long the Manager waits for a process to end after
	// SIGKILL. A process that outlives it stays tracked.
	killTimeout = 5 * time.Second

	// minBackoff and maxBackoff bound the delay before restarting a vTPM
	// that exited on its own.
	minBackoff = 100 * time.Millisecond
	maxBackoff = 30 * time.Second
)

// StateKeyProvider supplies a tenant's vTPM state-encryption key. The key
// must be StateKeySize bytes and the same on every start, or swtpm cannot
// read the state it wrote before. The returned slice stays the provider's:
// the Manager copies it and clears only its own copy, once the key is
// written to swtpm, so a provider may keep the slice and return it again.
type StateKeyProvider interface {
	StateKey(tenant string) ([]byte, error)
}

// Config configures a Manager.
type Config struct {
	// Binary is the swtpm executable. Empty resolves "swtpm" from PATH.
	Binary string

	// StateDir holds one state directory per tenant (<StateDir>/<tenant>).
	StateDir string

	// RunDir holds the vTPM sockets. It is created with mode 0700.
	RunDir string

	// Logger receives lifecycle events. Nil uses slog.Default().
	Logger *slog.Logger
}

// Status describes one tenant's vTPM.
type Status struct {
	Tenant   string
	Instance string // the name of a named instance; empty for a tenant
	Mode     Mode
	Running  bool
	PID      int
	Socket   string // the command socket (ModeServer)
	Control  string // the control socket QEMU connects to (ModeQEMU)
	Restarts int64
}

// limits are the bounds of the Manager's waits for one process.
type limits struct {
	ready time.Duration // readyTimeout
	stop  time.Duration // stopTimeout
	kill  time.Duration // killTimeout
}

// Manager starts, stops and supervises per-tenant vTPMs.
type Manager struct {
	cfg         Config
	keys        StateKeyProvider
	logger      *slog.Logger
	generations generationStore

	// ownUserAllowed lets a named instance run as the Manager's own user.
	// Only this package's tests set it: they cannot switch users.
	ownUserAllowed bool

	// limits bound the Manager's waits for a process, and sendSignal
	// delivers a signal to one. Only this package's tests change them.
	limits     limits
	sendSignal func(*os.Process, os.Signal) error

	mu        sync.Mutex
	instances map[string]*instance
	closed    atomic.Bool

	// unrecorded marks the named instances whose last exit was not recorded
	// and whose marker file could not be written either (markUnrecorded).
	unrecordedMu sync.Mutex
	unrecorded   map[string]bool

	// instancesLocks are the open lock files, in StateDir's and RunDir's
	// instancesDir, whose flocks make this Manager the only one starting
	// named instances under either; nil until the first named start. Every
	// named instance's process inherits them, so the locks are held for as
	// long as any such process runs, also past Close or the Manager's own
	// death. Guarded by mu; Close releases its descriptors.
	instancesLocks []*os.File
}

// instance is one tenant's supervised swtpm process.
type instance struct {
	tenant   string // the vTPM's ID: a tenant, or InstanceID(name)
	name     string // a named instance's name; empty for a tenant
	mode     Mode
	runAs    *Credential
	stateDir string
	sockDir  string // a named instance's private socket directory
	socket   string
	ctrl     string

	// stopErr is the failure to record the generation at the final exit,
	// set by supervise before it closes stopped; read only after that.
	stopErr error

	// ending is set, under Manager.mu, once stop is closed: the instance is
	// never restarted, and its ID stays reserved until its process is known
	// to have ended (stopped is closed).
	ending bool

	// attempt is the stop in flight, nil when there is none; under
	// Manager.mu. A stop that did not end the process leaves the instance
	// ending with no attempt, for a later stop to claim.
	attempt *stopAttempt

	// locks are the Manager's instancesLocks, which a named instance's
	// every process inherits; set by start, under Manager.mu.
	locks []*os.File

	stop     chan struct{} // closed to end supervision
	stopped  chan struct{} // closed when the supervisor has returned: no process runs
	pid      atomic.Int64
	running  atomic.Bool
	restarts atomic.Int64

	sendSignal func(*os.Process, os.Signal) error // the Manager's

	procMu  sync.Mutex
	proc    *os.Process
	lastErr error // why the last restart did not become ready; nil once one did
}

// stopAttempt is one stop of an instance. done is closed when it returns,
// after err holds its result, for a start or a Close waiting for it.
type stopAttempt struct {
	done chan struct{}
	err  error
}

// endSupervision ends the instance's supervision, once: its process is not
// replaced after it exits. The caller holds Manager.mu.
func (i *instance) endSupervision() {
	if !i.ending {
		i.ending = true
		close(i.stop)
	}
}

// claim makes the caller the one stopping the instance, which has no stop in
// flight. The caller holds Manager.mu, and finishes the attempt (finishStop)
// after releasing it.
func (i *instance) claim() *stopAttempt {
	i.endSupervision()
	i.attempt = &stopAttempt{done: make(chan struct{})}
	return i.attempt
}

// failure returns why inst's last restart did not become ready.
func (i *instance) failure() error {
	i.procMu.Lock()
	defer i.procMu.Unlock()
	return i.lastErr
}

// setFailure records why inst's last restart did not become ready; nil
// clears it.
func (i *instance) setFailure(err error) {
	i.procMu.Lock()
	i.lastErr = err
	i.procMu.Unlock()
}

// NewManager returns a Manager. Every vTPM it starts encrypts its state with
// a key from keys.
func NewManager(cfg Config, keys StateKeyProvider) (*Manager, error) {
	if cfg.StateDir == "" {
		return nil, ErrStateDirRequired
	}
	if cfg.RunDir == "" {
		return nil, ErrRunDirRequired
	}
	if keys == nil {
		return nil, ErrKeyProviderRequired
	}
	// Both directories enter swtpm's comma-separated option strings.
	if strings.ContainsRune(cfg.StateDir, ',') || strings.ContainsRune(cfg.RunDir, ',') {
		return nil, ErrInvalidDir
	}
	if cfg.Binary == "" {
		cfg.Binary = defaultBinary
	}
	resolved, err := resolveBinary(cfg.Binary)
	if err != nil {
		return nil, err
	}
	cfg.Binary = resolved
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logCollisions(logger, cfg.StateDir)
	return &Manager{
		cfg:         cfg,
		keys:        keys,
		logger:      logger,
		generations: &fileGenerations{dir: filepath.Join(cfg.StateDir, generationsDir)},
		instances:   make(map[string]*instance),
		limits:      limits{ready: readyTimeout, stop: stopTimeout, kill: killTimeout},
		sendSignal:  (*os.Process).Signal,
	}, nil
}

// logCollisions names, in an error log, every entry of stateDir that an
// earlier release may have left under a tenant ID validateTenant now refuses
// (one with ':'). The Manager's own ":instances" and ":generations" are
// skipped. A name the old layout gave the Manager's own records
// ("_generations") or a named instance ("_instance-") is not named: it is an
// ordinary tenant ID, and the entry may be a tenant's own state. It only logs: the operator moves or removes the
// entry, since the Manager cannot tell whose state it holds.
func logCollisions(logger *slog.Logger, stateDir string) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		var reason string
		switch {
		case name == instancesDir || name == generationsDir:
			continue
		case validateTenant(name) != nil:
			reason = "tenant ID is now refused"
		default:
			continue
		}
		logger.Error("vTPM state directory collides", slog.String("tenant", name), slog.String("reason", reason), slog.String("path", filepath.Join(stateDir, name)))
	}
}

// resolveBinary validates Config.Binary once, at construction (gosec G204:
// the value comes from node configuration, so Start must never run an
// exec.Command built from a name or path nobody has checked). A bare name
// (no path separator) is resolved through exec.LookPath, which on this
// platform already confirms an executable regular file; a path is checked
// directly with os.Stat. Either way the result is an absolute or
// already-verified path, resolved once rather than re-searched on PATH at
// every Start.
func resolveBinary(binary string) (string, error) {
	if !strings.Contains(binary, string(os.PathSeparator)) {
		resolved, err := exec.LookPath(binary)
		if err != nil {
			return "", &BinaryError{Binary: binary, Err: err}
		}
		return resolved, nil
	}
	info, err := os.Stat(binary)
	if err != nil {
		return "", &BinaryError{Binary: binary, Err: err}
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", &BinaryError{Binary: binary, Err: errBinaryNotExecutable}
	}
	return binary, nil
}

// Start starts the tenant's vTPM and returns once it answers a command, which
// it does only after its state has decrypted and loaded. Starting a running
// vTPM is a no-op. Tenant vTPMs keep no generation record; named instances
// do (see StartInstance).
func (m *Manager) Start(ctx context.Context, tenant string) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	inst := m.newInstance(tenant, ModeServer)
	inst.socket = filepath.Join(m.cfg.RunDir, "vtpm-"+tenant+".sock")
	return m.start(ctx, inst)
}

// newInstance returns the instance of the vTPM id, in mode.
func (m *Manager) newInstance(id string, mode Mode) *instance {
	return &instance{
		tenant:     id,
		mode:       mode,
		stateDir:   filepath.Join(m.cfg.StateDir, id),
		sendSignal: m.sendSignal,
		stop:       make(chan struct{}),
		stopped:    make(chan struct{}),
	}
}

// start starts inst unless a vTPM with its ID is running.
func (m *Manager) start(ctx context.Context, inst *instance) (err error) {
	if m.closed.Load() {
		return ErrManagerClosed
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed.Load() {
		// Close set closed before it took mu to list the instances: a start
		// that got here after that list would leave a process Close never
		// stops.
		return ErrManagerClosed
	}
	for {
		running, ok := m.instances[inst.tenant]
		if !ok {
			break
		}
		if !running.ending {
			if running.mode != inst.mode {
				return &StartError{Tenant: inst.tenant, Err: ErrModeConflict}
			}
			if inst.runAs != nil && (running.runAs == nil || *running.runAs != *inst.runAs) {
				return &StartError{Tenant: inst.tenant, Err: ErrRunAsConflict}
			}
			if !running.running.Load() {
				// Supervised, but its last restart has not become ready:
				// a start succeeds only for a ready process.
				return &StartError{Tenant: inst.tenant, Err: errors.Join(ErrNotRunning, running.failure())}
			}
			return nil
		}
		// The ID stays reserved until the stopping process's last exit is
		// recorded. The start waits for a stop in flight; if none is, an
		// earlier one, or a failed start, left a process behind that may
		// still run, and the start is refused until it has ended.
		attempt := running.attempt
		if attempt == nil {
			if !closedWithin(running.stopped, 0) {
				return &StartError{Tenant: inst.tenant, Err: errProcessNotEnded}
			}
			if running.stopErr != nil {
				m.logger.Error("vTPM exit not recorded", slog.String("tenant", inst.tenant), slog.Any("error", running.stopErr))
			}
			delete(m.instances, inst.tenant)
			break
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			m.mu.Lock()
			return &StartError{Tenant: inst.tenant, Err: ctx.Err()}
		case <-attempt.done:
		}
		m.mu.Lock()
		if m.closed.Load() {
			return ErrManagerClosed
		}
	}

	if inst.runAs != nil {
		// A first start reserves the name for its user (bindUID) and
		// creates its state directory. If it fails before any state is
		// written, the reservation is undone: a start refused, for example
		// for want of its state key, must not keep the name bound to a
		// user it never ran as. A process that may still run keeps it.
		_, statErr := os.Lstat(inst.stateDir)
		if errors.Is(statErr, fs.ErrNotExist) {
			defer func() {
				if err != nil && m.instances[inst.tenant] != inst {
					if undoErr := m.unreserve(inst); undoErr != nil {
						err = errors.Join(err, undoErr)
					}
				}
			}()
		}
		if err := m.checkRunAs(inst); err != nil {
			return &StartError{Tenant: inst.tenant, Err: err}
		}
		inst.locks = m.instancesLocks
	}
	if err := os.MkdirAll(inst.stateDir, 0o700); err != nil {
		return &StartError{Tenant: inst.tenant, Err: err}
	}
	if err := os.MkdirAll(m.cfg.RunDir, 0o700); err != nil {
		return &StartError{Tenant: inst.tenant, Err: err}
	}
	if inst.runAs != nil {
		if err := m.prepareRunAs(inst); err != nil {
			return &StartError{Tenant: inst.tenant, Err: err}
		}
	}

	proc, err := m.spawn(inst)
	if err != nil {
		if proc != nil {
			m.trackEnding(inst, proc)
		}
		return err
	}
	if err := m.awaitReady(ctx, inst, proc); err != nil {
		if killErr := m.kill(inst, proc); killErr != nil {
			m.trackEnding(inst, proc)
			return errors.Join(err, killErr)
		}
		return errors.Join(err, proc.recordErr)
	}
	inst.running.Store(true)

	m.instances[inst.tenant] = inst
	go m.supervise(inst, proc)
	m.logger.Info("vTPM started", slog.String("tenant", inst.tenant), slog.String("mode", string(inst.mode)),
		slog.Int64("pid", inst.pid.Load()))
	return nil
}

// trackEnding registers inst, whose start failed and left proc possibly
// running, as a vTPM that is ending: its ID stays reserved until proc has
// ended, and Stop tries again to end it. The caller holds mu.
func (m *Manager) trackEnding(inst *instance, proc *process) {
	inst.endSupervision()
	m.instances[inst.tenant] = inst
	go m.supervise(inst, proc)
}

// Stop stops the tenant's vTPM and ends its supervision. swtpm saves its
// state on SIGTERM; a process that has not exited after 5 seconds is killed,
// and given 5 more to end, so Stop takes about 10 seconds at most, counted
// from the moment a start in progress is over. A start of any vTPM holds the
// Manager while it unseals the state key, waits for the vTPM to answer and,
// if it never does, ends its process. Stop waits for such a start before it
// signals the process, and for one that began meanwhile before it returns;
// Status waits the same way.
//
// Stop returns a *StopError if a signal could not be sent, if the process is
// not known to have ended in that time, or if the last exit of a named
// instance, whose generation and state digest are recorded, could not be
// recorded. The error alone does not say whether the process ended:
//   - If it did, also by SIGKILL after SIGTERM could not be sent, the vTPM is
//     no longer tracked and its ID is free: Status reports PID 0, and a
//     second Stop returns ErrNotRunning.
//   - If it may still run, the Manager keeps the vTPM: Status reports its
//     PID, it is not restarted, a start of the same ID is refused until its
//     process has ended, and a second Stop tries again to end it, also after
//     Close.
//
// Stop also returns ErrNotRunning for a vTPM that another Stop or Close is
// stopping; Status reports its PID until that is done.
func (m *Manager) Stop(tenant string) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	return m.stop(tenant)
}

// stop stops the vTPM id.
func (m *Manager) stop(id string) error {
	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok || inst.attempt != nil {
		m.mu.Unlock()
		return ErrNotRunning
	}
	attempt := inst.claim()
	m.mu.Unlock()
	return m.finishStop(inst, attempt)
}

// finishStop ends inst's process for attempt, which claimed it, and returns
// the attempt's result.
func (m *Manager) finishStop(inst *instance, attempt *stopAttempt) error {
	ended, err := m.end(inst)
	if err != nil {
		err = &StopError{Tenant: inst.tenant, Err: err}
	}
	// The ID is released only once the supervisor has recorded the last
	// exit, so no start runs over state that is still being written.
	m.mu.Lock()
	inst.attempt = nil
	if ended && m.instances[inst.tenant] == inst {
		delete(m.instances, inst.tenant)
	}
	m.mu.Unlock()
	attempt.err = err
	close(attempt.done)
	if err == nil {
		m.logger.Info("vTPM stopped", slog.String("tenant", inst.tenant))
	}
	return err
}

// end sends inst's process SIGTERM, then SIGKILL if it cannot be sent or the
// process outlives limits.stop, and waits up to limits.kill more. ended
// reports whether the process is known to have ended, its exit recorded; if
// not, err says why.
func (m *Manager) end(inst *instance) (ended bool, err error) {
	termErr := inst.signal(syscall.SIGTERM)
	if termErr == nil && closedWithin(inst.stopped, m.limits.stop) {
		return true, inst.stopErr
	}
	killErr := inst.signal(syscall.SIGKILL)
	if !closedWithin(inst.stopped, m.limits.kill) {
		return false, errors.Join(termErr, killErr, errProcessNotEnded, context.DeadlineExceeded)
	}
	return true, errors.Join(termErr, killErr, inst.stopErr)
}

// closedWithin reports whether done closes within d.
func closedWithin(done <-chan struct{}, d time.Duration) bool {
	select {
	case <-done:
		return true
	default:
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// Status reports the tenant's vTPM. A tenant with no vTPM reports
// Running false.
func (m *Manager) Status(tenant string) Status {
	if validateTenant(tenant) != nil {
		return Status{Tenant: tenant}
	}
	return m.status(tenant)
}

// status reports the vTPM id.
func (m *Manager) status(id string) Status {
	m.mu.Lock()
	inst, ok := m.instances[id]
	m.mu.Unlock()
	if !ok {
		return Status{Tenant: id}
	}
	st := Status{
		Tenant:   id,
		Mode:     inst.mode,
		Running:  inst.running.Load(),
		PID:      int(inst.pid.Load()),
		Restarts: inst.restarts.Load(),
	}
	if inst.mode == ModeQEMU {
		st.Control = inst.ctrl
	} else {
		st.Socket = inst.socket
	}
	return st
}

// Transport returns a connection to the tenant's vTPM command channel. It
// follows the vTPM across restarts: after the process is replaced, the next
// command reconnects. The caller closes it.
func (m *Manager) Transport(tenant string) (transport.TPMCloser, error) {
	if err := validateTenant(tenant); err != nil {
		return nil, err
	}
	return m.transport(tenant)
}

// transport returns a connection to the command channel of the vTPM id.
func (m *Manager) transport(id string) (transport.TPMCloser, error) {
	if m.closed.Load() {
		return nil, ErrManagerClosed
	}
	m.mu.Lock()
	inst, ok := m.instances[id]
	m.mu.Unlock()
	if !ok {
		return nil, ErrNotRunning
	}
	if inst.mode == ModeQEMU {
		return nil, ErrControlMode
	}
	socket := inst.socket
	return &socketTransport{dial: func() (net.Conn, error) {
		return dialManaged(socket, 0)
	}}, nil
}

// Close stops every vTPM, waits for every stop already in flight to finish,
// and releases the Manager's named-instance lock. The Manager cannot be
// used afterwards, except to stop a vTPM whose process is not known to have
// ended: Close reports each with a *StopError and keeps it, and a later Stop,
// or a later Close, tries again to end it. A later Close reports those that
// still remain, and returns nil once none does.
//
// Close stops one vTPM after another, each in about 10 seconds at most, as
// Stop does, counted from the moment a start in progress when Close was
// called is over; no start begins after that. It takes them all at once, so
// a Stop of one that still waits its turn returns ErrNotRunning although its
// process runs; Status reports its PID until Close has stopped it.
func (m *Manager) Close() error {
	m.closed.Store(true)
	// The map holds tenants and named instances alike: each is stopped by
	// its internal ID, never through the tenant-validating Stop. One a
	// concurrent Stop is already stopping is waited for all the same, and
	// its result is Close's: Close reports every process that is not known
	// to have ended and every failure to record a last exit. All are claimed
	// at once, so no Stop ends one between this list and its turn.
	type ending struct {
		inst    *instance
		attempt *stopAttempt
		claimed bool
	}
	m.mu.Lock()
	all := make([]ending, 0, len(m.instances))
	for _, inst := range m.instances {
		e := ending{inst: inst, attempt: inst.attempt}
		if e.attempt == nil {
			e.attempt, e.claimed = inst.claim(), true
		}
		all = append(all, e)
	}
	m.mu.Unlock()

	var errs []error
	for _, e := range all {
		if e.claimed {
			errs = append(errs, m.finishStop(e.inst, e.attempt))
			continue
		}
		<-e.attempt.done
		errs = append(errs, e.attempt.err)
	}
	m.mu.Lock()
	for _, f := range m.instancesLocks {
		// Closing the descriptor releases its flock, once no named
		// instance's process holds a copy.
		errs = append(errs, f.Close())
	}
	m.instancesLocks = nil
	m.mu.Unlock()
	return errors.Join(errs...)
}

// process is one run of a swtpm process. done is closed when it exits, after
// err holds its exit status, so any number of waiters can observe the exit.
type process struct {
	done      chan struct{}
	err       error
	recordErr error // the failure to record the generation after the exit
}

// childEnvAllowlist names the only variables of the Manager's environment a
// named instance's process receives (a tenant vTPM, which runs as the
// Manager, inherits the whole environment). A daemon may hold credentials
// in its environment (a DNS provider's API keys, a cloud SDK's secrets),
// and a named instance runs as its own user: copying the whole environment
// would hand those credentials across that boundary. swtpm reads no variable to run in
// either control mode (its options, state key and sockets all come from its
// arguments and inherited descriptors), so the list keeps only PATH, for
// any helper the binary or its libraries look up, and TZ, so the
// timestamps in swtpm's log match the daemon's.
var childEnvAllowlist = []string{"PATH", "TZ"}

// childEnv returns the environment of a vTPM process: the allowlisted
// variables the Manager has set, and nothing else. It is never nil, so
// exec.Cmd does not fall back to copying the Manager's environment.
func childEnv() []string {
	env := make([]string, 0, len(childEnvAllowlist))
	for _, name := range childEnvAllowlist {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// spawn starts one swtpm process for inst. It does not wait for the
// process's command socket to accept connections and does not mark inst
// running: the swtpm binary takes some time after the process starts to
// create and bind the socket, so a caller that needs inst.running (and so
// Status and Transport) to mean "ready for a command", not just "the
// process exists", must call awaitReady on the result and set inst.running
// itself once that succeeds -- as Start and supervise's restart both do.
//
// A process returned with an error was killed but is not known to have
// ended: the caller keeps track of it and starts no other for inst.
func (m *Manager) spawn(inst *instance) (*process, error) {
	// The key is unsealed before a named instance's state is checked: the
	// unseal is slow, and the Manager does nothing between the check and
	// swtpm's start but bind the socket, open the state directory and hand
	// it over. While the state is parked its directory and files are the
	// Manager's (0700, 0600, one link each), so the instance's user can open
	// none of them; only a descriptor one of its processes opened before the
	// park, and still holds, can write it (see checkGeneration).
	provided, err := m.keys.StateKey(inst.tenant)
	if err != nil {
		return nil, &StateKeyError{Tenant: inst.tenant, Err: err}
	}
	// The slice StateKey returned is the provider's, which may keep it and
	// return it again at the next start: the Manager never writes it. Its
	// own copy lives only until swtpm has it, and is cleared on every
	// return, after the write to the pipe on success.
	key := bytes.Clone(provided)
	defer clear(key)
	if len(key) != StateKeySize {
		return nil, &StateKeySizeError{Tenant: inst.tenant, Size: len(key)}
	}
	// recKey is cleared here unless a process runs, whose reaper needs it
	// to record the exit and clears it then.
	var recKey []byte
	reaping := false
	defer func() {
		if !reaping {
			clear(recKey)
		}
	}()
	if inst.name != "" {
		recKey = recordKey(key, inst.tenant)
		if err := m.checkGeneration(inst, recKey); err != nil {
			return nil, err
		}
	}

	// The Manager binds the socket and swtpm inherits it: the Manager never
	// dials a socket some other process bound.
	listener, err := m.listen(inst)
	if err != nil {
		return nil, &StartError{Tenant: inst.tenant, Err: err}
	}
	// The child holds its own copy of the listener once it has started.
	defer func() { _ = listener.Close() }()

	keyRead, keyWrite, err := os.Pipe()
	if err != nil {
		return nil, &StartError{Tenant: inst.tenant, Err: err}
	}

	// #nosec G204 -- m.cfg.Binary is resolved and verified once, by
	// resolveBinary in NewManager, to a regular, executable file; this is
	// not a re-search of a tainted PATH value at every Start.
	cmd := exec.Command(m.cfg.Binary, inst.args()...)
	if inst.name != "" {
		// Only a named instance crosses to another user; a tenant vTPM
		// runs as the Manager and inherits its environment as it always
		// has, which a configured Binary wrapper may depend on.
		cmd.Env = childEnv()
	}
	cmd.ExtraFiles = []*os.File{keyRead, listener} // keyFD, listenFD
	cmd.SysProcAttr = runAsAttr(inst.runAs)

	if inst.name != "" {
		// The run is marked in progress, durably, before its user can
		// change the state: a Manager that dies before the exit is recorded
		// leaves the mark, and the next start is refused as an unrecorded
		// exit rather than trusting state nothing vouches for. endRun
		// clears it once the exit is recorded. A start that cannot write
		// it is refused.
		if err := writeMarker(filepath.Join(m.cfg.StateDir, generationsDir), inst.tenant+unrecordedSuffix); err != nil {
			return nil, &StartError{Tenant: inst.tenant, Err: errors.Join(&GenerationError{ID: inst.tenant, Op: "mark", Err: err},
				keyRead.Close(), keyWrite.Close())}
		}
		// swtpm, running as the instance's user, reaches its state through
		// this descriptor (stateFD), opened while the directory is parked.
		stateDir, err := openStateDir(inst.stateDir)
		if err != nil {
			return nil, &StartError{Tenant: inst.tenant, Err: errors.Join(err, keyRead.Close(), keyWrite.Close(), m.clearUnrecorded(inst.tenant))}
		}
		defer func() { _ = stateDir.Close() }()
		// The child also inherits the Manager's locks (after stateFD,
		// unused by swtpm): no other Manager takes this StateDir or RunDir
		// while it runs, also once this Manager has closed its own copies
		// or died. Its user can only release them early, which exposes
		// only its own instance's state.
		cmd.ExtraFiles = append(cmd.ExtraFiles, stateDir)
		cmd.ExtraFiles = append(cmd.ExtraFiles, inst.locks...)
		if err := m.handState(inst); err != nil {
			return nil, &StartError{Tenant: inst.tenant, Err: errors.Join(err, keyRead.Close(), keyWrite.Close(), m.endRun(inst, recKey))}
		}
	}
	if err := cmd.Start(); err != nil {
		var endErr error
		if inst.name != "" {
			endErr = m.endRun(inst, recKey)
		}
		return nil, &StartError{Tenant: inst.tenant, Err: errors.Join(err, keyRead.Close(), keyWrite.Close(), endErr)}
	}
	// The child holds its own copy of the read end; the key is written and
	// the write end closed so swtpm reads exactly the key and then EOF.
	reaping = true
	_, writeErr := keyWrite.Write(key)
	if err := errors.Join(writeErr, keyWrite.Close(), keyRead.Close()); err != nil {
		return m.abandon(inst, cmd, recKey, err)
	}
	return m.reap(inst, cmd.Process, cmd.Wait, recKey), nil
}

// abandon ends the process cmd started for inst, which cannot serve because
// of err, and returns the *StartError. The process is returned with it only
// if it may still run.
func (m *Manager) abandon(inst *instance, cmd *exec.Cmd, recKey []byte, err error) (*process, error) {
	proc := m.reap(inst, cmd.Process, func() error { return waitIgnoringKill(cmd) }, recKey)
	if killErr := m.kill(inst, proc); killErr != nil {
		return proc, &StartError{Tenant: inst.tenant, Err: errors.Join(err, killErr)}
	}
	return nil, &StartError{Tenant: inst.tenant, Err: errors.Join(err, proc.err, proc.recordErr)}
}

// reap makes p inst's current process and waits for its exit with wait, on
// a goroutine that ends with the process. It owns recKey, and clears it
// after the exit is recorded.
func (m *Manager) reap(inst *instance, p *os.Process, wait func() error, recKey []byte) *process {
	inst.procMu.Lock()
	inst.proc = p
	inst.procMu.Unlock()
	inst.pid.Store(int64(p.Pid))

	proc := &process{done: make(chan struct{})}
	go func() {
		defer close(proc.done)
		defer clear(recKey)
		proc.err = wait()
		inst.running.Store(false)
		// Every exit of a named instance, a stop or a crash, parks its state
		// directory and records the generation and the digest of the state
		// the process left, before anyone can start the next process over
		// it.
		if inst.name != "" {
			proc.recordErr = m.endRun(inst, recKey)
		}
	}()
	return proc
}

// awaitReady waits until inst's vTPM answers a command (see probeReady), the
// process exits, the context ends, or limits.ready passes. A probe under way
// at that moment is the last one.
func (m *Manager) awaitReady(ctx context.Context, inst *instance, proc *process) error {
	ctx, cancel := context.WithTimeout(ctx, m.limits.ready)
	defer cancel()
	poll := time.NewTicker(readyPoll)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			return &StartError{Tenant: inst.tenant, Err: ctx.Err()}
		case <-proc.done:
			return &StartError{Tenant: inst.tenant, Err: errors.Join(ErrNotRunning, proc.err)}
		case <-poll.C:
			// A tick waits after every slow probe, and select picks any
			// ready case: the end of ctx is checked on its own.
			if err := ctx.Err(); err != nil {
				return &StartError{Tenant: inst.tenant, Err: err}
			}
			if inst.probe() == nil {
				return nil
			}
		}
	}
}

// readyProbe is TPM2_GetRandom for one byte: the cheapest command a started
// TPM answers.
var readyProbe = []byte{
	0x80, 0x01, // TPM_ST_NO_SESSIONS
	0x00, 0x00, 0x00, 0x0c, // commandSize
	0x00, 0x00, 0x01, 0x7b, // TPM_CC_GetRandom
	0x00, 0x01, // bytesRequested
}

// probeReady reports whether the vTPM at socket answers a command. swtpm
// binds its socket before it decrypts and loads its state, so a successful
// connect alone does not mean the state loaded: under load, a vTPM started
// over state encrypted under another key accepted the connect and only then
// exited. Any response, success or TPM error code, is answered by a TPM whose
// state loaded.
func probeReady(socket string) error {
	return probeReadyOn(net.DialTimeout("unix", socket, readyProbeTimeout))
}

// probeReadyOn is probeReady over the connection conn, or the dial error err.
func probeReadyOn(conn net.Conn, err error) error {
	if err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(readyProbeTimeout)); err != nil {
		return errors.Join(err, conn.Close())
	}
	if _, err := conn.Write(readyProbe); err != nil {
		return errors.Join(err, conn.Close())
	}
	if _, err := readResponse(conn); err != nil {
		return errors.Join(err, conn.Close())
	}
	return conn.Close()
}

// kill terminates inst's current process proc, which failed to become ready,
// and waits up to limits.kill for its exit to be recorded. An error means
// proc may still run, and the caller keeps track of it.
func (m *Manager) kill(inst *instance, proc *process) error {
	err := inst.signal(syscall.SIGKILL)
	if closedWithin(proc.done, m.limits.kill) {
		return nil
	}
	return errors.Join(err, errProcessNotEnded, context.DeadlineExceeded)
}

// supervise waits for inst's process to exit and restarts it with backoff
// until Stop closes inst.stop. A restart is not visible as Running until the
// replacement's command socket is ready, exactly as Start requires for the
// first process.
func (m *Manager) supervise(inst *instance, proc *process) {
	defer close(inst.stopped)
	// recordErr is the failure to record the generation at the last exit of
	// any process of inst. A replacement that became ready records afresh;
	// until then, every way out of the loop reports it.
	var recordErr error
	backoff := minBackoff
	for {
		select {
		case <-inst.stop:
			if proc != nil {
				<-proc.done
				recordErr = proc.recordErr
			}
			inst.stopErr = recordErr
			return
		case <-exitOf(proc):
			if proc != nil {
				recordErr = proc.recordErr
			}
			m.logger.Warn("vTPM exited; restarting",
				slog.String("tenant", inst.tenant), slog.Any("error", exitErr(proc)), slog.Duration("backoff", backoff))
		}

		timer := time.NewTimer(backoff)
		select {
		case <-inst.stop:
			timer.Stop()
			inst.stopErr = recordErr
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)

		next, err := m.spawn(inst)
		if err != nil {
			// If no process is running, next is nil: the next loop iteration
			// waits out the backoff (exitOf(nil) is already closed) and tries
			// again. One that may still run is waited for first.
			m.logger.Error("vTPM restart failed", slog.String("tenant", inst.tenant), slog.Any("error", err))
			inst.setFailure(err)
			proc = next
			continue
		}

		// A client must never observe this restart as Running before the new
		// process's command socket actually accepts connections: Status and
		// Transport are both keyed off inst.running, and a client that acted
		// on "running" the instant the process merely started would dial a
		// socket swtpm has not created yet. readyCtx ends awaitReady early if
		// Stop is called while this wait is outstanding, so stopping never
		// waits out the full readyTimeout.
		readyCtx, cancelReady := stopContext(inst.stop)
		readyErr := m.awaitReady(readyCtx, inst, next)
		cancelReady()
		if readyErr != nil {
			m.logger.Error("vTPM restart failed to become ready",
				slog.String("tenant", inst.tenant), slog.Any("error", readyErr))
			inst.setFailure(readyErr)
			if killErr := m.kill(inst, next); killErr != nil {
				// next may still run: it is supervised as if it had become
				// ready, so nothing replaces it before it has ended.
				m.logger.Error("vTPM restart cleanup failed", slog.String("tenant", inst.tenant), slog.Any("error", killErr))
				proc = next
				continue
			}
			// kill waited for the exit, so its recording is done.
			recordErr = next.recordErr
			select {
			case <-inst.stop:
				inst.stopErr = recordErr
				return
			default:
			}
			proc = nil
			continue
		}

		inst.setFailure(nil)
		recordErr = nil
		inst.running.Store(true)
		inst.restarts.Add(1)
		backoff = minBackoff
		proc = next
	}
}

// stopContext returns a context canceled as soon as stop closes, so a
// restart awaiting its new process's readiness does not outlive Stop. The
// returned cancel must be called once the caller no longer needs the
// context, win or lose, to release the watcher goroutine.
func stopContext(stop <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// closedDone is an already-closed channel: the exit of "no process".
var closedDone = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// exitOf returns the channel that closes when proc exits; for no process it
// is already closed.
func exitOf(proc *process) <-chan struct{} {
	if proc == nil {
		return closedDone
	}
	return proc.done
}

// exitErr returns proc's exit status, or ErrNotRunning when there was no
// process.
func exitErr(proc *process) error {
	if proc == nil {
		return ErrNotRunning
	}
	return proc.err
}

// signal delivers sig to inst's current process. A process that has already
// exited is not an error.
func (i *instance) signal(sig os.Signal) error {
	i.procMu.Lock()
	proc := i.proc
	i.procMu.Unlock()
	if proc == nil {
		return nil
	}
	if err := i.sendSignal(proc, sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

// waitIgnoringKill reaps a process the caller just killed; the "signal:
// killed" exit status is the expected outcome, not an error.
func waitIgnoringKill(cmd *exec.Cmd) error {
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return nil
	}
	return err
}

// validateTenant refuses a tenant ID that cannot safely name a directory
// and socket, or enter swtpm's comma-separated option strings, and one with
// a ':', which only the Manager's own names carry (instancesDir,
// generationsDir, and every InstanceID). These are the only IDs reserved:
// storage.ValidateTenantID refuses ':' as well, so no tenant ID valid there
// is refused here for being reserved.
func validateTenant(tenant string) error {
	if tenant == "" || tenant == "." || tenant == ".." || strings.ContainsAny(tenant, `/\,:`) || reservedID(tenant) {
		return ErrInvalidTenant
	}
	return nil
}

// args returns the swtpm arguments of inst. A ModeServer vTPM serves
// commands on its socket and is initialized by swtpm itself; a ModeQEMU vTPM
// has only the control channel, over which QEMU passes the data channel and
// initializes the TPM.
func (i *instance) args() []string {
	dir := i.stateDir
	if i.name != "" {
		dir = "/proc/self/fd/" + strconv.Itoa(stateFD)
	}
	args := []string{"socket", "--tpm2", "--tpmstate", "dir=" + dir + ",mode=0600"}
	listen := "type=unixio,fd=" + strconv.Itoa(listenFD)
	if i.mode == ModeQEMU {
		args = append(args, "--ctrl", listen)
	} else {
		args = append(args, "--server", listen, "--flags", "not-need-init,startup-clear")
	}
	return append(args, "--key", "fd="+strconv.Itoa(keyFD)+",mode=aes-256-cbc,format=binary", "--log", "level=0")
}

// listenSocket is the socket inst's swtpm binds and readiness probes.
func (i *instance) listenSocket() string {
	if i.mode == ModeQEMU {
		return i.ctrl
	}
	return i.socket
}

// probe reports whether inst's swtpm is ready: a ModeServer vTPM once it
// answers a TPM command, a ModeQEMU vTPM once its control channel answers.
func (i *instance) probe() error {
	if i.mode == ModeQEMU {
		return probeCtrlOn(dialManaged(i.ctrl, readyProbeTimeout))
	}
	return probeReadyOn(dialManaged(i.socket, readyProbeTimeout))
}

// listen binds the socket inst's swtpm serves on (listenSocket) and returns
// the listener as a file for the child to inherit. Whatever stands at the
// path -- a stale socket, or a link -- is removed first. The socket is 0600
// and, for a named instance, owned by its user, so QEMU running as that user
// can connect to a ModeQEMU control channel. The directory it is bound in is
// the Manager's and closed to everyone else while it is bound, so nobody
// connects before the mode is set.
func (m *Manager) listen(inst *instance) (*os.File, error) {
	path := inst.listenSocket()
	if inst.runAs != nil {
		if err := os.Chmod(inst.sockDir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	f, err := l.File()
	if err := errors.Join(err, l.Close()); err != nil {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
		return nil, err
	}
	if err := m.ownSocket(inst, path); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// ownSocket sets the mode and owner of inst's freshly bound socket at path,
// and opens a ModeQEMU instance's socket directory to search by its user.
func (m *Manager) ownSocket(inst *instance, path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if inst.runAs == nil {
		return nil
	}
	if err := os.Lchown(path, int(inst.runAs.UID), int(inst.runAs.GID)); err != nil {
		return err
	}
	if inst.mode == ModeQEMU {
		return os.Chmod(inst.sockDir, 0o711)
	}
	return nil
}

// dialManaged connects to the vTPM socket at path and refuses the connection
// (ErrSocketNotManaged) unless its peer is a listener bound at exactly path:
// a link to another socket, put where the Manager bound its own, reaches a
// listener bound elsewhere and is refused. A timeout of zero means none.
func dialManaged(path string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, err
	}
	if peer := conn.RemoteAddr(); peer == nil || peer.String() != path {
		return nil, errors.Join(fmt.Errorf("%w: %s answers as %v", ErrSocketNotManaged, path, peer), conn.Close())
	}
	return conn, nil
}
