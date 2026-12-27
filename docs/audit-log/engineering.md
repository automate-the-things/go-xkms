# Audit Log — Engineering Contract

> **Status: NORMATIVE** · Feature: `audit-log` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/audit`

```go
type Event struct {
	Timestamp  time.Time
	Subject    string
	Action     string
	Resource   string
	ResourceID string
	Outcome    string
	Details    map[string]string
	TenantID   string // the tenant when the context has no identity
}

const (
	OutcomeAllow = "allow"
	OutcomeDeny  = "deny"
)

// Emit writes event to sink. A nil sink is "auditing off" and returns nil.
func Emit(ctx context.Context, sink qrdbsdk.NodeAuditLogger, event *Event) error

// ClientSink returns the audit log of an embedded go-qrdb client as a sink.
func ClientSink(client *qrdbsdk.Client) qrdbsdk.NodeAuditLogger

var ErrNilEvent = errors.New("nil audit event")
```

`pkg/audit` has no sink of its own. The sink is go-qrdb's
`qrdbsdk.NodeAuditLogger` (`Emit`/`Query`/`Close`), and `Emit` maps the product
`Event` onto go-qrdb's `NodeAuditEvent`: `Subject` becomes `Actor`;
`Details["remote_addr"]` becomes `ClientIP`; `Details["role"]` becomes `Role`;
`ResourceID` and every `Details` entry, those two included, become `Attributes`
(`resource_id` and the detail keys). Severity is go-qrdb's; go-xkms keeps no
severity levels of its own in this package. `pkg/audit/audittest` provides the
in-memory `Recorder` and `Failing` sinks for tests.

`ClientSink` (`pkg/audit/client_sink.go`) is for a component that has a go-qrdb
client and no logger of its own. It returns nil when the client is nil or has no
audit log, and its `Close` does nothing, because the client owns the log.

The audit read side is go-qrdb's (`AuditService.QueryAudit`, `audit:read`,
tenant-confined). xkms exposes no query verb on any transport.

## Invariants

- **`Outcome` is `OutcomeAllow` or `OutcomeDeny`.** Nothing else. A third value
  makes every existing query wrong.
- **Denials are logged, always.** A refused operation produces an audit record;
  it does not fail silently into an error return.
- **`Details` never carries secrets.** Key material, PINs, passphrases, share
  bytes, tokens, and certificate private keys are excluded. Details land in
  durable, queryable, exportable storage — treat every value as published.
- **The node closes its sink.** Components receiving a sink never close it;
  `pkg/server` closes only a fallback file logger it created itself.
- **The sink is append-only.** go-qrdb's logger owns chaining and retention;
  go-xkms adds no update or delete path.
- **`Timestamp` is the event time**, set at the operation, not at write time.

- **An emitted event's tenant is normalized, never left empty.**
  `audit.Emit` (`pkg/audit/emit.go`) resolves the tenant from the
  identity on the context, same as the query side, and folds it through
  `qrdbsdk.NormalizeTenantID` before it is stored: no identity, or an identity
  with an empty `TenantID`, becomes `system`. With no identity on the context
  the event's own `TenantID` is used first; it never overrides an identity's
  tenant. Every sink goes through `Emit`, so there is a single place the
  fold has to hold. Without it, an event emitted off a background job or any
  other identity-less path stored `""` — the query side's
  match-everything filter — and no confined query, a system-tenant auditor's
  included, ever saw it (#1134). Events stored before the fix keep their
  stored tenant; there is no rewrite of the existing chain.
- **Concurrency.** go-qrdb's loggers are safe for concurrent use.

## Write-failure policy (issues #688, S2c)

`Emit`'s returned error is never discarded, and every `pkg/audit` write is
fail-closed: a sink error comes back as `*qrdbsdk.AuditGateError`
(`Component` is the event action; `Unwrap()` reaches the cause). The caller
must propagate it and fail the request rather than complete a
security-relevant action that could not be audited. The action may already be
committed (a key created, a certificate revoked) — the policy governs whether
the caller reports success, not whether the side effect is undone.

The one deliberate exception is best-effort emission in `pkg/oidc/credential`,
which logs a warning and proceeds. There is no `NoOpLogger`: a nil sink means
auditing is off and `Emit` returns nil.

The informational/security severity split (`HandleWriteFailure`,
`ClassifyAction`, `metrics.AuditWriteFailuresTotal`) survives only in the two
modules that own a separate vocabulary and sink: `go-xkey/pkg/audit` and
`pkg/acme/audit`. Classification there is a fixed set; **an operation not in
the set defaults to security** — fail-closed for anything nobody reviewed.

### Declared-event coverage

Every event/operation constant a package declares is emitted from at least
one real call site, or is removed with a comment explaining why the
operation does not exist in this codebase (e.g. `xkey`'s
`OpOATHCredentialUpdated`/`OpOATHCredentialAccessed`/`OpOATHCodeValidated`/
`OpOATHCodeInvalid`/`OpTouchEventReceived`, `pkg/acme/audit`'s
`EventCAKeyRotated`).

Issue #766 wired the remaining `SeveritySecurity` events #688 deferred, each
gating the state change it describes — the audit record is written before
the CA persists a certificate/CRL, before the ACME challenge is allowed to
transition to valid, or before the FIDO2/PIN state reaches storage, so a
write failure refuses the operation rather than let a completed action go
unaudited (`pkg/ca/audit.go`'s `CA.emitAudit`; the attestation gate in
`pkg/acme/server/handlers/challenge.go`'s `ChallengeHandler`;
`establishPINLocked` and `storeCredentialWithPolicy` in
`pkg/fido2/authenticator`):

- `pkg/ca` — `CA_INITIALIZED` (`CA.createRootCertificate`,
  `createIntermediateCertificates`, and `initializeAsIntermediate` for
  `NewIntermediateCA`), `CA_CRL_GENERATED` (`generateAndPersistCRL`),
  `CA_CROSS_SIGN` (`ImportXSignedCertificate`). `pkg/ca` cannot import
  `pkg/acme/audit` (ACME depends on `pkg/ca`, not the reverse — `pkg/ca` is
  also embedded by non-ACME callers such as the `xkmsd init` ceremony), so
  these emit through the generic `pkg/audit.Emit`/`Event` (the same
  contract `pkg/seal` and `pkg/api/grpc` already use) with action strings
  `ca_init`/`ca_crl_generate`/`ca_cross_sign`, not through
  `pkg/acme/audit`'s `EventType` enum. A `*ca.Params`/`*ca.MultiIdentityParams`
  caller that wants CA lifecycle events sets `AuditLogger`; `pkg/server`
  wires the server's own audit logger in. `ca_init` is also written by the
  offline root (`pkg/ca/offline_root.go`). The `xkmsd init` ceremony's
  one-shot, fully in-memory bootstrap CA (`cmd/xkmsd/init_ceremony.go`
  `newBootstrapCA`) deliberately leaves `AuditLogger` nil — the ceremony runs before the
  server's audit pipeline exists and nothing that CA does survives the
  process.
- ACME challenge verification — `TPM_ATTESTATION` (a successful `enroll-01`
  challenge) and `ENDORSEMENT_VERIFIED` (a successful `endorse-01`
  challenge), gated in `ChallengeHandler` itself rather than in the
  attesting-verifier closures (`sdk/go/acme.ACMEAttestingVerifiers`): the
  closures have no request-scoped identity/correlation context, and
  `ChallengeHandler` already holds the account, challenge and `s.auditLog`
  the sibling `CHALLENGE_FAILED` gate uses. A successful `device-attest-01`
  challenge emits `DEVICE_ATTESTATION` the same way.
- Endorsement approvals — `ENDORSEMENT_APPROVED` (an approval made with
  `POST /api/v1/tenants/{id}/endorsements`, `TenantHandlers.auditApproval` in
  `pkg/acme/admin/tenant_endorsement.go`), with the approver as the actor. The
  record is on disk before the approval is stored (`FileAuditLogger.Flush`, see
  [ACME audit trail](#acme-audit-trail));
  when it cannot be written the route answers 500 and stores nothing. The success
  record may still reach the disk then, so the route adds a second record with
  the result `failure` and the reason, if the trail takes one. `Flush`
  also returns the error of a queued event that failed to be written before the
  call, or of a failed sync, and keeps returning it: after one lost event no
  approval is stored until the process restarts. When the store then refuses the
  approval, or already holds one of the EK, a second record has the result
  `failure` and the reason. When the store fails without telling whether it
  wrote and the approval is not found on reading it back, that second record's
  reason says that it is unknown whether the approval was stored.
- `pkg/fido2/authenticator` — `OpFIDO2CredentialCreated`
  (`storeCredentialWithPolicy`, the single persist path both `MakeCredential`
  call sites share) and `OpPINSeeded` (`establishPINLocked`, the single path
  both the CTAP `setPIN` wire ceremony and the in-process `SetInitialPIN`
  share). The `Authenticator` takes an `AuditLogger` (its own two-method
  interface, `LogCredentialCreated`/`LogPINSeeded`) via `SetAuditLogger`
  (nil disables it, like `SetPINVerifier`). xkey adapts its audit store with
  `go-xkey/pkg/audit.NewFIDO2Logger`, which records both as `SeveritySecurity`
  under backend `fido2`; `go-xkey/pkg/gui/app.go`'s `PostBarrierUnseal` wires it
  alongside every other service's `SetAuditLogger(auditStore)` call.

The authenticator itself never constructs a logger; every production
entry point that can create a FIDO2 credential or seed a PIN wires one in
explicitly after constructing the `Authenticator` (#804):

- the xKey GUI (`go-xkey/pkg/gui/app.go`, `PostBarrierUnseal` →
  `initializeAuthenticator`) — the shared `audit.BackendStore`, barrier
  encrypted and used by every other GUI service (#803);
- the `xkey fido2` virtual USB device daemon
  (`go-xkey/cmd/xkey/cmd/fido2.go`, `newFIDO2Device`) — `audit.NewSlogLogger`,
  the same slog-backed logger the headless extension-serve daemon already
  used for `AutoFillService`; this daemon has no durable, queryable audit
  store of its own, so its security events land in the structured log stream
  it already writes;
- the headless browser-extension daemon
  (`go-xkey/cmd/xkey/cmd/extension_serve.go`, `initHeadlessAuthenticator` →
  `runExtensionServe`) — the same `audit.NewSlogLogger` instance already
  wired to `AutoFillService`, so both share one audit trail.

The offline token/attestation operator verbs
(`go-xkey/cmd/xkey/cmd/fido2_offline_device.go`'s `newOfflineAuthenticator`,
used by `fido2 init-token`, `fido2 change-so-pin`, and
`fido2 provision-attestation`) construct an authenticator only to drive
`InitializeToken`/`ChangeSOPIN`/attestation provisioning — none of which
reach `establishPINLocked` or `storeCredentialWithPolicy` — so they carry no
audit wiring for these two events; the Security Officer PIN lifecycle they
drive is a separate, already-covered surface (`OpSOPINChanged` etc. in
`pkg/gui/services/pin_service.go`).

## Key-use audit event

Every key-use decision in `pkg/xkms`, allow or deny, including keys with no
policy record, writes one event through `auditKeyUse`
(`pkg/xkms/key_use_audit.go:91`), under the key's tenant:

- `Action` `key_use`, `Resource` `keys`, `ResourceID` the key ID, `Subject`
  the authenticated principal (the local-service subject for an in-process
  caller, `xkms:unauthenticated` when there is no principal), `Outcome` allow or deny, `TenantID` the key's tenant.
- `Details` exactly `tenant`, `backend`, `key_id`, `version` (the version
  actually used), `operation` and `reason` (`allowed`, `policy_denied`,
  `safety_limit`, `key_unavailable`, `version_unavailable`). No other
  attribute is written, so no key material or plaintext reaches the event.
- A batch writes one event per admitted or denied item.
- An error that is not a policy decision, such as a store that cannot be read,
  fails the use and writes no event.

Fail closed: with no sink the use fails with `ErrKeyUseAuditNotConfigured`
(`pkg/xkms/key_use_audit.go:46`); a failed write fails the use.

## Configuration

The sink is go-qrdb's, chosen by composition:

- **Node sink** — when an embedded qrdb node exists, `pkg/server` uses the
  node's audit logger (`embeddednode.NewEmbeddedAuditSink`), so product events
  and go-qrdb's own events share one trail. With `auth.audit.enabled` and
  `auth.audit.path` set it is go-qrdb's hash-chained file logger at that path;
  otherwise it is an in-memory ring of the latest 1024 events
  (`DefaultEmbeddedAuditRingCapacity`, `pkg/embeddednode/embedded_node.go:71`).
- **Host sink** — a program that embeds the server can pass its own logger with
  `server.WithAuditLogger` or `HostNodeConfig.AuditLogger`; the host closes it.
- **File fallback** — with no node, `pkg/server` opens
  `qrdbsdk.NewAuditFileLogger` at `<datastore.path>/audit-events.ndjson`
  (`audit-events.ndjson` in the working directory when no datastore path is
  set), and closes it at shutdown.
- **Off** — a nil sink; `Emit` returns nil.

`xkmsctl` on a local key directory writes its key-use events to its own
hash-chained file, `key-use-audit.log` in `<key dir>.key-use-audit`
(`cmd/xkmsctl/config.go:188-197`). A library caller of `NewEmbeddedService`
passes its sink as `EmbeddedServiceConfig.KeyUseAudit` (`sdk/go/embedded.go:49`).

### ACME audit trail

The ACME server writes its own trail, separate from the go-qrdb sink above,
through `pkg/acme/audit` (xkmsd opens it with `audit.NewFileAuditLogger`,
`cmd/xkmsd/acme.go:226`). It is configured by `acme.audit`
(`ACMEAuditConfig`, `pkg/config/acme.go:340-379`):

| Key | Default (`pkg/config/acme.go:305-329`) |
|---|---|
| `enabled` | on |
| `log_path` | `<data dir>/audit.log` (`ResolveLogPath`, `:389-394`) |
| `max_size_mb` | 100 |
| `max_age_days` | 365 |
| `max_backups` | 10 |
| `buffer_size` | 100 |
| `flush_interval_seconds` | 5 |
| `compress` | off |
| `format` | `json`, the only accepted value (`ErrACMEAuditUnsupportedFormat`, `:59`) |

`FileAuditLogger.Flush` syncs the current log file. A file that the next write
does not fit in is synced before it is rotated out, so its events are on disk
too when `Flush` returns; a sync that fails there fails every later `Flush`. Two
things are not synced: the directory, and with `compress` the compressed copy
that replaces a rotated file.

Turning the trail off while ACME is enabled is a compliance gap
(`pkg/config/config.go:1504-1507`): xkmsd refuses to start
(`cmd/xkmsd/main.go:203-209`) and refuses a reload into it
(`main.go:442-444`). The read side is `GET /admin/audit`
([api.md](api.md#acme-audit-trail)); its queries are bounded by
`pkg/acme/audit/query.go` (page size 25 by default, at most 100, and a
10 000-event window, `:52-59`).

## Persistence

Owned by go-qrdb. Its file logger chains and persists the records; the in-memory
ring keeps none across a restart.

Retention and archival are deployment decisions; this package ships neither a
policy nor a pruner. That is intentional — a KMS that silently discarded audit
records after N days would be worse than one that grows.

## Test strategy

- **Unit** — `pkg/audit/emit_test.go`: a product event reaches go-qrdb's
  logger with its fields and actor, no identity folds onto the system tenant,
  and a sink failure surfaces as `*qrdbsdk.AuditGateError`.

- **Transport** — `pkg/api/rest/handlers_auth_audit_test.go` (PIV login and logout),
  `pkg/api/rest/host_audit_test.go` (`TestNewHostServer_AuditLoggerRecordsRefusal`);
  `pkg/api/grpc/service_authz_test.go` (`TestAuthz_AuthorizeAuditWriteFailureFailsRequest`).
- **Subsystem audit** — `pkg/seal/audit_test.go`, `platform_sealer_test.go`
  (`TestPlatformSealer_{Seal,Unseal}_AuditWriteFailureFailsOperation`);
  `pkg/acme/server/handlers/audit_e2e_test.go` (one test per newly emitted
  ACME event: invalid nonce, invalid signature, challenge failure, account
  deactivation, plus the updated
  `TestAuditTrail_WriteFailureFailsSecurityOperation`), `audit_tcg_test.go`;
  `pkg/acme/server/rate_limiter_audit_test.go`
  (`TestRateLimiter_RecordsEventRateLimitExceeded`).
- **xkey** — `go-xkey/pkg/audit/severity_test.go` (its own severity policy); per-service tests alongside each emitter, e.g.
  `go-xkey/pkg/gui/services/staticpw_service_audit_test.go`,
  `autofill_service_test.go`, `tpm_service_reset_audit_test.go`.
- **#766's newly wired events**, each with a success test (fields), an
  audit-write-failure test (the operation fails and its state is asserted
  absent from the store), and an operation-failure test (the audit gate is
  never reached when the operation is refused before it):
  `pkg/ca/audit_test.go` (`CA_INITIALIZED`/`CA_CRL_GENERATED`/`CA_CROSS_SIGN`,
  asserting on `certStore`/`revocationStore`/`objectStore` directly);
  `pkg/acme/server/handlers/challenge_attestation_audit_test.go`
  (`TPM_ATTESTATION`/`ENDORSEMENT_VERIFIED`, through the real
  `ChallengeHandler`, plus `TestChallengeHandler_HTTP01_NoAttestationEvent`
  pinning the gate's scope to the two TCG challenge types);
  `pkg/api/rest/handlers_auth_audit_test.go` (`auth.login.piv` allow and deny
  outcomes, `auth.logout`); `pkg/fido2/authenticator/cmd_clientpin_audit_test.go`
  (`OpPINSeeded`) and `cmd_makecredential_audit_test.go`
  (`OpFIDO2CredentialCreated`); `go-xkey/pkg/audit/fido2_test.go` (the adapter's
  records and its write-failure error).
- **#804's non-GUI entry points** — one `*_audit_test.go` per production
  entry point that wires `SetAuditLogger`:
  `go-xkey/cmd/xkey/cmd/fido2_audit_test.go` (the `xkey fido2` daemon) and
  `extension_serve_audit_test.go` (the headless extension-serve daemon),
  proving both that the wired logger receives the record and that a failing
  logger refuses the operation, end to end from that entry point.

`handlers_auth_audit_test.go` and `service_authz_test.go` cover the transports:
a login, a logout and an authorization decision are recorded, and the request
fails when the audit write fails. A new route needs its own audit test.

## authz-xkey-uid0 (planned)

The requirement in full behind the `authz-xkey-uid0` row of [SPEC.md](../SPEC.md). It is planned, not built.

- xkey authorizes over go-qrdb's identity and RBAC through go-xkms `sdk/go`'s
  go-qrdb re-export and writes its audit events to go-qrdb's audit store; xkey
  keeps no local authorizer.
- Audit reads are authorized for the go-qrdb identity bound to the request
  context against `audit:read`; a missing authorizer, a missing identity or a
  denial refuses with a typed error; the uid-0 `IsAdmin` is removed (#1605).
- Its audit store is `QRDBStore` over go-qrdb's audit sink: the in-process
  ring at start-up and, once the data dir opens with the barrier unsealed,
  `BarrierSink`, which hash-chains each record over its plaintext and persists
  it through the barrier, so the audit trail is sealed under the barrier key
  at rest; with no barrier nothing is persisted.
- Open decision: the production GUI never gets an enabled authorizer or
  identity; `initLocalKeyStore` builds the service through `AutoInitialize`
  (no RBAC authorizer) and the Wails context binds no go-qrdb identity, so the
  desktop app refuses every audit read, until the identity the desktop user
  carries is decided (signed-in go-qrdb user or a local system identity).

Test once decided:

- An authorized audit read through App init.

Parent: `authz-tenant-iam`.

Seams: consumes go-qrdb (identity, RBAC, audit store) through go-xkms
`sdk/go`'s go-qrdb re-export.

## Observability

The audit log **is** the observability surface for this feature; it does not get
its own. The thing worth monitoring is audit-write failures — a logger that
starts erroring is losing evidence, and that is an incident whether or not the
operations themselves still work.
