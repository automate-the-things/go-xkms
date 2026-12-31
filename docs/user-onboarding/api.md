# User Onboarding (Enrollment Invitations) — API

> **Status: NORMATIVE** · Feature: `user-onboarding` · Repo: `go-xkms` · Last verified: 2026-12-27

## Transport coverage

| Capability | REST | gRPC | Unix (gRPC) | QUIC | MCP | Embedded |
|---|---|---|---|---|---|---|
| `CreateUser` (mints the invitation) | yes | yes | yes | yes | yes | yes |
| `GetInvite` (metadata lookup) | yes | yes | yes | yes | excluded (see below) | yes |
| `BeginInviteRegistration` / `FinishInviteRegistration` (FIDO2) | yes | yes | yes | yes | excluded (see below) | yes |
| `ActivateInvitePIV` | yes | yes | yes | yes | excluded (see below) | yes |

`CreateUser` is pre-existing shared surface (`transport.XKMSServicer`); its
request/response were extended (`InviteTTLSeconds`, `Invite`) and that
extension reaches every transport — see `pkg/api/grpc/proto/xkmsv1/xkms.proto`
`CreateUserRequest.invite_ttl_seconds` / `UserResponse.invite`.

Invite **redemption** (`GetInvite`, the FIDO2 ceremony pair,
`ActivateInvitePIV`) is composed surface too: `InviteServicer` /
`InviteService` in `pkg/api/transport/{servicer,client}.go`, embedded into
`transport.XKMSServicer` / `transport.Client`. Every transport that serves it
gives the same opaque errors this doc describes for REST.

**Who may call it.** The REST routes, and QUIC which reuses them, are public:
an invitee holds no credential yet. The gRPC and Unix RPCs are not. Each one
names its own permission (see "gRPC / Unix"), so the caller must be
authenticated and hold it. An invitee with no credential redeems over REST or
QUIC.

**MCP exclusion.** `BeginInviteRegistration`/`FinishInviteRegistration` are
NOT exposed as MCP tools (`pkg/api/transport/mcp/transport.go` returns
`ErrIdentityCeremonyExcluded` for both). This is the exact go-xkms#193
decision already applied to `BeginRegistration`/`FinishRegistration`: MCP
holds no state to correlate a Begin call with its matching Finish call, and
an agent-facing tool surface must not mint sessions or enroll credentials.
`GetInvite` and `ActivateInvitePIV` are single calls, but xkmsd does not
serve them as MCP tools either: anonymous on go-qrdb's MCP host they would
run without the auth rate limiter the REST routes sit behind, so the MCP
transport returns `ErrInviteRedemptionExcluded` for both and
`pkg/apimodule/module_mcp.go` (`mcpUnservedPublicMethods`) keeps them off the
public tool set.

Server-side, gRPC and Unix share one implementation
(`pkg/api/grpc/service_invite.go`, registered on `KeystoreService`, which
the Unix transport dials over a Unix listener exactly as it does for every
other RPC). QUIC has no separate server package; it reuses REST's HTTP
handlers directly over HTTP/3, so the REST section below is also the QUIC
contract. See this feature's `cli.md` for `xkmsctl user invite redeem`, the
CLI's redemption path over its default transport.

Every `KeystoreService` RPC carries an `option (qrdb.v1.permission)`, the four
invitation RPCs included. `pkg/api/grpc/authz_proto_option_test.go` pins this:
`TestRPCPermissions_NoRPCIsUnannotated` refuses an RPC without one, and
`TestInterceptorOnlyRPCs_EachHoldsItsOwnPermission` checks that each invitation
RPC holds a permission no other RPC uses.

## REST

All four routes are public (`RouteAuthPublic`, `GroupInvite`) — there is no
credential yet to authenticate a request with — and sit behind the login
rate limiter, matching the WebAuthn ceremony routes.

### `GET /api/v1/invites/{tenant_id}/{token}`

Returns still-usable invitation metadata.

```json
{
  "email": "invitee@example.com",
  "display_name": "Invitee",
  "expires_at": "2026-09-30T12:00:00Z",
  "methods": ["webauthn", "piv"]
}
```

404 (`{"error":"invite_unusable","message":"invite: link is not valid",...}`)
for an absent, expired, or already-redeemed token — the same response for
all three (see `architecture.md` "Opacity").

### `POST /api/v1/invites/{tenant_id}/{token}/fido2/begin`

No request body. Returns the WebAuthn registration ceremony:

```json
{"session_id": "...", "options_json": "{\"publicKey\":{...}}"}
```

`options_json` is a JSON-encoded `protocol.CredentialCreation` — unmarshal
it, take `.publicKey`, and drive it through `navigator.credentials.create()`
or an SDK authenticator adapter exactly as the ordinary registration
ceremony (`pkg/webauthn/http`) is driven. 404 `invite_unusable` for a bad
token; 503 if WebAuthn is not configured on this server.

### `POST /api/v1/invites/{tenant_id}/{token}/fido2/finish`

```json
{"session_id": "...", "attestation_json": "{...}"}
```

`attestation_json` is the authenticator's raw `PublicKeyCredential`
attestation response JSON. On success:

```json
{"user_id": "42"}
```

400 for a missing `session_id`/`attestation_json`; 404 `invite_unusable` for
a bad or already-redeemed token, for a session that belongs to another
account, and for an account that is no longer pending. An attestation that
cannot be parsed or verified, and a session that is unknown or expired, answer
500 with a generic message. The invitation is not spent, so the invitee can
begin the ceremony again.

### `POST /api/v1/invites/{tenant_id}/{token}/piv/activate`

```json
{"cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"}
```

On success, the same `{"user_id": "42"}` shape. 400 for a missing/malformed `cert_pem` (`ErrPIVCertDecode`); 422 for a
certificate that does not chain to the CA's trust pool (`ErrPIVCertRejected`
— reported with detail, since the caller's own certificate is not a secret);
404 `invite_unusable` for a bad token; 503 if no CA is configured.

## gRPC / Unix

`KeystoreService` (`pkg/api/grpc/proto/xkmsv1/xkms.proto`) carries the same
four RPCs. Each needs the permission named beside it:

- `GetInvite(GetInviteRequest{tenant_id, token}) → GetInviteResponse{email, display_name, expires_at, methods}` — `keys:invite_get`
- `BeginInviteRegistration(BeginInviteRegistrationRequest{tenant_id, token}) → BeginInviteRegistrationResponse{session_id, options_json}` — `keys:invite_begin_registration`
- `FinishInviteRegistration(FinishInviteRegistrationRequest{tenant_id, token, session_id, attestation_json}) → FinishInviteRegistrationResponse{user_id}` — `keys:invite_finish_registration`
- `ActivateInvitePIV(ActivateInvitePIVRequest{tenant_id, token, cert_pem}) → ActivateInvitePIVResponse{user_id}` — `keys:invite_activate_piv`

Errors map to gRPC status codes the same way REST maps them to HTTP status:
`ErrInviteUnusable` → `NotFound`; a PIV cert decode failure →
`InvalidArgument`; a PIV cert the CA's trust pool rejects →
`FailedPrecondition`; nothing configured → `Unavailable`; an empty token,
session ID, attestation or certificate → `InvalidArgument`; anything else →
`Internal`
(`pkg/api/grpc/service_invite.go` `invitationErrorStatus`). The Unix
transport dials the identical `KeystoreService` over a Unix-socket
listener, so it has the same RPCs, permissions and error mapping.

## MCP

xkmsd's unified MCP server does not serve `invite.get` or
`invite.pivActivate` as tools (see the MCP exclusion above); redeem over REST
or gRPC. The JSON-RPC method surface in `pkg/api/mcp` still registers both
with `handlePublic` (`pkg/api/mcp/server.go`), taking and returning the same
`transport.GetInviteRequest`/`Response` and
`transport.ActivateInvitePIVRequest`/`Response` shapes as every other
transport. Errors map to JSON-RPC codes the same way: `ErrInviteUnusable` →
not-found; a PIV cert error → invalid-params; nothing configured →
internal-error (`pkg/api/mcp/handlers_invite.go` `mapInviteError`).

`invite.beginRegistration` / `invite.finishRegistration` do not exist. The SDK
client's `GetInvite` and `ActivateInvitePIV` return
`ErrInviteRedemptionExcluded` when dialed over MCP, and the SDK client's `BeginInviteRegistration`/`FinishInviteRegistration` return
`ErrIdentityCeremonyExcluded` when dialed over MCP
(`pkg/api/transport/mcp/transport.go`), the same behavior
`BeginRegistration`/`FinishRegistration` already have on this transport.

## `CreateUser` (extended)

`POST /api/v1/users/` — request gains `invite_ttl_seconds` (optional
override, seconds); response becomes `{"user": {...}, "invite": {...}}`
where `invite` is present only for an account with an email login key
(`without_email_login_key: false`, the default):

```json
{
  "user": {"id": "42", "username": "alice", "email": "alice@example.com", "enabled": false, ...},
  "invite": {
    "token": "b64url-secret",
    "url": "https://kms.example.com/ui/#/invite/acme/b64url-secret",
    "expires_at": "2026-09-30T12:00:00Z"
  }
}
```

The same shape is carried by every transport's `CreateUser` (gRPC
`UserResponse.invite`, MCP `user.create`'s JSON-RPC result, the embedded SDK,
QUIC). `enabled` is `false` on this response for an invited account: it is
`LifecyclePending`, not yet active.

## Tenant relying party (go-xkms#2319)

`BeginInviteRegistration` and `FinishInviteRegistration` enrol through the
relying party of the invitation's `tenant_id`, which `XKMSService.webauthnFor`
resolves (`pkg/xkms/service.go:536`). The passkey therefore belongs to the
tenant's account, and a login on that tenant (`tenant_id`, `X-Tenant-Id` or a
`tenant_hosts` host; see [webauthn/api.md](../webauthn/api.md)) mints a token
that carries the tenant.
