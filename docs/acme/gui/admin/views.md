# Admin Views

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed reference for the views in `pkg/acme/web/packages/admin/src/views/`.

Views reach the API through `src/lib/api/admin-api.ts`, mostly via the stores
in `src/lib/stores/`. The paths below are the ones that file calls.

## Dashboard

`Dashboard.svelte` shows CA status and statistics through the `status` store
(`GET /admin/status`, `GET /admin/stats`). It also lists the certificates
expiring within 30 days
(`GET /admin/certificates?expires_days=30&per_page=5`).

## Seal Manager

`SealManager.svelte` shows the barrier's seal state through the shared barrier
API and polls it every 10 s. No host serves `/admin/barrier/*`, so it has no
state to show and its actions fail.

## Certificates

`Certificates.svelte` is a paginated certificate list from the `certs` store
(`GET /admin/certificates`).

## Accounts

`Accounts.svelte` is a paginated ACME account list from the `accounts` store
(`GET /admin/accounts`).

## CA Manager

`CAManager.svelte` shows the root CA status (`GET /admin/status`) and each
tenant's CA status (`GET /api/v1/tenants/{id}/ca-status`). It creates tenant
intermediate CAs (`POST /api/v1/tenants/{id}/intermediate-cas`).

## Orders and Order Detail

`Orders.svelte` and `OrderDetail.svelte` read the `orders` store
(`GET /admin/orders`, `GET /admin/orders/{id}?account_id=...`). The list filters on status and
account ID. The detail call names the order's account, because the server finds
an order only under it.

## Tenants

`Tenants.svelte` lists tenants (`GET /api/v1/tenants/`), filtered on the
go-qrdb status (`active`, `suspended`, `disabled`) when one is selected, and
creates them (`POST /api/v1/tenants/`). The Create Tenant form has four
fields, all required:

- **Tenant ID**: the tenant's unique identifier, for example `acme-corp`
- **Display Name**: the name shown in the list
- **First admin's username**: the user who administers the new tenant
- **First admin's key fingerprint**: the SHA-256 of that user's key, taken
  over its DER SubjectPublicKeyInfo, as 64 hex characters

A field left empty is named in the dialog and nothing is sent. When the server
refuses the create, the dialog stays open and shows the server's reason, which
names the field.

## Tenant Detail

`TenantDetail.svelte` has four tabs:
- **Overview**: tenant information
- **Certificate Authorities**: CA status, plus creating the tenant root CA and
  intermediate CAs (`/api/v1/tenants/{id}/ca-status`, `/root-ca`,
  `/intermediate-cas`)
- **EAB Credentials**: placeholder text only
- **Settings**: placeholder text only

## Audit Log

`AuditLog.svelte` is a paginated audit list (`GET /admin/audit`). It
filters on actor, action, resource and a time range. The desktop router does
not serve this route.

## Connection Settings

`ConnectionSettings.svelte` is read-only. It shows the API base URL from
`getApiBaseUrl()`. The "Connected" indicator is fixed text, and the Test
Connection button does nothing. The sidebar always shows this view.

## Settings

`Settings.svelte` offers the theme choice: Light, Dark or System.

## Unused views

`EABManager.svelte`, `RoleManager.svelte` and `UserManager.svelte` are in the
`views/` directory, but `App.svelte` never imports them, so they are
unreachable.
