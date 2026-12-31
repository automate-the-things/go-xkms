# Client Configuration

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed notes on where the ACME client GUI's configuration comes from.

The GUI has no Configuration view, and the client router has no `/config` or
`/renewal/*` endpoint. Configuration lives in the client's YAML config file,
which `Config` in `pkg/acme/client/service/config.go:30` loads. The GUI
can add and remove accounts (`POST`/`DELETE /api/v1/accounts`), but only in
the running process: nothing is written back to the file, and a restart loads
the file's accounts again. To keep an account, add it to the file.

The client looks for `~/.trusted-acme-client.yaml`,
`~/.config/trusted-acme-client/config.yaml` and
`/etc/trusted-acme/client-config.yaml`. `ACME_CLIENT_*` environment variables
override keys.

## Top-level keys (`Config`)

| Key | Purpose |
|-----|---------|
| `tenant_id` | Tenant the client acts for |
| `storage` | Where accounts and certificates are stored |
| `xkms` | Key backend |
| `logging` | Logging |
| `challenge` | Solver settings: `http01`, `dns01` (`config.go:277`) |
| `accounts` | Named ACME accounts |
| `certificates` | Named certificate specs |
| `devices` | Named TPM devices for enroll/attest (`DeviceSpec`, `config.go:139`) |

## Certificate spec (`CertificateSpec`, `config.go:84`)

| Key | Purpose |
|-----|---------|
| `account` | Account name to issue under |
| `subject`, `sans` | Names on the certificate |
| `key` | Key parameters |
| `challenge` | Challenge type |
| `valid` | Requested validity |
| `deploy` | Where to write the issued certificate |
| `renewal` | `auto` (bool), `days_before` (int) (`CertRenewalConfig`, `config.go:122`) |
| `cross_signer` | Optional cross-signing |

Renewal is per certificate. There is no global renewal service setting.
`trusted-acme-client service start` runs the automatic renewal.
