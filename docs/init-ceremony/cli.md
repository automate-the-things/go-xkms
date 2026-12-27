# Init Ceremony — CLI

> **Status: NORMATIVE** · Feature: `init-ceremony` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsd`. Command: `xkmsd init`. Source: `cmd/xkmsd/init.go`.

`xkmsctl init`, `xkmsctl ceremony` and `xkmsctl barrier` no longer exist; the
holder/quorum ceremony is go-qrdb's own surface, served by the node.

| Flag | Meaning |
|---|---|
| `--config` | Daemon configuration file (default `/etc/xkms/xkmsd.yaml`) |
| `--so-pin` | Security Officer PIN (required; `XKMS_SO_PIN`) |
| `--barrier-strategy` | `passphrase`, `pkcs11`, `tpm2`, `awskms`, `gcpkms`, `azurekv`, `vault` (default `passphrase`) |
| `--data-dir` | Directory for the public artifacts |
| `--admin-factor` | Login factor to enroll; repeatable or comma-separated (`mtls`, `fido2`; default `mtls`) |
| `--passkey-device` | Pick one FIDO2 authenticator when several are attached |
| `--passkey-pin-stdin` | Read the authenticator PIN from standard input |

```bash
xkmsd init --config /etc/xkms/xkmsd.yaml --data-dir /var/lib/xkms \
  --so-pin "$XKMS_SO_PIN" --admin-factor mtls
```

Outputs in `--data-dir`: `ca-bundle.pem`, `spki-pin.txt`, `admin-cert.pem`,
`admin-key.pem`. Exit code 0 on success, 1 on any failure. `ca-bundle.pem` is
the root of the administrator's certificate, for client authentication only,
and `spki-pin.txt` is that root's pin; neither verifies the server's
certificate.

Init issues no server certificate and takes no name for one. `xkmsd run` issues
it for `tls.server_cn` and `tls.extra_sans` in the configuration file.
