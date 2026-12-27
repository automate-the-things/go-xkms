# Init Ceremony — User Guide

> **Status: NORMATIVE** · Feature: `init-ceremony` · Repo: `go-xkms` · Last verified: 2026-12-27

## Bootstrap a new server

1. Write `xkmsd.yaml` (storage, seal strategy, relying party) with
   `datastore.path` set to the durable directory, the same one step 2 passes
   as `--data-dir` (here `/var/lib/xkms`), so `xkmsd init` and `xkmsd run`
   share one datastore and `xkmsd run` accepts the administrator's
   certificate (the ceremony root init wrote joins its client CAs).
   `datastore.path` is required; `--data-dir` only names the directory init
   writes its files to.
   The shipped `configs/xkmsd.yaml` serves only the Unix socket on a loopback
   `server.host`; clients bootstrap over REST, so open the REST listener on
   every interface and name the certificate after the host clients dial:

   ```yaml
   server:
     host: ""            # all interfaces: loopback for step 6, the network for clients
     rest_port: 8443
   protocols:
     rest: true
   tls:
     server_cn: kms.example.com   # the client-facing name; the CA-issued certificate carries it
   barrier:
     sealed_window_allow_remote: true   # the sealed node may serve its unseal window on this host
   ```

   The shipped barrier is `passphrase`, which never auto-unseals, so the
   daemon starts sealed and first serves its sealed window on
   `server.host`. A sealed node refuses a non-loopback `server.host` unless
   `barrier.sealed_window_allow_remote` is set, and binding loopback for the
   ceremony then switching to all interfaces does not help: every restart
   seals the node again. The risk of the setting: while the node is sealed,
   the window's init verbs (barrier status, initialize, unseal) are
   unauthenticated, so anyone who reaches the listener sees the barrier
   status and can race the operator's unseal. Restrict the listener to a
   trusted management network (firewall) whenever the node is sealed. To
   keep the window loopback-only instead, use a hardware strategy
   (`barrier.strategy: tpm2` or `pkcs11`), which unseals unattended.

   Step 6 reads the certificate over loopback (`127.0.0.1:8443`) on the
   server host; clients reach the same listener as
   `https://kms.example.com:8443`.
2. Run `xkmsd init` with the Security Officer PIN and the factors the
   administrator will log in with:

   ```bash
   xkmsd init --config xkmsd.yaml --data-dir /var/lib/xkms \
     --so-pin "$XKMS_SO_PIN" --admin-factor mtls
   ```

   With a `passphrase` barrier the Security Officer PIN is also the
   passphrase init unseals the node with. Keep it: every later unseal needs it.

3. Keep `/var/lib/xkms/ca-bundle.pem` (the bundle init writes under
   `--data-dir`) on the server: it is the client-authentication root the
   administrator's client certificate chains to, not a server-trust anchor,
   and `/var/lib/xkms/spki-pin.txt` is the pin of that ceremony root. The
   ceremony CA key is gone when init exits.
4. Keep `admin-key.pem` private; it is the administrator's mTLS credential.
5. Start the daemon: `xkmsd --config xkmsd.yaml`. With a `passphrase`
   barrier it waits sealed: unseal the node through go-qrdb's barrier
   surface (see [After a restart](#after-a-restart)) before step 6.
6. Give clients the running server's trust material. In a shell on the
   server host (the trusted administrative channel), take the TLS
   certificate the daemon serves, compute its pin and distribute the pin out
   of band. Take it from the daemon's own listener over loopback, not from a
   file: with a CA configured (the shipped config; xkmsd refuses to start
   without one) the daemon serves the certificate its CA issued for
   `tls.server_cn` in preference to `tls.cert_file` (the file is only a
   fallback when that certificate cannot be loaded), so a pin read from the
   file names a key the server does not present. Never take the pin from a
   certificate fetched from another machine: whoever intercepts that
   connection would choose the pin every client trusts.

   ```bash
   # on the server host
   openssl s_client -connect 127.0.0.1:8443 -servername kms.example.com </dev/null | openssl x509 > kms.crt
   xkmsctl bootstrap spki show-pin --cert-file kms.crt   # PIN = the printed pin
   ```

   Each client then fetches the server's bundle from `/v1/ca/bootstrap`,
   pinned to that pin (see [Trust Bootstrap](../trust-bootstrap/user.md)).
   On the client:

   ```bash
   xkmsctl bootstrap auto --server-url https://kms.example.com:8443 \
     --spki-pin "$PIN" --bundle-path /v1/ca/bootstrap --bundle-output ca-bundle.pem
   ```

## Adding a security key

Set `webauthn.rp_id` in `xkmsd.yaml` to the host name the console is opened at,
then pass `--admin-factor fido2` (and `--passkey-pin-stdin` if the key has a
PIN). The passkey works only for that name, so the server must run with the
same `webauthn.rp_id`. When it is empty, init refuses before anything is
changed.
With several keys attached, select one with `--passkey-device`. A missing key
fails before anything is changed, so retrying is safe.

## After a restart

A software (`passphrase`) barrier does not auto-unseal; unseal the node through
go-qrdb's barrier surface. Hardware strategies (`tpm2`, `pkcs11`) unseal
unattended.

## Holders and quorum

Holder enrolment and Shamir/quorum custody are go-qrdb's ceremony; consult the
go-qrdb documentation. xkms does not wrap it.
