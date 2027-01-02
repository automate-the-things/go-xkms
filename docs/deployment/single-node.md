# One xkmsd on one Linux host

> **Status: REFERENCE** · Last verified: 2026-12-23
> Scope: install, first start, restart and unseal of one `xkmsd` from the files of a release.

Run every command as root, in one shell. `TestSingleNodeInstall`
(`test/integration/initceremony`) runs the marked blocks of this page as they are written.

## 1. Download

You need a Linux host with systemd, OpenSSL 3 (`libcrypto.so.3`) and `curl`, on amd64 or arm64. Set `VERSION`
to the release, without its `v`:

<!-- run: download -->
```bash
VERSION=<version>
ARCH=$(uname -m | sed -e s/x86_64/amd64/ -e s/aarch64/arm64/)
mkdir xkms-install && cd xkms-install
for f in "xkmsd-$VERSION-linux-$ARCH" "xkmsctl-$VERSION-linux-$ARCH" \
	install.sh xkmsd.service xkmsd-single-node.yaml checksums.txt; do
	curl -fsSLO "https://github.com/jeremyhahn/go-xkms/releases/download/v$VERSION/$f" ||
		{ echo "the download of $f failed, nothing after it is downloaded" >&2; break; }
done
```

Releases carry `install.sh`, `xkmsd.service` and `xkmsd-single-node.yaml` from the next release on. An older
release has none of them and cannot be installed with this page.

For the FIPS build, download the two binaries with `-fips` at the end of the name instead.

## 2. Install

<!-- run: install -->
```bash
for f in xkmsd-*-linux-* xkmsctl-*-linux-* install.sh xkmsd.service xkmsd-single-node.yaml; do
	awk -v f="$f" '$2 == f { print; n++ } END { exit n != 1 }' checksums.txt ||
		echo "$f: not downloaded, or not in checksums.txt" | tee /dev/stderr
done | sha256sum --strict -c && bash install.sh
```

Every file that is installed must be here and match its line in `checksums.txt`. Nothing is installed otherwise:
download the file it names again. The script installs `xkmsd` and
`xkmsctl` in `/usr/bin`, the service unit, the `xkms` user, the empty data directory `/var/lib/xkms` and the
configuration `/etc/xkms/xkmsd.yaml`. A configuration that is already there is kept.

## 3. Choose the barrier

The barrier encrypts the node's store: its keys, secrets and records. Its strategy cannot be changed after step 4.
Two private keys in `/var/lib/xkms` are files beside the store, which the barrier does not encrypt. Only their file
mode, `0600` for the `xkms` user, protects them:

| File | Written by | What to do |
|---|---|---|
| `admin-key.pem`, the first administrator's key | `xkmsd init` | move it off the host ([step 4](#4-initialize)) |
| `unified-tls/key.pem`, the TLS key a sealed node serves with | the first start | leave it: the node reads it at every start |

The certificates beside them, `spki-pin.txt` and `feature-activations.json` hold no secret.

| Strategy | After a restart of the service or the host |
|---|---|
| `passphrase` (default) | the node waits until you unseal it ([step 7](#7-unseal-after-a-restart)) |
| `tpm2` | the node unseals itself with the TPM of this host |

For `tpm2` the host needs a TPM 2.0 at `/dev/tpmrm0`, and the `xkms` user must be able to open it: `install.sh`
adds the user to the `tss` group when that group exists. `xkmsd init` does not provision a hardware TPM, and refuses
one that lacks a key it needs. Two commands of the separate xkey program create the keys, in this order:

1. `xkey tpm provision` creates the endorsement key, the shared storage root key and the initial attestation key.
2. `xkey tpm srk enroll` creates the platform storage root key under a user PIN you choose. The node's keys are
   created under this key.

The node opens the platform storage root key without that PIN, as long as the platform PCRs (7 and 11 of the SHA-256
bank by default, the same set for xkey and `xkmsd`) read as they did when the key was enrolled. After a change to one
of them, by a firmware or boot change for example, the TPM refuses and the node stays sealed; `xkmsd` has no setting
that gives the barrier the PIN.

The tests of this page run against a software TPM; a hardware TPM is untested. Then:

<!-- run: tpm2 -->
```bash
sed -i '/^barrier:$/,/^[a-z]/ s/^  strategy: "passphrase"$/  strategy: "tpm2"/' /etc/xkms/xkmsd.yaml
sed -n '/^barrier:$/,/^[a-z]/p' /etc/xkms/xkmsd.yaml | grep -x '  strategy: "tpm2"' >/dev/null || {
  echo '/etc/xkms/xkmsd.yaml: the barrier strategy is not tpm2: set it by hand before the next step' >&2
  false
}
```

## 4. Initialize

Choose the Security Officer PIN. With the `passphrase` barrier it is also the secret that unseals the node: a node
whose PIN is lost cannot be opened again.

<!-- run: init -->
```bash
read -rsp 'Security Officer PIN: ' XKMS_SO_PIN
export XKMS_SO_PIN
runuser -u xkms -- xkmsd init --config /etc/xkms/xkmsd.yaml --data-dir /var/lib/xkms --hostname localhost
```

`xkmsd init` runs once. It writes the first administrator's credential, `admin-cert.pem` and `admin-key.pem`, to
`/var/lib/xkms`. Whoever has that key administers the node. Steps 6 and 7 read it from there: move it off the host
when you have finished them, and bring it back only for the time you administer the node.

## 5. Start

<!-- run: start -->
```bash
systemctl enable --now xkmsd
```

With the `passphrase` barrier, unseal the node now with the command of [step 7](#7-unseal-after-a-restart).

## 6. Use it

`xkmsctl` reaches the node over its Unix socket with the administrator's credential. `curl` waits here until the
node is ready, with the certificate of its own CA, which `ca-bundle.pem` verifies; a sealed node serves `cert.pem`:

<!-- run: client -->
```bash
xk() {
	xkmsctl --server unix:///run/xkms/xkms.sock --tls-ca /var/lib/xkms/unified-tls/ca-bundle.pem \
		--tls-cert /var/lib/xkms/admin-cert.pem --tls-key /var/lib/xkms/admin-key.pem "$@"
}
curl -fsS -o /dev/null --retry 60 --retry-delay 1 --retry-all-errors \
	--cacert /var/lib/xkms/unified-tls/ca-bundle.pem https://localhost:8443/health/ready
xk status
```

Generate a key, then store a password in your personal vault. The vault has its own passphrase; the first
`enroll` prints a recovery code, which is not shown again.

<!-- run: use -->
```bash
xk key generate signing-1 --key-type signing --key-algorithm ecdsa
read -rsp 'Vault passphrase: ' VAULT_PASSPHRASE
printf %s "$VAULT_PASSPHRASE" | xk password vault enroll --passphrase -
read -rsp 'Password to store: ' WIKI_PASSWORD
printf %s "$WIKI_PASSWORD" | xk password add wiki --username alice --password -
```

## 7. Unseal after a restart

A node with the `tpm2` barrier needs nothing here. A node with the `passphrase` barrier serves only its barrier
routes, on `localhost`, until this command, with the Security Officer PIN in `XKMS_SO_PIN` as in step 4:

<!-- run: unseal -->
```bash
printf '{"secret":"%s"}' "$(printf %s "$XKMS_SO_PIN" | base64 -w0)" |
	curl -fsS --retry 60 --retry-delay 1 --retry-connrefused --cacert /var/lib/xkms/unified-tls/cert.pem \
		-H 'Content-Type: application/json' --data-binary @- https://localhost:8443/v1/barrier/unseal
```

It prints nothing when the node is unsealed. A node nobody unseals for 15 minutes exits, and systemd starts it
again, still sealed.

Your vault locks at every restart, whatever the barrier. Open it to read your entries:

<!-- run: read-back -->
```bash
xk key get signing-1
printf %s "$VAULT_PASSPHRASE" | xk password unlock --passphrase -
xk password get wiki
```

## If it does not start

`journalctl -u xkmsd` has the reason. Barrier strategies and their recovery:
[sealing-and-barrier](../sealing-and-barrier/user.md); the ceremony: [init-ceremony](../init-ceremony/user.md).
