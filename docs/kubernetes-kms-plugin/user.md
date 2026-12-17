# Kubernetes KMS plugin — User Guide

> **Status: NORMATIVE** · Feature: `kubernetes-kms-plugin` · Repo: `go-xkms` · Last verified: 2026-12-17

`xkms-kubernetes-kms` serves the Kubernetes KMS v2 interface on a Unix socket. The API server's data-key seed is encrypted and decrypted under a tenant key in go-xkms; the key never leaves go-xkms. It protects Secrets at rest in etcd only: a cluster administrator can still read a Secret through the API.

## Get the binary

Each release ships `xkms-kubernetes-kms-<version>-linux-<arch>` with its `.sha256`. To build it from source:

```
make build-kubernetes-kms
```

It is built with the `kubernetes` build tag; `xkmsd` and `xkmsctl` link no Kubernetes package.

## Create the key

The plugin's client certificate decides the tenant: the key must be in that tenant. Use an AEAD key:

```
xkmsctl key generate cluster-kek --key-type symmetric --algorithm aes256-gcm
```

Set no usage limit on this key. The API server asks for a new seed at every start and every rotation, and a key that has reached its limit stops the API server.

## Configure the plugin

One YAML file, passed with `-config`:

```yaml
server: "xkms.example.internal:8443"   # xkmsd's gRPC listener
tls:
  cert: "/etc/xkms-kms/client.pem"      # the client certificate names the tenant
  key: "/etc/xkms-kms/client-key.pem"
  ca: "/etc/xkms-kms/ca.pem"            # the CA of xkmsd's server certificate
backend: ""                             # empty: the server's only backend
encrypt_key: "cluster-kek"              # the key that encrypts (and decrypts)
decrypt_keys: []                        # older keys that may still decrypt
socket: "/var/run/xkms-kms/kms.sock"
timeout: "10s"                          # one call to go-xkms; empty is 10s
```

```
xkms-kubernetes-kms -config /etc/xkms-kms/config.yaml
```

The socket is created with mode 0600. A stale socket left by a stopped plugin is removed; a socket another process still serves is refused. The plugin stops on SIGTERM or SIGINT.

The plugin reaches only its own tenant's keys: a key of another tenant answers as if it did not exist.

## Configure the API server

The supported minors are 1.36 and newer.

### A new cluster, or one this configuration already reads in full

Make the plugin the only provider for Secrets in the API server's `--encryption-provider-config` only on a new cluster, or on one whose every stored Secret this exact configuration already reads: each record starts with `k8s:enc:kms:v2:xkms:` and opens under the plugin configuration you will run (check it with the scan in step 4 below, given that configuration: it decrypts the sealed seed of every record in go-xkms, since a record under a key the configuration no longer names carries the same prefix). In every other cluster follow the staged migration: a provider removed from the list can no longer read the Secrets it stored, not even to rewrite them.

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: xkms
          endpoint: unix:///var/run/xkms-kms/kms.sock
          timeout: 10s
```

Secrets are stored with the prefix `k8s:enc:kms:v2:xkms:`.

### A cluster with existing Secrets

An API server reads a stored Secret only through a provider in its list, and it writes with the first one. The providers the cluster has now (`identity` for plaintext, or `aescbc`, `secretbox` or another `kms` provider, whose name must differ from `xkms`) must stay in every list until every Secret is rewritten and verified. Migrate in stages, and finish each stage on every API server before the next one starts, so no API server writes a Secret a peer cannot read:

1. Add the plugin as a read fallback. Keep the current providers first, unchanged, and put the plugin after them. Restart every API server with (here `identity` stands for the current providers):

   ```yaml
   apiVersion: apiserver.config.k8s.io/v1
   kind: EncryptionConfiguration
   resources:
     - resources:
         - secrets
       providers:
         - identity: {}   # the current providers, still the writer
         - kms:
             apiVersion: v2
             name: xkms
             endpoint: unix:///var/run/xkms-kms/kms.sock
             timeout: 10s
   ```

   Every API server can now read what the plugin seals, and none writes with it yet.

2. Only when every API server runs the list of step 1, put the plugin first, so it seals every write, and keep the current providers after it, so the Secrets they stored still read. Restart every API server with:

   ```yaml
       providers:
         - kms:
             apiVersion: v2
             name: xkms
             endpoint: unix:///var/run/xkms-kms/kms.sock
             timeout: 10s
         - identity: {}   # temporary: reads the old Secrets until they are rewritten
   ```

3. Rewrite every Secret, so each is sealed by the plugin:

   ```
   kubectl get secrets --all-namespaces -o json | kubectl replace -f -
   ```

4. Verify the records in etcd: every key under `/registry/secrets/` must start with `k8s:enc:kms:v2:xkms:` and its sealed seed must open under the plugin configuration you will keep. The prefix alone proves neither: a record sealed under a key the configuration does not name carries the same prefix. `xkms-kubernetes-kms -check-stored` reads the listing, decrypts every record's seed in go-xkms under the configuration it is given, names each record that fails, and serves nothing. A listing or a read that fails proves nothing, so the scan stops on any failed command and counts the records against the Secrets the API serves. Save it as `check-sealed.sh` and run it as `sh check-sealed.sh <plugin config>`, with `etcdctl` set up with the API server's etcd client certificate, `kubectl` as a cluster administrator, and the plugin configuration the API servers will run (its `encrypt_key` and `decrypt_keys`). A second argument, a `key_id`, also requires every record to be sealed under it:

   ```sh
   #!/bin/sh
   set -u
   config=${1:?usage: sh check-sealed.sh <plugin config> [key_id]}
   want=${2:-}
   scan=$(mktemp -d) || exit 1
   trap 'rm -rf "$scan"' EXIT
   fail() { echo "scan failed: $1: keep the fallback providers and keys"; exit 1; }
   etcdctl get /registry/secrets/ --prefix -w json > "$scan/records" || fail "cannot list etcd"
   kubectl get secrets --all-namespaces -o name > "$scan/names" || fail "cannot list Secrets"
   xkms-kubernetes-kms -config "$config" -check-stored "$scan/records" ${want:+-want-key-id "$want"} 2> "$scan/check"
   rc=$?
   cat "$scan/check"
   [ "$rc" -eq 0 ] || fail "records this configuration cannot read, or not under $want"
   n=$(sed -n 's/^check complete: \([0-9]*\) records.*/\1/p' "$scan/check")
   [ -n "$n" ] || fail "no check result"
   want_n=$(wc -l < "$scan/names")
   [ "$n" -eq "$want_n" ] || fail "$n records in etcd, $want_n Secrets in the API"
   echo "scan complete: all $n records sealed and readable"
   ```

   Rewrite any Secret it names, and run it again. A count that differs can be a Secret created or deleted during the scan: run it again.

5. Only when the scan prints `scan complete`, remove the old providers and restart every API server again.

An API server is not ready until the plugin answers, and the plugin answers only when go-xkms does: run go-xkms as a cluster. `Status` is unhealthy when go-xkms cannot be reached, when the key is not enabled, or when its algorithm is not an AEAD.

## Rotate the key

```
xkmsctl key rotate cluster-kek
```

The `key_id` is `<key>/<version>`. After a rotation the plugin reports the new version at once; the API server sees it at its next status check, within about a minute, and seals new Secrets under it. Secrets written before still decrypt under their own version.

## Move to another key

A key's versions share one algorithm, so a new algorithm needs a new key. Each API server's plugin instance decrypts only with the keys its own configuration names, so with more than one API server move in two stages, and finish the first on every plugin instance before the second starts:

1. Create the new key and list it in `decrypt_keys`, with `encrypt_key` unchanged. Restart every plugin instance:

   ```yaml
   encrypt_key: "cluster-kek"
   decrypt_keys:
     - "cluster-kek-2"
   ```

   Every instance can now decrypt under the new key, and none encrypts with it yet.

2. Only when every instance runs the configuration of step 1, name the new key in `encrypt_key` and list the old one in `decrypt_keys`. Restart every plugin instance:

   ```yaml
   encrypt_key: "cluster-kek-2"
   decrypt_keys:
     - "cluster-kek"
   ```

A key in neither field is refused on decrypt.

## Retire an old version or key

Disabling or deleting a version or a key that still seals a Secret makes that Secret unreadable. During a rotation or a key move each API server picks up the new `key_id` at its own status check, so for a while a peer can still write under the old one, during the rewrite or after it. Always in this order, with the new `key_id` (`<key>/<version>`) as `$NEW`:

1. Rotate (or move to the new key).
2. Confirm that every API server writes under `$NEW`. Through each API server in turn, and only through it, create a probe Secret, read its record from etcd and check it with the plugin configuration that instance runs:

   ```sh
   kubectl --server "https://$APISERVER:6443" -n default create secret generic "kms-probe-$APISERVER" --from-literal=probe=1
   etcdctl get "/registry/secrets/default/kms-probe-$APISERVER" -w json > probe.json
   xkms-kubernetes-kms -config /etc/xkms-kms/config.yaml -check-stored probe.json -want-key-id "$NEW"
   kubectl --server "https://$APISERVER:6443" -n default delete secret "kms-probe-$APISERVER"
   ```

   The check must print `check complete: 1 records`; any other count means the probe was not created or not found. A check that names `old key_id` means that API server has not seen the new key yet: wait a minute and probe it again. Go on only when the probe of every API server passes.
3. Rewrite every Secret, so each is sealed under `$NEW`:

   ```
   kubectl get secrets --all-namespaces -o json | kubectl replace -f -
   ```

4. Verify every stored record with the scan of [Configure the API server](#a-cluster-with-existing-secrets), step 4, given `$NEW` and the plugin configuration that will remain (for a key move, the one without the old key in `decrypt_keys`):

   ```
   sh check-sealed.sh /etc/xkms-kms/config-next.yaml "$NEW"
   ```

   It names each record still under another `key_id`. Rewrite those Secrets and run it again.
5. Only when it prints `scan complete`, disable the old version, or drop the old key from `decrypt_keys`.

## Not supported

KMS v1; hosting etcd on go-qrdb; installing the plugin on nodes (go-trusted-platform does that).
