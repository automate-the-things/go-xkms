# Kubernetes KMS plugin — User Guide

> **Status: NORMATIVE** · Feature: `kubernetes-kms-plugin` · Repo: `go-xkms` · Last verified: 2026-12-27

`xkms-kubernetes-kms` serves the Kubernetes KMS v2 interface on a Unix socket. The API server's data-key seed is encrypted and decrypted under a tenant key in go-xkms; the key never leaves go-xkms. It protects Secrets at rest in etcd only: a cluster administrator can still read a Secret through the API.

## Get the binary

Each release ships `xkms-kubernetes-kms-<version>-linux-<arch>` with its `.sha256`, and a FIPS build with the suffix `-fips`. To build it from source:

```
make build-kubernetes-kms
```

It is built with the `kubernetes` build tag; `xkmsd` and `xkmsctl` link no Kubernetes package.

## Create the key

The plugin's client certificate decides the tenant: the key must be in that tenant. Use an AEAD key:

```
xkmsctl key generate cluster-kek --key-type symmetric --algorithm aes256-gcm
```

The operator's and the tenant's crypto policy must both allow the key's algorithm for the use `stored-secret`, and xkmsd must have its crypto policy store: without the store `Status` stays unhealthy.

Set no usage limit on this key. The API server asks for a new seed at every start and every rotation, the plugin's own check of a new key version (see [`Status`](#a-cluster-with-existing-secrets)) uses the key as well, and a key that has reached its limit stops the API server.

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
timeout: "10s"                          # one call of the API server; empty is 10s
```

```
xkms-kubernetes-kms -config /etc/xkms-kms/config.yaml
```

Every field but `backend`, `decrypt_keys` and `timeout` is required. The plugin refuses to start on a field it does not know, on a second YAML document in the file, on a `timeout` that is not above zero, and on an empty `backend` when go-xkms has more than one: name it then. It connects to go-xkms when it starts and exits with an error if it cannot.

The socket is created with mode 0600, and the plugin needs read and write access to its directory. A socket already at the path is stale, and is removed, only when a connection to it is refused. If another process answers on it, or the connection fails in any other way, the plugin does not start and leaves the file.

The plugin stops on SIGTERM or SIGINT, once the calls in flight have ended. It waits for them at most `timeout` and one second more, so give the process manager a stop limit longer than that.

The account the client certificate signs in as needs these permissions:

| Permission | Used for |
|---|---|
| `keys:health` | the connection check at start |
| `keys:get` | reading a key's algorithm, for `Status` and before each opening |
| `keys:list` | reading the encryption key's versions, for `Status` |
| `keys:algorithms` | reading the algorithms the crypto policies allow, for `Status` |
| `keys:encrypt`, `keys:decrypt` | sealing and opening, also for the check `Status` makes of a key version |
| `backends:list` | only when `backend` is empty |

The plugin reaches only its own tenant's keys: a key of another tenant answers as if it did not exist.

## Configure the API server

The supported minors are 1.36 and newer.

### A new cluster, or one this configuration already reads in full

Make the plugin the only provider for Secrets in the API server's `--encryption-provider-config` only on a new cluster. In every other cluster follow the staged migration: a provider removed from the list can no longer read the Secrets it stored, not even to rewrite them.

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

An API server reads a stored Secret only through a provider in its list, and it writes with the first one. The providers the cluster has now (`identity` for plaintext, or `aescbc`, `secretbox` or another `kms` provider, whose name must differ from `xkms`) must stay in every list until every Secret is rewritten and verified. Migrate in stages, and finish each stage on every API server before the next one starts, so no API server writes a Secret a peer cannot read.

Each stage changes only the `secrets` entry. Keep every other entry of the configuration's `resources` list (ConfigMaps, custom resources or `'*.*'`, encrypted by `aescbc`, `secretbox` or another `kms` provider) in every stage exactly as it is: an entry left out of the file leaves its resources to `identity`, and the API server can no longer read what its providers stored. If `secrets` is listed in a wildcard entry (`'*.*'` or `'*.'`) rather than an entry of its own, add the `secrets` entry before it: the first entry that names a resource is the one the API server uses. If `secrets` shares an entry with other resources (`secrets` and `configmaps` under one provider list), take `secrets` out of that entry into an entry of its own before it, and leave the other resources in the original entry with their providers unchanged.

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
     # ...every other entry of the current resources list, unchanged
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

4. Verify the records in etcd: the Secrets stored in etcd must be exactly the Secrets the API serves, and every record must start with `k8s:enc:kms:v2:xkms:`. A record with that prefix was sealed by the plugin, and it reads as long as the plugin keeps every key it sealed under (see [Retire an old version or key](#retire-an-old-version-or-key)). Matching counts prove nothing: a listing of another etcd, or of another prefix, can hold as many records. The scan compares the names, stops on any command that fails (a listing it cannot write or read back included), checks that it read every record, and names each record that is not sealed by the plugin. It holds each record's value in memory only, never in a file: a record that is not sealed is a Secret in plain form, and a copy on disk can outlive the scan. Save it as `check-sealed.sh` and run it as `sh check-sealed.sh`, with `etcdctl` set up with the API server's etcd client certificate against the etcd the API servers' `--etcd-servers` name, and `kubectl` as a cluster administrator of the same API servers. It assumes the API servers' default `--etcd-prefix` of `/registry`:

   ```sh
   #!/bin/sh
   set -u
   scan=$(mktemp -d) || exit 1
   trap 'rm -rf "$scan"' EXIT
   fail() { echo "scan failed: $1: keep the old providers"; exit 1; }
   prefix='k8s:enc:kms:v2:xkms:'
   kubectl get secrets --all-namespaces --no-headers \
     -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name > "$scan/api" || fail "cannot list Secrets"
   while read -r ns name; do
     echo "/registry/secrets/$ns/$name" || exit 1
   done < "$scan/api" > "$scan/names" || fail "cannot read the Secret list"
   sort "$scan/names" > "$scan/want" || fail "cannot sort the Secret list"
   etcdctl get /registry/secrets/ --prefix --keys-only > "$scan/keys" || fail "cannot list etcd"
   grep -v '^$' "$scan/keys" > "$scan/listed"; [ $? -le 1 ] || fail "cannot read the etcd list"
   sort "$scan/listed" > "$scan/have" || fail "cannot sort the etcd list"
   [ -s "$scan/have" ] || fail "no Secrets in etcd"
   diff "$scan/want" "$scan/have" || fail "etcd and the API hold different Secrets"
   lines=$(wc -l < "$scan/have") || fail "cannot count the etcd list"
   total=$((lines))
   bad=0
   seen=0
   while read -r key; do
     seen=$((seen + 1))
     value=$(etcdctl get "$key" --print-value-only) || fail "cannot read $key"
     case $value in
       "$prefix"*) ;;
       *) echo "not sealed by the plugin: $key"; bad=1 ;;
     esac
   done < "$scan/have" || fail "cannot read the etcd list"
   [ "$seen" -eq "$total" ] || fail "checked $seen of $total records"
   [ "$bad" -eq 0 ] || fail "records not sealed by the plugin"
   echo "scan complete: all $total records sealed by the plugin"
   ```

   Rewrite any Secret it names, and run it again. A difference in the names can be a Secret created or deleted during the scan: run it again; a difference that stays means `etcdctl` or `kubectl` does not reach this cluster.

5. Only when the scan prints `scan complete`, remove the old providers and restart every API server again.

An API server is not ready until the plugin answers, and the plugin answers only when go-xkms does: run go-xkms as a cluster. `Status` is healthy only while go-xkms would let the plugin encrypt under the encryption key. It is unhealthy when the key itself is disabled, when its current version is not enabled, and for the other causes below; its health text names the cause:

| Cause | What to do |
|---|---|
| go-xkms cannot be reached, or the key is not found | Check go-xkms, the client certificate's tenant and `encrypt_key`. |
| The key or its current version is not enabled | Enable it, or [move to another key](#move-to-another-key). |
| The key's algorithm is not an AEAD | Move to an AEAD key. |
| The operator's or the tenant's crypto policy does not allow the algorithm for `stored-secret` | Move to a key of an allowed algorithm, or change the policy. |
| go-xkms reports no allowed algorithms | Check that go-xkms knows the client certificate and has its crypto policy store; its log names the cause. |
| The key cannot seal or open | Read the cause in the text. A key whose backend returns no nonce and tag cannot serve the plugin: move to another key. |

The first `Status` under each key version seals and opens one random value. A failure is tried again at the next `Status`; a success is not repeated for that version, so a usage limit reached later does not show in `Status`.

Of the key's versions only the current one is checked: a disabled older version, or a disabled key in `decrypt_keys`, leaves `Status` healthy, and the Secrets it sealed fail to decrypt (see [Retire an old version or key](#retire-an-old-version-or-key)).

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

A key in neither field is refused on decrypt, and so is a key in `decrypt_keys` that is not an AEAD key.

## Retire an old version or key

Disabling or deleting a version or a key that still seals a Secret makes that Secret unreadable, and the scan of [Configure the API server](#a-cluster-with-existing-secrets), step 4, checks only that the plugin sealed each record, not under which `key_id`. During a rotation or a key move each API server picks up the new `key_id` at its own status check, so for a while a peer can still write under the old one, during the rewrite or after it; a rewrite therefore does not prove that no record is left under the old `key_id`. Keep every version enabled, and keep every key that has sealed a Secret in `encrypt_key` or `decrypt_keys`: Secrets written before a rotation or a key move then still decrypt.

## Not supported

KMS v1; a check of the `key_id` of every stored record, which retiring a version or a key would need; hosting etcd on go-qrdb; installing the plugin on nodes (go-trusted-platform does that).
