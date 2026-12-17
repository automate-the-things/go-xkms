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

### A new cluster, or one whose Secrets are all encrypted already

Make the plugin the only provider for Secrets in the API server's `--encryption-provider-config`:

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

### A cluster with plaintext Secrets

An API server reads a stored Secret only through a provider in its list. A list without `identity` cannot read a Secret stored in plaintext, so the Secrets could neither be read nor rewritten. Migrate in stages:

1. Put the plugin first, so it seals every write, and `identity` after it, so plaintext Secrets still read. Restart every API server with:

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
         - identity: {}   # temporary: reads plaintext Secrets until they are rewritten
   ```

2. Rewrite every Secret, so each is sealed by the plugin:

   ```
   kubectl get secrets --all-namespaces -o json | kubectl replace -f -
   ```

3. Verify the records in etcd: every key under `/registry/secrets/` must start with `k8s:enc:kms:v2:xkms:`. With `etcdctl` and the API server's etcd client certificate:

   ```
   for k in $(etcdctl get /registry/secrets/ --prefix --keys-only); do
     etcdctl get "$k" --print-value-only | head -c 20 | grep -q '^k8s:enc:kms:v2:xkms:' || echo "not sealed: $k"
   done
   ```

   Rewrite any Secret it names, and run the check again.

4. Only when no key is named, remove the `identity` entry and restart every API server again.

An API server is not ready until the plugin answers, and the plugin answers only when go-xkms does: run go-xkms as a cluster. `Status` is unhealthy when go-xkms cannot be reached, when the key is not enabled, or when its algorithm is not an AEAD.

## Rotate the key

```
xkmsctl key rotate cluster-kek
```

The `key_id` is `<key>/<version>`. After a rotation the plugin reports the new version at once; the API server sees it at its next status check, within about a minute, and seals new Secrets under it. Secrets written before still decrypt under their own version.

## Move to another key

A key's versions share one algorithm, so a new algorithm needs a new key. Create the new key, then name it in `encrypt_key` and list the old one in `decrypt_keys`:

```yaml
encrypt_key: "cluster-kek-2"
decrypt_keys:
  - "cluster-kek"
```

Restart the plugin. A key in neither field is refused on decrypt.

## Retire an old version or key

Disabling or deleting a version or a key that still seals a Secret makes that Secret unreadable. Always in this order:

1. Rotate (or move to the new key) and wait until the API server seals under the new `key_id`.
2. Rewrite every Secret, so each is sealed under the new `key_id`:

   ```
   kubectl get secrets --all-namespaces -o json | kubectl replace -f -
   ```

3. Only then disable the old version, or drop the old key from `decrypt_keys`.

## Not supported

KMS v1; hosting etcd on go-qrdb; installing the plugin on nodes (go-trusted-platform does that).
