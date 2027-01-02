# Kubernetes token signer — User Guide

> **Status: NORMATIVE** · Feature: `kubernetes-token-signer` · Repo: `go-xkms` · Last verified: 2027-01-02

`xkms-kubernetes-signer` serves the Kubernetes external service-account signer interface (`ExternalJWTSigner`) on a Unix socket. The API server sends it the claims of each service-account token; go-xkms signs them with a tenant key that never leaves go-xkms, and the API server publishes the public keys. No private signing key is on the node.

## Get the binary

Each release ships `xkms-kubernetes-signer-<version>-linux-<arch>` with its `.sha256`. To build it from source:

```
make build-kubernetes-signer
```

It is built with the `kubernetes` build tag; `xkmsd` and `xkmsctl` link no Kubernetes package.

## Create the key

The signer's client certificate decides the tenant: the key must be in that tenant. The default algorithm is ECDSA with P-256 and SHA-256 (`ES256` in the token):

```
xkmsctl key generate sa-signer --key-type signing --key-algorithm ecdsa --curve P-256
```

To hold the key in an HSM, create it in the PKCS#11 backend:

```
xkmsctl key generate sa-signer --backend pkcs11 --key-type signing --key-algorithm ecdsa --curve P-256
```

`xkmsctl` looks for a key in the `software` backend unless `--backend` names another, so every later command for an HSM key needs `--backend pkcs11` too. Name `pkcs11` as the `backend` of the policy and of the signer's configuration as well.

Use the key for one cluster only.

## Limit who can sign

**Whoever can sign with this key can become any service account of the cluster.** Give the signer a client certificate of its own account, whose role grants only `keys:sign` and `keys:list` (it lists the key's versions to publish them). Then set the key's policy to that account and to `sign` only:

```
curl --cacert ca.pem --cert admin.pem --key admin-key.pem \
  -X PUT https://xkms.example.internal:8443/api/v1/keys/sa-signer/policy \
  -H 'Content-Type: application/json' \
  -d '{"backend": "software", "policy": {"allowed_operations": ["sign"], "allowed_principals": ["k8s-signer"]}}'
```

`allowed_principals` holds the username of the account the certificate is bound to (`k8s-signer` here), and `backend` the backend that holds the key. Every other caller, an administrator included, is then refused a signature. An administrator can still rotate the key and disable a version.

Two permissions can lift this limit, over REST, gRPC and MCP alike:

| Permission | What it allows |
| --- | --- |
| `keys:rotate` | Set the policy or replace it with another |
| `keys:delete` | Delete the policy; the role's permissions alone then decide who can sign |

Keep both from everyone who must not sign. The signer's own account needs neither.

Set no `max_usage_count` and no `expires_at` in this policy: when either is reached, the cluster can issue no more tokens.

## Configure the signer

One YAML file, passed with `-config`:

```yaml
server: "xkms.example.internal:9443"     # xkmsd's gRPC listener
tls:
  cert: "/etc/xkms-signer/client.pem"    # the client certificate names the tenant
  key: "/etc/xkms-signer/client-key.pem"
  ca: "/etc/xkms-signer/ca.pem"          # the CA of xkmsd's server certificate
backend: ""                              # empty: the server's default backend
key: "sa-signer"
max_token_lifetime: "24h"                # the longest token lifetime, at least 10m
socket: "/var/run/xkms-signer/signer.sock"
# operator_policy: "/etc/xkms-signer/operator-policy.json"
# tenant_policy: "/etc/xkms-signer/tenant-policy.json"
```

```
xkms-kubernetes-signer -config /etc/xkms-signer/config.yaml
```

Put every setting in the file's first YAML document: the signer reads no other. An unknown setting, or a missing required one, stops it; only `backend` and the two policies are optional.

`operator_policy` and `tenant_policy` are optional. Each names a JSON file with one cryptographic agility policy ([crypto-agility/engineering.md](../crypto-agility/engineering.md)), and a token is signed only under an algorithm both allow for the use `service-account-token`:

```json
{"uses": [{"use": "service-account-token", "allowed": ["ECDSA-SHA256"]}]}
```

A setting that is left out limits nothing. One that is present but empty, or names a missing or invalid file, stops the signer.

The socket is created with mode 0600: run the signer as the API server's user. The signer stops on SIGTERM or SIGINT.

## Configure the API server

The supported minors are 1.36 and newer. Name the socket, and remove `--service-account-key-file` and `--service-account-signing-key-file`:

```
--service-account-signing-endpoint=/var/run/xkms-signer/signer.sock
--service-account-issuer=https://kubernetes.default.svc.cluster.local
```

The API server then publishes the signer's keys at `/openid/v1/jwks`, where an OIDC verifier finds them through `/.well-known/openid-configuration`. The key identifier (`kid`) of a token is `<key>/<version>`.

In a cluster that already runs, tokens signed by the old key file are refused after the change, because the API server publishes and accepts only the signer's keys. Plan for every workload to get a new token, and replace each long-lived token held in a Secret.

The API server needs the signer when it starts and for each token it issues, and the signer needs go-xkms for each signature: run go-xkms as a cluster.

## Rotate the key

1. Rotate:

   ```
   xkmsctl key rotate sa-signer                       # key in the software backend
   xkmsctl key rotate sa-signer --backend pkcs11      # key in an HSM
   ```

   New tokens are signed by the new version. Tokens signed before still verify, because every enabled version stays published. The API server fetches the keys once a minute; a verifier outside the cluster that caches them must fetch them again when it meets a new `kid`.

2. **Wait for the full `max_token_lifetime`, counted from the rotation.** If you lowered that setting recently, count with the earlier, longer value. Disabling the old version sooner logs out every workload whose token it signed.

3. Disable the old version (`1` here):

   ```
   # key in the software backend
   xkmsctl key versions sa-signer
   xkmsctl key version disable sa-signer 1

   # key in an HSM
   xkmsctl key versions sa-signer --backend pkcs11
   xkmsctl key version disable sa-signer 1 --backend pkcs11
   ```

   Within about a minute the API server stops publishing it and refuses its tokens. If a workload is refused, `xkmsctl key version enable sa-signer 1` publishes it again (`xkmsctl key version enable sa-signer 1 --backend pkcs11` for a key in an HSM).

If the old version may have been misused, disable it at once and accept that its tokens stop working.

## Signing rate

Every token costs one signature in go-xkms. With an ECDSA P-256 key in SoftHSM, the signer, xkmsd and the token on one machine signed:

| Requests at once | Tokens per second |
| --- | --- |
| 1 | about 100 |
| 8 | about 400 |

These are the figures of one run on a 112-core server; `TestTokenSigner_SoftHSMRate` measures them again on yours. They show the cost of the path, not of your hardware: an HSM has its own rate, and a TPM signs far more slowly than SoftHSM and may be too slow for a large cluster. Measure the backend you will use before you move a cluster to it.

To estimate the need: the kubelet renews a projected token at about 80 % of its lifetime, so 10,000 Pods with one one-hour token each need about 3.5 tokens per second. A restart of many Pods at once needs far more for a short time.

## Not supported

Tokens without an expiry (the legacy token Secrets); signing with more than one key at a time; installing the signer on nodes (go-trusted-platform does that).
