# Host Embedding — User Guide

> **Status: NORMATIVE** · Feature: `host-embedding` · Repo: `go-xkms` · Last verified: 2026-12-27

For a developer embedding go-xkms in a daemon that hosts a go-qrdb node.

## Start the whole node

`sdk/go/hostnode` starts a go-qrdb node with go-xkms at every seam, through
the same function xkmsd starts with. You give it the go-xkms settings and your
own modules; it builds the node, the datastore, the CA and the xkms module:

```go
hn, err := hostnode.Start(hostnode.Config{
    Config:  settings,                                 // *hostnode.Settings
    Modules: []qrdbserver.ServiceModule{myModule},
})
if err != nil {
    return err
}
defer hn.Server.Shutdown()
```

A nil, unnamed or duplicate module, or one named like the xkms module (`xkms`),
is refused with a `*hostnode.ModuleError` before anything starts. An error
`hostnode.BootCompletionFailure` matches still owns the open node: pass it to
`hostnode.ServeBootFailure`, or close it.

When the barrier is sealed, `Start` blocks and serves only the unseal flow
(`POST /v1/barrier/unseal`) until an operator unseals it; your own routes answer
503 until then. Set up a new passphrase barrier with `xkmsd init` before the
first start: `hostnode` cannot do it yet.

To mount go-xkms on a node you build yourself, use the module, as below.

## Mount the full module

1. Initialize the XKMSService with your key backends
   (`xkmssdk.ServiceInitialize`).
2. Build the module with `xkmssdk.NewServiceModule`, passing a resolver for
   that service and one option per dependency you have (see
   [`api.md`](api.md) §"Go SDK").
3. Register it on your node with `qrdbsdk.WithModule`.

Supply only what you have. Each missing dependency turns off exactly the
features that need it, and the module logs one line per feature:

```
level=INFO msg="xkms feature off" module=xkms feature=tpm-policies reason="compose: tpm-policies is off: no TPM2 backend was supplied"
```

## Check what composed

After the first request, `module.HostStores()` returns the composition.
It returns nil before that, and always on a module with a REST server of the
host (`WithRESTServer`). Inspect `Disabled` to report or alert on features
that are off:

```go
stores := module.HostStores()
if stores == nil {
    return // nothing has composed yet
}
for _, reason := range stores.Disabled {
    var off *xkmssdk.ServiceModuleFeatureDisabledError
    if errors.As(reason, &off) {
        log.Printf("xkms %s off: missing %s", off.Feature, off.Missing)
    }
}
```

## The barrier stays yours

xkms serves no barrier, custodian, share or init routes; your daemon keeps
those paths and operates its own go-qrdb barrier.

## Tenant passwords

A tenant user's Password Manager entries live behind that tenant's barrier.
Supply `WithServiceModuleTenantStores` and `WithServiceModuleQRDBClient` for
them. Each user enrolls a vault factor of their own with
`POST /api/v1/password-vault/factors`, then opens the session for their
personal entries with `POST /api/v1/password-vault/unlock`, for example
`{"factor": "passphrase", "passphrase": "..."}`. Shared entries need no
session. The PIN backend plays no part in this. See
[password-vault](../password-vault/user.md).

## PIN management

`WithServiceModulePINBackend` mounts PIN management on your host: `/api/v1/pin/*`
(set, change and verify the SO and user PINs, read and reset the lockout).
Each route is permission-gated -- `pin:read` to verify a PIN or read the
lockout, `pin:write` to set, change or reset -- and, like the platform store
and policies, refuses a tenant-scoped caller.
