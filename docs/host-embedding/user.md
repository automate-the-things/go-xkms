# Host Embedding — User Guide

> **Status: NORMATIVE** · Feature: `host-embedding` · Repo: `go-xkms` · Last verified: 2026-10-09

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
level=INFO msg="xkms feature off" module=xkms feature=policies reason="compose: policies is off: no PCR reader was supplied"
```

## Check what composed

After the first request, `module.HostStores()` returns the composition.
Inspect `Disabled` to report or alert on features that are off:

```go
for _, reason := range module.HostStores().Disabled {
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
The user opens the session with `POST /api/v1/password-vault/unlock`
(`{"user_pin": "..."}`), verified against the PIN backend you supplied.
Without `WithServiceModulePINBackend`, tenant stores cannot be unlocked.

The same option also mounts PIN management on your host: `/api/v1/pin/*`
(set, change and verify the SO and user PINs, read and reset the lockout).
Each route is permission-gated -- `pin:read` to verify a PIN or read the
lockout, `pin:write` to set, change or reset -- and, like the platform store
and policies, refuses a tenant-scoped caller.
