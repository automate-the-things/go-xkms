# Key ring namespaces

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

This feature is not built. No code in this repository reserves the `ext/<plugin id>/` prefix, binds it to a plugin identity or destroys a ring on uninstall. The text below is the contract the feature must meet.

A plugin's keys live in the enabling tenant under a prefix reserved for that plugin. Use is by the plugin's workload identity only, and uninstall destroys the whole ring, which makes any remaining ciphertext unreadable.

## Acceptance

Keys under a plugin's prefix are usable only by that plugin's identity and are destroyed together on uninstall. The prefix is `ext/<plugin id>/` in the enabling tenant; a key under it is released only on the instance's evidence where its key policy says so (`attested-key-release`). Destroying the ring makes any remaining ciphertext under it unreadable. Seams: provides go-quicbaas `plugin-data` and `plugin-lifecycle`.
