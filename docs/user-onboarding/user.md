# User Onboarding (Enrollment Invitations) — User Guide

> **Status: NORMATIVE** · Feature: `user-onboarding` · Repo: `go-xkms` · Last verified: 2026-12-27

## Why an invitation

A brand-new account has no passkey and no certificate yet — nothing to
authenticate an enrollment request with. xkms closes that gap with a
one-time invitation: an administrator creates the account, xkms hands back a
link, and following that link is what proves you are the person the account
was created for.

## As an administrator: inviting someone

```
xkmsctl user register <username> --email <their-address>
```

The command prints an activation link and a raw token. **This is the only
time either is shown** — xkms stores only a digest, so if the link is lost
the account must be deleted and recreated. Send the link to the invitee (or
give them the raw token plus the server address, if they are elsewhere).

The invitation expires — 24 hours by default, configurable by your operator
— after which the account can no longer be activated with it; delete and
recreate the account to issue a new one.

## As an invitee: activating your account

The web console embedded in `xkmsd` has no activation page, so redeem the link
with `xkmsctl` against an `https://` or `quic://` server:

```
xkmsctl --server https://kms.example.com:8443 user invite redeem "<link>"
```

1. Run the command with the link an administrator sent you.
2. Touch your FIDO2 security key when the command asks. To activate with a PIV
   certificate instead, add `--method piv --piv-cert-file <cert.pem>`.
3. Once the command reports `Account activated.`, the invitation is
   spent — the same link cannot be used again.

If the link has expired or was already used, the command reports it as not
valid, without saying which; ask your administrator for a new one. All flags:
[cli.md](cli.md).

## Adding a second passkey later

Once your account is active, invitations are no longer involved: sign in and
add another passkey from an authenticated session (`BeginAddCredential`). An
invitation only ever covers the very first credential.
