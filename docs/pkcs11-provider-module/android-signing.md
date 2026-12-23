# Signing Android releases with a key in go-xkms

> **Status: NORMATIVE** · Feature: `pkcs11-provider-module` · Repo: `go-xkms` · Last verified: 2026-12-23

This runbook creates an RSA signing key and its certificate in go-xkms, then
signs an App Bundle with `jarsigner` and an APK with `apksigner` through Java's
SunPKCS11 provider. The module runs in remote mode against a running `xkmsd`.

- The private key is made in the token and never leaves go-xkms. Java holds a
  handle to it, nothing more.
- The PIN is never on a command line. Every tool below reads it from the
  environment variable `XKMS_ANDROID_SIGNING_PIN`.

`make integration-test-pkcs11-android-signing` runs these steps end to end
(`test/integration/pkcs11/module/android_signing_test.go`).

## What you need

- A JDK 17 or later (`keytool`, `jarsigner`, the `SunPKCS11` provider) and
  `apksigner` from the Android build tools (Debian: `default-jdk-headless`
  and `apksigner`).
- `libxkms_pkcs11.so` for the build host: `make build-pkcs11-module` writes
  `build/lib/libxkms_pkcs11.so`.
- A running, unsealed `xkmsd`, and a client certificate it trusts.

## 1. Point the module at the server

The module reads its configuration from the environment (see
[`user.md`](user.md) §Remote mode):

```sh
export XKMS_PKCS11_TARGET=kms.example.com:9443
export XKMS_PKCS11_TLS_ENABLED=true
export XKMS_PKCS11_TLS_CA=/etc/xkms/ca-bundle.pem
export XKMS_PKCS11_TLS_CERT=/etc/xkms/client.crt
export XKMS_PKCS11_TLS_KEY=/etc/xkms/client.key
export XKMS_PKCS11_TOKEN_LABEL=android-release
```

## 2. Tell Java where the module is

Write a SunPKCS11 configuration file, for example `xkms-pkcs11.cfg`:

```ini
name = xkms
library = /usr/local/lib/libxkms_pkcs11.so
slot = 0
attributes(generate, CKO_PRIVATE_KEY, CKK_RSA) = {
  CKA_TOKEN = true
  CKA_PRIVATE = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
  CKA_SIGN = true
}
attributes(generate, CKO_PUBLIC_KEY, CKK_RSA) = {
  CKA_TOKEN = true
  CKA_VERIFY = true
}
```

The module sets every key usage attribute to false unless the template asks
for it, so the `attributes` blocks name the ones a signing key needs and keep
the private key sensitive and unextractable.

## 3. Put the PIN in the environment

Read it without echo, so it is in neither the shell history nor a process
listing:

```sh
read -rs XKMS_ANDROID_SIGNING_PIN && export XKMS_ANDROID_SIGNING_PIN
```

The Java tools take it with `-storepass:env XKMS_ANDROID_SIGNING_PIN`;
`apksigner` with `--ks-pass env:XKMS_ANDROID_SIGNING_PIN`. Never use
`-storepass <pin>` or `--ks-pass pass:<pin>`.

The options that open the token are the same for every `keytool` and
`jarsigner` call; keep them in a shell array:

```sh
P11=(-keystore NONE -storetype PKCS11
     -addprovider SunPKCS11 -providerArg ./xkms-pkcs11.cfg
     -storepass:env XKMS_ANDROID_SIGNING_PIN)
```

## 4. Create the key and its certificate

```sh
keytool -genkeypair "${P11[@]}" -alias upload \
  -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -validity 9125 \
  -dname "CN=Example Android release, O=Example"
```

`keytool` generates the key pair in the token and stores the self-signed
certificate beside it. Check the entry:

```sh
keytool -list "${P11[@]}" -alias upload     # shows PrivateKeyEntry
keytool -exportcert "${P11[@]}" -alias upload -rfc > upload-cert.pem
```

`upload-cert.pem` is the certificate you register as the app's upload key.

## 5. Sign an App Bundle

```sh
jarsigner "${P11[@]}" -sigalg SHA256withRSA -digestalg SHA-256 \
  -signedjar app-release-signed.aab app-release.aab upload
jarsigner -verify -verbose app-release-signed.aab    # ends "jar verified."
keytool -printcert -rfc -jarfile app-release-signed.aab
```

The certificate `-printcert` prints must be `upload-cert.pem`.

## 6. Sign an APK

```sh
apksigner sign --ks NONE --ks-type PKCS11 \
  --provider-class sun.security.pkcs11.SunPKCS11 \
  --provider-arg ./xkms-pkcs11.cfg \
  --ks-pass env:XKMS_ANDROID_SIGNING_PIN --ks-key-alias upload \
  --out app-release.apk app-release-unsigned.apk
apksigner verify --verbose --print-certs app-release.apk
```

`apksigner verify` must report v2 (and, from API 28, v3) as verified, and the
signer's certificate SHA-256 digest must be that of `upload-cert.pem`
(`openssl x509 -in upload-cert.pem -outform der | sha256sum`).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `keytool -list -v` shows `CKR_PIN_INCORRECT` | the PIN in `XKMS_ANDROID_SIGNING_PIN` is wrong | set the right PIN; repeated wrong PINs lock the token |
| `keytool error: ... load failed` and nothing else | the error's cause is only printed with `-v` | rerun with `-v` |
| `C_Initialize` fails, every tool stops before the PIN | server unreachable, TLS material wrong, or the server is sealed | fix the cause; the module fails closed and never falls back to a local key |
| `keytool -list` shows no entry for the alias | the key was made on another token or tenant | check `XKMS_PKCS11_TOKEN_LABEL` and the client certificate's tenant |
