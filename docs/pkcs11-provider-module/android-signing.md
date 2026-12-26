# Signing Android apps with a key in go-xkms

> **Status: NORMATIVE** · Feature: `pkcs11-provider-module` · Repo: `go-xkms` · Last verified: 2026-12-23

This runbook makes an RSA signing key and its certificate in go-xkms, then
signs an App Bundle with `jarsigner` and an APK with `apksigner`. Both tools
load the [PKCS#11 module](user.md) through Java's SunPKCS11 provider. The module
runs in remote mode: `xkmsd` signs, and the private key never leaves it.

`test/integration/pkcs11/androidsigning/` runs these same steps
(`make integration-test-pkcs11-android-signing`).

## What you need

- A running, unsealed `xkmsd`, the address of its gRPC listener, and a client
  certificate it trusts.
- A Linux host, amd64 or arm64, with glibc.
- A JDK, 17 or later, for `keytool` and `jarsigner`.
- `apksigner.jar`, from `lib/` in the Android SDK build-tools.
- `pkcs11-tool`, from OpenSC, to set up the token once.

## 1. Install the module

Build it from a checkout of the release your server runs. Remote mode needs no
hardware backend, so leave the TPM one out:

```
make build-pkcs11-module WITH_TPM2=0
sudo install -m 0755 build/lib/libxkms_pkcs11.so /usr/local/lib/libxkms_pkcs11.so
```

## 2. Point the module at the server

```
export XKMS_PKCS11_TARGET=kms.example.com:9443
export XKMS_PKCS11_TLS_ENABLED=true
export XKMS_PKCS11_TLS_CA=/etc/xkms/ca-bundle.pem
export XKMS_PKCS11_TLS_CERT=/etc/xkms/client.crt
export XKMS_PKCS11_TLS_KEY=/etc/xkms/client.key
export XKMS_PKCS11_STORAGE_TYPE=remote
export XKMS_PKCS11_TOKEN_LABEL=android
export XKMS_PKCS11_DEFAULT_BACKEND=software
```

`XKMS_PKCS11_STORAGE_TYPE=remote` keeps the token's state, the certificate
included, on the server, so any build host with the same settings sees the same
key.

Put the PINs in the environment too. Every command below names the variable,
never the PIN. In CI, set `ANDROID_PIN` from the secret store. At a terminal:

```
read -rs ANDROID_PIN && export ANDROID_PIN
read -rs ANDROID_SO_PIN && export ANDROID_SO_PIN    # step 3 only
```

## 3. Create the token, once

> `--init-token` on a token that already exists destroys every key in it. Run
> this step once.

```
pkcs11-tool --module /usr/local/lib/libxkms_pkcs11.so \
  --init-token --slot 0 --label android --so-pin env:ANDROID_SO_PIN
pkcs11-tool --module /usr/local/lib/libxkms_pkcs11.so \
  --init-pin --login --so-pin env:ANDROID_SO_PIN --new-pin env:ANDROID_PIN
unset ANDROID_SO_PIN
```

## 4. Register the module with Java

Write `xkms-pkcs11.cfg`:

```
name = xkms
library = /usr/local/lib/libxkms_pkcs11.so
slotListIndex = 0
attributes(generate, CKO_PRIVATE_KEY, CKK_RSA) = {
  CKA_SIGN = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
}
```

Write `xkms.security`, which adds the provider to those the JDK already has:

```
security.provider.13=SunPKCS11 /path/to/xkms-pkcs11.cfg
```

The number must be the next free one: Java stops reading at the first gap, and a
number in use replaces that provider. Check yours with
`grep '^security.provider' "$JAVA_HOME/conf/security/java.security"`.

## 5. Create the key and its certificate, once

```
keytool -genkeypair -J-Djava.security.properties=xkms.security \
  -keystore NONE -storetype PKCS11 -storepass:env ANDROID_PIN \
  -providerName SunPKCS11-xkms \
  -alias release -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
  -dname "CN=Example App" -validity 10000
```

> **Do not leave out `-providerName`.** Without it Java can make the key in its
> own memory and copy it to the token, so the key has existed outside go-xkms.

Check what was made. The key must read `always sensitive`, `never extractable`
and `local`; if it does not, delete it and start this step again:

```
pkcs11-tool --module /usr/local/lib/libxkms_pkcs11.so \
  --login --pin env:ANDROID_PIN --list-objects --type privkey
keytool -list -J-Djava.security.properties=xkms.security \
  -keystore NONE -storetype PKCS11 -storepass:env ANDROID_PIN
```

`keytool -list` shows `release` as a `PrivateKeyEntry`.

An installed app accepts updates only from the key that signed it. The key
cannot be exported, so your backup of the server is the only copy.

To upload the certificate to an app store, export it:

```
keytool -exportcert -rfc -J-Djava.security.properties=xkms.security \
  -keystore NONE -storetype PKCS11 -storepass:env ANDROID_PIN \
  -alias release -file release.pem
```

## 6. Sign an App Bundle

```
jarsigner -J-Djava.security.properties=xkms.security \
  -keystore NONE -storetype PKCS11 -storepass:env ANDROID_PIN \
  -sigalg SHA256withRSA -digestalg SHA-256 \
  -signedjar app-signed.aab app.aab release
jarsigner -verify app-signed.aab
```

The second command prints `jar verified.` It also warns that the certificate is
self-signed, which is normal for an Android key.

## 7. Sign an APK

Run `zipalign` first if your build has not; aligning after signing breaks the
signature.

```
java -Djava.security.properties=xkms.security -jar apksigner.jar sign \
  --ks NONE --ks-type PKCS11 --ks-pass env:ANDROID_PIN --ks-key-alias release \
  --out app-signed.apk app.apk
java -jar apksigner.jar verify --verbose --print-certs app-signed.apk
```

`apksigner` reads the lowest Android version from the APK's manifest; add
`--min-sdk-version` to override it. Compare the certificate digest it prints
with the one from `keytool -list`.

## When it fails

Java reports little more than `Initialization failed` or `load failed`. The
module writes the reason to standard error, so read the line that starts with
`pkcs11:`.

| The module says | What it means | What to do |
|---|---|---|
| `pkcs11: login refused` with `CKR_PIN_INCORRECT` | the PIN is wrong | correct `ANDROID_PIN`; three wrong PINs in a row lock the token |
| `pkcs11: login refused` with `CKR_PIN_LOCKED` | the token is locked | set the user PIN again with the `--init-pin` command of step 3, which clears the count and keeps the keys; never `--init-token` |
| `pkcs11: cannot initialize the module` with `is its barrier unsealed?` | the server is sealed, down, or not at that address | unseal or start `xkmsd`, or correct `XKMS_PKCS11_TARGET` |
| `pkcs11: cannot initialize the module` with another reason | a setting or the TLS material is wrong | fix what the line names |

If Java never prints a `pkcs11:` line and `keytool` says the `PKCS11` store type
is not found, the provider is not registered: check the number and the path in
`xkms.security`.
