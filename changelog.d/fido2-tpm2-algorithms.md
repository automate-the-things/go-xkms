### Fixed

- **The FIDO2 key backend refuses an algorithm its backend does not advertise.** `GenerateCredentialKey` on a TPM 2.0 backend created ES384 and ES512 credential keys although the authenticator advertises ES256 only. It now returns `ErrUnsupportedAlgorithm`. Credentials that already exist still load and sign. (#3987)
