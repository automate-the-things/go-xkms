# Genuine AMD Milan certificates, revocation list and report

AMD issued every certificate and the list. None was generated for a test, no
private key is copied, and all files are copied unchanged. The tests of
`pkg/attestation/collateral`, `pkg/attestation/vmevidence` and
`pkg/attestation/internal/snpchain` read them.

| File | What it is | Valid |
|---|---|---|
| `amd-milan-vcek.der` | a VCEK, subject `SEV-VCEK`, issued by `SEV-Milan` | 2022-09-24 to 2029-09-24 |
| `amd-milan-vcek-report.bin` | an SEV-SNP attestation report signed by that VCEK's key; its REPORT_DATA is the bytes 1 to 5, zero-padded | |
| `amd-milan-ask-ark.pem` | the ASK `SEV-Milan`, then `ARK-Milan` | to 2045 |
| `amd-milan-asvk-ark.pem` | the ASVK `SEV-VLEK-Milan`, then `ARK-Milan` | to 2045 |
| `amd-milan-vlek.der` | a VLEK, subject `SEV-VLEK`, issued by `SEV-VLEK-Milan` | 2024-12-10 to 2025-12-10 |
| `amd-milan-ark.crl` | the revocation list of `ARK-Milan`, number 0x14, naming no certificate | 2026-11-24 to 2027-01-09 |

Sources:

- `amd-milan-vcek.der`, `amd-milan-vcek-report.bin`, `amd-milan-ask-ark.pem`
  and `amd-milan-asvk-ark.pem`: github.com/google/go-sev-guest, `verify/testdata/`
  (`vcek.testcer`, `attestation.bin`, `milan.testcer`, `milanvlek.testcer`) at
  v0.14.0, commit e47e4843b7b263a3f82be16d8e2e4fc53a357dd8, Apache License 2.0.
  The two PEM files are byte for byte what AMD's Key Distribution Service
  serves at `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain` and
  `https://kdsintf.amd.com/vlek/v1/Milan/cert_chain`.
- `amd-milan-vlek.der`: github.com/confidential-containers/trustee,
  `deps/verifier/test_data/snp/test-vlek.der` at commit
  db918c9e604e5f96ec897a7d344ffaccd1ec2fa8, Apache License 2.0.
- `amd-milan-ark.crl`: AMD's Key Distribution Service,
  `https://kdsintf.amd.com/vcek/v1/Milan/crl`, fetched 2026-12-28. AMD
  publishes it for any verifier to fetch and states no licence with it. The
  `vlek` address serves the same bytes.

Missing: a list of `ARK-Milan` from within the VLEK's validity. AMD serves only
the current list, so no test holds the VLEK's whole chain to a list at one time.
