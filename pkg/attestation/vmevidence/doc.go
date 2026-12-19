// Package vmevidence verifies confidential-VM evidence against the roots
// that the trust-root store holds under truststore.PurposeVMVendor.
//
// Evidence is what pkg/enclaveprovider/confidentialvm's Attester returns: an
// SEV-SNP ATTESTATION_REPORT or a version 4 TDX quote. Verify checks
// that the evidence is signed under the leaf of a certificate chain (the
// caller's for SNP; for TDX the PCK chain the quote carries, whose leaf signs
// the Quoting Enclave's report, which binds the key that signs the quote),
// that the chain reaches a vm-vendor root read from the store on that call
// and named as the format's vendor root (an AMD ARK for SNP, Intel's SGX Root
// CA for TDX), that the leaf belongs to the evidence, for TDX that the QE
// report is from Intel's TD Quoting Enclave (its MRSIGNER, ISVPRODID,
// MISCSELECT and non-debug ATTRIBUTES), and that the evidence is over the
// caller's nonce.
//
// A verified signature is not an appraisal: a report from a debug guest, at
// an old TCB or with an unexpected measurement verifies here, and so does a
// quote whose Quoting Enclave ISVSVN or PCK TCB is out of date. Only a
// Verifier built WithCollateral reads the tenant's collateral cache (never
// the network): AMD's and Intel's revocation lists, and for a quote Intel's
// TCB info and TD QE identity, where a Revoked level is refused. Without
// it a revoked VCEK, VLEK or PCK verifies too, and Result.CollateralChecked
// is false.
//
// AppraiseSNP appraises an SEV-SNP report after verifying it, from the
// tenant's cached collateral and with no network call: the AMD CRL for the
// chain's product must be signed by its ARK, current and list no chain
// member; the REPORT_DATA must bind the verifier's challenge, the protocol
// and the recipient key (SNPBinding); the guest policy must not allow
// debugging; the report must come from the reference VMPL; its
// REPORTED_TCB must be at or above, in every SPL, the floor for the
// product whose ARK anchors the chain; its launch measurement must be one
// the tenant's stored CoRIM names under the named register
// snp-measurement, verified at appraisal time against the
// tenant's current reference signers; and its HOST_DATA must be the
// reference's when that is named. Appraising TDX quotes (RTMR and CCEL
// replay) and SVSM vTPM service attestation is the rest of the
// confidential-vm-appraisal row's work (#2892).
package vmevidence
