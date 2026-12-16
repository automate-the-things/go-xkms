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
// quote whose Quoting Enclave ISVSVN or PCK TCB is out of date. No AMD or
// Intel CRL is read, so a revoked VCEK, VLEK or PCK verifies too.
//
// AppraiseSNP appraises an SEV-SNP report after verifying it: the guest
// policy must not allow debugging, the report must come from the reference
// VMPL, its REPORTED_TCB must be at or above the reference floor in every
// SPL, its launch measurement must be a reference one and its HOST_DATA the
// reference's when that is named.
//
// AppraiseTDX appraises a TD quote after verifying it: the TD's
// TDATTRIBUTES must not allow debugging, its TEE_TCB_SVN must be at or above
// the reference floor in every component and its Quoting Enclave's ISVSVN at
// or above the QE floor, its MRTD must be a reference one, every RTMR the
// reference names must hold that value, and its MRCONFIGID must be the
// reference's when that is named. Intel's signed TCB info and QE identity
// collateral, CCEL replay into the RTMRs and SVSM vTPM service attestation
// are the rest of the confidential-vm-appraisal row's work (#3062).
package vmevidence
