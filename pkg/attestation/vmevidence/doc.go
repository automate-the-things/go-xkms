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
// Intel CRL is read, so a revoked VCEK, VLEK or PCK verifies too. Appraising
// the returned Result against reference values and TCB floors is the
// confidential-vm-appraisal row's work (#2892).
package vmevidence
