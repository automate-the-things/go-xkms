// Package vmevidence verifies confidential-VM evidence against the roots
// that the trust-root store holds under truststore.PurposeVMVendor.
//
// Evidence is what pkg/enclaveprovider/confidentialvm's Attester returns: an
// SEV-SNP ATTESTATION_REPORT or a version 4 TDX quote. Verify checks
// that the evidence is signed under the leaf of a certificate chain (the
// caller's for SNP; for TDX the PCK chain the quote carries, whose leaf signs
// the Quoting Enclave's report, which binds the key that signs the quote),
// that the chain reaches a vm-vendor root read from the store on that call,
// that the leaf belongs to the evidence, and that the evidence is over the
// caller's nonce.
//
// A verified signature is not an appraisal: a report from a debug guest, at
// an old TCB or with an unexpected measurement verifies here, and so does a
// quote whose Quoting Enclave identity or PCK TCB is out of date. Appraising
// the returned Result against reference values and TCB floors is the
// confidential-vm-appraisal row's work (#2892).
package vmevidence
