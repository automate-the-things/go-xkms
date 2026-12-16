// Package vmevidence verifies confidential-VM evidence against the roots
// that the trust-root store holds under truststore.PurposeVMVendor.
//
// Evidence is what pkg/enclaveprovider/confidentialvm's Attester returns: an
// SEV-SNP ATTESTATION_REPORT or (in a later slice) a TDX quote. Verify checks
// that the evidence is signed by the leaf of a certificate chain that the
// caller supplies, that the chain reaches a vm-vendor root read from the
// store on that call, that the leaf belongs to the evidence, and that the
// evidence is over the caller's nonce.
//
// A verified signature is not an appraisal: a report from a debug guest, at
// an old TCB or with an unexpected measurement verifies here. Appraising the
// returned Result against reference values and TCB floors is the
// confidential-vm-appraisal row's work (#2892).
package vmevidence
