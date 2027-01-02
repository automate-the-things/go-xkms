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
// TCB info and TD QE identity. There the TDX module must be one the TCB info
// names for its major version, by signer and attributes, and the platform, the
// module and the Quoting Enclave must each meet a level that is not Revoked
// and whose status Intel defines; any other status is reported. Without
// it a revoked VCEK, VLEK or PCK verifies too, and Result.CollateralChecked
// is false.
//
// AppraiseSNP appraises an SEV-SNP report after verifying it, from the
// tenant's cached collateral and with no network call: the ASK or ASVK must
// be covered by a current, complete CRL the ARK signed that does not list it
// (a delta CRL, one with an issuing distribution point, marked critical or
// not, and one with any other critical extension, on the list or on any of
// its entries, are refused), any further intermediate of the chain, and a
// signing certificate that is not a VCEK issued by the product's ASK or a
// VLEK issued by its ASVK, must be covered in the same way by a CRL of its
// own issuer, and the signing VCEK or VLEK must not be on a CRL of its issuer when the cache
// holds one (AMD publishes none, so a revoked VCEK or VLEK is then not
// detected by a list). A CRL whose issuer lacks the CRL Sign key usage, or
// has no Key Usage extension, is refused. The published ASK and ASVK
// certificates do not carry that usage, so a list signed by one of them is
// refused, not enforced. The REPORT_DATA must be the key-release contract's binding
// digest of the verifier's nonce, the algorithm parameters and the recipient
// key (SNPBinding); the guest policy
// must not allow debugging; the report must come from the reference VMPL;
// its HOST_DATA must be the reference's when that is named; and one triple
// of the tenant's stored CoRIM, verified at appraisal time against the
// tenant's current reference signers, must accept it whole: its launch
// measurement under the named register snp-measurement, then in that same
// triple its instance, its HOST_DATA and its TCB floor (the signed minimum
// that each of its launch measurements must state, raised by any policy
// floor for the product whose ARK anchors the chain).
//
// AppraiseTDX appraises a TDX quote the same way, against the same binding
// digest and signed reference values: the TD must not be under debug, the
// Quoting Enclave's ISVSVN must be at or above its floor, and one triple must
// accept the MRTD (register tdx-mrtd) together with every RTMR it names
// (tdx-rtmr0 to tdx-rtmr3) and its TCB floor, the signed minimum of its MRTD
// raised by any policy floor. Component 0 of a floor, the TDX module's
// security version number, counts only for a quote of the floor's own module
// major version: a lower major version is refused, a higher one is graded by
// Intel's collateral. A triple that states a condition the appraisal does not
// compare is refused. An RTMR that triple does not name, the TD's MRCONFIGID,
// MROWNER, MROWNERCONFIG and XFAM, its TDATTRIBUTES but for the debug bits,
// the module's MRSEAM, and a TCB status other than Revoked are reported and
// not judged. It does not replay the CCEL
// event log, so it proves the registers' values and not the events behind
// them. CCEL replay and SVSM vTPM service attestation are the rest of the
// confidential-vm-appraisal row's work (#2892).
package vmevidence
