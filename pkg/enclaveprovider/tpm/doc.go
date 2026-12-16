// Package tpm is a TPM 2.0 KeyProtector provider for the enclave sealer.
//
// A [KeyProtector] seals each data-encryption key into a TPM sealed-data
// object under a transient ECC P-256 storage primary whose template carries
// the label "go-enclave v1 TPM KeyProtector", so only a parent derived with
// that label can load the blob. The label is the blob format's name and
// stays as it is, so blobs sealed before the move still open. The provider
// serves [enclave.ModePerOperation] only:
//
//	tp, err := tpm.Open("") // /dev/tpmrm0
//	if err != nil {
//		return err
//	}
//	defer tp.Close()
//	sealer, err := enclave.NewSealer(enclave.WithKeyProtector(tp))
//
// The TPM keeps no object and no persistent handle: every call derives the
// parent from the owner hierarchy's seed and flushes it before it returns.
// Clearing the TPM changes the seed, and every blob sealed before then is
// refused with an error matching [enclave.ErrSealedAuthentication].
package tpm
