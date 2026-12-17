# Recorded GPU attestation report

- `nvidia-h100-report.hex`: an attestation report recorded from an NVIDIA
  H100 (GH100) GPU in confidential computing mode, hex: the 37-byte SPDM 1.1
  GET_MEASUREMENTS request (signature requested, all measurements, slot 0)
  followed by the GPU's signed MEASUREMENTS response.
- `nvidia-h100-chain.pem`: the GPU's certificate chain, leaf (GH100 A01 GSP
  FMC LF) first, ending with the NVIDIA Device Identity CA.
- `nvidia-device-root.pem`: the NVIDIA Device Identity CA root certificate,
  the GPU vendor root the report verifies against.

Source: github.com/NVIDIA/nvtrust,
`guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/`
(`samples/hopperAttestationReport.txt`, `samples/hopperCertChain.txt`,
`certs/verifier_device_root.pem`) at commit
78e7aa5fd4a3c7453ef09f2e7c1a24f3be7fc40d, Apache License 2.0. All three files
are copied unchanged. No private key is copied.

The recording carries no confidential VM report: the tests build the SNP
report or TD quote whose report data is the recorded request nonce followed
by the evidence digest of the recorded report (the encoding the `gpu` package documentation defines).
