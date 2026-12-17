# virtual-tpm-appraisal test data

`recorded.json` is a software-key CI fixture, not recorded host and VM
evidence. Software keys stand in for two TPMs and a vTPM: the host's TPM,
a second host's TPM (its binding quote is the refused one) and the vTPM
of VM `vm-1`. The test CA, EK and AK certificates, the signed reference
values, the stored host result and the quotes are made by
`TestVirtualTPMAppraisal_Record` at a fixed clock (2026-12-17T00:00:00Z),
and the tests appraise them at that clock.

Record again with:

```
VTPM_RECORD=1 go test -tags integration -run 'TestVirtualTPMAppraisal_Record$' ./test/integration/virtual-tpm-appraisal/...
```
