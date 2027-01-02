# virtual-tpm-appraisal test data

`recorded.json` is a software-key CI fixture, not recorded host and VM
evidence. Software keys stand in for two TPMs and a vTPM: the host's TPM,
a second host's TPM (its binding quote is the refused one) and the vTPM
of VM `vm-1`. The test CA, EK and AK certificates, the signed reference
values for the host and the VM, the host's boot event log (replaying it
gives the registers the host quote quotes, so the host appraisal's
event-log check passes), the VM's boot event log (replaying it gives the
registers the VM quote quotes), the host quote and the VM quotes are made
by `TestVirtualTPMAppraisal_Record` at a fixed clock (2026-12-17T00:00:00Z).
The tests run `AppraiseHost` on the recorded host quote at that clock and
appraise the VM against the host result it stores; no host verdict is
recorded.

Record again with:

```
VTPM_RECORD=1 go test -tags integration -run 'TestVirtualTPMAppraisal_Record$' ./test/integration/virtual-tpm-appraisal/...
```
