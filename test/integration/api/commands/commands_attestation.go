package commands

// CategoryAttestation is the "xkmsctl attestation" family: the attestation
// Verifier's endorsements and reference values.
const CategoryAttestation CommandCategory = "attestation"

// WorkflowAttestation is the workflow test that runs the attestation family
// in order: it writes the signer key and the signed CoRIM each put reads.
const WorkflowAttestation = "TestCLIAttestationMatrix"

// AttestationCommands drive "xkmsctl attestation" through the SDK on every
// transport as one disposable create, read, delete chain: a reference-signer
// endorsement, reference values signed under it, then both deleted.
func AttestationCommands() []CommandDefinition {
	endorsement := pos("it-reference-signer", "Endorsement name")
	refValues := pos("it-reference-values", "Reference values name")
	def := func(name string, command []string, desc string, args ...ArgDefinition) CommandDefinition {
		return CommandDefinition{
			Name: name, Category: CategoryAttestation, Command: command, Description: desc,
			RequiresServer: true, Workflow: WorkflowAttestation,
			RequiredArgs: args,
		}
	}
	// Workflow order: the endorsement put first, so the reference values
	// verify under it; the deletes last, reference values before their signer.
	return []CommandDefinition{
		def("attestation-endorsement-put", []string{"attestation", "endorsement", "put"},
			"Store a reference-signer endorsement (a pinned public key)", endorsement,
			flagArg("kind", "reference-signer", "Endorsement kind"),
			flagArg("public-key", MatrixWorkDir+"/reference-signer.pem", "Signer public key file")),
		def("attestation-endorsement-list", []string{"attestation", "endorsement", "list"},
			"List the attestation endorsements"),
		def("attestation-endorsement-list-kind", []string{"attestation", "endorsement", "list"},
			"List the reference-signer endorsements", flagArg("kind", "reference-signer", "Endorsement kind")),
		def("attestation-reference-values-put", []string{"attestation", "reference-values", "put"},
			"Store reference values signed under the endorsement", refValues,
			flagArg("corim", MatrixWorkDir+"/reference-values.corim", "Signed CoRIM file")),
		def("attestation-reference-values-list", []string{"attestation", "reference-values", "list"},
			"List the attestation reference values"),
		def("attestation-reference-values-get", []string{"attestation", "reference-values", "get"},
			"Show the stored reference values", refValues),
		def("attestation-reference-values-delete", []string{"attestation", "reference-values", "delete"},
			"Delete the stored reference values", refValues),
		def("attestation-endorsement-delete", []string{"attestation", "endorsement", "delete"},
			"Delete the reference-signer endorsement", endorsement),
	}
}
