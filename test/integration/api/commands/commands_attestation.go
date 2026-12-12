package commands

// CategoryAttestation is the "xkmsctl attestation" family: the attestation
// Verifier's endorsements and reference values.
const CategoryAttestation CommandCategory = "attestation"

// AttestationCommands drive "xkmsctl attestation" through the SDK on every
// transport: list the tenant's endorsements and reference values, which a
// normally started server serves.
func AttestationCommands() []CommandDefinition {
	return []CommandDefinition{
		{
			Name: "attestation-endorsement-list", Category: CategoryAttestation,
			Command:        []string{"attestation", "endorsement", "list"},
			Description:    "List the attestation endorsements",
			RequiresServer: true,
		},
		{
			Name: "attestation-endorsement-list-kind", Category: CategoryAttestation,
			Command:        []string{"attestation", "endorsement", "list"},
			Description:    "List the attestation endorsements of one kind",
			RequiresServer: true,
			RequiredArgs:   []ArgDefinition{flagArg("kind", "ak-root", "Endorsement kind")},
		},
		{
			Name: "attestation-reference-values-list", Category: CategoryAttestation,
			Command:        []string{"attestation", "reference-values", "list"},
			Description:    "List the attestation reference values",
			RequiresServer: true,
		},
	}
}
