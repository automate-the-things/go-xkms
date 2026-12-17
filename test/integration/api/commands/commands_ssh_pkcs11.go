package commands

// CategorySSH and CategoryPKCS11 are the "xkmsctl ssh" and "xkmsctl pkcs11"
// families (cmd/xkmsctl/ssh*.go, cmd/xkmsctl/pkcs11.go).
const (
	CategorySSH    CommandCategory = "ssh"
	CategoryPKCS11 CommandCategory = "pkcs11"
)

// matrixSSHKey is the SSH key the ssh family generates, reads and deletes in
// each pass; uniqueKeyIDs gives every run its own name.
const matrixSSHKey = "it-matrix-ssh-key"

// SSHCommands drive "xkmsctl ssh keys" through the SDK on every transport:
// generate, read back, export the authorized_keys line, then delete.
func SSHCommands() []CommandDefinition {
	name := flagArg("name", matrixSSHKey, "Key ID")
	return []CommandDefinition{
		{
			Name: "ssh-keys-generate", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "generate"},
			Description:    "Generate an SSH key",
			RequiresServer: true,
			RequiredArgs:   []ArgDefinition{name, flagArg("type", "ed25519", "Algorithm")},
		},
		{
			Name: "ssh-keys-list", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "list"},
			Description:    "List SSH keys",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps: []string{"ssh-keys-generate"},
		},
		{
			Name: "ssh-keys-get", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "get"},
			Description:    "Show the generated SSH key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:   []string{"ssh-keys-generate"},
			RequiredArgs: []ArgDefinition{name},
		},
		{
			Name: "ssh-keys-export", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "export"},
			Description:    "Print the authorized_keys line of the generated key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-keys-generate"},
			RequiredArgs:           []ArgDefinition{name},
			ExpectedOutputContains: []string{"ssh-ed25519"},
		},
		{
			Name: "ssh-keys-delete", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "delete"},
			Description:    "Delete the generated SSH key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:   []string{"ssh-keys-generate"},
			RequiredArgs: []ArgDefinition{name},
		},
	}
}

// PKCS11Commands are local module discovery: they open no SDK client
// (cmd/xkmsctl/pkcs11.go uses the PKCS#11 manager in-process), so they run
// once, on the embedded cell. register, init-token, connect and disconnect
// change a real token and stay out of the matrix.
func PKCS11Commands() []CommandDefinition {
	local := func(name, sub, desc string) CommandDefinition {
		return CommandDefinition{
			Name: name, Category: CategoryPKCS11,
			Command:       []string{"pkcs11", sub},
			Description:   desc,
			RequiresLocal: true,
			Transports:    []ProtocolType{ProtocolEmbedded},
			TransportSkip: ReasonNoSDKTransport,
		}
	}
	return []CommandDefinition{
		local("pkcs11-probe", "probe", "Detect PKCS#11 modules"),
		local("pkcs11-list-modules", "list-modules", "List PKCS#11 modules"),
		local("pkcs11-list-tokens", "list-tokens", "List PKCS#11 tokens"),
	}
}
