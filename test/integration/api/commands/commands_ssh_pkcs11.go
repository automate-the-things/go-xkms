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

// matrixSSHTenant is the tenant the fixture's admin belongs to. The server
// admits an SSH address only when its owner is the caller's own tenant or user
// (pkg/ssh/tenancy); the user ID is generated at first boot, the tenant is not.
const matrixSSHTenant = "system"

// matrixSSHHost and matrixSSHEntry name the host-key pin and the
// authorized_keys entry each pass adds and removes, and matrixSSHPublicKey is
// the public key line both hold. The key is the RFC 8032 section 7.1 test 1
// public key; the matrix never signs with it.
const (
	matrixSSHHost      = "it-matrix-host.example.com"
	matrixSSHEntry     = "it-matrix-ssh-entry"
	matrixSSHPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
)

// SSHCommands drive "xkmsctl ssh" through the SDK on every transport. The
// keys cells generate, read back, export the authorized_keys line, sign, then
// delete; the known-hosts and authorized-keys cells add, read back, then
// remove.
func SSHCommands() []CommandDefinition {
	name := flagArg("name", matrixSSHKey, "Key ID")
	scope := flagArg("scope", "tenant", "Key scope")
	owner := flagArg("owner", matrixSSHTenant, "Key owner")
	host := flagArg("host", matrixSSHHost, "Host address")
	hostKey := flagArg("key", matrixSSHPublicKey, "Host public key line")
	entry := flagArg("name", matrixSSHEntry, "Entry name")
	return []CommandDefinition{
		{
			Name: "ssh-keys-generate", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "generate"},
			Description:    "Generate an SSH key",
			RequiresServer: true,
			RequiredArgs:   []ArgDefinition{name, scope, owner, flagArg("type", "ed25519", "Algorithm")},
		},
		{
			Name: "ssh-keys-list", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "list"},
			Description:    "List SSH keys",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-keys-generate"},
			RequiredArgs:           []ArgDefinition{scope, owner},
			ExpectedOutputContains: []string{matrixSSHKey},
		},
		{
			Name: "ssh-keys-get", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "get"},
			Description:    "Show the generated SSH key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:   []string{"ssh-keys-generate"},
			RequiredArgs: []ArgDefinition{name, scope, owner},
		},
		{
			Name: "ssh-keys-export", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "export"},
			Description:    "Print the authorized_keys line of the generated key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-keys-generate"},
			RequiredArgs:           []ArgDefinition{name, scope, owner},
			ExpectedOutputContains: []string{"ssh-ed25519"},
		},
		{
			Name: "ssh-keys-sign", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "sign"},
			Description:    "Sign with the generated SSH key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-keys-generate"},
			RequiredArgs:           []ArgDefinition{name, scope, owner},
			ExpectedOutputContains: []string{"Signature:"},
		},
		{
			Name: "ssh-keys-delete", Category: CategorySSH,
			Command:        []string{"ssh", "keys", "delete"},
			Description:    "Delete the generated SSH key",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:   []string{"ssh-keys-generate"},
			RequiredArgs: []ArgDefinition{name, scope, owner},
		},
		{
			Name: "ssh-known-hosts-add", Category: CategorySSH,
			Command:                []string{"ssh", "known-hosts", "add"},
			Description:            "Pin a host key",
			RequiresServer:         true,
			RequiredArgs:           []ArgDefinition{host, hostKey, scope, owner},
			ExpectedOutputContains: []string{"Pinned host key for"},
		},
		{
			Name: "ssh-known-hosts-list", Category: CategorySSH,
			Command:        []string{"ssh", "known-hosts", "list"},
			Description:    "List pinned host keys",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-known-hosts-add"},
			RequiredArgs:           []ArgDefinition{scope, owner},
			ExpectedOutputContains: []string{matrixSSHHost},
		},
		{
			Name: "ssh-known-hosts-verify", Category: CategorySSH,
			Command:        []string{"ssh", "known-hosts", "verify"},
			Description:    "Verify the host key against its pin",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-known-hosts-add"},
			RequiredArgs:           []ArgDefinition{host, hostKey, scope, owner},
			ExpectedOutputContains: []string{"matches the pin store"},
		},
		{
			Name: "ssh-known-hosts-remove", Category: CategorySSH,
			Command:        []string{"ssh", "known-hosts", "remove"},
			Description:    "Remove the host-key pin",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-known-hosts-add"},
			RequiredArgs:           []ArgDefinition{host, scope, owner},
			ExpectedOutputContains: []string{"Removed host-key pin for"},
		},
		{
			Name: "ssh-authorized-keys-add", Category: CategorySSH,
			Command:                []string{"ssh", "authorized-keys", "add"},
			Description:            "Add an authorized_keys entry",
			RequiresServer:         true,
			RequiredArgs:           []ArgDefinition{entry, flagArg("line", matrixSSHPublicKey, "authorized_keys line"), scope, owner},
			ExpectedOutputContains: []string{"Added authorized entry"},
		},
		{
			Name: "ssh-authorized-keys-list", Category: CategorySSH,
			Command:        []string{"ssh", "authorized-keys", "list"},
			Description:    "List authorized_keys entries",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-authorized-keys-add"},
			RequiredArgs:           []ArgDefinition{scope, owner},
			ExpectedOutputContains: []string{matrixSSHEntry},
		},
		{
			Name: "ssh-authorized-keys-get", Category: CategorySSH,
			Command:        []string{"ssh", "authorized-keys", "get"},
			Description:    "Show the authorized_keys entry",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-authorized-keys-add"},
			RequiredArgs:           []ArgDefinition{entry, scope, owner},
			ExpectedOutputContains: []string{matrixSSHEntry},
		},
		{
			Name: "ssh-authorized-keys-remove", Category: CategorySSH,
			Command:        []string{"ssh", "authorized-keys", "remove"},
			Description:    "Remove the authorized_keys entry",
			RequiresServer: true, RequiresSetup: true,
			SetupSteps:             []string{"ssh-authorized-keys-add"},
			RequiredArgs:           []ArgDefinition{entry, scope, owner},
			ExpectedOutputContains: []string{"Removed authorized entry"},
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
