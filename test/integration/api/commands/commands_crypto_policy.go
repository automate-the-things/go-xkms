package commands

// CategoryCryptoPolicy is the "xkmsctl crypto-policy" family: the operator
// and tenant cryptographic agility policies (cmd/xkmsctl/crypto_policy.go).
const CategoryCryptoPolicy CommandCategory = "crypto-policy"

// ReasonEmbeddedNoCryptoPolicy: sdk/go/embedded.go installs no crypto policy
// store, so every crypto-policy verb returns ErrNotConfigured there.
const ReasonEmbeddedNoCryptoPolicy = "embedded service installs no crypto policy store (sdk/go/embedded.go)"

// ReasonCryptoPolicySetSharedServer names the crypto-policy set skip: a set
// replaces the stored policy at a checked revision, and the policy it writes
// bounds the algorithms of every later cell on the shared server.
const ReasonCryptoPolicySetSharedServer = "replaces the stored crypto policy at a checked revision; a policy written on the shared server bounds the algorithms of every later cell"

// CryptoPolicyCommands drive "xkmsctl crypto-policy" through the SDK on the
// server transports: both scopes are read (revision 0 when nothing is
// stored; a tenant get without --tenant reads the caller's tenant).
func CryptoPolicyCommands() []CommandDefinition {
	def := func(name string, command []string, desc string, args ...ArgDefinition) CommandDefinition {
		return limitToServer(CommandDefinition{
			Name: name, Category: CategoryCryptoPolicy, Command: command, Description: desc,
			RequiresServer: true, RequiredArgs: args,
		}, ReasonEmbeddedNoCryptoPolicy)
	}
	set := def("crypto-policy-set", []string{"crypto-policy", "set"},
		"Replace the caller's tenant crypto policy",
		flagArg("scope", "tenant", "Policy scope"))
	set.Skip = ReasonCryptoPolicySetSharedServer
	return []CommandDefinition{
		def("crypto-policy-get-operator", []string{"crypto-policy", "get"},
			"Show the operator crypto policy and its revision",
			flagArg("scope", "operator", "Policy scope")),
		def("crypto-policy-get-tenant", []string{"crypto-policy", "get"},
			"Show the caller's tenant crypto policy and its revision",
			flagArg("scope", "tenant", "Policy scope")),
		set,
	}
}
