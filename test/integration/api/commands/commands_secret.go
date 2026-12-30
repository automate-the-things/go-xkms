package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReasonNoSecretsTransport: go-qrdb's secrets clients speak REST, gRPC, the
// Unix socket and MCP (sdk/go/secrets_client.go OpenSecrets).
const ReasonNoSecretsTransport = "the secrets service is served over unix, rest, grpc and mcp only"

// matrixSecret is the secret of the chain. The runner gives each transport
// and run its own name.
const matrixSecret = "it-secret"

// matrixSecretFile is where secret get writes the value, in the work dir.
const matrixSecretFile = "secret-value.bin"

var (
	errMatrixSecretValue = errors.New("secret get wrote another value than secret put read")
	errMatrixSecretMode  = errors.New("secret get wrote a file others can read")
	errMatrixSecretState = errors.New("secret describe shows another state than the chain left")
)

// SecretCommands returns the secret commands as one chain: put stores the
// seeded key material, every later command works on that secret, and purge
// removes it.
func SecretCommands() []CommandDefinition {
	valueFile := MatrixWorkDir + "/" + MatrixKeyMaterialFile
	verb := func(name, desc string, command []string, args ...ArgDefinition) CommandDefinition {
		return CommandDefinition{
			Name:           name,
			Category:       CategorySecret,
			Command:        append([]string{"secret"}, command...),
			Description:    desc,
			RequiresServer: true,
			RequiredArgs:   append([]ArgDefinition{positionalArg(matrixSecret, "Secret name")}, args...),
		}
	}
	boolean := func(name string) ArgDefinition {
		return ArgDefinition{Flag: name, Description: name, IsBoolean: true}
	}

	list := verb("secret-list", "List secret names", []string{"list"})
	list.RequiredArgs = nil
	list.ExpectedOutputContains = []string{matrixSecret}
	get := verb("secret-get", "Read a secret into a file", []string{"get"},
		flagArg("output-file", MatrixWorkDir+"/"+matrixSecretFile, "Value file"))
	get.VerifyOutput = verifySecretFile
	versions := verb("secret-versions", "List a secret's versions", []string{"versions"})
	versions.ExpectedOutputContains = []string{"current", "readable until"}
	describe := verb("secret-describe", "Show a secret's state", []string{"describe"}, jsonOutput...)
	describe.VerifyStdout = verifySecretState
	policy := verb("secret-rotation-policy-get", "Show a secret's rotation schedule", []string{"rotation-policy", "get"})
	policy.ExpectedOutputContains = []string{"720h"}

	cmds := []CommandDefinition{
		verb("secret-put", "Store a secret", []string{"put"}, flagArg("file", valueFile, "Value file")),
		list,
		get,
		verb("secret-rotate", "Replace a secret's value", []string{"rotate"},
			flagArg("file", valueFile, "Value file"), flagArg("grace-period", "1h", "Grace period")),
		versions,
		verb("secret-metadata", "Replace a secret's metadata", []string{"metadata"}, flagArg("set", "env=it", "Metadata pair")),
		describe,
		verb("secret-rotation-policy-set", "Set a secret's rotation schedule", []string{"rotation-policy", "set"},
			flagArg("interval", "720h", "Interval"), flagArg("retain", "2", "Versions to retain")),
		policy,
		verb("secret-delete", "Delete a secret and keep its versions", []string{"delete"}),
		verb("secret-undelete", "Bring a deleted secret back", []string{"undelete"}),
		verb("secret-destroy", "Wipe every version of a secret", []string{"destroy"}, boolean("all"), boolean("yes")),
		verb("secret-purge", "Remove a secret and its versions", []string{"purge"}, boolean("yes")),
	}
	for i := range cmds {
		cmds[i].Transports = []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolMCP}
		cmds[i].TransportSkip = ReasonNoSecretsTransport
		if i > 0 {
			cmds[i].RequiresSetup = true
			cmds[i].SetupSteps = []string{cmds[0].Name}
		}
	}
	return cmds
}

// verifySecretFile checks that get wrote the bytes put read, for the owner
// alone.
func verifySecretFile(workDir string) error {
	want, err := os.ReadFile(filepath.Join(workDir, MatrixKeyMaterialFile))
	if err != nil {
		return err
	}
	path := filepath.Join(workDir, matrixSecretFile)
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errMatrixSecretValue
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		return errMatrixSecretMode
	}
	return nil
}

// verifySecretState checks the version and metadata the chain left before
// describe.
func verifySecretState(_, stdout string) error {
	var state struct {
		CurrentVersion uint64            `json:"current_version"`
		Metadata       map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(stdout), &state); err != nil {
		return fmt.Errorf("secret describe: %w", err)
	}
	if state.CurrentVersion < 2 || state.Metadata["env"] != "it" {
		return errMatrixSecretState
	}
	return nil
}
