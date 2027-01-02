package commands

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CategorySecret is the "xkmsctl secret" family: the tenant's named, versioned
// secrets. The secret files and arguments of other families are in secrets.go.
const CategorySecret CommandCategory = "secret"

// ReasonSecretTransports names why QUIC and the embedded mode cannot run the
// secret commands (cmd/xkmsctl/secret.go secretBackendConfig).
const ReasonSecretTransports = "the secrets service is served over unix, rest, grpc and mcp; it has no QUIC transport, and embedded mode has no node to serve it"

const (
	// secretNamePlaceholder is the name secret-put makes up for its run.
	secretNamePlaceholder = capturePlaceholderPrefix + "secret-name"

	// secretFirstValueFile and secretSecondValueFile hold the values secret-put
	// and secret-rotate store. Their bytes differ, so that a read shows which
	// version it returned.
	secretFirstValueFile  = MatrixKeyMaterialFile
	secretSecondValueFile = MatrixAdminCertFile

	// secretReadFile and the names after it are what the get cells write.
	secretReadFile          = "secret-read.bin"
	secretReadVersionFile   = "secret-read-version.bin"
	secretReadRotatedFile   = "secret-read-rotated.bin"
	secretReadKeptFile      = "secret-read-kept.bin"
	secretReadDestroyedFile = "secret-read-destroyed.bin"

	// secretConfirmation answers the question destroy and purge ask.
	secretConfirmation = "y\n"
)

// errSecretReadDiffers reports a value that is not the one that version was stored with.
var errSecretReadDiffers = errors.New("the secret read back differs from the value stored in that version")

// secretTransports are the transports the secrets service is served on.
var secretTransports = []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolMCP}

// SecretCommands returns the secret commands in the order they run: put
// creates the secret and the others read and change it. destroy and purge ask
// first: a destroy without an answer must leave the version it names, and after
// a confirmed one and a confirmed purge the version and the secret are gone.
func SecretCommands() []CommandDefinition {
	def := func(verb, desc string, args ...ArgDefinition) CommandDefinition {
		return CommandDefinition{
			Name:           "secret-" + verb,
			Category:       CategorySecret,
			Command:        []string{"secret", verb},
			Description:    desc,
			RequiresServer: true,
			RequiresSetup:  true,
			SetupSteps:     []string{"secret-put"},
			Transports:     secretTransports,
			TransportSkip:  ReasonSecretTransports,
			RequiredArgs: append([]ArgDefinition{
				{Value: secretNamePlaceholder, Description: "Name of the secret", IsPositional: true},
			}, args...),
		}
	}
	flag := func(name, value, desc string) ArgDefinition {
		return ArgDefinition{Flag: name, Value: value, Description: desc}
	}
	valueFile := func(name string) ArgDefinition {
		return flag("file", MatrixWorkDir+"/"+name, "File holding the value")
	}

	put := def("put", "Store a secret", valueFile(secretFirstValueFile))
	put.RequiresSetup, put.SetupSteps = false, nil
	put.Prepare = newSecretName

	get := def("get", "Read a secret", flag("out-file", MatrixWorkDir+"/"+secretReadFile, "File the value goes to"))
	get.VerifyOutput = verifySecretFile(secretReadFile, secretFirstValueFile)

	list := def("list", "List the names of the secrets")
	list.RequiredArgs = nil

	rotate := def("rotate", "Give a secret a new version", valueFile(secretSecondValueFile), flag("grace-period", "1h", "Grace period"))

	getVersion := def("get", "Read the previous version of a secret",
		flag("version", "1", "Version"),
		flag("out-file", MatrixWorkDir+"/"+secretReadVersionFile, "File the version goes to"))
	getVersion.Name = "secret-get-version"
	getVersion.SetupSteps = []string{"secret-rotate"}
	getVersion.VerifyOutput = verifySecretFile(secretReadVersionFile, secretFirstValueFile)

	getRotated := def("get", "Read the current version of a rotated secret",
		flag("out-file", MatrixWorkDir+"/"+secretReadRotatedFile, "File the value goes to"))
	getRotated.Name = "secret-get-rotated"
	getRotated.SetupSteps = []string{"secret-rotate"}
	getRotated.VerifyOutput = verifySecretFile(secretReadRotatedFile, secretSecondValueFile)

	setPolicy := def("rotation-policy-set", "Set the rotation policy of a secret",
		flag("interval", "720h", "Time between rotations"), flag("retain-versions", "2", "Versions to keep"))
	setPolicy.Command = []string{"secret", "rotation-policy", "set"}
	getPolicy := def("rotation-policy-get", "Show the rotation policy of a secret")
	getPolicy.Command = []string{"secret", "rotation-policy", "get"}
	getPolicy.SetupSteps = []string{setPolicy.Name}
	getPolicy.ExpectedOutputContains = []string{"720h"}

	undelete := def("undelete", "Restore a deleted secret")
	undelete.SetupSteps = []string{"secret-delete"}

	unanswered := def("destroy", "Ask before a version of a secret is wiped", flag("versions", "1", "Versions"))
	unanswered.Name = "secret-destroy-unanswered"
	unanswered.ExpectedOutputContains = []string{"[y/N]", "Aborted"}

	getKept := def("get", "Read the version a destroy without an answer left in place",
		flag("version", "1", "Version"),
		flag("out-file", MatrixWorkDir+"/"+secretReadKeptFile, "File the version goes to"))
	getKept.Name = "secret-get-kept"
	getKept.SetupSteps = []string{"secret-rotate", "secret-undelete", unanswered.Name}
	getKept.VerifyOutput = verifySecretFile(secretReadKeptFile, secretFirstValueFile)

	destroy := def("destroy", "Wipe a version of a secret", flag("versions", "1", "Versions"))
	destroy.stdin = secretConfirmation
	destroy.ExpectedOutputContains = []string{"[y/N]", "destroyed"}

	getDestroyed := def("get", "Read a destroyed version",
		flag("version", "1", "Version"),
		flag("out-file", MatrixWorkDir+"/"+secretReadDestroyedFile, "File the version must not reach"))
	getDestroyed.Name = "secret-get-destroyed"
	getDestroyed.SetupSteps = []string{"secret-undelete", destroy.Name}
	getDestroyed.refusal = "the version is destroyed"

	// purge needs only the secret, so that it is removed whatever else failed.
	purge := def("purge", "Remove a secret")
	purge.stdin = secretConfirmation
	purge.ExpectedOutputContains = []string{"[y/N]", "purged"}

	describePurged := def("describe", "Show the state of a removed secret")
	describePurged.Name = "secret-describe-purged"
	describePurged.SetupSteps = []string{purge.Name}
	describePurged.refusal = "no such secret"

	return []CommandDefinition{
		put,
		get,
		list,
		def("versions", "List the versions of a secret"),
		def("metadata", "Replace the metadata of a secret", flag("set", "owner=integration", "Metadata pair")),
		def("describe", "Show the state of a secret"),
		rotate,
		getVersion,
		getRotated,
		setPolicy,
		getPolicy,
		def("delete", "Delete a secret so that it can be restored"),
		undelete,
		unanswered,
		getKept,
		destroy,
		getDestroyed,
		purge,
		describePurged,
	}
}

// newSecretName makes up a name, so that a run meets no secret of another.
func newSecretName(context.Context, *TestRunner) (map[string]string, error) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("make up a secret name: %w", err)
	}
	return map[string]string{secretNamePlaceholder: "it-secret-" + hex.EncodeToString(suffix)}, nil
}

// verifySecretFile checks that the file name a get cell wrote has the bytes of
// the file valueFile, which the version it read was stored from, and mode 0600.
func verifySecretFile(name, valueFile string) func(workDir string) error {
	return func(workDir string) error {
		path := filepath.Join(workDir, name)
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			return fmt.Errorf("%s has mode %o, want 600", name, mode)
		}
		want, err := os.ReadFile(filepath.Join(workDir, valueFile))
		if err != nil {
			return err
		}
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errSecretReadDiffers
		}
		return nil
	}
}
