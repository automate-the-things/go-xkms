package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secretStandIn is a CLI stand-in that keeps one secret in the directory it is
// formatted with: a destroy or purge asks, and only "y" makes it act.
const secretStandIn = `cd 'STATE' || exit 9
confirm() {
	printf '%s [y/N]: ' "$1" >&2
	read -r answer
	[ "$answer" = y ] || { echo Aborted >&2; exit 0; }
}
case " $* " in
*" secret destroy "*) confirm Destroy; : > destroyed; echo 'Version 1 destroyed' ;;
*" secret purge "*) confirm Remove; : > purged; echo 'Secret purged' ;;
*" secret get "*) [ ! -e destroyed ] || { echo 'Error: the version is destroyed' >&2; exit 1; } ;;
*" secret describe "*) [ ! -e purged ] || { echo 'Error: no such secret or version' >&2; exit 1; } ;;
*) exit 9 ;;
esac`

// runSecretCell runs the cell name of SecretCommands.
func runSecretCell(t *testing.T, r *TestRunner, name string) *TestResult {
	t.Helper()
	for _, cmd := range SecretCommands() {
		if cmd.Name == name {
			return r.RunCommandTest(t, ProtocolUnix, cmd, nil)
		}
	}
	t.Fatalf("no cell %s", name)
	return nil
}

// TestSecretCellsConfirm runs the cells of destroy and purge in their order:
// the one without an answer changes nothing, and the confirmed ones remove the
// version and the secret.
func TestSecretCellsConfirm(t *testing.T) {
	state := t.TempDir()
	r := &TestRunner{CLIBinPath: standInCLI(t, strings.Replace(secretStandIn, "STATE", state, 1))}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(state, name))
		return err == nil
	}
	for _, step := range []struct {
		cell              string
		destroyed, purged bool
	}{
		{"secret-destroy-unanswered", false, false},
		{"secret-get-kept", false, false},
		{"secret-destroy", true, false},
		{"secret-get-destroyed", true, false},
		{"secret-purge", true, true},
		{"secret-describe-purged", true, true},
	} {
		if result := runSecretCell(t, r, step.cell); !result.Passed {
			t.Errorf("%s: %s", step.cell, result.Message)
		}
		if got := exists("destroyed"); got != step.destroyed {
			t.Errorf("after %s: version destroyed = %v, want %v", step.cell, got, step.destroyed)
		}
		if got := exists("purged"); got != step.purged {
			t.Errorf("after %s: secret purged = %v, want %v", step.cell, got, step.purged)
		}
	}
}

// TestSecretCellsFindWhatIsLeft: the cells after destroy and purge fail when
// the version or the secret can still be read.
func TestSecretCellsFindWhatIsLeft(t *testing.T) {
	r := &TestRunner{CLIBinPath: standInCLI(t, "echo still here")}
	for _, name := range []string{"secret-get-destroyed", "secret-describe-purged"} {
		if runSecretCell(t, r, name).Passed {
			t.Errorf("%s passed although the command succeeded", name)
		}
	}
}

// TestRunCommandTestRefusal: a cell that expects a refusal passes only on the
// failure it names.
func TestRunCommandTestRefusal(t *testing.T) {
	cmd := CommandDefinition{Name: "gone", Command: []string{"gone"}, refusal: "no such thing"}
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"refused":               {"echo 'Error: no such thing' >&2; exit 1", true},
		"other failure":         {"echo 'Error: no route' >&2; exit 1", false},
		"success":               {"echo 'no such thing'", false},
		"ended without an exit": {"echo 'no such thing'; kill -9 $$", false},
	} {
		t.Run(name, func(t *testing.T) {
			result := (&TestRunner{CLIBinPath: standInCLI(t, tc.body)}).RunCommandTest(t, ProtocolUnix, cmd, nil)
			if result.Passed != tc.want {
				t.Errorf("passed = %v (%s), want %v", result.Passed, result.Message, tc.want)
			}
			if !tc.want && result.Message == "" {
				t.Error("a failed cell has no message")
			}
		})
	}
}
