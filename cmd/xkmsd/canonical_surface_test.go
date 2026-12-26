// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package main

import (
	"os"
	"strings"
	"testing"
)

// TestCanonicalSurface_InitEnvFallback verifies that XKMS_*
// environment variables resolve as canonical fallbacks.
func TestCanonicalSurface_InitEnvFallback(t *testing.T) {
	t.Setenv("XKMS_SO_PIN", "envso")
	t.Setenv("XKMS_BARRIER_STRATEGY", "tpm2")

	f, err := parseInitFlags([]string{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	resolveInitEnvFallbacks(f)
	if f.soPin != "envso" {
		t.Fatalf("env PIN fallback failed: %+v", f)
	}
	if f.barrierStrategy != "tpm2" {
		t.Fatalf("env strategy fallback failed: %+v", f)
	}
}

// TestCanonicalSurface_InitFlagWinsOverEnv verifies the precedence for every
// flag with an environment fallback: a flag given on the command line wins,
// also when its value is the flag's default or empty, and the environment
// fills in only the flags that were not given.
func TestCanonicalSurface_InitFlagWinsOverEnv(t *testing.T) {
	env := map[string]string{
		"XKMS_SO_PIN":           "envso",
		"XKMS_BARRIER_STRATEGY": "tpm2",
	}
	tests := []struct {
		name string
		args []string
		want initFlags
	}{
		{
			name: "barrier strategy given as its default",
			args: []string{"--barrier-strategy", "passphrase"},
			want: initFlags{soPin: "envso", barrierStrategy: "passphrase"},
		},
		{
			name: "barrier strategy given as another value",
			args: []string{"--barrier-strategy", "vault"},
			want: initFlags{soPin: "envso", barrierStrategy: "vault"},
		},
		{
			name: "so-pin given",
			args: []string{"--so-pin", "flagso"},
			want: initFlags{soPin: "flagso", barrierStrategy: "tpm2"},
		},
		{
			name: "so-pin given empty",
			args: []string{"--so-pin="},
			want: initFlags{barrierStrategy: "tpm2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range env {
				t.Setenv(k, v)
			}
			f, err := parseInitFlags(tt.args)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			resolveInitEnvFallbacks(f)
			got := map[string]string{
				"so-pin": f.soPin, "barrier-strategy": f.barrierStrategy,
			}
			want := map[string]string{
				"so-pin": tt.want.soPin, "barrier-strategy": tt.want.barrierStrategy,
			}
			for name := range want {
				if got[name] != want[name] {
					t.Errorf("--%s = %q, want %q", name, got[name], want[name])
				}
			}
		})
	}
}

// TestCanonicalSurface_InitEnvUnsetKeepsDefaults verifies that with neither a
// flag nor a variable the flag defaults stand.
func TestCanonicalSurface_InitEnvUnsetKeepsDefaults(t *testing.T) {
	for _, k := range []string{"XKMS_SO_PIN", "XKMS_BARRIER_STRATEGY"} {
		t.Setenv(k, "")
	}
	f, err := parseInitFlags(nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	resolveInitEnvFallbacks(f)
	if f.barrierStrategy != "passphrase" || f.soPin != "" {
		t.Fatalf("defaults changed without a flag or a variable: %+v", f)
	}
}

// TestCanonicalSurface_InitHelpMentionsCanonicalFlags verifies the help
// text exposes every canonical flag name; this acts as the shell-test
// equivalent for the xkmsd binary.
func TestCanonicalSurface_InitHelpMentionsCanonicalFlags(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	oldStderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = oldStderr })

	// Trigger Usage by parsing -h which causes flag.ContinueOnError
	// to return an error.
	_, parseErr := parseInitFlags([]string{"--help"})
	_ = parseErr
	_ = w.Close()
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	help := string(buf[:n])

	for _, flag := range []string{
		"--so-pin", "--barrier-strategy", "--admin-factor",
	} {
		// PrintDefaults uses single dash for go flag; we accept either.
		if !strings.Contains(help, flag) && !strings.Contains(help, strings.TrimPrefix(flag, "-")) {
			t.Errorf("help text missing canonical flag %s; help:\n%s", flag, help)
		}
	}
	if !strings.Contains(help, "(mtls|fido2)") {
		t.Errorf("help text does not list exactly the factors init can enroll; help:\n%s", help)
	}
	for _, gone := range []string{"hostname", "sans", "XKMS_HOSTNAME", "XKMS_SANS", "piv"} {
		if strings.Contains(help, gone) {
			t.Errorf("help text still mentions %s; help:\n%s", gone, help)
		}
	}
}
