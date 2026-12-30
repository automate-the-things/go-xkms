package config

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestNormalizeDatastoreEngine(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"memory", "memory"},
		{"file", "file"},
		{"pebble", "pebble"},
		{" Pebble ", "pebble"},
		{"\tMEMORY\n", "memory"},
		{"", ""},
		{"   ", ""},
	}
	for _, tt := range tests {
		got, err := NormalizeDatastoreEngine(tt.in)
		if err != nil {
			t.Errorf("NormalizeDatastoreEngine(%q) error = %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("NormalizeDatastoreEngine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeDatastoreEngine_Unknown(t *testing.T) {
	for _, in := range []string{"carrier-pigeon", "raft", "pebbles"} {
		_, err := NormalizeDatastoreEngine(in)
		var engineErr *ErrUnknownDatastoreEngine
		if !errors.As(err, &engineErr) {
			t.Fatalf("NormalizeDatastoreEngine(%q) error = %v, want *ErrUnknownDatastoreEngine", in, err)
		}
		if engineErr.Engine != in {
			t.Errorf("Engine = %q, want %q", engineErr.Engine, in)
		}
		msg := err.Error()
		if !strings.Contains(msg, in) || !strings.Contains(msg, "memory, file, pebble") {
			t.Errorf("error %q does not name the value and the allowed engines", msg)
		}
	}
}

func TestNormalizeDatastoreMode(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"standalone", "standalone"},
		{" Remote ", "remote"},
		{"", ""},
	}
	for _, tt := range tests {
		got, err := NormalizeDatastoreMode(tt.in)
		if err != nil {
			t.Errorf("NormalizeDatastoreMode(%q) error = %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("NormalizeDatastoreMode(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeDatastoreMode_Unknown(t *testing.T) {
	_, err := NormalizeDatastoreMode("clustered")
	var modeErr *ErrUnknownDatastoreMode
	if !errors.As(err, &modeErr) {
		t.Fatalf("error = %v, want *ErrUnknownDatastoreMode", err)
	}
	if modeErr.Mode != "clustered" {
		t.Errorf("Mode = %q, want clustered", modeErr.Mode)
	}
	if msg := err.Error(); !strings.Contains(msg, "clustered") || !strings.Contains(msg, "standalone, remote") {
		t.Errorf("error %q does not name the value and the allowed modes", msg)
	}
}

// TestValidate_DatastoreEngineAndMode verifies Validate rejects an unknown
// engine or mode with the typed errors, and stores the normalised (and
// defaulted) values so later checks compare them exactly.
func TestValidate_DatastoreEngineAndMode(t *testing.T) {
	t.Run("unknown engine", func(t *testing.T) {
		c := &Config{Datastore: DatastoreConfig{Engine: "carrier-pigeon", Path: t.TempDir()}}
		var engineErr *ErrUnknownDatastoreEngine
		if err := c.Validate(); !errors.As(err, &engineErr) {
			t.Fatalf("Validate() error = %v, want *ErrUnknownDatastoreEngine", err)
		}
	})
	t.Run("unknown mode", func(t *testing.T) {
		c := &Config{Datastore: DatastoreConfig{Mode: "clustered", Path: t.TempDir()}}
		var modeErr *ErrUnknownDatastoreMode
		if err := c.Validate(); !errors.As(err, &modeErr) {
			t.Fatalf("Validate() error = %v, want *ErrUnknownDatastoreMode", err)
		}
	})
	t.Run("normalised and defaulted", func(t *testing.T) {
		c := &Config{Datastore: DatastoreConfig{Engine: " Memory ", Path: t.TempDir()}}
		// Validate checks far more than the datastore; only the datastore
		// fields it rewrote are asserted here.
		if err := c.Validate(); errors.As(err, new(*ErrUnknownDatastoreEngine)) || errors.As(err, new(*ErrUnknownDatastoreMode)) {
			t.Fatalf("Validate() error = %v", err)
		}
		if c.Datastore.Engine != "memory" || c.Datastore.Mode != "standalone" {
			t.Errorf("Engine, Mode = %q, %q, want memory, standalone", c.Datastore.Engine, c.Datastore.Mode)
		}
	})
}

// TestValidate_DatastoreMaxOpenHomes verifies Validate refuses a negative
// limit, and any limit with mode "remote", where this process hosts no node.
func TestValidate_DatastoreMaxOpenHomes(t *testing.T) {
	remote := DatastoreRemoteConfig{Address: "https://qrdb.example.com:63002", Transport: "rest"}
	tests := []struct {
		name    string
		ds      DatastoreConfig
		wantErr string
	}{
		{"standalone default", DatastoreConfig{Path: "/data"}, ""},
		{"standalone set", DatastoreConfig{Path: "/data", MaxOpenHomes: 512}, ""},
		{"standalone negative", DatastoreConfig{Path: "/data", MaxOpenHomes: -1}, "invalid datastore.max_open_homes: -1"},
		{"remote default", DatastoreConfig{Mode: "remote", Remote: remote}, ""},
		{"remote set", DatastoreConfig{Mode: "remote", Remote: remote, MaxOpenHomes: 512}, "datastore.max_open_homes requires datastore.mode \"standalone\""},
		{"remote negative", DatastoreConfig{Mode: "remote", Remote: remote, MaxOpenHomes: -1}, "invalid datastore.max_open_homes: -1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&Config{Datastore: tt.ds}).Validate()
			if tt.wantErr == "" {
				// Validate checks far more than the datastore; only an error
				// about this key is a failure here.
				if err != nil && strings.Contains(err.Error(), "max_open_homes") {
					t.Fatalf("Validate() error = %v, want none about max_open_homes", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestLoad_DatastoreMaxOpenHomes verifies datastore.max_open_homes stays 0
// when nothing sets it, arrives from the file, and that the environment wins
// over the file.
func TestLoad_DatastoreMaxOpenHomes(t *testing.T) {
	const pathLine = "  path: \"/data\"\n"
	load := func(t *testing.T, line string) *Config {
		t.Helper()
		path := writeServerConfig(t, "")
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read config: %v", err)
		}
		if n := strings.Count(string(body), pathLine); n != 1 {
			t.Fatalf("the datastore path line occurs %d times in the fixture, want 1", n)
		}
		edited := strings.Replace(string(body), pathLine, pathLine+line, 1)
		if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		return cfg
	}

	t.Run("default", func(t *testing.T) {
		if got := load(t, "").Datastore.MaxOpenHomes; got != 0 {
			t.Errorf("MaxOpenHomes = %d, want 0", got)
		}
	})
	t.Run("file", func(t *testing.T) {
		if got := load(t, "  max_open_homes: 512\n").Datastore.MaxOpenHomes; got != 512 {
			t.Errorf("MaxOpenHomes = %d, want 512", got)
		}
	})
	t.Run("environment over file", func(t *testing.T) {
		t.Setenv("XKMS_DATASTORE_MAX_OPEN_HOMES", "256")
		if got := load(t, "  max_open_homes: 512\n").Datastore.MaxOpenHomes; got != 256 {
			t.Errorf("MaxOpenHomes = %d, want 256", got)
		}
	})
}
