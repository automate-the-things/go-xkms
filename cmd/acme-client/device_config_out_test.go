package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteDeviceConfiguration_ExistingFileBecomesPrivate proves that
// --config-out leaves the template at 0600 even when the file already
// exists with a wider mode: os.WriteFile applies its mode only on create.
func TestWriteDeviceConfiguration_ExistingFileBecomesPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "device-config.yaml")
	if err := os.WriteFile(path, []byte("an older, longer configuration\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	template := []byte("hostname: edge01\n")
	if err := writeDeviceConfiguration(path, template); err != nil {
		t.Fatalf("writeDeviceConfiguration: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, template) {
		t.Errorf("written configuration = %q, want %q", got, template)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("configuration file mode = %o, want 600", st.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the configuration (no temp file left)", len(entries))
	}
}

// TestWriteDeviceConfiguration_NewFileIsPrivate covers the create case.
func TestWriteDeviceConfiguration_NewFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-config.yaml")
	if err := writeDeviceConfiguration(path, []byte("x")); err != nil {
		t.Fatalf("writeDeviceConfiguration: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("configuration file mode = %o, want 600", st.Mode().Perm())
	}
}

// TestWriteDeviceConfiguration_MissingDirectoryFails leaves nothing behind
// when the target directory does not exist.
func TestWriteDeviceConfiguration_MissingDirectoryFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", "device-config.yaml")
	if err := writeDeviceConfiguration(path, []byte("x")); err == nil {
		t.Fatal("expected an error for a missing directory")
	}
}
