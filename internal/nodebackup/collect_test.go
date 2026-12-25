// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package nodebackup

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// packagedEntry matches a name, or a shell brace list of names, directly
// under the packaged data path.
var packagedEntry = regexp.MustCompile(`/var/lib/xkms/(\{[^}]+\}|[A-Za-z0-9._-]+)`)

// packagedDirs returns the directory names the lines of file selected by
// line place directly under the packaged data path.
func packagedDirs(t *testing.T, file string, line *regexp.Regexp) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file)))
	require.NoError(t, err)
	var names []string
	for _, l := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		if !line.MatchString(l) {
			continue
		}
		for _, m := range packagedEntry.FindAllStringSubmatch(l, -1) {
			names = append(names, strings.Split(strings.Trim(m[1], "{}"), ",")...)
		}
	}
	return names
}

// TestCollect_AcceptsPackagedDirectories reads the directories the packaging
// creates under the data path out of the packaging files, so a directory
// added there without an Inventory row fails here.
func TestCollect_AcceptsPackagedDirectories(t *testing.T) {
	for _, tc := range []struct {
		file string
		line *regexp.Regexp
		want []string
	}{
		{"deploy/systemd/xkms.tmpfiles", regexp.MustCompile(`^d\s`), []string{"keys", "certs"}},
		{"deploy/openrc/xkms", regexp.MustCompile(`checkpath\s.*--directory`), []string{"keys", "certs"}},
		{"deploy/README.md", regexp.MustCompile(`mkdir\s`), []string{"keys", "certs"}},
		{"configs/xkmsd.yaml.example", regexp.MustCompile(`^\s*path:`), []string{"keys"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			names := packagedDirs(t, tc.file, tc.line)
			require.Subset(t, names, tc.want, "the packaging file is read")
			for _, name := range names {
				dir := t.TempDir()
				require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
				got, err := Collect(dir)
				if assert.NoError(t, err) {
					assert.Equal(t, []Entry{{Name: name, Class: Carried, Dir: true}}, got)
				}
			}
		})
	}
}

// TestCollect_InterruptedWriteIsNamed covers the temporary file an atomic
// write leaves after a crash: still refused, and never removed, but reported
// as what it is. Only a leftover of a known file name is.
func TestCollect_InterruptedWriteIsNamed(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interrupted bool
	}{
		{".admin-key.pem.123456789.tmp", true},
		{".audit-events-2026-12-23-000.ndjson.42.tmp", true},
		{".feature-activations.json.42.tmp", true},
		{"..qrdb-run-mode.42.tmp", true},
		{".unheard-of.json.42.tmp", false},
		{".pin.42.tmp", false},
		{".admin-key.pem.x1.tmp", false},
		{".admin-key.pem..tmp", false},
		{".admin-key.pem.tmp", false},
		{"admin-key.pem.42.tmp", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.name)
			require.NoError(t, os.WriteFile(path, nil, 0o600))

			got, err := Collect(dir)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.ErrorContains(t, err, tc.name)
			if tc.interrupted {
				assert.ErrorContains(t, err, "interrupted write")
				assert.ErrorContains(t, err, "may be removed")
			} else {
				assert.NotContains(t, err.Error(), "interrupted write")
			}
			assert.FileExists(t, path)
		})
	}
	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, ".admin-key.pem.42.tmp"), 0o700))
		_, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
	})
}

// TestCollect_StoreNameOfAnotherKindIsRefused holds a store-owned name to the
// kind go-qrdb creates; a symlink is refused without being followed.
func TestCollect_StoreNameOfAnotherKindIsRefused(t *testing.T) {
	refused := func(t *testing.T, dir, name string, mode fs.FileMode) {
		t.Helper()
		_, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, filepath.Join(dir, name), unknown.Path)
		assert.Equal(t, mode, unknown.Mode)
	}
	for _, name := range []string{"pebble", "file", "seal", "databases"} {
		t.Run(name+" as a regular file", func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o600))
			refused(t, dir, name, 0)
		})
		t.Run(name+" as a symlink to a directory", func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(dir, name)))
			refused(t, dir, name, fs.ModeSymlink)
		})
	}
	for _, name := range []string{".qrdb-run-mode", ".qrdb-node-store.lock", "feature-activations.json"} {
		t.Run(name+" as a directory", func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
			refused(t, dir, name, fs.ModeDir)
		})
	}
}

// TestCollect_MalformedInventoryPatternIsRefused adds a row whose pattern does
// not parse: the entry it is compared with is refused, not passed over.
func TestCollect_MalformedInventoryPatternIsRefused(t *testing.T) {
	rows := Inventory
	t.Cleanup(func() { Inventory = rows })
	Inventory = []Entry{{Name: "[", Class: Carried}}

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admin-key.pem"), nil, 0o600))
	got, err := Collect(dir)
	require.ErrorIs(t, err, filepath.ErrBadPattern)
	assert.ErrorContains(t, err, `inventory pattern "["`)
	assert.Nil(t, got)
}

func TestUnknownEntryError_NamesTheKind(t *testing.T) {
	for want, mode := range map[string]fs.FileMode{
		"regular file":     0,
		"directory":        fs.ModeDir,
		"symbolic link":    fs.ModeSymlink,
		"named pipe":       fs.ModeNamedPipe,
		"socket":           fs.ModeSocket,
		"device":           fs.ModeDevice,
		"character device": fs.ModeDevice | fs.ModeCharDevice,
		"irregular file":   fs.ModeIrregular,
	} {
		err := &UnknownEntryError{Path: "/data/x", Mode: mode}
		assert.Equal(t, `nodebackup: unknown entry "/data/x" (`+want+`) in the data directory`, err.Error())
	}
}
