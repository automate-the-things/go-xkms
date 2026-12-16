package rest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSSHRoutes_DocumentedInAPIDoc pins that every registered SSH REST
// route is listed in the REST table of docs/ssh-keys/api.md (round-14 F6
// on #2360: the /caller/keys routes were public but undocumented).
func TestSSHRoutes_DocumentedInAPIDoc(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "ssh-keys", "api.md"))
	if err != nil {
		t.Fatalf("read docs/ssh-keys/api.md: %v", err)
	}
	documented := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		method := strings.Trim(strings.TrimSpace(cells[1]), "`")
		path := strings.Trim(strings.TrimSpace(cells[2]), "`")
		if method == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		documented[method+" "+path] = true
	}
	for _, spec := range Routes() {
		if spec.Group != GroupSSH {
			continue
		}
		path := strings.TrimPrefix(spec.Pattern, "/xkms/v1/ssh")
		if !documented[spec.Method+" "+path] {
			t.Errorf("%s %s is not in the REST table of docs/ssh-keys/api.md", spec.Method, path)
		}
	}
}
