package main

import (
	"fmt"
	"time"
)

// parseImportExpiry reads the expiry of import parameters. Empty means the
// parameters do not expire; any other value must be RFC 3339, and one that
// is not is an error, so the CLI never writes an expiring token with a null
// expiry.
func parseImportExpiry(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil, fmt.Errorf("import parameters carry a malformed expiry %q: %w", s, err)
	}
	return &t, nil
}
