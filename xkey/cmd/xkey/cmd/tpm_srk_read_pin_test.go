package cmd

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/term"
)

// TestReadOptionalPIN_NoTerminal proves a PIN prompt with no terminal on
// stdin (a pipe, CI, a service) fails as a read_so_pin PINCommandError after
// printing the prompt, instead of returning an empty PIN that a caller would
// treat as "no PIN set".
func TestReadOptionalPIN_NoTerminal(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal: ReadPassword would wait for input")
	}

	var out bytes.Buffer
	pin, err := readOptionalPIN(&out, "SO PIN (optional): ")
	require.Error(t, err)
	assert.Empty(t, pin)

	var pinErr *PINCommandError
	require.True(t, errors.As(err, &pinErr), "got %T", err)
	assert.Equal(t, "read_so_pin", pinErr.Operation)
	assert.Equal(t, "SO PIN (optional): \n", out.String())
}
