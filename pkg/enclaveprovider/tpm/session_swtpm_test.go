//go:build swtpm

package tpm

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// recordingStream keeps a copy of every command written to the TPM and of
// every response read from it.
type recordingStream struct {
	io.ReadWriteCloser
	commands  [][]byte
	responses []byte
}

func (s *recordingStream) Write(b []byte) (int, error) {
	s.commands = append(s.commands, bytes.Clone(b))
	return s.ReadWriteCloser.Write(b)
}

func (s *recordingStream) Read(b []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(b)
	s.responses = append(s.responses, b[:n]...)
	return n, err
}

// of returns the recorded commands with the code cc.
func (s *recordingStream) of(cc tpm2.TPMCC) [][]byte {
	var found [][]byte
	for _, c := range s.commands {
		if len(c) >= cmdHeaderSize && tpm2.TPMCC(binary.BigEndian.Uint32(c[6:])) == cc {
			found = append(found, c)
		}
	}
	return found
}

// checkSessionStart reads a TPM2_StartAuthSession command: the session is
// salted to a transient key and has AES-128-CFB for parameter encryption.
func checkSessionStart(t *testing.T, cmd []byte) {
	t.Helper()
	if len(cmd) < cmdHeaderSize+8 {
		t.Fatalf("TPM2_StartAuthSession is %d bytes", len(cmd))
	}
	if key := tpm2.TPMHandle(binary.BigEndian.Uint32(cmd[cmdHeaderSize:])); byte(key>>24) != byte(tpm2.TPMHTTransient) {
		t.Errorf("the session's salt key is %#x, want a transient object", uint32(key))
	}
	_, rest, ok := cut2B(cmd[cmdHeaderSize+8:]) // tpmKey and bind precede nonceCaller.
	if !ok {
		t.Fatal("TPM2_StartAuthSession has no nonceCaller")
	}
	salt, rest, ok := cut2B(rest)
	if !ok || len(rest) < 3 {
		t.Fatal("TPM2_StartAuthSession ends before its symmetric algorithm")
	}
	if len(salt) == 0 {
		t.Error("the session has no salt")
	}
	// rest is the session type, then the symmetric algorithm, bits and mode;
	// TPM_ALG_NULL, a session that encrypts nothing, has no bits or mode.
	alg := tpm2.TPMAlgID(binary.BigEndian.Uint16(rest[1:]))
	if alg == tpm2.TPMAlgNull || len(rest) < 7 {
		t.Errorf("the session's symmetric algorithm is %#x; want AES-128-CFB", alg)
		return
	}
	bits, mode := binary.BigEndian.Uint16(rest[3:]), tpm2.TPMAlgID(binary.BigEndian.Uint16(rest[5:]))
	if alg != tpm2.TPMAlgAES || bits != 128 || mode != tpm2.TPMAlgCFB {
		t.Errorf("the session's symmetric algorithm is %#x, %d bits, mode %#x; want AES-128-CFB", alg, bits, mode)
	}
}

// TestSessionProtectsTheKey_OnSWTPM records what Protect and Unprotect put on
// the wire: each starts one salted session with AES-128 parameter encryption,
// and the key crosses in the clear neither to the TPM nor from it.
func TestSessionProtectsTheKey_OnSWTPM(t *testing.T) {
	p := openSWTPM(t)
	st := p.dev.(*tpmDevice).t
	plain := st.rw
	want := canary(32)

	sealed := &recordingStream{ReadWriteCloser: plain}
	st.rw = sealed
	blob, err := p.Protect(context.Background(), want)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	opened := &recordingStream{ReadWriteCloser: plain}
	st.rw = opened
	got := make([]byte, len(want))
	if err := p.Unprotect(context.Background(), blob, got); err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Unprotect returned another key")
	}

	for _, c := range []struct {
		name    string
		rec     *recordingStream
		carries tpm2.TPMCC // the command whose parameter is the key
	}{
		{"Protect", sealed, tpm2.TPMCCCreate},
		{"Unprotect", opened, tpm2.TPMCCUnseal},
	} {
		t.Run(c.name, func(t *testing.T) {
			if n := len(c.rec.of(c.carries)); n != 1 {
				t.Fatalf("recorded %d %v commands, want 1", n, c.carries)
			}
			starts := c.rec.of(tpm2.TPMCCStartAuthSession)
			if len(starts) != 1 {
				t.Fatalf("recorded %d TPM2_StartAuthSession commands, want 1", len(starts))
			}
			checkSessionStart(t, starts[0])
			for _, cmd := range c.rec.commands {
				if bytes.Contains(cmd, want) {
					t.Errorf("command %#x carries the key in the clear", binary.BigEndian.Uint32(cmd[6:]))
				}
			}
			if bytes.Contains(c.rec.responses, want) {
				t.Error("a response carries the key in the clear")
			}
		})
	}
}
