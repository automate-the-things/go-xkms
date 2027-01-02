package pkcs11

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	enclave "github.com/jeremyhahn/go-enclave"
)

// copiesOf lists the mappings of this process that hold needle anywhere but at
// needle itself. A mapping of 1 GiB or more is the race detector's, and one of
// a file that cannot be written holds no key.
func copiesOf(t *testing.T, needle []byte) (found []string) {
	t.Helper()
	maps, err := os.ReadFile("/proc/self/maps")
	require.NoError(t, err)
	memory, err := os.Open("/proc/self/mem")
	require.NoError(t, err)
	defer func() { require.NoError(t, memory.Close()) }()
	window, err := unix.Mmap(-1, 0, 1<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	require.NoError(t, err)
	defer func() {
		clear(window)
		require.NoError(t, unix.Munmap(window))
	}()

	lines := bufio.NewScanner(bytes.NewReader(maps))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		file := len(fields) > 5 && !strings.HasPrefix(fields[5], "[")
		if fields[1][0] != 'r' || file && fields[1][1] != 'w' {
			continue
		}
		low, high, _ := strings.Cut(fields[0], "-")
		from, err := strconv.ParseUint(low, 16, 64)
		require.NoError(t, err)
		to, err := strconv.ParseUint(high, 16, 64)
		require.NoError(t, err)
		if to-from >= 1<<30 {
			continue
		}
		for from < to {
			n, _ := memory.ReadAt(window[:min(uint64(len(window)), to-from)], int64(from))
			for i := 0; i < n; i++ {
				next := bytes.Index(window[i:n], needle)
				if next < 0 {
					break
				}
				i += next
				if uintptr(from)+uintptr(i) != uintptr(unsafe.Pointer(&needle[0])) {
					found = append(found, lines.Text())
				}
			}
			if n <= len(needle) {
				break
			}
			from += uint64(n - len(needle) + 1)
		}
	}
	return found
}

// TestTransients_WipedOnEveryPath: whatever way a call ends, the key it passed
// between the caller and the token is nowhere in the process but where the
// caller has it.
func TestTransients_WipedOnEveryPath(t *testing.T) {
	key := make([]byte, enclave.RootKeyBytes)
	_, err := rand.Read(key)
	require.NoError(t, err)
	stray := bytes.Clone(key)
	require.NotEmpty(t, copiesOf(t, key), "a copy on the heap was not found")
	clear(stray)
	require.Empty(t, copiesOf(t, key))

	m := newFake()
	token := openFake(t, m, fakeConfig(t))
	p := token.KeyProtector()
	blob, err := p.Protect(context.Background(), key)
	require.NoError(t, err)
	require.Empty(t, copiesOf(t, key), "Protect left a copy")

	opened := make([]byte, len(key))
	require.NoError(t, p.Unprotect(context.Background(), blob, opened))
	require.True(t, bytes.Equal(key, opened))
	require.NotEmpty(t, copiesOf(t, key), "the caller's copy was not found")
	clear(opened)
	require.Empty(t, copiesOf(t, key), "Unprotect left a copy")

	// Each has the token write its output, and the call fails all the same.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for name, after := range map[string]func(*fakeCrypt) ulong{
		"the token fails":           func(*fakeCrypt) ulong { return 0x05 },
		"the token refuses the tag": func(*fakeCrypt) ulong { return 0x40 },
		"another length":            func(c *fakeCrypt) ulong { *c.outLen--; return ckrOK },
		"another nonce":             func(c *fakeCrypt) ulong { c.iv[0]++; return ckrOK },
		"the context ends":          func(*fakeCrypt) ulong { cancel(); return ckrOK },
	} {
		reached := 0
		m.after = func(_ function, call *fakeCrypt) ulong {
			reached++
			return after(call)
		}
		in := context.Background()
		if name == "the context ends" {
			in = ctx
		}
		require.Error(t, p.Unprotect(in, blob, opened), name)
		require.Equal(t, make([]byte, len(key)), opened, name)
		if in == ctx {
			ctx, cancel = context.WithCancel(context.Background())
			t.Cleanup(cancel)
			in = ctx
		}
		_, err := p.Protect(in, key)
		require.Error(t, err, name)
		require.Equal(t, 2, reached, name)
		require.Empty(t, copiesOf(t, key), "%s: a copy is left", name)
	}
}
