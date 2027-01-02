//go:build !android

package pkcs11

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
)

// buildModule builds testdata/layout_module.c with the C compiler of the
// target ($CC, or gcc) into a directory of the test's own, so that each test
// has a module with a state of its own. variant is a list of -D options.
func buildModule(t *testing.T, variant ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "layout_module.so")
	compileModule(t, path, filepath.Join("testdata", "layout_module.c"), variant...)
	return path
}

func compileModule(t *testing.T, path, source string, variant ...string) {
	t.Helper()
	cc := strings.Fields(os.Getenv("CC"))
	if len(cc) == 0 {
		cc = []string{"gcc"}
	}
	args := append(cc[1:], "-shared", "-fPIC", "-fvisibility=hidden", "-pthread", "-Wall", "-Werror", "-I", headerDir)
	args = append(append(args, variant...), "-o", path, source)
	output, err := exec.Command(cc[0], args...).CombinedOutput()
	require.NoError(t, err, "the C compiler %q did not build the module: %s", cc[0], output)
}

// record returns what the module wrote down, one string for each call: the
// function's name, then its "member=value" lines.
func record(t *testing.T, lib *library) []string {
	t.Helper()
	var text string
	require.NoError(t, withLocked(func(m *struct {
		length ulong
		text   [1 << 16]byte
	}) error {
		m.length = ulong(len(m.text))
		rv := lib.call(fnGetOperationState, 0, addressOf(&m.text), addressOf(&m.length))
		text = string(m.text[:m.length])
		return answered(fnGetOperationState, rv)
	}))
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.HasPrefix(line, "C_") {
			calls = append(calls, line)
		} else if len(calls) > 0 {
			calls[len(calls)-1] += " " + line
		}
	}
	return calls
}

// count is how many of the recorded calls went to the function f.
func count(t *testing.T, lib *library, f function) int {
	t.Helper()
	n := 0
	for _, call := range record(t, lib) {
		if name, _, _ := strings.Cut(call, " "); name == functionNames[f] {
			n++
		}
	}
	return n
}

// lastCall is the last recorded call.
func lastCall(t *testing.T, lib *library) string {
	t.Helper()
	calls := record(t, lib)
	require.NotEmpty(t, calls)
	return calls[len(calls)-1]
}

// open opens the module and closes it at the end of the test.
func open(t *testing.T, path string) *module {
	t.Helper()
	m, err := openModule(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.close()) })
	return m
}

// TestModule_StructuresReadByC hands the module each structure the provider
// uses, with a value of its own in each member, and compares what C read with
// what Go wrote. In the other direction C fills each structure and Go reads.
func TestModule_StructuresReadByC(t *testing.T) {
	m := open(t, buildModule(t))
	require.Equal(t,
		"C_Initialize CreateMutex=0x0 DestroyMutex=0x0 LockMutex=0x0 UnlockMutex=0x0 flags=2 pReserved=0x0",
		lastCall(t, m.lib), "the arguments the package initializes a module with")

	t.Run("CK_C_INITIALIZE_ARGS", func(t *testing.T) {
		require.NoError(t, withLocked(func(args *initializeArgs) error {
			*args = initializeArgs{createMutex: 0x11, destroyMutex: 0x12, lockMutex: 0x13, unlockMutex: 0x14, flags: 15, reserved: 0x16}
			require.Equal(t, ckrCryptokiAlreadyInitialized, m.call(fnInitialize, addressOf(args)))
			return nil
		}))
		require.Equal(t,
			"C_Initialize CreateMutex=0x11 DestroyMutex=0x12 LockMutex=0x13 UnlockMutex=0x14 flags=15 pReserved=0x16",
			lastCall(t, m.lib))
	})

	t.Run("slot list", func(t *testing.T) {
		require.NoError(t, withLocked(func(l *struct {
			slots [2]ulong
			count ulong
		}) error {
			l.count = 2
			require.Equal(t, ckrOK, m.call(fnGetSlotList, 1, addressOf(&l.slots), addressOf(&l.count)))
			require.Equal(t, [2]ulong{0x1122334455667788, 7}, l.slots)
			require.EqualValues(t, 2, l.count)
			return nil
		}))
		require.Equal(t, "C_GetSlotList tokenPresent=1 *pulCount=2", lastCall(t, m.lib))
	})

	t.Run("CK_TOKEN_INFO", func(t *testing.T) {
		require.NoError(t, withLocked(func(info *struct {
			tokenInfo
			after [16]byte
		}) error {
			require.Equal(t, ckrOK, m.call(fnGetTokenInfo, 0x1122334455667788, addressOf(info)))
			want := tokenInfo{
				flags: 101, maxSessionCount: 102, sessionCount: 103, maxRWSessionCount: 104, rwSessionCount: 105,
				maxPINLen: 106, minPINLen: 107, totalPublicMemory: 108, freePublicMemory: 109,
				totalPrivateMemory: 110, freePrivateMemory: ckUnavailableInformation,
				hardwareVersion: version{1, 2}, firmwareVersion: version{3, 4},
			}
			fill(want.label[:], 'l')
			fill(want.manufacturerID[:], 'm')
			fill(want.model[:], 'o')
			fill(want.serialNumber[:], 's')
			fill(want.utcTime[:], 'u')
			require.Equal(t, want, info.tokenInfo)
			require.Zero(t, info.after, "C wrote past the structure")
			return nil
		}))
		require.Equal(t, "C_GetTokenInfo slotID=1234605616436508552", lastCall(t, m.lib))
	})

	t.Run("CK_MECHANISM_INFO", func(t *testing.T) {
		require.NoError(t, withLocked(func(info *struct {
			mechanismInfo
			after [16]byte
		}) error {
			require.Equal(t, ckrOK, m.call(fnGetMechanismInfo, 7, uintptr(ckmAESGCM), addressOf(info)))
			require.Equal(t, mechanismInfo{minKeySize: 201, maxKeySize: 202, flags: 203}, info.mechanismInfo)
			require.Zero(t, info.after, "C wrote past the structure")
			return nil
		}))
		require.Equal(t, "C_GetMechanismInfo slotID=7 type=4231", lastCall(t, m.lib))
	})

	t.Run("session and login", func(t *testing.T) {
		require.NoError(t, withLocked(func(l *struct {
			session ulong
			pin     [4]byte
		}) error {
			require.Equal(t, ckrOK, m.call(fnOpenSession, 7, uintptr(ckfSerialSession|ckfRWSession), 0x21, 0x22, addressOf(&l.session)))
			require.EqualValues(t, 301, l.session)
			require.Equal(t, "C_OpenSession slotID=7 flags=6 pApplication=0x21 Notify=0x22", lastCall(t, m.lib))

			copy(l.pin[:], "1234")
			require.Equal(t, ckrUserAlreadyLoggedIn, m.call(fnLogin, uintptr(l.session), uintptr(ckuUser), addressOf(&l.pin), 4))
			require.Equal(t, "C_Login hSession=301 userType=1 pPin=31323334 ulPinLen=4", lastCall(t, m.lib))
			require.Equal(t, ckrUserAlreadyLoggedIn, m.call(fnLogin, uintptr(l.session), uintptr(ckuUser), 0, 0))
			require.Equal(t, "C_Login hSession=301 userType=1 pPin=null ulPinLen=0", lastCall(t, m.lib))

			require.Equal(t, ckrOK, m.call(fnCloseSession, uintptr(l.session)))
			require.Equal(t, "C_CloseSession hSession=301", lastCall(t, m.lib))
			return nil
		}))
	})

	t.Run("CK_ATTRIBUTE", func(t *testing.T) {
		require.NoError(t, withLocked(func(l *struct {
			template [2]attribute
			class    ulong
			id       [3]byte
			objects  [2]ulong
			count    ulong
		}) error {
			l.class, l.id = ckoSecretKey, [3]byte{0xa1, 0xb2, 0xc3}
			l.template = [2]attribute{
				{kind: ckaClass, value: addressOf(&l.class), valueLen: ulong(unsafe.Sizeof(l.class))},
				{kind: ckaID, value: addressOf(&l.id), valueLen: ulong(len(l.id))},
			}
			class := hex.EncodeToString(unsafe.Slice((*byte)(unsafe.Pointer(&l.class)), unsafe.Sizeof(l.class)))
			template := " ulCount=2 type=0 ulValueLen=8 pValue=" + class + " type=258 ulValueLen=3 pValue=a1b2c3"

			require.Equal(t, ckrOK, m.call(fnFindObjectsInit, 301, addressOf(&l.template), 2))
			require.Equal(t, "C_FindObjectsInit hSession=301"+template, lastCall(t, m.lib))
			require.Equal(t, ckrOK, m.call(fnFindObjects, 301, addressOf(&l.objects), 2, addressOf(&l.count)))
			require.Equal(t, "C_FindObjects hSession=301 ulMaxObjectCount=2", lastCall(t, m.lib))
			require.Equal(t, [2]ulong{401, 402}, l.objects)
			require.EqualValues(t, 2, l.count)
			require.Equal(t, ckrOK, m.call(fnFindObjectsFinal, 301))
			require.Equal(t, "C_FindObjectsFinal hSession=301", lastCall(t, m.lib))

			require.Equal(t, ckrOK, m.call(fnGetAttributeValue, 301, 401, addressOf(&l.template), 2))
			require.Equal(t, "C_GetAttributeValue hSession=301 hObject=401"+template, lastCall(t, m.lib))
			require.EqualValues(t, 0x5a5a5a5a5a5a5a5a, l.class)
			require.EqualValues(t, 7, l.template[0].valueLen)
			require.Equal(t, ckUnavailableInformation, l.template[1].valueLen)
			return nil
		}))
	})

	for _, direction := range []struct {
		init, run        function
		in, inLen, inOut string
		answer           byte
	}{
		{fnEncryptInit, fnEncrypt, "pData", "ulDataLen", "*pulEncryptedDataLen", 0xc7},
		{fnDecryptInit, fnDecrypt, "pEncryptedData", "ulEncryptedDataLen", "*pulDataLen", 0x70},
	} {
		t.Run("CK_MECHANISM and CK_GCM_PARAMS, "+functionNames[direction.init], func(t *testing.T) {
			require.NoError(t, withLocked(func(l *struct {
				mechanism mechanism
				gcm       gcmParams
				nonce     [12]byte
				aad       [5]byte
				input     [4]byte
				output    [6]byte
				length    ulong
			}) error {
				fill(l.nonce[:], 0x1e)
				copy(l.aad[:], "aad--")
				copy(l.input[:], "data")
				l.gcm = gcmParams{iv: addressOf(&l.nonce), ivLen: 12, ivBits: 96, aad: addressOf(&l.aad), aadLen: 5, tagBits: 128}
				l.mechanism = mechanism{mechanism: ckmAESGCM, parameter: addressOf(&l.gcm), parameterLen: ulong(unsafe.Sizeof(l.gcm))}
				require.Equal(t, ckrOK, m.call(direction.init, 301, addressOf(&l.mechanism), 401))
				require.Equal(t, functionNames[direction.init]+" hSession=301 mechanism=4231 ulParameterLen=48"+
					" pIv=1e1e1e1e1e1e1e1e1e1e1e1e ulIvLen=12 ulIvBits=96 pAAD=6161642d2d ulAADLen=5 ulTagBits=128 hKey=401",
					lastCall(t, m.lib))

				l.length = ulong(len(l.output))
				require.Equal(t, ckrOK, m.call(direction.run, 301, addressOf(&l.input), 4, addressOf(&l.output), addressOf(&l.length)))
				require.Equal(t, functionNames[direction.run]+" hSession=301 "+direction.in+"=64617461 "+
					direction.inLen+"=4 "+direction.inOut+"=6", lastCall(t, m.lib))
				var want [6]byte
				fill(want[:], direction.answer)
				require.Equal(t, want, l.output)
				require.EqualValues(t, 5, l.length)
				return nil
			}))
		})
	}
}

func fill(b []byte, value byte) {
	for i := range b {
		b[i] = value
	}
}

// requireRefused asserts that err refuses the module at path for reason.
func requireRefused(t *testing.T, err error, path string, reason error) {
	t.Helper()
	require.ErrorIs(t, err, reason)
	var refused *ModuleError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, path, refused.Path)
	require.Contains(t, err.Error(), strconv.Quote(path))
}

// TestModule_RelativePathRefused: only an absolute path names a module. The
// file exists and loads by its absolute path, so the refusal is the path's.
func TestModule_RelativePathRefused(t *testing.T) {
	path := buildModule(t)
	open(t, path)
	t.Chdir(filepath.Dir(path))
	t.Setenv("LD_LIBRARY_PATH", filepath.Dir(path))
	for _, relative := range []string{"", "layout_module.so", "./layout_module.so", path + "\x00.so"} {
		m, err := openModule(relative)
		require.Nil(t, m)
		requireRefused(t, err, relative, ErrModulePath)
	}
}

// TestModule_UnloadableRefused: a file that is missing and one that is no
// library are refused with the loader's own reason.
func TestModule_UnloadableRefused(t *testing.T) {
	text := filepath.Join(t.TempDir(), "text.so")
	require.NoError(t, os.WriteFile(text, []byte("not a library"), 0o600))
	for _, path := range []string{text, filepath.Join(t.TempDir(), "missing.so")} {
		m, err := openModule(path)
		require.Nil(t, m)
		requireRefused(t, err, path, ErrModuleLoad)
		require.Contains(t, strings.TrimPrefix(err.Error(), ErrModuleLoad.Error()+": "+strconv.Quote(path)), path,
			"the loader's reason names the file")
	}
}

// TestModule_NoFunctionListRefused: a library without C_GetFunctionList, one
// whose C_GetFunctionList fails and one that answers no list are refused, and
// again at a second attempt.
func TestModule_NoFunctionListRefused(t *testing.T) {
	for variant, value := range map[string]uint64{
		"-DNO_SYMBOL":                     0,
		"-DNO_LIST":                       0,
		"-DLIST_ANSWERS=CKR_DEVICE_ERROR": 0x30,
	} {
		t.Run(variant, func(t *testing.T) {
			path := buildModule(t, variant)
			for range 2 {
				m, err := openModule(path)
				require.Nil(t, m)
				requireRefused(t, err, path, ErrNoFunctionList)
				if value != 0 {
					requireTokenError(t, err, fnGetFunctionList, value)
				}
			}
		})
	}
}

// TestModule_UnknownFunctionListRefused: a list of a version this package does
// not know is refused by its version. The module has nothing but the version,
// at the end of a page before one that cannot be read, so reading on would end
// the test program.
func TestModule_UnknownFunctionListRefused(t *testing.T) {
	for _, v := range []string{"1.0", "2.0", "4.0"} {
		t.Run(v, func(t *testing.T) {
			major, minor, _ := strings.Cut(v, ".")
			path := filepath.Join(t.TempDir(), "version_module.so")
			compileModule(t, path, filepath.Join("testdata", "version_module.c"), "-DMAJOR="+major, "-DMINOR="+minor)
			for range 2 {
				m, err := openModule(path)
				require.Nil(t, m)
				requireRefused(t, err, path, ErrNoFunctionList)
				require.Contains(t, err.Error(), "version "+v+",")
			}
		})
	}
}

// TestModule_KnownFunctionListVersions: a list of another version that has the
// functions of 2.40 in their places is accepted.
func TestModule_KnownFunctionListVersions(t *testing.T) {
	for _, v := range []string{"2,1", "2,20", "3,0", "3,2"} {
		t.Run(v, func(t *testing.T) {
			m := open(t, buildModule(t, "-DLIST_VERSION="+v))
			require.Equal(t, ckrOK, m.call(fnCloseSession, 1))
		})
	}
}

// requireTokenError asserts that err carries what f answered.
func requireTokenError(t *testing.T, err error, f function, value uint64) {
	t.Helper()
	require.ErrorIs(t, err, ErrTokenFailed)
	var failed *TokenError
	require.ErrorAs(t, err, &failed)
	require.Equal(t, TokenError{Function: functionNames[f], Value: value}, *failed)
}

// TestModule_InitializedByAnotherIsNotFinalized: a module that another part
// of the program initialized is used, and left initialized.
func TestModule_InitializedByAnotherIsNotFinalized(t *testing.T) {
	path := buildModule(t)
	another, err := loadLibrary(path)
	require.NoError(t, err)
	require.Equal(t, ckrOK, another.call(fnInitialize, 0))

	m, err := openModule(path)
	require.NoError(t, err)
	require.Equal(t, 2, count(t, another, fnInitialize))
	require.Equal(t, ckrOK, m.call(fnCloseSession, 1))
	require.NoError(t, m.close())
	require.Zero(t, count(t, another, fnFinalize))

	require.Equal(t, ckrOK, another.call(fnFinalize, 0), "the module was no longer initialized")
}

// TestModule_LastUserFinalizes: one module is initialized once, whatever path
// names it, and finalized by its last user and not before. Opened again after
// that, it is initialized again.
func TestModule_LastUserFinalizes(t *testing.T) {
	path := buildModule(t)
	link := filepath.Join(t.TempDir(), "link.so")
	require.NoError(t, os.Symlink(path, link))

	first, err := openModule(path)
	require.NoError(t, err)
	second, err := openModule(link)
	require.NoError(t, err)
	require.Same(t, first.lib, second.lib)
	require.Equal(t, 1, count(t, first.lib, fnInitialize))

	require.NoError(t, first.close())
	require.NoError(t, first.close(), "a second close takes no other user's hold")
	require.Zero(t, count(t, second.lib, fnFinalize))
	require.Equal(t, ckrCryptokiNotInitialized, first.call(fnCloseSession, 1))
	require.Zero(t, count(t, second.lib, fnCloseSession), "a call after close reached the module")
	require.Equal(t, ckrOK, second.call(fnCloseSession, 1))

	require.NoError(t, second.close())
	require.Equal(t, "C_Finalize pReserved=0x0", lastCall(t, second.lib))
	require.Equal(t, 1, count(t, second.lib, fnFinalize))

	again := open(t, path)
	require.Equal(t, 2, count(t, again.lib, fnInitialize))
	require.Equal(t, ckrOK, again.call(fnCloseSession, 1))
}

// TestModule_ConcurrentUsers: users that open, call and close side by side
// never call a module that is not initialized, and leave it finalized.
func TestModule_ConcurrentUsers(t *testing.T) {
	path := buildModule(t)
	var users sync.WaitGroup
	for range 8 {
		users.Go(func() {
			for range 10 {
				m, err := openModule(path)
				if err != nil {
					t.Errorf("open: %v", err)
					return
				}
				if rv := m.call(fnCloseSession, 1); rv != ckrOK {
					t.Errorf("C_CloseSession answered %#x", rv)
				}
				if err := m.close(); err != nil {
					t.Errorf("close: %v", err)
				}
			}
		})
	}
	users.Wait()

	lib, err := loadLibrary(path)
	require.NoError(t, err)
	require.Equal(t, count(t, lib, fnInitialize), count(t, lib, fnFinalize))
	require.Equal(t, 80, count(t, lib, fnCloseSession))
	require.Equal(t, ckrCryptokiNotInitialized, lib.call(fnFinalize, 0))
}

// holdBeside takes a hold on the module at path as another part of the program
// does that calls the module by a binding of its own, and takes no part in the
// loader's.
func holdBeside(t *testing.T, path string) (*library, *pkcs11module.Hold) {
	t.Helper()
	lib, err := loadLibrary(path)
	require.NoError(t, err)
	hold, err := pkcs11module.Acquire(path, func() (bool, error) {
		rv := lib.call(fnInitialize, 0)
		if rv == ckrCryptokiAlreadyInitialized {
			return false, nil
		}
		return rv == ckrOK, answered(fnInitialize, rv)
	}, func() error { return answered(fnFinalize, lib.call(fnFinalize, 0)) })
	require.NoError(t, err)
	return lib, hold
}

// TestModule_SharedWithAnotherPart: whoever of the loader and another counted
// part of the program opens the module first and closes it first, the other
// one still calls it, and the last one finalizes it.
func TestModule_SharedWithAnotherPart(t *testing.T) {
	t.Run("the loader first", func(t *testing.T) {
		path := buildModule(t)
		m, err := openModule(path)
		require.NoError(t, err)
		another, hold := holdBeside(t, path)
		require.NoError(t, m.close())
		require.Equal(t, ckrOK, another.call(fnCloseSession, 1), "the loader finalized the module under another user")
		require.NoError(t, hold.Release())
		require.Equal(t, 1, count(t, another, fnInitialize))
		require.Equal(t, 1, count(t, another, fnFinalize))
	})

	t.Run("the other part first", func(t *testing.T) {
		path := buildModule(t)
		another, hold := holdBeside(t, path)
		m, err := openModule(path)
		require.NoError(t, err)
		require.NoError(t, hold.Release())
		require.Equal(t, ckrOK, m.call(fnCloseSession, 1), "another user finalized the module under the loader")
		require.NoError(t, m.close())
		require.Equal(t, 1, count(t, another, fnInitialize))
		require.Equal(t, 1, count(t, another, fnFinalize))
	})
}

// TestModule_CallsOfAForeignModuleDoNotOverlap: a null argument lets a module
// assume that calls come one at a time. When another part of the program
// initialized it so, the calls of all counted users do.
func TestModule_CallsOfAForeignModuleDoNotOverlap(t *testing.T) {
	// callFromThreeUsers makes calls that each wait in the module for another
	// one, and returns what the last one noted. The third user has a binding of
	// its own.
	callFromThreeUsers := func(t *testing.T, path string, milliseconds uintptr) string {
		users := [2]*module{open(t, path), open(t, path)}
		lib, hold := holdBeside(t, path)
		defer func() { require.NoError(t, hold.Release()) }()
		calling := [3]func(function, ...uintptr) ulong{users[0].call, users[1].call, func(f function, args ...uintptr) ulong {
			return pkcs11module.Call(hold, func() ulong { return lib.call(f, args...) })
		}}
		var calls sync.WaitGroup
		for i := range 9 {
			calls.Go(func() {
				if rv := calling[i%3](fnGenerateRandom, 1, 0, milliseconds); rv != ckrOK {
					t.Errorf("C_GenerateRandom answered %#x", rv)
				}
			})
		}
		calls.Wait()
		return lastCall(t, users[0].lib)
	}

	t.Run("initialized by another part", func(t *testing.T) {
		path := buildModule(t)
		another, err := loadLibrary(path)
		require.NoError(t, err)
		require.Equal(t, ckrOK, another.call(fnInitialize, 0))
		require.Equal(t, "C_GenerateRandom returned overlapped=0", callFromThreeUsers(t, path, 20))
	})

	t.Run("control: initialized by the loader", func(t *testing.T) {
		require.Equal(t, "C_GenerateRandom returned overlapped=1", callFromThreeUsers(t, buildModule(t), 60_000))
	})
}

// TestModule_NoOSLockingRefused: a module that cannot use the operating
// system's locks is refused, and holds no user.
// TestModule_CloseWaitsForCalls: close finalizes the module only after a call
// that is inside it has returned.
func TestModule_CloseWaitsForCalls(t *testing.T) {
	m, err := openModule(buildModule(t))
	require.NoError(t, err)

	called := make(chan ulong, 1)
	go func() { called <- m.call(fnWaitForSlotEvent, 0, 0, 0) }()
	require.Equal(t, ckrOK, m.call(fnGetFunctionStatus, 1), "no call is held in the module")

	closed := make(chan error, 1)
	go func() { closed <- m.close() }()
	// A reader is refused as soon as close asks for the lock, which the held
	// call still has.
	for m.mu.TryRLock() {
		m.mu.RUnlock()
		select {
		case err := <-closed:
			t.Fatalf("close returned while a call was inside the module: %v", err)
		default:
			runtime.Gosched()
		}
	}
	require.Zero(t, count(t, m.lib, fnFinalize), "the module was finalized under a call")

	require.Equal(t, ckrOK, m.lib.call(fnCancelFunction, 1))
	require.Equal(t, ckrOK, <-called)
	require.NoError(t, <-closed)
	calls := record(t, m.lib)
	require.Equal(t, []string{"C_WaitForSlotEvent returned", "C_Finalize pReserved=0x0"}, calls[len(calls)-2:])

	require.Equal(t, ckrCryptokiNotInitialized, m.lib.call(fnCloseSession, 1), "the C module answers after C_Finalize")
}

func TestModule_NoOSLockingRefused(t *testing.T) {
	path := buildModule(t, "-DINITIALIZE_ANSWERS=CKR_CANT_LOCK")
	for attempt := range 2 {
		m, err := openModule(path)
		require.Nil(t, m)
		requireRefused(t, err, path, ErrNoOSLocking)
		requireTokenError(t, err, fnInitialize, uint64(ckrCantLock))

		lib, err := loadLibrary(path)
		require.NoError(t, err)
		require.Contains(t, lastCall(t, lib), " flags=2 ", "CKF_OS_LOCKING_OK was not asked for")
		require.Equal(t, attempt+1, count(t, lib, fnInitialize))
	}
}

// TestModule_InitializeFailureRefused: any other failure of C_Initialize
// refuses the module with the value it answered.
func TestModule_InitializeFailureRefused(t *testing.T) {
	m, err := openModule(buildModule(t, "-DINITIALIZE_ANSWERS=CKR_DEVICE_ERROR"))
	require.Nil(t, m)
	require.NotErrorIs(t, err, ErrNoOSLocking)
	requireTokenError(t, err, fnInitialize, 0x30)
}

// TestModule_FinalizeFailureReported: the last user's close reports what
// C_Finalize answered.
func TestModule_FinalizeFailureReported(t *testing.T) {
	m, err := openModule(buildModule(t, "-DFINALIZE_ANSWERS=CKR_DEVICE_ERROR"))
	require.NoError(t, err)
	requireTokenError(t, m.close(), fnFinalize, 0x30)
	require.NoError(t, m.close())
}

// TestModule_FinalizedByAnotherPart: a module that another part of the program
// finalized and initialized again is that part's.
func TestModule_FinalizedByAnotherPart(t *testing.T) {
	path := buildModule(t)
	m, err := openModule(path)
	require.NoError(t, err)
	require.Equal(t, ckrOK, m.lib.call(fnFinalize, 0))
	err = m.close()
	require.ErrorIs(t, err, pkcs11module.ErrNotInitialized)
	requireTokenError(t, err, fnFinalize, uint64(ckrCryptokiNotInitialized))

	require.Equal(t, ckrOK, m.lib.call(fnInitialize, 0))
	again, err := openModule(path)
	require.NoError(t, err)
	require.True(t, again.hold.Foreign())
	require.NoError(t, again.close())
	require.Equal(t, ckrOK, m.lib.call(fnFinalize, 0), "the loader finalized a module that is not its own")
}

// TestModule_FailedFinalizeRepeated: a module that could not be finalized is
// still this package's to finalize. The next user uses it and finalizes it.
func TestModule_FailedFinalizeRepeated(t *testing.T) {
	path := buildModule(t, "-DFINALIZE_ANSWERS=CKR_DEVICE_ERROR", "-DFINALIZE_FAILURES=1")
	m, err := openModule(path)
	require.NoError(t, err)
	requireTokenError(t, m.close(), fnFinalize, 0x30)

	again, err := openModule(path)
	require.NoError(t, err)
	require.Equal(t, ckrOK, again.call(fnCloseSession, 1))
	require.NoError(t, again.close())
	require.Equal(t, 2, count(t, m.lib, fnFinalize))
	require.Equal(t, ckrCryptokiNotInitialized, m.lib.call(fnCloseSession, 1), "the module was left initialized")
}

// TestModule_CleanupFailureAfterInitialize: when the memory of the arguments
// cannot be released, the module is refused, and what C_Initialize answered
// decides alone whether it is to be finalized. The module spoils the memory
// itself, by a write to the byte before it.
func TestModule_CleanupFailureAfterInitialize(t *testing.T) {
	t.Run("initialized", func(t *testing.T) {
		path := buildModule(t, "-DINITIALIZE_UNDERRUNS=1")
		m, err := openModule(path)
		require.Nil(t, m)
		require.ErrorIs(t, err, enclave.ErrEnclaveCorrupted)

		lib, err := loadLibrary(path)
		require.NoError(t, err)
		require.Equal(t, 1, count(t, lib, fnFinalize))
		require.Equal(t, ckrCryptokiNotInitialized, lib.call(fnCloseSession, 1), "the module was left initialized")
		require.Equal(t, ckrOK, open(t, path).call(fnCloseSession, 1))
	})

	t.Run("initialized, and not finalized", func(t *testing.T) {
		path := buildModule(t, "-DINITIALIZE_UNDERRUNS=1", "-DFINALIZE_ANSWERS=CKR_DEVICE_ERROR", "-DFINALIZE_FAILURES=1")
		m, err := openModule(path)
		require.Nil(t, m)
		require.ErrorIs(t, err, enclave.ErrEnclaveCorrupted)
		requireTokenError(t, err, fnFinalize, 0x30)

		again, err := openModule(path)
		require.NoError(t, err)
		require.NoError(t, again.close())
		require.Equal(t, ckrCryptokiNotInitialized, again.lib.call(fnCloseSession, 1), "the module was left initialized")
	})

	t.Run("refused", func(t *testing.T) {
		path := buildModule(t, "-DINITIALIZE_UNDERRUNS=1", "-DINITIALIZE_ANSWERS=CKR_CANT_LOCK")
		m, err := openModule(path)
		require.Nil(t, m)
		requireRefused(t, err, path, ErrNoOSLocking)
		require.ErrorIs(t, err, enclave.ErrEnclaveCorrupted)

		lib, err := loadLibrary(path)
		require.NoError(t, err)
		require.Zero(t, count(t, lib, fnFinalize))
	})
}

// TestModule_MissingFunctionNotCalled: a function that is null in the list is
// answered for, and not jumped to.
func TestModule_MissingFunctionNotCalled(t *testing.T) {
	m := open(t, buildModule(t))
	require.Zero(t, m.lib.functions[fnLogout])
	require.Equal(t, ckrFunctionNotSupported, m.call(fnLogout, 301))
}

// TestWithLocked: the memory is zeroed and aligned, whatever its size, the
// caller's error is returned as it is, and a size that cannot be locked is
// refused before the caller's function runs.
func TestWithLocked(t *testing.T) {
	require.NoError(t, withLocked(func(p *[3]byte) error {
		require.Zero(t, *p)
		require.Zero(t, addressOf(p)%lockedAlign)
		return nil
	}))
	require.ErrorIs(t, withLocked(func(*ulong) error { return os.ErrInvalid }), os.ErrInvalid)

	err := withLocked(func(*[1 << 46]byte) error {
		t.Error("the function ran without memory")
		return nil
	})
	require.ErrorIs(t, err, ErrLockedMemory)
}
