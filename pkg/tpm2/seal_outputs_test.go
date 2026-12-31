package tpm2

import (
	"log/slog"
	"reflect"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sliceSealData is seal data whose type cannot be compared with ==.
type sliceSealData struct{ secret []byte }

func (s sliceSealData) Bytes() []byte { return s.secret }
func (s sliceSealData) Clear()        {}

// callbackSealData is seal data that reads its secret through a callback.
// reflect.DeepEqual reports it as different from itself.
type callbackSealData struct{ read func() []byte }

func (c callbackSealData) Bytes() []byte { return c.read() }
func (c callbackSealData) Clear()        {}

// sharedSealData lists seal data of each kind of type: one == can compare, one
// it cannot, and one reflect.DeepEqual cannot compare either.
func sharedSealData() map[string]types.SealData {
	return map[string]types.SealData{
		"comparable":   types.NewSealData([]byte("secret")),
		"uncomparable": sliceSealData{secret: []byte("secret")},
		"callback":     callbackSealData{read: func() []byte { return []byte("secret") }},
	}
}

// TestCopySealOutputs_SharedAttributesAreNotWritten runs two operations that
// share one caller's attributes: each copies them, as an operation does before
// it takes the lock, and hands them back unchanged. Under -race a write of the
// seal data they already hold is reported.
func TestCopySealOutputs_SharedAttributesAreNotWritten(t *testing.T) {
	for name, data := range sharedSealData() {
		t.Run(name, func(t *testing.T) {
			shared := &types.KeyAttributes{CN: "shared", SealData: data}
			var wg sync.WaitGroup
			for range 2 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					resolved := *shared
					copySealOutputs(shared, &resolved)
				}()
			}
			wg.Wait()
			assert.Equal(t, []byte("secret"), shared.SealData.Bytes())
		})
	}
}

// TestLockForKey_SharedSealDataIsNotWritten runs operations that only use a key
// at the same time on one caller's attributes. The TPM-backed password makes
// each operation work on a copy, taken before the lock. Under -race a write of
// the shared seal data at the end of an operation is reported.
func TestLockForKey_SharedSealDataIsNotWritten(t *testing.T) {
	const rounds = 50
	tpm := &TPM2{}
	locks := map[string]func(*types.KeyAttributes) (*types.KeyAttributes, func(), error){
		"lockForKey":  tpm.lockForKey,
		"lockForAuth": tpm.lockForAuth,
	}
	for lockName, lock := range locks {
		for name, data := range sharedSealData() {
			t.Run(lockName+"/"+name, func(t *testing.T) {
				password := NewPlatformPassword(slog.Default(),
					&freshUnsealTPM{&mockTPMForPassword{unsealData: []byte("platform-secret")}},
					&types.KeyAttributes{CN: "platform-password", KeyType: types.KeyTypeHMAC},
					&mockKeyBackendForPassword{})
				shared := &types.KeyAttributes{CN: "shared", Password: password, SealData: data}
				var wg sync.WaitGroup
				for range 2 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for range rounds {
							attrs, end, err := lock(shared)
							if !assert.NoError(t, err) {
								return
							}
							assert.NotSame(t, shared, attrs)
							end()
						}
					}()
				}
				wg.Wait()
				assert.Equal(t, []byte("secret"), shared.SealData.Bytes())
			})
		}
	}
}

// TestWithoutOutputs_CopiesEveryOtherField fails when a field added to the key
// attributes is not copied, or when one of the two fields an operation writes
// is.
func TestWithoutOutputs_CopiesEveryOtherField(t *testing.T) {
	password, err := store.NewPassword([]byte("password"))
	require.NoError(t, err)
	outputs := map[string]bool{"SealData": true, "TPMAttributes": true}
	full := &types.KeyAttributes{
		Password: password,
		SealData: types.NewSealData([]byte("secret")),
	}
	fields := reflect.ValueOf(full).Elem()
	for i := range fields.NumField() {
		switch field := fields.Field(i); field.Kind() {
		case reflect.String:
			field.SetString("set")
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		case reflect.Interface:
		default:
			if field.CanInt() {
				field.SetInt(1)
			} else {
				field.SetUint(1)
			}
		}
	}

	copied := reflect.ValueOf(withoutOutputs(full)).Elem()
	for i := range fields.NumField() {
		name := fields.Type().Field(i).Name
		require.False(t, fields.Field(i).IsZero(), "%s: the test must set the field", name)
		if outputs[name] {
			assert.True(t, copied.Field(i).IsZero(), "%s is read before the lock", name)
			continue
		}
		assert.Equal(t, fields.Field(i).Interface(), copied.Field(i).Interface(), name)
	}
}

// TestCopySealOutputs_UncomparableSealData proves seal data of a type == panics
// on is handed back when it differs, and that nil replaces and is replaced.
func TestCopySealOutputs_UncomparableSealData(t *testing.T) {
	first := sliceSealData{secret: []byte("first")}
	second := sliceSealData{secret: []byte("second")}
	for _, tt := range []struct {
		name     string
		dst, src types.SealData
	}{
		{name: "equal", dst: first, src: first},
		{name: "different", dst: first, src: second},
		{name: "different types", dst: types.NewSealData([]byte("first")), src: first},
		{name: "from nil", src: first},
		{name: "to nil", dst: first},
		{name: "both nil"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			caller := &types.KeyAttributes{SealData: tt.dst}
			require.NotPanics(t, func() {
				handBackSealData(caller, &types.KeyAttributes{SealData: tt.src})
			})
			assert.Equal(t, tt.src, caller.SealData)
		})
	}
}
