package tpm2

import (
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sliceSealData is seal data whose type cannot be compared with ==.
type sliceSealData struct{ secret []byte }

func (s sliceSealData) Bytes() []byte { return s.secret }
func (s sliceSealData) Clear()        {}

// TestCopySealOutputs_SharedAttributesAreNotWritten runs two operations that
// share one caller's attributes: each copies them, as an operation does before
// it takes the lock, and hands them back unchanged. Under -race a write of the
// seal data they already hold is reported.
func TestCopySealOutputs_SharedAttributesAreNotWritten(t *testing.T) {
	tests := []struct {
		name string
		data types.SealData
	}{
		{name: "comparable", data: types.NewSealData([]byte("secret"))},
		{name: "uncomparable", data: sliceSealData{secret: []byte("secret")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shared := &types.KeyAttributes{CN: "shared", SealData: tt.data}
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
				copySealOutputs(caller, &types.KeyAttributes{SealData: tt.src})
			})
			assert.Equal(t, tt.src, caller.SealData)
		})
	}
}
