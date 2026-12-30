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

package xkms_test

import (
	"encoding/json"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// blockCase is one built-in backend's settings: the block an operator writes
// for xkmsd, what the host puts beside it, and the settings the block does not
// have.
type blockCase struct {
	backend xkms.BackendType

	// newBlock returns the zero value of the block's type in pkg/config.
	newBlock func() interface{}
	// doc sets every key of the block, and least the keys it cannot lack.
	doc, least string
	// hostKeys are keys of the block only the host reads.
	hostKeys []string
	// host holds the objects the host puts beside the block.
	host map[string]interface{}
	// secrets are the secret settings, in the block or not.
	secrets []string

	// want builds the backend's configuration from the block as pkg/server
	// does.
	want func(t *testing.T, block interface{}) interface{}

	// more holds the settings the block has no key for, and addMore sets them
	// in what want returned.
	more    map[string]interface{}
	addMore func(t *testing.T, want interface{}, config map[string]interface{})

	// settle moves what cannot be compared from got to want.
	settle func(t *testing.T, want, got interface{})
}

var (
	testKeyStorage  = storage.NewMemory()
	testCertStorage = storage.NewMemory()
	testDAOs        = dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
	testLogger      = slog.New(slog.DiscardHandler)
)

// blockCases is filled further by the files of the backends behind a build tag.
var blockCases = []blockCase{
	{
		backend:  xkms.BackendSoftware,
		newBlock: func() interface{} { return &config.SoftwareConfig{} },
		doc:      "{enabled: true, path: /var/lib/xkms/keys}",
		host:     map[string]interface{}{"key_storage": testKeyStorage},
		want: func(*testing.T, interface{}) interface{} {
			return &software.Config{KeyStorage: testKeyStorage}
		},
	},
	{
		backend:  xkms.BackendPKCS8,
		newBlock: func() interface{} { return &config.PKCS8Config{} },
		doc:      "{enabled: true, path: /var/lib/xkms/keys}",
		host:     map[string]interface{}{"key_storage": testKeyStorage, "allow_plaintext_keys": true},
		want: func(*testing.T, interface{}) interface{} {
			return &pkcs8.Config{KeyStorage: testKeyStorage, AllowPlaintextKeys: true}
		},
	},
	{
		backend:  xkms.BackendTPM2,
		newBlock: func() interface{} { return &config.TPM2Config{} },
		doc: `
enabled: true
device_path: /dev/tpm9
use_simulator: true
simulator_host: swtpm
simulator_port: 2421
srk_handle: 0x81000002
platform-pcrs: [0, 7]
platform-pcr-bank: sha384
`,
		hostKeys: []string{"vtpm", "reference_signer"},
		host:     map[string]interface{}{"daos": testDAOs},
		want: func(_ *testing.T, block interface{}) interface{} {
			b := block.(*config.TPM2Config)
			device := b.DevicePath
			if device == "" {
				device = "/dev/tpmrm0"
			}
			return &tpm2backend.Config{
				Device:               device,
				CN:                   "xkms",
				UseSimulator:         b.UseSimulator,
				SimulatorHost:        b.SimulatorHost,
				SimulatorPort:        b.SimulatorPort,
				SRKHandle:            b.SRKHandle,
				PlatformPCRSelection: b.PlatformPCRSelection,
			}
		},
		more: map[string]interface{}{"logger": testLogger},
		addMore: func(_ *testing.T, want interface{}, _ map[string]interface{}) {
			want.(*tpm2backend.Config).Logger = testLogger
		},
		// TestTPM2Factory_UsesHostDAOs proves which store Keys is.
		settle: func(t *testing.T, want, got interface{}) {
			require.NotNil(t, got.(*tpm2backend.Config).Keys)
			want.(*tpm2backend.Config).Keys = got.(*tpm2backend.Config).Keys
		},
	},
}

// decodeBlock decodes doc into the block's type and into a settings map, and
// puts the same sealed value under each secret key of both, as a host does once
// it has resolved the references.
func (c *blockCase) decodeBlock(t *testing.T, doc string) (interface{}, map[string]interface{}) {
	t.Helper()
	block := c.newBlock()
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	require.NoError(t, dec.Decode(block))

	settings := map[string]interface{}{}
	require.NoError(t, yaml.Unmarshal([]byte(doc), &settings))
	fields := blockFields(reflect.ValueOf(block).Elem())
	for _, key := range c.secrets {
		if _, present := settings[key]; present {
			secret := sealed(t, key)
			settings[key] = secret
			fields[key].Set(reflect.ValueOf(secret))
		}
	}
	return block, settings
}

// blockFields returns the fields of a block by their YAML key.
func blockFields(block reflect.Value) map[string]reflect.Value {
	fields := map[string]reflect.Value{}
	for i := range block.NumField() {
		key, options, _ := strings.Cut(block.Type().Field(i).Tag.Get("yaml"), ",")
		if options == "inline" {
			maps.Copy(fields, blockFields(block.Field(i)))
			continue
		}
		fields[key] = block.Field(i)
	}
	return fields
}

// sealed returns the value the tests give the secret setting key.
func sealed(t *testing.T, key string) *types.SecretValue {
	t.Helper()
	secret, err := types.NewLiteralSecretValue(t.Context(), []byte("value-of-"+key))
	require.NoError(t, err)
	return secret
}

// plaintext opens a secret value.
func plaintext(t *testing.T, secret *types.SecretValue) string {
	t.Helper()
	value, err := types.SecretValueBytes(t.Context(), secret)
	require.NoError(t, err)
	return string(value)
}

func (c *blockCase) requireSameConfig(t *testing.T, want interface{}, settings map[string]interface{}) {
	t.Helper()
	build := xkms.FactoryConfigs[c.backend]
	require.NotNil(t, build)
	got, err := build(settings)
	require.NoError(t, err)
	if c.settle != nil {
		c.settle(t, want, got)
	}
	require.Equal(t, want, got)
}

// TestBuiltinFactories_ReadXkmsdBlockKeys proves that a built-in factory given
// the block an operator writes for xkmsd builds the configuration the daemon
// builds from that block: with every key set, and with none but the required
// ones, for the defaults.
func TestBuiltinFactories_ReadXkmsdBlockKeys(t *testing.T) {
	require.Len(t, blockCases, len(xkms.FactoryConfigs), "every built-in factory has a case")
	for _, tc := range blockCases {
		t.Run(string(tc.backend), func(t *testing.T) {
			block, settings := tc.decodeBlock(t, tc.doc)
			for key, field := range blockFields(reflect.ValueOf(block).Elem()) {
				if !slices.Contains(tc.hostKeys, key) {
					require.False(t, field.IsZero(), "the document does not set %s", key)
				}
			}
			maps.Copy(settings, tc.host)
			tc.requireSameConfig(t, tc.want(t, block), settings)

			least := tc.least
			if least == "" {
				least = "{}"
			}
			block, settings = tc.decodeBlock(t, least)
			maps.Copy(settings, tc.host)
			tc.requireSameConfig(t, tc.want(t, block), settings)
		})
		t.Run(string(tc.backend)+"/json", func(t *testing.T) {
			var document map[string]interface{}
			require.NoError(t, yaml.Unmarshal([]byte(tc.doc), &document))
			data, err := json.Marshal(document)
			require.NoError(t, err)
			settings := map[string]interface{}{}
			require.NoError(t, json.Unmarshal(data, &settings))

			block, decoded := tc.decodeBlock(t, tc.doc)
			for _, key := range tc.secrets {
				if secret, present := decoded[key]; present {
					settings[key] = secret
				}
			}
			maps.Copy(settings, tc.host)
			tc.requireSameConfig(t, tc.want(t, block), settings)
		})
	}
}

// TestBuiltinFactories_ReadSettingsOutsideTheBlock does the same for the
// settings a factory has and the xkmsd block does not.
func TestBuiltinFactories_ReadSettingsOutsideTheBlock(t *testing.T) {
	for _, tc := range blockCases {
		if tc.more == nil {
			continue
		}
		t.Run(string(tc.backend), func(t *testing.T) {
			block, settings := tc.decodeBlock(t, tc.doc)
			maps.Copy(settings, tc.host)
			maps.Copy(settings, tc.more)
			for _, key := range tc.secrets {
				if _, present := tc.more[key]; present {
					settings[key] = sealed(t, key)
				}
			}
			want := tc.want(t, block)
			tc.addMore(t, want, settings)
			tc.requireSameConfig(t, want, settings)
		})
	}
}

// TestBuiltinFactories_WrongTypeRefused proves that no setting and no host
// object of the wrong type is replaced by a default.
func TestBuiltinFactories_WrongTypeRefused(t *testing.T) {
	type wrong struct{}
	for _, tc := range blockCases {
		_, settings := tc.decodeBlock(t, tc.doc)
		maps.Copy(settings, tc.host)
		maps.Copy(settings, tc.more)
		factory, err := xkms.RequireBackend(tc.backend)
		require.NoError(t, err)
		for key := range settings {
			if key == "enabled" {
				continue
			}
			t.Run(string(tc.backend)+"/"+key, func(t *testing.T) {
				_, config := tc.decodeBlock(t, tc.doc)
				maps.Copy(config, tc.host)
				config[key] = wrong{}
				provider, err := factory(config)
				require.ErrorIs(t, err, xkms.ErrInvalidBackendConfigValue)
				require.ErrorContains(t, err, string(tc.backend)+": "+key+" must be a")
				require.True(t, provider == nil, "the factory must return a nil KeyProvider, got %#v", provider)
			})
		}
	}
}
