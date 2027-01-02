// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// Package xkms provides the TPM 2.0 backend registration and factory.
//
// The TPM 2.0 backend leverages hardware-based key storage and cryptographic
// operations through a Trusted Platform Module. Keys are protected by the TPM's
// hardware security boundary.
//
// This backend is always compiled in. The factory will return an error at
// runtime if no TPM device is available, which AutoInitialize handles by
// skipping the backend.
package xkms

import (
	"log/slog"
	"math"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendTPM2)
	RegisterBackendFactory(BackendTPM2, newTPM2KeyProvider)
}

// newTPM2KeyProvider creates a TPM 2.0 backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "device_path" (string): Path to TPM device (default: "/dev/tpmrm0")
//   - "key_storage" (storage.Backend): the datastore TPM key blobs are kept
//     in as TPMBlob entities -- the caller's datastore handle (see
//     AutoConfig.Datastore), already a key-prefixed view for this backend.
//     It must support guarded writes. Required -- there is no default (see
//     tpm2.ErrKeysRequired). AutoInitialize supplies one automatically when
//     AutoConfig.Datastore is set; callers that leave Datastore nil and want
//     the tpm2 backend must set "key_storage" explicitly in BackendConfigs,
//     or the backend factory returns an error and AutoInitialize skips it.
//   - "use_simulator" (bool): Use TPM simulator instead of hardware
//   - "simulator_host" (string): Simulator hostname (default: "localhost")
//   - "simulator_port" (int): Simulator port (default: 2321)
//   - "srk_handle" (int): persistent handle of the Storage Root Key
//     (default: 0x81000001)
//   - "platform-pcrs" (list of int), "platform-pcr-bank" (string): the
//     platform policy's PCR set and bank (default: 7 and 11, sha256)
//   - "daos" (*qrdbsdk.DAOFactory): the DAO factory of the store.DatabaseName
//     database. Key blobs are kept there instead of in "key_storage".
//   - "tpm" (pkgtpm2.TrustedPlatformModule) and "tpm_key_backend"
//     (store.KeyBackend): a TPM the host already opened and its key blob
//     store, always both. The backend runs over them, opens no TPM or store
//     of its own, and leaves the TPM open when it is closed.
//   - "logger" (*slog.Logger): the backend's logger (default: slog.Default())
//
// The "vtpm" and "reference_signer" parts of the xkmsd block are the host's:
// the factory does not read them. A value of another type fails with
// ErrInvalidBackendConfigValue.
func newTPM2KeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	own, shared, err := tpm2FactoryConfig(config)
	if err != nil {
		return nil, err
	}
	if shared != nil {
		return keyProvider(tpm2backend.NewBackendWithTPM(shared))
	}
	return keyProvider(tpm2backend.NewBackend(own))
}

// tpm2FactoryConfig builds the TPM 2.0 backend's configuration from the
// settings map newTPM2KeyProvider receives: the second one when the host hands
// in its TPM, else the first.
func tpm2FactoryConfig(config map[string]interface{}) (*tpm2backend.Config, *tpm2backend.ExternalTPMConfig, error) {
	r := readSettings(config, BackendTPM2)
	logger, _ := hostObject[*slog.Logger](r, "logger")
	tpm, hasTPM := hostObject[pkgtpm2.TrustedPlatformModule](r, "tpm")
	keyBackend, hasKeyBackend := hostObject[store.KeyBackend](r, "tpm_key_backend")
	daos, hasDAOs := hostObject[*qrdbsdk.DAOFactory](r, "daos")
	keyStorage, hasKeyStorage := hostObject[storage.Backend](r, "key_storage")
	cfg := &tpm2backend.Config{
		Device:        r.text("device_path"),
		CN:            "xkms",
		UseSimulator:  r.flag("use_simulator"),
		SimulatorHost: r.text("simulator_host"),
		SimulatorPort: r.count("simulator_port"),
		SRKHandle:     uint32(r.integer("srk_handle", 0, math.MaxUint32)),
		PlatformPCRSelection: pkgtpm2.PlatformPCRSelection{
			PlatformPCRs:    r.pcrs("platform-pcrs"),
			PlatformPCRBank: r.text("platform-pcr-bank"),
		},
		Logger: logger,
	}
	if r.err != nil {
		return nil, nil, r.err
	}
	if cfg.Device == "" {
		cfg.Device = "/dev/tpmrm0"
	}

	if hasTPM != hasKeyBackend {
		return nil, nil, &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: "tpm2: tpm and tpm_key_backend must be given together",
		}
	}
	if hasTPM {
		return nil, &tpm2backend.ExternalTPMConfig{TPM: tpm, KeyBackend: keyBackend, Logger: logger}, nil
	}

	if logger == nil {
		logger = slog.Default()
	}
	var err error
	switch {
	case hasDAOs:
		cfg.Keys, err = store.NewBlobStore(logger, daos)
	case hasKeyStorage:
		cfg.Keys, err = store.NewBackendBlobStore(logger, keyStorage)
	}
	if err != nil {
		return nil, nil, err
	}
	return cfg, nil, nil
}
