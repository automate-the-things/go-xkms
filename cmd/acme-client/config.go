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

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/internal/acmecredfiles"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client/service"
)

// Configuration file search paths in priority order.
// envPrefix is the prefix of every environment variable the client reads its
// configuration from.
const envPrefix = "ACME_CLIENT"

var (
	// errCredentialFilesType reports a storage.credential_files value that is
	// not a mapping of string paths.
	errCredentialFilesType = acmecredfiles.ErrType
	// errCredentialFilesUnknownKey reports a storage.credential_files key
	// that names no credential file, or the block set under two spellings.
	errCredentialFilesUnknownKey = acmecredfiles.ErrUnknownKey
)

// loadedConfigFile is the configuration file loadConfigFile read: its path and
// the bytes viper was given, which storageCredentialFiles checks so the file
// is read once.
type loadedConfigFile struct {
	path string
	data []byte
}

// loadedConfig is the configuration file last read by loadConfigFile.
var loadedConfig loadedConfigFile

var configSearchPaths = []string{
	"~/.trusted-acme-client.yaml",
	"~/.config/trusted-acme-client/config.yaml",
	"/etc/trusted-acme/client-config.yaml",
}

// Global configuration variables populated from flags, config file, and env vars.
var (
	logLevel string
)

// ErrInvalidLogLevel indicates the log level is not valid.
type ErrInvalidLogLevel struct {
	Level string
}

func (e ErrInvalidLogLevel) Error() string {
	return "invalid log level: " + e.Level + " (must be one of: debug, info, warn, error)"
}

// ErrConfigRead indicates a failure reading the configuration file.
type ErrConfigRead struct {
	Path string
	Err  error
}

func (e ErrConfigRead) Error() string {
	return "failed to read config file " + e.Path + ": " + e.Err.Error()
}

func (e ErrConfigRead) Unwrap() error {
	return e.Err
}

// setDefaults configures default values for all configuration settings.
func setDefaults() {
	defaults := service.DefaultConfig()

	viper.SetDefault("storage.backend", defaults.Storage.Backend)
	viper.SetDefault("storage.options.path", defaults.Storage.Options["path"])
	// Registered so AutomaticEnv supplies them from
	// ACME_CLIENT_STORAGE_CREDENTIAL_FILES_KEY_FILE and _SECRET_FILE.
	viper.SetDefault("storage.credential_files.key_file", defaults.Storage.CredentialFiles.KeyFile)
	viper.SetDefault("storage.credential_files.secret_file", defaults.Storage.CredentialFiles.SecretFile)

	viper.SetDefault("xkms.backend", defaults.XKMS.Backend)
	viper.SetDefault("xkms.options.path", defaults.XKMS.Options["path"])

	viper.SetDefault("logging.level", defaults.Logging.Level)
	viper.SetDefault("logging.format", defaults.Logging.Format)
	viper.SetDefault("logging.output", defaults.Logging.Output)

	viper.SetDefault("challenge.http01.host", defaults.Challenge.HTTP01.Host)
	viper.SetDefault("challenge.http01.port", defaults.Challenge.HTTP01.Port)
	viper.SetDefault("challenge.dns01.ttl", defaults.Challenge.DNS01.TTL)
}

// expandPath expands the tilde in file paths to the user's home directory.
func expandPath(path string) string {
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[2:])
}

// findConfigFile searches for a configuration file in the standard locations.
func findConfigFile() string {
	for _, searchPath := range configSearchPaths {
		expanded := expandPath(searchPath)
		if _, err := os.Stat(expanded); err == nil {
			return expanded
		}
	}
	return ""
}

// loadConfigFile loads configuration from the specified file or searches default locations.
func loadConfigFile(configPath string) error {
	loadedConfig = loadedConfigFile{}
	if configPath == "" {
		configPath = findConfigFile()
		if configPath == "" {
			return nil
		}
	}
	viper.SetConfigFile(configPath)

	// The file is read once: viper is given these bytes, and
	// storageCredentialFiles checks the same bytes, so a file replaced in
	// between cannot be checked in place of the one configured.
	ext := strings.TrimPrefix(filepath.Ext(configPath), ".")
	if !slices.Contains(viper.SupportedExts, ext) {
		return ErrConfigRead{Path: configPath, Err: viper.UnsupportedConfigError(ext)}
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return ErrConfigRead{Path: configPath, Err: err}
	}
	if err := viper.ReadConfig(bytes.NewReader(data)); err != nil {
		return ErrConfigRead{Path: configPath, Err: err}
	}
	loadedConfig = loadedConfigFile{path: configPath, data: data}
	return nil
}

// isValidLogLevel checks if the given log level is valid.
func isValidLogLevel(level string) bool {
	validLevels := map[string]bool{
		"debug": true,
		"info":  true,
		"warn":  true,
		"error": true,
	}
	return validLevels[level]
}

// validateConfiguration validates all configuration values.
func validateConfiguration() error {
	if !isValidLogLevel(logLevel) {
		return ErrInvalidLogLevel{Level: logLevel}
	}
	return nil
}

// initConfig initializes the viper configuration system.
func initConfig() error {
	setDefaults()

	viper.SetEnvPrefix(envPrefix)
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	viper.AutomaticEnv()

	configPath := viper.GetString("config")
	if err := loadConfigFile(configPath); err != nil {
		return err
	}

	logLevel = viper.GetString("logging.level")

	if err := validateConfiguration(); err != nil {
		return err
	}

	return nil
}

// buildServiceConfig constructs a service.Config from the current viper state.
// A storage.credential_files setting that cannot be decoded is an error: the
// storage engine would otherwise open without the credentials it names.
func buildServiceConfig() (*service.Config, error) {
	files, err := storageCredentialFiles()
	if err != nil {
		return nil, err
	}
	cfg := service.DefaultConfig()
	// Other settings that cannot be decoded keep their defaults, as before
	// storage credential files existed.
	_ = viper.Unmarshal(cfg)
	cfg.Storage.CredentialFiles = files
	if cfg.Accounts == nil {
		cfg.Accounts = make(map[string]*service.AccountConfig)
	}
	if cfg.Certificates == nil {
		cfg.Certificates = make(map[string]*service.CertificateSpec)
	}
	if cfg.Devices == nil {
		cfg.Devices = make(map[string]*service.DeviceSpec)
	}
	return cfg, nil
}

// storageCredentialFiles decodes storage.credential_files strictly, from the
// configuration file and the supported environment settings together. The
// file's block is taken from the bytes loadConfigFile read, as written there,
// before viper folds key names or merges defaults. The recognized environment
// settings are applied over it before it is decoded:
// ACME_CLIENT_STORAGE_CREDENTIAL_FILES replaces the whole block (a scalar is
// refused as it is in a file), and ..._KEY_FILE and ..._SECRET_FILE each
// replace one path. Other names under that prefix are not settings and are
// ignored. The result must be a mapping of key_file and secret_file string
// paths: a null path that no environment setting replaces, an unknown or
// case-folded key, or any other type is an error, since the storage engine
// would otherwise open under the provider's default credential chain in place
// of the files the operator meant to name.
func storageCredentialFiles() (service.StorageCredentialFiles, error) {
	var files service.StorageCredentialFiles
	raw, err := configFileCredentialFiles()
	if err != nil {
		return files, err
	}
	parent := envPrefix + "_STORAGE_CREDENTIAL_FILES"
	if v := os.Getenv(parent); v != "" {
		if _, err := acmecredfiles.Entries(v); err != nil {
			return files, fmt.Errorf("environment variable %s: %w", parent, err)
		}
	}
	entries, err := acmecredfiles.Entries(raw)
	if err != nil {
		return files, err
	}
	for _, o := range []struct{ key, env string }{
		{acmecredfiles.KeyFile, parent + "_KEY_FILE"},
		{acmecredfiles.SecretFile, parent + "_SECRET_FILE"},
	} {
		if v := os.Getenv(o.env); v != "" {
			if entries == nil {
				entries = make(map[string]interface{}, 2)
			}
			entries[o.key] = v
		}
	}
	if entries == nil {
		return files, nil
	}
	files.KeyFile, files.SecretFile, err = acmecredfiles.Decode(entries)
	return files, err
}

// configFileCredentialFiles returns the storage.credential_files block of the
// configuration file viper uses, decoded from the same bytes loadConfigFile
// gave viper, so the block checked is the block configured.
func configFileCredentialFiles() (interface{}, error) {
	path := viper.ConfigFileUsed()
	if path == "" {
		return nil, nil
	}
	if loadedConfig.path != path {
		return nil, fmt.Errorf("configuration file %s was not read by loadConfigFile", path)
	}
	return credentialFilesInFile(path, loadedConfig.data)
}

// credentialFilesInFile decodes data, the contents of the configuration file
// at path, keeping its key names as written, and returns its
// storage.credential_files block. Viper matches key names without regard to
// case, so the block is found that way too, and a file that sets it under two
// spellings is refused rather than letting one silently win. Formats other
// than YAML and JSON cannot carry the block.
func credentialFilesInFile(path string, data []byte) (interface{}, error) {
	var doc map[string]interface{}
	switch ext := strings.TrimPrefix(filepath.Ext(path), "."); ext {
	case "yaml", "yml":
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, ErrConfigRead{Path: path, Err: err}
		}
	case "json":
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, ErrConfigRead{Path: path, Err: err}
		}
	default:
		fileOnly := viper.New()
		fileOnly.SetConfigType(ext)
		if err := fileOnly.ReadConfig(bytes.NewReader(data)); err != nil {
			return nil, ErrConfigRead{Path: path, Err: err}
		}
		for _, k := range fileOnly.AllKeys() {
			if k == "storage.credential_files" || strings.HasPrefix(k, "storage.credential_files.") {
				return nil, fmt.Errorf("%w: storage.credential_files in a %s configuration file; set it in a YAML or JSON file or through the environment",
					acmecredfiles.ErrType, ext)
			}
		}
		return nil, nil
	}
	var found []string
	var raw interface{}
	for storageKey, storageValue := range doc {
		if !strings.EqualFold(storageKey, "storage") {
			continue
		}
		storage, err := acmecredfiles.Entries(storageValue)
		if err != nil {
			continue
		}
		for key, value := range storage {
			if strings.EqualFold(key, "credential_files") {
				found = append(found, storageKey+"."+key)
				raw = value
			}
		}
	}
	if len(found) > 1 {
		sort.Strings(found)
		return nil, fmt.Errorf("%w: the configuration file sets storage.credential_files as %s",
			acmecredfiles.ErrUnknownKey, strings.Join(found, " and "))
	}
	return raw, nil
}

// createService constructs a new Service from the current configuration.
func createService() (*service.Service, error) {
	cfg, err := buildServiceConfig()
	if err != nil {
		return nil, err
	}
	logger := service.InitLogger(cfg.Logging)
	return service.NewService(cfg, logger)
}
