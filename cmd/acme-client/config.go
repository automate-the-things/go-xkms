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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-xkms/pkg/acme/client/service"
)

// Configuration file search paths in priority order.
// envPrefix is the prefix of every environment variable the client reads its
// configuration from.
const envPrefix = "ACME_CLIENT"

var (
	// errCredentialFilesType reports a storage.credential_files value that is
	// not a mapping of string paths.
	errCredentialFilesType = errors.New("storage credential files: unsupported value type")
	// errCredentialFilesUnknownKey reports a storage.credential_files key, or
	// environment variable, that names no credential file.
	errCredentialFilesUnknownKey = errors.New("storage credential files: unknown key")
)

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
	if configPath != "" {
		viper.SetConfigFile(configPath)
	} else {
		configFile := findConfigFile()
		if configFile != "" {
			viper.SetConfigFile(configFile)
		} else {
			return nil
		}
	}

	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil
		}
		return ErrConfigRead{Path: viper.ConfigFileUsed(), Err: err}
	}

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
// configuration file and the environment together. A value that is not a
// mapping, or a key that names no credential file, is an error: the storage
// engine would otherwise open under the provider's default credential chain
// in place of the files the operator meant to name.
// storageCredentialFiles decodes storage.credential_files strictly, from the
// configuration file and the environment together. The setting is a mapping
// whose values are string paths; the environment supplies each path as a
// string under its own name. Any other type, any key that names no credential
// file, and any environment name under the setting's prefix other than the
// ones for key_file and secret_file is an error: the storage engine would
// otherwise open under the provider's default credential chain in place of
// the files the operator meant to name.
func storageCredentialFiles() (service.StorageCredentialFiles, error) {
	var files service.StorageCredentialFiles
	if err := checkCredentialFilesEnvironment(); err != nil {
		return files, err
	}
	// The configuration file is checked on its own first: once defaults are
	// merged, an explicit null path reads as the empty default and would
	// select the provider's default credentials.
	if err := checkConfigFileCredentialFiles(); err != nil {
		return files, err
	}
	var raw interface{}
	if storage, ok := viper.AllSettings()["storage"].(map[string]interface{}); ok {
		raw = storage["credential_files"]
	}
	return decodeCredentialFiles(raw)
}

// checkConfigFileCredentialFiles decodes storage.credential_files as the
// configuration file alone sets it, without defaults or the environment.
func checkConfigFileCredentialFiles() error {
	path := viper.ConfigFileUsed()
	if path == "" {
		return nil
	}
	fileOnly := viper.New()
	fileOnly.SetConfigFile(path)
	if err := fileOnly.ReadInConfig(); err != nil {
		return ErrConfigRead{Path: path, Err: err}
	}
	_, err := decodeCredentialFiles(fileOnly.Get("storage.credential_files"))
	return err
}

// decodeCredentialFiles decodes a storage.credential_files value: absent or
// a mapping of key_file and secret_file string paths. An explicit null path,
// an unknown key or any other type is refused.
func decodeCredentialFiles(raw interface{}) (service.StorageCredentialFiles, error) {
	var files service.StorageCredentialFiles
	if raw == nil {
		return files, nil
	}
	entries, ok := raw.(map[string]interface{})
	if !ok {
		return files, fmt.Errorf("%w: storage.credential_files is %s, want a mapping of key_file and secret_file paths",
			errCredentialFilesType, credentialValueKind(raw))
	}
	for key, value := range entries {
		var field *string
		switch key {
		case "key_file":
			field = &files.KeyFile
		case "secret_file":
			field = &files.SecretFile
		default:
			return files, fmt.Errorf("%w: storage.credential_files.%s", errCredentialFilesUnknownKey, key)
		}
		path, ok := value.(string)
		if !ok {
			return files, fmt.Errorf("%w: storage.credential_files.%s is %s, want a string path",
				errCredentialFilesType, key, credentialValueKind(value))
		}
		*field = path
	}
	return files, nil
}

// checkCredentialFilesEnvironment refuses an environment variable under the
// storage.credential_files prefix that names no credential file. Viper reads
// only the key_file and secret_file names, so any other one would be ignored.
func checkCredentialFilesEnvironment() error {
	parent := envPrefix + "_STORAGE_CREDENTIAL_FILES"
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		// Only the parent name itself or its "_"-delimited children are
		// credential settings; a sibling such as ..._FILESET is not.
		if name != parent && !strings.HasPrefix(name, parent+"_") {
			continue
		}
		switch strings.TrimPrefix(name, parent) {
		case "_KEY_FILE", "_SECRET_FILE":
		default:
			return fmt.Errorf("%w: environment variable %s", errCredentialFilesUnknownKey, name)
		}
	}
	return nil
}

// credentialValueKind names the type of a decoded configuration value for an
// error message.
func credentialValueKind(v interface{}) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return "a number"
	case []interface{}:
		return "a list"
	case map[string]interface{}:
		return "a mapping"
	default:
		return fmt.Sprintf("%T", v)
	}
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
