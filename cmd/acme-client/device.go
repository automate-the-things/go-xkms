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

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
)

// deviceEnrollCmd enrolls a TPM device for a named device spec via the
// enroll-01 ACME challenge.
var deviceEnrollCmd = &cobra.Command{
	Use:   "enroll <name>",
	Short: "Enroll a TPM device",
	Long: `Enroll a TPM device using the ACME enroll-01 challenge type.

This initiates the IEEE 802.1AR / TCG device identity enrollment workflow
for the named device spec defined in the configuration, opening the TPM the
spec configures (a real device, or the in-process simulator when the spec
leaves TPM unset) and issuing the device's IAK and IDevID certificates.

When the spec names the device's MAC, the enrollment first asks the server
whether it holds a configuration for the device. With none, nothing is
issued and the command fails: endorse the device with endorse-01. With one,
the enrollment finalizes and downloads it; --config-out writes it to a file
(mode 0600). A failed download prints the issued certificates and fails.

Examples:
  trusted-acme-client device enroll edge-gateway-01
  trusted-acme-client device enroll edge-gateway-01 --config-out /etc/device/config.yaml`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, err := createService()
		if err != nil {
			return err
		}

		name := args[0]
		result, enrollErr := svc.Devices().Enroll(cmd.Context(), name)
		if result == nil {
			if errors.Is(enrollErr, client.ErrNoDeviceConfiguration) {
				return fmt.Errorf("device %q was not enrolled: the server holds no configuration for it, so enroll-01 issued nothing; endorse it with endorse-01: %w", name, enrollErr)
			}
			return enrollErr
		}

		if enrollErr != nil {
			cmd.Printf("Device %q enrolled; its configuration download failed\n", name)
		} else {
			cmd.Printf("Device %q enrolled successfully\n", name)
		}
		cmd.Printf("  IAK Subject: %s\n", result.IAKCertificate.Subject.CommonName)
		cmd.Printf("  IAK Expires: %s\n", result.IAKCertificate.NotAfter.Format("2006-01-02"))
		cmd.Printf("  IDevID Subject: %s\n", result.IDevIDCertificate.Subject.CommonName)
		cmd.Printf("  IDevID Expires: %s\n", result.IDevIDCertificate.NotAfter.Format("2006-01-02"))
		if len(result.Chain) > 0 {
			cmd.Printf("  Issuing chain: %d certificate(s)\n", len(result.Chain))
		}

		if enrollErr != nil {
			return fmt.Errorf("device %q: the certificates above are issued, but the device configuration download failed: %w", name, enrollErr)
		}

		configOut, err := cmd.Flags().GetString("config-out")
		if err != nil {
			return err
		}
		switch {
		case result.DeviceConfiguration != nil && configOut != "":
			if err := writeDeviceConfiguration(configOut, result.DeviceConfiguration); err != nil {
				return fmt.Errorf("write the device configuration to %s: %w", configOut, err)
			}
			cmd.Printf("  Device configuration: written to %s (%d bytes)\n", configOut, len(result.DeviceConfiguration))
		case result.DeviceConfiguration != nil:
			cmd.Printf("  Device configuration: %d bytes (use --config-out to save it)\n", len(result.DeviceConfiguration))
		}
		return nil
	},
}

// deviceAttestCmd attests a TPM device for a named device spec via the
// device-attest-01 ACME challenge.
var deviceAttestCmd = &cobra.Command{
	Use:   "attest <name>",
	Short: "Attest a TPM device",
	Long: `Attest a TPM device using the ACME device-attest-01 challenge type.

This performs TPM-based device attestation with platform configuration
register (PCR) measurements for the named device spec defined in the
configuration, using the PCR selection configured on that spec.

Examples:
  trusted-acme-client device attest edge-gateway-01`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, err := createService()
		if err != nil {
			return err
		}

		name := args[0]
		result, err := svc.Devices().Attest(cmd.Context(), name)
		if err != nil {
			return err
		}

		cmd.Printf("Device %q attested successfully\n", name)
		cmd.Printf("  Subject: %s\n", result.Certificate.Subject.CommonName)
		cmd.Printf("  Expires: %s\n", result.Certificate.NotAfter.Format("2006-01-02"))
		return nil
	},
}

func init() {
	deviceEnrollCmd.Flags().String("config-out", "", "write the device configuration the server holds for the device to this file (mode 0600)")
	deviceCmd.AddCommand(deviceEnrollCmd)
	deviceCmd.AddCommand(deviceAttestCmd)
}

// writeDeviceConfiguration writes the downloaded template to path at 0600,
// whether or not path exists: the template may carry secrets, and
// os.WriteFile applies its mode only when it creates the file. It writes a
// 0600 temp file in path's directory and renames it over path, so a reader
// never sees a partial template and the temp file never outlives an error.
func writeDeviceConfiguration(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	// Each return sets the named err before the deferred cleanup runs.
	if chmodErr := tmp.Chmod(0o600); chmodErr != nil {
		return chmodErr
	}
	if _, writeErr := tmp.Write(data); writeErr != nil {
		return writeErr
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		return syncErr
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return closeErr
	}
	return os.Rename(tmpName, path)
}
