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

// deviceEnrollConfigOut is the path `device enroll --config-out` writes the
// device configuration the server matched to the device.
var deviceEnrollConfigOut string

// errConfigOutWithoutMAC refuses --config-out for a device spec that names
// no MAC: such a device asks for no configuration, so none would be written.
var errConfigOutWithoutMAC = errors.New("acme-client: --config-out needs a device spec that names the device's mac")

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

When the spec names the device's MAC (mac:), the server is asked before
finalize for the configuration the device's tenant pre-defined for it,
matched by the device's EK and that MAC. A device with none is issued
nothing and goes to endorse-01: the command prints the device's
endorsement request (its EK, MAC and a nonce) for an admin to approve,
and fails. A device with one is enrolled and downloads it, and
--config-out writes it to a file (mode 0600).

Examples:
  trusted-acme-client device enroll edge-gateway-01
  trusted-acme-client device enroll edge-gateway-01 --config-out /etc/device/config`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, err := createService()
		if err != nil {
			return err
		}

		name := args[0]
		if deviceEnrollConfigOut != "" {
			spec, ok := svc.Devices().List("")[name]
			if ok && spec.MAC == "" {
				return errConfigOutWithoutMAC
			}
		}
		result, err := svc.Devices().Enroll(cmd.Context(), name)
		if err != nil {
			var noConfig *client.NoDeviceConfigurationError
			if errors.As(err, &noConfig) && noConfig.EndorsementRequest != "" {
				// Handed to endorse-01: the request is what the device shows
				// an admin to approve. It goes to stdout (cmd.Printf writes
				// stderr), so an operator capturing stdout captures it.
				stdout := cmd.OutOrStdout()
				if _, werr := fmt.Fprintf(stdout,
					"Device %q has no device configuration and goes to endorse-01\n  Endorsement request: %s\n",
					name, noConfig.EndorsementRequest); werr != nil {
					err = errors.Join(err, fmt.Errorf("write endorsement request of device %q: %w", name, werr))
				}
			}
			if result != nil {
				// Issued, but its configuration was not downloaded.
				cmd.Printf("Device %q enrolled without its device configuration\n", name)
			}
			return err
		}
		if deviceEnrollConfigOut != "" {
			if err := writeDeviceConfiguration(deviceEnrollConfigOut, result.DeviceConfiguration); err != nil {
				return err
			}
		}

		cmd.Printf("Device %q enrolled successfully\n", name)
		cmd.Printf("  IAK Subject: %s\n", result.IAKCertificate.Subject.CommonName)
		cmd.Printf("  IAK Expires: %s\n", result.IAKCertificate.NotAfter.Format("2006-01-02"))
		cmd.Printf("  IDevID Subject: %s\n", result.IDevIDCertificate.Subject.CommonName)
		cmd.Printf("  IDevID Expires: %s\n", result.IDevIDCertificate.NotAfter.Format("2006-01-02"))
		if len(result.Chain) > 0 {
			cmd.Printf("  Issuing chain: %d certificate(s)\n", len(result.Chain))
		}
		if deviceEnrollConfigOut != "" {
			cmd.Printf("  Device configuration: %s\n", deviceEnrollConfigOut)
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

// writeDeviceConfiguration writes template to path with mode 0600: to a
// temporary file in path's directory first, renamed over path once
// complete, so a failed write leaves no partial configuration behind.
func writeDeviceConfiguration(path string, template []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	if _, err = tmp.Write(template); err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("acme-client: write device configuration %s: %w", path, err)
	}
	return nil
}

func init() {
	deviceEnrollCmd.Flags().StringVar(&deviceEnrollConfigOut, "config-out", "",
		"write the device configuration the server matched to the device to this file (mode 0600); the spec must name the device's mac")
	deviceCmd.AddCommand(deviceEnrollCmd)
	deviceCmd.AddCommand(deviceAttestCmd)
}
