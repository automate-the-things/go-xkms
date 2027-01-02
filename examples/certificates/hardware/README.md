# Hardware Certificate Storage Examples

This directory contains comprehensive examples demonstrating hardware-backed certificate storage for PKCS#11 HSMs and TPM2 devices.

## Overview

go-xkms supports three certificate storage modes:

1. **External Storage** - Certificates in files/memory (traditional, default)
2. **Hardware Storage** - Certificates in HSM or TPM2 NV RAM
3. **Hybrid Storage** - Automatic failover between hardware and external

## Examples

### 1. PKCS#11 Hardware Storage

**File:** `pkcs11/main.go`

Demonstrates storing certificates directly in a PKCS#11 HSM alongside keys.

**Features:**
- Creating PKCS#11 hardware certificate storage
- Storing certificates as CKO_CERTIFICATE objects
- Certificate chain storage with ID relationships
- Capacity monitoring and management
- Certificate retrieval and verification
- Proper cleanup

**Prerequisites:**
```bash
# Install SoftHSM
sudo apt-get install softhsm2

# Initialize token
softhsm2-util --init-token --slot 0 --label "test-token" --pin 1234 --so-pin 1234

# Verify token
softhsm2-util --show-slots
```

**Run:**
```bash
go run -tags=pkcs11 ./pkcs11
```

**Key Takeaways:**
- HSM provides tamper-resistant certificate storage
- Capacity and speed depend on the HSM model
- Suitable for CA certificates and high-value certs

### 2. TPM2 NV RAM Storage

**File:** `tpm2/main.go`

Demonstrates storing certificates in TPM2 Non-Volatile RAM.

**Features:**
- TPM2 NV RAM certificate storage
- NV index allocation and management
- Capacity constraint handling
- Certificate chain storage as PEM bundles
- Certificate retrieval from NV RAM
- Proper NV index cleanup

**Prerequisites:**
```bash
# For hardware TPM
ls -l /dev/tpmrm0

# For simulator (swtpm)
swtpm socket \
  --tpmstate dir=/tmp/tpm \
  --ctrl type=tcp,port=2322 \
  --server type=tcp,port=2321 \
  --flags not-need-init
```

**Run:**
```bash
# Uses /dev/tpmrm0; if it cannot be opened, connects to the simulator on localhost:2321
go run ./tpm2
```

**Key Takeaways:**
- TPM NV RAM is very limited (2-8KB total)
- Practical limit: 2-4 certificates per TPM
- A certificate record is limited to 2048 bytes by default (`MaxCertSize`, 512 to 4096)
- Use for critical certificates only (CA roots, device identity)

### 3. Hybrid Storage

**File:** `hybrid/main.go`

Demonstrates hybrid storage with automatic failover between hardware and external storage.

**Features:**
- Hybrid storage configuration
- Automatic failover when hardware is full
- Certificate migration from external to hardware
- Capacity management strategies
- Read/write/delete from both storages
- Production best practices

**Prerequisites:**
```bash
# Install SoftHSM
sudo apt-get install softhsm2

# Initialize token
softhsm2-util --init-token --slot 0 --label "hybrid-demo" --pin 1234 --so-pin 1234
```

**Run:**
```bash
go run -tags=pkcs11 ./hybrid
```

**Key Takeaways:**
- Best of both worlds: hardware security + unlimited capacity
- Automatic overflow handling
- Perfect for migration scenarios
- Recommended for production deployments

## Common Patterns

### Basic Certificate Storage

```go
// Create hardware certificate storage
certConfig := &pkcs11.CertStorageConfig{
    Mode:                  hardware.CertStorageModeHardware,
    EnableHardwareStorage: true,
    MaxCertificates:       100,
}

certStorage, err := backend.CreateCertificateStorage(certConfig)
if err != nil {
    log.Fatal(err)
}
defer certStorage.Close()

// The certificate methods are on the hardware storage behind the adapter
hwStorage := certStorage.(*hardware.HardwareBackendAdapter).GetHardwareStorage()

// Store certificate
err = hwStorage.SaveCert("my-cert", cert)
if err != nil {
    log.Fatal(err)
}

// Retrieve certificate
stored, err := hwStorage.GetCert("my-cert")
if err != nil {
    log.Fatal(err)
}
```

### Hybrid Storage with Failover

```go
// Create external storage
externalStorage, _ := file.New("./certs")

// Create hybrid storage
certConfig := &pkcs11.CertStorageConfig{
    Mode:                  hardware.CertStorageModeHybrid,
    ExternalStorage:       externalStorage,
    EnableHardwareStorage: true,
    MaxCertificates:       50,
}

certStorage, _ := backend.CreateCertificateStorage(certConfig)

hwStorage := certStorage.(*hardware.HardwareBackendAdapter).GetHardwareStorage()

// Automatic failover on capacity errors
err := hwStorage.SaveCert("cert", largeCert)
// Tries hardware first, falls back to external if full or unavailable
```

### Capacity Monitoring

```go
if adapter, ok := certStorage.(*hardware.HardwareBackendAdapter); ok {
    total, available, err := adapter.GetHardwareStorage().GetCapacity()
    if err == nil {
        usagePercent := float64(total-available) / float64(total) * 100
        log.Printf("Storage: %.1f%% used", usagePercent)

        if usagePercent > 80 {
            log.Println("WARNING: Approaching capacity limit")
        }
    }
}
```

`GetCapacity` is an approximation. For TPM2 it assumes room for four certificates and subtracts the ones
stored. For PKCS#11 it returns the session figures of the token, not free certificate space, and it returns
`hardware.ErrNotSupported` when the token does not report a session limit. Use the tools of your HSM vendor
to monitor the free space of an HSM.

### Error Handling

```go
import "github.com/jeremyhahn/go-xkms/pkg/storage/hardware"

err := hwStorage.SaveCert("cert", cert)
if err != nil {
    // Check for capacity errors
    if hardware.IsCapacityError(err) {
        log.Println("Hardware full, consider hybrid mode")
        // Fall back to external storage
    }

    // Check for hardware errors
    if hardware.IsHardwareError(err) {
        log.Println("Hardware unavailable")
        // Use external storage
    }
}
```

## Comparison Table

| Feature | PKCS#11 HSM | TPM2 NV RAM | External |
|---------|-------------|-------------|----------|
| **Capacity** | Depends on the HSM | 2-4 certs | Limited by the storage |
| **Security** | Tamper-resistant | Tamper-resistant | File permissions |
| **Portability** | Hardware-specific | Device-specific | Fully portable |
| **Use Case** | Production CA, critical | Device identity | Development, bulk |

Measure the speed of your hardware with the storage benchmarks: `make bench-pkcs11-certs`,
`make bench-tpm2-certs` and `make bench-hybrid-certs`.

## Production Recommendations

### For PKCS#11 HSMs:

1. **Use Hardware Mode** for CA certificates and critical keys
2. **Monitor Capacity** regularly with the tools of the HSM vendor
3. **Use Hybrid Mode** for production systems
4. **Implement Backup** for external storage

### For TPM2 Devices:

1. **Use Hybrid Mode** due to limited NV RAM
2. **Store Only Critical Certs** in NV RAM (2-4 max)
3. **Use External Storage** for bulk certificates
4. **Monitor NV RAM** carefully
5. **Minimize Writes** (no wear leveling)

### For Hybrid Deployments:

1. **Primary:** Hardware for CA roots and high-value certs
2. **Secondary:** External for frequently-accessed certs
3. **Monitor Both** storage backends
4. **Implement Alerts** at 80% hardware capacity
5. **Test Failover** scenarios regularly

## Troubleshooting

### PKCS#11 Issues

**Problem:** Token not found
```bash
# List available tokens
pkcs11-tool --list-slots

# Check library path
ls -l /usr/lib/softhsm/libsofthsm2.so
```

**Problem:** Token full
```bash
# List objects
pkcs11-tool --list-objects --login --pin 1234

# Delete unused certificates via application
```

### TPM2 Issues

**Problem:** Device not found
```bash
# Check TPM device
ls -l /dev/tpm*

# Give your user access through the group that owns the device (tss on most distributions)
sudo usermod -aG tss "$USER"
```

**Problem:** NV RAM full
```bash
# List NV indices
tpm2_nvreadpublic

# Delete one index from that list; certificates are at 0x01800000 to 0x01bfffff
tpm2_nvundefine 0x01812345
```

## See Also

- [Certificate Authority User Guide](../../../docs/certificate-authority/user.md)
- [PKCS#11 Backend Documentation](../../../docs/pkcs11-backend/user.md)
- [TPM2 Backend Documentation](../../../docs/tpm2/user.md)
- [Datastore User Guide](../../../docs/datastore/user.md)

## License

Copyright 2025 Jeremy Hahn

`AGPL-3.0-only` (version 3 only) or a commercial licence. See the LICENSE and LICENSE-COMMERCIAL.md files at the root of the repository.
