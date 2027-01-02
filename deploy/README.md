# go-xkms Deployment Guide

This directory contains service configuration files for deploying go-xkms as a system service on Linux.

## Prerequisites

1. Build the xkms server binary:
   ```bash
   make build-server
   ```

2. Copy the binary to the system path:
   ```bash
   sudo cp build/bin/xkmsd /usr/bin/
   sudo chmod 755 /usr/bin/xkmsd
   ```

3. Copy the CLI tool (for administration):
   ```bash
   make build-cli
   sudo cp build/bin/xkmsctl /usr/bin/
   sudo chmod 755 /usr/bin/xkmsctl
   ```

## Configuration

The service runs as the `xkms` user, which must be able to read
`/etc/xkms/xkmsd.yaml`, so the configuration is installed as
`root:xkms` mode `0640` once that user exists (step 1 of the systemd or
OpenRC installation below installs the directory `0750 root:xkms` and the
file from `configs/xkmsd.yaml`).

Edit `/etc/xkms/xkmsd.yaml` to match your environment. Set
`protocols.rest: true`: the file leaves REST off, and the server is unsealed
over the REST port. See the main documentation for configuration options.

## systemd (Debian, Ubuntu, RHEL, Fedora, Arch, etc.)

### Installation

1. Create the xkms user and directories:
   ```bash
   # Using systemd-sysusers (recommended)
   sudo cp deploy/systemd/xkms.sysusers /usr/lib/sysusers.d/xkms.conf
   sudo systemd-sysusers /usr/lib/sysusers.d/xkms.conf

   # Create directories using tmpfiles
   sudo cp deploy/systemd/xkms.tmpfiles /usr/lib/tmpfiles.d/xkms.conf
   sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/xkms.conf
   ```

   Or manually:
   ```bash
   sudo useradd -r -s /usr/sbin/nologin -d /var/lib/xkms -c "xKMS Service" xkms
   sudo mkdir -p /var/lib/xkms/{keys,certs}
   sudo mkdir -p /var/log/xkms
   sudo chown -R xkms:xkms /var/lib/xkms /var/log/xkms
   sudo chmod 750 /var/lib/xkms /var/log/xkms
   sudo chmod 700 /var/lib/xkms/keys
   ```

   Then install the configuration, readable by the xkms group:
   ```bash
   sudo install -d -m 0750 -o root -g xkms /etc/xkms
   sudo install -m 0640 -o root -g xkms configs/xkmsd.yaml /etc/xkms/xkmsd.yaml
   ```

2. Install the service file (`configs/xkmsd.service` is the one xkmsd unit;
   it runs `xkmsd --config /etc/xkms/xkmsd.yaml`):
   ```bash
   sudo cp configs/xkmsd.service /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

3. (Optional) Create environment file for additional settings:
   ```bash
   sudo touch /etc/xkms/environment
   sudo chmod 640 /etc/xkms/environment
   sudo chown root:xkms /etc/xkms/environment
   ```

### Usage

Run `xkmsd init` before the first start; see [First-Time Setup](#first-time-setup).

```bash
# Enable service to start on boot
sudo systemctl enable xkmsd

# Start the service
sudo systemctl start xkmsd

# Check status
sudo systemctl status xkmsd

# View logs
sudo journalctl -u xkmsd -f

# Reload the logging and auth sections (sends HUP signal)
sudo systemctl reload xkmsd

# Stop the service
sudo systemctl stop xkmsd
```

## OpenRC (Alpine Linux, Gentoo)

### Installation

1. Create the xkms user and directories:
   ```bash
   # Create group and user
   sudo addgroup -S xkms
   sudo adduser -S -D -H -h /var/lib/xkms -s /sbin/nologin -G xkms xkms

   # Create directories
   sudo mkdir -p /var/lib/xkms/keys /var/lib/xkms/certs
   sudo mkdir -p /var/log/xkms
   sudo mkdir -p /run/xkms
   sudo chown -R xkms:xkms /var/lib/xkms /var/log/xkms /run/xkms
   sudo chmod 750 /var/lib/xkms /var/log/xkms
   sudo chmod 700 /var/lib/xkms/keys

   # Install the configuration, readable by the xkms group
   sudo install -d -m 0750 -o root -g xkms /etc/xkms
   sudo install -m 0640 -o root -g xkms configs/xkmsd.yaml /etc/xkms/xkmsd.yaml
   ```

2. Install the init script:
   ```bash
   sudo cp deploy/openrc/xkms /etc/init.d/
   sudo chmod 755 /etc/init.d/xkms
   ```
   The script starts xkmsd in `/var/lib/xkms`, so relative paths in
   `xkmsd.yaml` (`xkms-data/...`) resolve under `/var/lib/xkms`.

3. Install the configuration file:
   ```bash
   sudo cp deploy/openrc/xkms.confd /etc/conf.d/xkms
   ```

### Usage

Run `xkmsd init` before the first start; see [First-Time Setup](#first-time-setup).

```bash
# Add to default runlevel
sudo rc-update add xkms default

# Start the service
sudo rc-service xkms start

# Check status
sudo rc-service xkms status

# View logs
sudo tail -f /var/log/xkms/xkms.log

# Reload the logging and auth sections
sudo rc-service xkms reload

# Stop the service
sudo rc-service xkms stop
```

## First-Time Setup

The commands use the paths of `configs/xkmsd.yaml`, which resolve under
`/var/lib/xkms`.

1. Before the first start, initialize the deployment as the `xkms` user. This
   creates the first administrator, `admin`, with a client certificate. The
   Security Officer PIN is also the passphrase that unseals the server:
   ```bash
   sudo -u xkms sh -c 'cd /var/lib/xkms && exec xkmsd init \
     --config /etc/xkms/xkmsd.yaml --so-pin "$1" --hostname localhost' sh "$SO_PIN"
   ```

2. Start the service. With the `passphrase` barrier strategy it starts sealed.
   Unseal it, now and after every restart:
   ```bash
   sudo curl --cacert /var/lib/xkms/xkms-data/storage/unified-tls/cert.pem \
     -X POST https://localhost:8443/v1/barrier/unseal \
     -H "Content-Type: application/json" \
     -d "{\"secret\": \"$(printf '%s' "$SO_PIN" | base64 -w0)\"}"
   ```

3. (Optional) Create another administrator who logs in with a FIDO2 security
   key or a PIV credential:
   ```bash
   sudo xkmsctl --server /var/lib/xkms/xkms-data/xkms.sock \
     --tls-cert /var/lib/xkms/xkms-data/storage/admin-cert.pem \
     --tls-key /var/lib/xkms/xkms-data/storage/admin-key.pem \
     --tls-ca /var/lib/xkms/xkms-data/storage/unified-tls/ca-bundle.pem \
     admin create alice --email alice@example.com
   ```
   The command prints a one-time link. The new administrator redeems it with
   `xkmsctl user invite redeem`, which enrolls the credential and activates the
   account.

See the [User Onboarding CLI guide](../docs/user-onboarding/cli.md) for more details on admin enrollment.

## Security Considerations

- The xkms service runs as a dedicated non-privileged user
- The key directory has mode 0700, and key files have mode 0600 (owner only)
- The service is hardened with systemd security features:
  - NoNewPrivileges
  - ProtectSystem=strict
  - PrivateTmp
  - RestrictAddressFamilies
  - SystemCallFilter

### TPM Access

If using TPM2 backend, ensure the xkms user has access to TPM devices:

```bash
# Add xkms to tss group (common on most distros)
sudo usermod -a -G tss xkms

# Or create udev rule for direct access
echo 'SUBSYSTEM=="tpm", MODE="0660", GROUP="xkms"' | sudo tee /etc/udev/rules.d/99-xkms-tpm.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
```

### PKCS#11 / Smart Card Access

If using PKCS#11 backend with smart cards:

```bash
# Ensure pcscd is running
sudo systemctl enable pcscd
sudo systemctl start pcscd

# Add xkms user to appropriate group
sudo usermod -a -G pcscd xkms  # or 'scard' on some systems
```

## Monitoring (Prometheus + Grafana)

`deploy/prometheus/rules/acme.yml` and `deploy/grafana/` are the
Prometheus alerting/recording rules and Grafana dashboard for the ACME
server's metrics (`pkg/acme/server/metrics`; see
[`docs/acme-issuance/engineering.md#observability`](../docs/acme-issuance/engineering.md#observability)
for exactly which handler records which metric).

Both the embedded xkmsd ACME server and the standalone TrustedCA expose
these metrics on a `/metrics` endpoint - xkmsd's already-configured metrics
server (`metrics.enabled`/`metrics.port`/`metrics.path` in `xkmsd.yaml`)
gathers the ACME registry alongside its own, so there is one endpoint to
scrape, not two.

1. Point a Prometheus `scrape_configs` entry at that `/metrics` endpoint,
   e.g.:
   ```yaml
   scrape_configs:
     - job_name: 'acme'
       static_configs:
         - targets: ['<xkmsd-host>:<metrics.port>']
   ```
   `job_name` must match the `job` label the alert rules in `acme.yml`
   filter on (`up{job="acme"}`, `process_resident_memory_bytes{job="acme"}`,
   `go_goroutines{job="acme"}`, `process_cpu_seconds_total{job="acme"}`) - rename both together if you use a
   different job name.

2. Load the rules:
   ```yaml
   rule_files:
     - /etc/prometheus/rules/*.yml
   ```
   and copy `deploy/prometheus/rules/acme.yml` to that path. Validate with
   `promtool check rules deploy/prometheus/rules/acme.yml` before deploying.

3. Provision Grafana with `deploy/grafana/provisioning/` (datasource +
   dashboard auto-load) and copy `deploy/grafana/dashboard.json` to the path
   `provisioning/dashboards/dashboard.yml` names
   (`/etc/grafana/dashboards` by default). The dashboard's `$instance`
   template variable is derived from `label_values(acme_requests_total,
   instance)`, so it populates once Prometheus has scraped at least once.

The "System Resources" panel row and the `acme.resources` alert group read
`go_*`/`process_*` series. Those exist on every embedded-xkmsd scrape (they
come from xkmsd's own default Prometheus registry, gathered into the same
response); the standalone TrustedCA only exposes them because it registers
its own copy (`metrics.RegisterRuntimeCollectors`, called once from
`pkg/acme/client/trustedca.go`).

## Troubleshooting

### Service fails to start

1. Check the logs:
   ```bash
   # systemd
   sudo journalctl -u xkmsd -e

   # OpenRC
   sudo cat /var/log/xkms/xkms.log
   ```

2. Verify configuration. `xkmsd` checks it at start; the error in the log names
   the setting, and the `gaps` field lists what an insecure configuration lacks.

3. Check file permissions:
   ```bash
   ls -la /etc/xkms/
   ls -la /var/lib/xkms/
   ```

### Permission denied errors

Ensure the xkms user owns all required directories:
```bash
sudo chown -R xkms:xkms /var/lib/xkms /var/log/xkms
```

### TPM not accessible

Check TPM device permissions:
```bash
ls -la /dev/tpm*
groups xkms
```
