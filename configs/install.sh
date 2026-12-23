#!/bin/bash
# Installs one xkmsd on this host from the assets of one release.
#
# Download into one directory the release's xkmsd binary for this host
# (xkmsd-<version>-linux-<arch>, or the -fips one, and no other), the
# xkmsd.service and xkmsd.yaml assets, install.sh and their .sha256 files,
# then run as root:
#
#	bash install.sh [DIR]
#
# DIR defaults to the directory holding this script. Each asset is checked
# against its .sha256 when that file is present, and a mismatch stops the
# install. An existing /etc/xkms/xkmsd.yaml is kept. Nothing is built and
# no source tree is read.

set -euo pipefail

die() {
	echo "install.sh: $*" >&2
	exit 1
}

[ "$(id -u)" -eq 0 ] || die "must be run as root"

dir="${1:-$(dirname "$(readlink -f "$0")")}"
[ -d "$dir" ] || die "no such directory: $dir"

case "$(uname -m)" in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "no release binary for $(uname -m)" ;;
esac

# The one binary for this architecture: plain or FIPS, never both.
bins=()
shopt -s nullglob
for f in "${dir}"/xkmsd-*-linux-"${arch}" "${dir}"/xkmsd-*-linux-"${arch}"-fips; do
	bins+=("$f")
done
shopt -u nullglob
[ "${#bins[@]}" -eq 1 ] ||
	die "want exactly one xkmsd-<version>-linux-${arch}[-fips] in ${dir}, found ${#bins[@]}"
bin="${bins[0]}"

# check FILE: FILE exists and, when FILE.sha256 is present, matches it.
check() {
	local f="$1"
	[ -f "$f" ] || die "missing release asset: $f"
	if [ -f "${f}.sha256" ]; then
		(cd "$(dirname "$f")" && sha256sum --quiet --strict -c "$(basename "$f").sha256") ||
			die "checksum mismatch: $f"
	fi
}

check "$bin"
check "${dir}/xkmsd.service"
check "${dir}/xkmsd.yaml"

if ! id -u xkms >/dev/null 2>&1; then
	useradd --system --no-create-home --home-dir /var/lib/xkms --shell /usr/sbin/nologin xkms
fi

# The configuration is root's and readable by the service user; the data
# directory is the service user's (the unit's StateDirectory).
install -d -m 0750 -o root -g xkms /etc/xkms
install -d -m 0750 -o xkms -g xkms /var/lib/xkms

install -m 0755 -o root -g root "$bin" /usr/bin/xkmsd
install -m 0644 -o root -g root "${dir}/xkmsd.service" /etc/systemd/system/xkmsd.service
if [ -e /etc/xkms/xkmsd.yaml ]; then
	echo "Kept the existing /etc/xkms/xkmsd.yaml"
else
	install -m 0640 -o root -g xkms "${dir}/xkmsd.yaml" /etc/xkms/xkmsd.yaml
fi

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi

cat <<EOF
Installed /usr/bin/xkmsd from $(basename "$bin").

Next:
  1. Review /etc/xkms/xkmsd.yaml. Its barrier.strategy is passphrase; a
     tpm2 barrier unseals itself after a restart.
  2. Initialise the empty data directory as the service user:
       cd /var/lib/xkms && runuser -u xkms -- /usr/bin/xkmsd init --config /etc/xkms/xkmsd.yaml
  3. systemctl enable --now xkmsd
  4. journalctl -u xkmsd -f
EOF
