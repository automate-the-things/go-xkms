#!/bin/bash
# Installs one xkmsd on this Linux host from the files of a release.
# Runbook: docs/deployment/single-node.md
#
# Usage: install.sh        (as root)
#
# The files are read from the directory this script is in: the xkmsd and
# xkmsctl binaries under their release names (xkmsd-<version>-linux-<arch>),
# xkmsd.service and xkmsd-single-node.yaml. In a source checkout, where the
# script is in configs/, the binaries are read from bin/.
#
# An existing /etc/xkms/xkmsd.yaml is kept. Nothing is started.
#
# DESTDIR=<dir> installs below <dir> for packaging: it needs no root, creates
# no user, sets no owner and does not call systemctl.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dest=${DESTDIR:-}

die() { echo "install.sh: $*" >&2; exit 1; }

case "$(uname -m)" in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) die "no release binaries for $(uname -m)" ;;
esac

# find_binary NAME prints the one binary NAME to install.
find_binary() {
	local name=$1 f found=()
	for f in "$here/$name"-*-linux-"$arch" "$here/$name"-*-linux-"$arch"-fips; do
		[ ! -f "$f" ] || found+=("$f")
	done
	if [ ${#found[@]} -eq 0 ] && [ "${here##*/}" = configs ] && [ -f "$here/../go.mod" ] && [ -f "$here/../bin/$name" ]; then
		found=("$here/../bin/$name")
	fi
	[ ${#found[@]} -gt 0 ] || die "no $name-<version>-linux-$arch in $here"
	[ ${#found[@]} -eq 1 ] || die "more than one $name in $here, keep the one to install: ${found[*]}"
	echo "${found[0]}"
}

# Everything is found before anything is changed.
if [ -z "$dest" ] && [ "$EUID" -ne 0 ]; then
	die "must run as root"
fi
xkmsd=$(find_binary xkmsd)
xkmsctl=$(find_binary xkmsctl)
for f in xkmsd.service xkmsd-single-node.yaml; do
	[ -f "$here/$f" ] || die "$f is not in $here"
done

root=() service=() config=()
if [ -z "$dest" ]; then
	if ! id -u xkms >/dev/null 2>&1; then
		useradd --system --user-group --no-create-home --home-dir /var/lib/xkms --shell /usr/sbin/nologin xkms
	fi
	# The group that may open /dev/tpmrm0, for the tpm2 barrier.
	if getent group tss >/dev/null; then
		usermod -aG tss xkms
	fi
	root=(-o root -g root) service=(-o xkms -g xkms) config=(-o root -g xkms)
fi

install -d "$dest/usr/bin" "$dest/etc/systemd/system"
install -d -m 0750 "${config[@]}" "$dest/etc/xkms"
install -d -m 0750 "${service[@]}" "$dest/var/lib/xkms"
install -m 0755 "${root[@]}" "$xkmsd" "$dest/usr/bin/xkmsd"
install -m 0755 "${root[@]}" "$xkmsctl" "$dest/usr/bin/xkmsctl"
install -m 0644 "${root[@]}" "$here/xkmsd.service" "$dest/etc/systemd/system/xkmsd.service"
if [ -e "$dest/etc/xkms/xkmsd.yaml" ]; then
	echo "Kept the existing /etc/xkms/xkmsd.yaml"
else
	install -m 0640 "${config[@]}" "$here/xkmsd-single-node.yaml" "$dest/etc/xkms/xkmsd.yaml"
fi

# Absent when no systemd runs, for example in an image build.
if [ -z "$dest" ] && [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi

echo "Installed xkmsd. Next: choose the barrier in /etc/xkms/xkmsd.yaml, then run xkmsd init"
echo "(docs/deployment/single-node.md)."
