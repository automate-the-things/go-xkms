#!/usr/bin/env python3
"""Sign or verify exact CycloneDX JSON bytes with the release OpenSSH key.

RELEASE_SIGNING_KEY: private OpenSSH key, required for sign only.
RELEASE_SIGNING_PUBLIC_KEY: independently configured public release key.
Detached OpenSSH signatures use the sbom namespace and release principal.

A signature vouches for the bytes, not for the file name. verify --release
VERSION also refuses a document that does not describe what its name says: a
module SBOM must name that module at vVERSION, an image SBOM its platform and
the index digest given with --image-digest IMAGE=DIGEST.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

HANDLED_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
MODULES = {
    "go-xkms": "github.com/jeremyhahn/go-xkms",
    "go-xkms-sdk-go": "github.com/jeremyhahn/go-xkms/sdk/go",
}
IMAGES = ("xkms-server", "xkms-cli")
ARCHES = ("amd64", "arm64")


def failure_reason(stderr, private):
    """What ssh-keygen said, or a notice in its place if it repeats the key."""
    reason = " ".join((stderr or b"").decode("utf-8", "replace").split())
    # Whole key lines and parts of them: ssh-keygen may cut what it repeats.
    key = "".join(private.split())
    said = "".join(reason.split())
    size = min(16, len(key))
    if size and any(key[start:start + size] in said for start in range(len(key) - size + 1)):
        return "its message is withheld because it repeats the private key"
    return reason or "it gave no reason"


def run_ssh(args, payload, subject, private=""):
    try:
        result = subprocess.run(["ssh-keygen", *args], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=True)
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"ssh-keygen for {subject} failed with exit {exc.returncode}: "
                         f"{failure_reason(exc.stderr, private)}") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"ssh-keygen for {subject} failed: {exc}") from exc
    return result.stdout


def payloads(paths):
    result = []
    for path in paths:
        try:
            data = path.read_bytes()
            parsed = json.loads(data)
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read SBOM {path}: {exc}") from exc
        if (not isinstance(parsed, dict) or parsed.get("bomFormat") != "CycloneDX"
                or not parsed.get("specVersion") or not isinstance(parsed.get("components"), list)):
            raise ValueError(f"{path} is not a CycloneDX inventory")
        result.append((path, data))
    return result


def image_digests(options):
    digests = {}
    for option in options:
        image, _, digest = option.partition("=")
        if image not in IMAGES or image in digests:
            raise ValueError(f"--image-digest {option!r} does not name one of {IMAGES} once")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"--image-digest {option!r} is not a SHA-256 digest")
        digests[image] = digest
    return digests


def check_identity(path, data, version, digests):
    """Refuse an SBOM that does not describe what its file name says."""
    try:
        component = json.loads(data)["metadata"]["component"]
        for stem, module in MODULES.items():
            if path.name == f"{stem}-{version}.cdx.json":
                expected = {"name": module, "version": f"v{version}"}
                found = {field: component.get(field) for field in expected}
                break
        else:
            image, arch = next(((image, arch) for image in IMAGES for arch in ARCHES
                                if path.name == f"{image}-{version}-linux-{arch}.cdx.json"),
                               (None, None))
            if image is None:
                raise ValueError(f"{path.name} is not an SBOM of release {version}")
            if image not in digests:
                raise ValueError(f"{path.name} needs --image-digest {image}=DIGEST")
            expected = {"go-xkms:release:platform": [f"linux/{arch}"],
                        "go-xkms:release:image-index-digest": [digests[image]]}
            found = {field: [entry["value"] for entry in component["properties"]
                             if entry["name"] == field] for field in expected}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"{path.name} does not say what it describes") from exc
    if found != expected:
        raise ValueError(f"{path.name} describes {found}, expected {expected}")


def sign_or_verify(operation, files, version=None, digests=None):
    private = os.environ.pop("RELEASE_SIGNING_KEY", "")
    public = os.environ.get("RELEASE_SIGNING_PUBLIC_KEY", "").strip()
    fields = public.split()
    if "\n" in public or len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("RELEASE_SIGNING_PUBLIC_KEY must contain the release Ed25519 public key")
    if operation == "sign" and not private.strip():
        raise ValueError("RELEASE_SIGNING_KEY is required for signing")
    documents = payloads(files)
    if version is not None:
        for path, data in documents:
            check_identity(path, data, version, digests)

    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        allowed = temp / "allowed_signers"
        allowed.write_text(f'release namespaces="sbom" {fields[0]} {fields[1]}\n')
        key = temp / "key"
        if operation == "sign":
            key.touch(mode=0o600)
            key.write_text(private.rstrip() + "\n")
        signatures = []
        for index, (path, data) in enumerate(documents):
            output = path.with_suffix(path.suffix + ".sig")
            signature = output
            if operation == "sign":
                signature = temp / f"signature-{index}"
                signature.write_bytes(run_ssh(
                    ["-Y", "sign", "-n", "sbom", "-f", str(key)], data, path, private))
            run_ssh(["-Y", "verify", "-f", str(allowed), "-I", "release",
                     "-n", "sbom", "-s", str(signature)], data, path)
            signatures.append((output, signature))
        if operation == "sign":
            for output, signature in signatures:
                output.write_bytes(signature.read_bytes())


def exit_on_signal(number, _frame):
    """Unwind on a cancelled job, so the temporary private key is removed.

    The default action of SIGTERM and SIGHUP ends the process at once and
    would leave the key file behind. Later signals must not cut the removal.
    """
    for handled in HANDLED_SIGNALS:
        signal.signal(handled, signal.SIG_IGN)
    sys.exit(128 + number)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["sign", "verify"])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--release", metavar="VERSION",
                        help="verify only: refuse an SBOM that is not this release's")
    parser.add_argument("--image-digest", action="append", default=[], metavar="IMAGE=DIGEST",
                        help="with --release: the index digest the registry serves for the image")
    args = parser.parse_args()
    if args.release is not None and (args.operation != "verify" or not args.release):
        parser.error("--release needs a version and is for verify only")
    if args.image_digest and args.release is None:
        parser.error("--image-digest needs --release")
    for handled in HANDLED_SIGNALS:
        signal.signal(handled, exit_on_signal)
    try:
        sign_or_verify(args.operation, args.files, args.release, image_digests(args.image_digest))
    except (ValueError, OSError) as exc:
        parser.exit(1, f"release-sbom-sign: {exc}\n")


if __name__ == "__main__":
    main()
