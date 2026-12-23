#!/usr/bin/env python3
"""Sign or verify exact CycloneDX JSON bytes with the release OpenSSH key.

RELEASE_SIGNING_KEY: private OpenSSH key, required for sign only.
RELEASE_SIGNING_PUBLIC_KEY: independently configured public release key.
Detached OpenSSH signatures use the sbom namespace and release principal.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

HANDLED_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


def run_ssh(args, payload, subject):
    try:
        result = subprocess.run(["ssh-keygen", *args], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=True)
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


def sign_or_verify(operation, files):
    private = os.environ.pop("RELEASE_SIGNING_KEY", "")
    public = os.environ.get("RELEASE_SIGNING_PUBLIC_KEY", "").strip()
    fields = public.split()
    if "\n" in public or len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("RELEASE_SIGNING_PUBLIC_KEY must contain the release Ed25519 public key")
    if operation == "sign" and not private.strip():
        raise ValueError("RELEASE_SIGNING_KEY is required for signing")
    documents = payloads(files)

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
                    ["-Y", "sign", "-n", "sbom", "-f", str(key)], data, path))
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
    args = parser.parse_args()
    for handled in HANDLED_SIGNALS:
        signal.signal(handled, exit_on_signal)
    try:
        sign_or_verify(args.operation, args.files)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"release-sbom-sign: {exc}\n")


if __name__ == "__main__":
    main()
