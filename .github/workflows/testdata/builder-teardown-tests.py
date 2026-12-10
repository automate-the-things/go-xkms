#!/usr/bin/env python3
"""DS-11365: the integration jobs' buildx builder is removed even when an
earlier tear-down command fails.

setup-buildx runs with cleanup disabled, so the job's own tear-down is the
only thing that removes the BuildKit container and its state volume on a
persistent runner (the stale-stack reaper does not select builders). This
test runs every `if: always()` step of the integration-images and
integration jobs, in order, under Actions' default shell
(`bash --noprofile --norc -eo pipefail`), with a `make` that fails and a
`docker` that logs its arguments, and asserts that
`docker buildx rm --force <builder>` still ran.

Usage: builder-teardown-tests.py .github/workflows/ci.yml
"""
import os
import re
import subprocess
import sys
import tempfile

FAILS = []
JOBS = ("integration-images", "integration")
BUILDER = "xkms-test-builder"


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def job_block(text, job):
    """The lines of job `job` (2-space key) up to the next job key."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line == f"  {job}:":
            start = i + 1
            break
    if start is None:
        return []
    end = len(lines)
    for i in range(start, len(lines)):
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i]) or re.match(r"^[A-Za-z]", lines[i]):
            end = i
            break
    return lines[start:end]


def steps(block):
    """Split a job block into its steps (each a list of lines)."""
    out, cur = [], None
    for line in block:
        if re.match(r"^      - ", line):
            if cur is not None:
                out.append(cur)
            cur = [line]
        elif cur is not None:
            if re.match(r"^    [A-Za-z]", line):
                out.append(cur)
                cur = None
            else:
                cur.append(line)
    if cur is not None:
        out.append(cur)
    return out


def step_if(step):
    for line in step:
        m = re.match(r"^        if:\s*(.*)$", line)
        if m:
            return m.group(1).strip()
    return ""


def step_run(step):
    """The step's `run: |` script, dedented, or None."""
    for i, line in enumerate(step):
        m = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", line)
        if not m:
            continue
        rest = m.group(2).strip()
        if rest and rest != "|":
            return rest + "\n"
        body = []
        for nxt in step[i + 1:]:
            if nxt.strip() == "":
                body.append("")
                continue
            if not nxt.startswith(" " * 10):
                break
            body.append(nxt[10:])
        return "\n".join(body) + "\n"
    return None


def run_always_steps(job_steps, tmp, log):
    """Run each always() step's script as Actions would; return its rcs."""
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir, exist_ok=True)
    with open(os.path.join(bindir, "make"), "w") as f:
        f.write("#!/bin/sh\necho \"make $*\" >> \"$FAKE_LOG\"\nexit 2\n")
    with open(os.path.join(bindir, "docker"), "w") as f:
        f.write("#!/bin/sh\necho \"docker $*\" >> \"$FAKE_LOG\"\nexit 0\n")
    for name in ("make", "docker"):
        os.chmod(os.path.join(bindir, name), 0o755)
    env = {
        "PATH": bindir + ":/usr/bin:/bin",
        "HOME": tmp,
        "RUNNER_TEMP": tmp,
        "FAKE_LOG": log,
        "IT_BUILDER": BUILDER,
        "IT_PROJECT": "xkms-it-test",
        "IT_IMAGE": "xkms-it-test:img",
        "IT_LEASE": "",
    }
    rcs = []
    for st in job_steps:
        if step_if(st) != "always()":
            continue
        script = step_run(st)
        if script is None:
            continue
        path = os.path.join(tmp, f"step{len(rcs)}.sh")
        with open(path, "w") as f:
            f.write(script)
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", path],
                           env=env, cwd=tmp, capture_output=True, text=True)
        rcs.append(p.returncode)
    return rcs


def run_on(path):
    text = open(path).read()
    for job in JOBS:
        block = job_block(text, job)
        check(block != [], f"B1 job `{job}` found")
        if not block:
            continue
        job_steps = steps(block)
        always = [s for s in job_steps if step_if(s) == "always()" and step_run(s) is not None]
        check(any("buildx rm --force" in (step_run(s) or "") for s in always),
              f"B2 `{job}` removes its builder in an always() step")
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "calls.log")
            open(log, "w").close()
            run_always_steps(job_steps, tmp, log)
            calls = open(log).read()
        check(f"docker buildx rm --force {BUILDER}" in calls,
              f"B3 `{job}` removes builder {BUILDER} when its tear-down make fails"
              f" (calls: {calls.strip().splitlines()})")


def main():
    if len(sys.argv) < 2:
        print("usage: builder-teardown-tests.py <ci.yml>")
        sys.exit(2)
    run_on(sys.argv[1])
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED")
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
