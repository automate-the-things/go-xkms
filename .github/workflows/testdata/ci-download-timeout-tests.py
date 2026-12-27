"""ci.yml v1.86.2 and v1.86.3: a download-artifact step times out after ten
minutes and is retried once.

  T1  every actions/download-artifact step carries timeout-minutes: 10.
  T2  every first try has an id and continue-on-error, and the next step is
      its retry: the same action and inputs, on the same condition, only when
      the first try did not succeed.
  T3  the retry of a handover into runner.temp continues on error, since the
      registry pull follows it; the retry of any other download does not, so
      it fails the job.
  T4  IMAGE_TAR is set only for a download that succeeded.
  T5  the job summary names the path the job took, run under bash.

Run: python3 -I .github/workflows/testdata/ci-download-timeout-tests.py [ci.yml]
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
YML = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "ci.yml")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


TEXT = open(YML).read()
JOBS = TEXT[TEXT.index("\njobs:\n"):]


def key(step, name):
    m = re.search(r"\n        " + re.escape(name) + r":[ ]*([^\n]*)", step)
    return re.sub(r"\s+#.*$", "", m.group(1)).strip() if m else ""


def cond(step):
    c = key(step, "if")
    return c[3:-2].strip() if c.startswith("${{") else c


def body(step):
    m = re.search(r"\n        uses: [^\n]*\n        with:\n((?:          [^\n]*(?:\n|$))*)", step)
    return (key(step, "uses"), m.group(1).rstrip("\n") if m else "")


firsts = retries = handovers = 0
for block in re.split(r"\n(?=  [a-z][\w-]*:\n)", JOBS):
    job = block.strip().split(":", 1)[0]
    steps = ["\n        " + s for s in re.split(r"\n      - ", block)[1:]]
    for i, step in enumerate(steps):
        if not key(step, "uses").startswith("actions/download-artifact@"):
            continue
        name = f"{job}: {key(step, 'name')}"
        check(key(step, "timeout-minutes") == "10", f"T1 {name}: timeout-minutes is 10")
        if "retried once" in key(step, "name"):
            retries += 1
            continue
        firsts += 1
        sid = key(step, "id")
        check(sid != "" and key(step, "continue-on-error") == "true", f"T2 {name}: the first try has an id and continues")
        retry = steps[i + 1] if i + 1 < len(steps) else ""
        check(body(retry) == body(step) and "retried once" in key(retry, "name"), f"T2 {name}: the next step retries it")
        check(cond(retry) == f"{cond(step)} && steps.{sid}.outcome != 'success'", f"T2 {name}: the retry's condition")
        if "runner.temp" in body(step)[1]:
            handovers += 1
            check(key(retry, "continue-on-error") == "true", f"T3 {name}: a failed retry goes on to the registry pull")
            check(key(retry, "id") == sid + "_retry", f"T3 {name}: the retry has an id")
            tar = re.findall(r"\n          IMAGE_TAR: ([^\n]*)", block)
            want = f"(steps.{sid}.outcome == 'success' || steps.{sid}_retry.outcome == 'success') && format("
            check(len(tar) == 1 and want in tar[0], f"T4 {job}: IMAGE_TAR needs a download that succeeded")
            rec = steps[i + 2]
            check(cond(rec) == cond(step), f"T5 {job}: the record step follows on the same condition")
            script = "\n".join(l[10:] for l in rec.split("        run: |\n", 1)[-1].splitlines() if l.startswith(" " * 10))
            for first, again, want in (("success", "skipped", "on the first try"), ("failure", "success", "on the retry"),
                                       ("failure", "failure", "the registry pull"), ("cancelled", "failure", "the registry pull")):
                with tempfile.TemporaryDirectory() as d:
                    out = os.path.join(d, "summary")
                    r = subprocess.run(["bash", "-e", "-c", script], capture_output=True, text=True,
                                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "WHAT": "w", "FIRST": first,
                                            "RETRY": again, "GITHUB_STEP_SUMMARY": out})
                    text = open(out).read() if os.path.exists(out) else ""
                check(r.returncode == 0 and want in text and ("::warning" in r.stdout) == ("registry" in want),
                      f"T5 {job}: {first}/{again} is recorded as {want}")
        else:
            check(key(retry, "continue-on-error") == "", f"T3 {name}: a failed retry fails the job")
check(firsts > 0 and firsts == retries, f"T2 each of {firsts} downloads has one retry ({retries})")
check(handovers > 0, f"T3 {handovers} toolchain handovers")

print(f"ci-download-timeout-tests: {len(FAILS)} failure(s)")
sys.exit(1 if FAILS else 0)
