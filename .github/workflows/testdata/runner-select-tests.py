"""runner-select-tests.py -- runs ci.yml's preflight step `Balanced runner
pool (ruling 1137)` (ci-template v1.54, Tenant Agent ruling 1137, which
replaces the hosted first rule of rulings 999 and 1024) against a fake
Actions API and asserts the runs-on JSON it outputs.

The code under test is read out of ci.yml, not copied: the `run: |` block of
the step named `Balanced runner pool (ruling 1137)`, found exactly once or
the test stops with FATAL (exit 9). It runs under `bash --noprofile --norc
-eo pipefail`, as the runner runs a step, with a fake `curl` first on PATH
that answers from canned replies; nothing reaches the network. The fake
also fails a case whose curl command line carries the token.

  A. What is counted: H hosted, S1 bigdisk and S2 bigdisk-docker jobs (in
     progress plus queued, this run's jobs not listed). Completed jobs, jobs
     with no runner label and other self-hosted labels do not count; a hosted
     job never counts as self-hosted; a run listed twice is read once.
  R. The choice under `balanced` (v1.90.0; it replaces hosted first, the
     shares, RUN_D and the v1.79 and v1.86.1 overflows): own runners while no
     job of this repository waits for the units this run would use; then
     hosted while no hosted job is queued; then the pool with the shorter
     wait, a tie own. Where the queues cannot be compared, the hosted share
     decides (part C and R20 to R26). A repository that is not public goes hosted only below
     CI_HOSTED_SHARE.
  C. No silent pick: under `balanced`, C1, C2 or HS unset, 0 or not a whole
     number fails preflight with an ::error:: and no call (v1.86.1; before,
     hosted with a ::warning for C1 or C2, HS=150 for HS); a reply that is not 200, no total_count, more than 1000
     entries, or a job list that cannot be counted gives hosted with a
     ::warning. A list short of its total is read once more. If it stays
     short it is a lower bound (v1.59), with a ::notice naming the
     shortfall: a queue in which a queued job was seen is a queue, one in
     which none was seen is unknown, and then the run is placed by the share,
     hosted below CI_HOSTED_SHARE and on the own runners otherwise, with the
     reason in the notice (C8, C9, C12 to C20).
  D. Off github.com: no call, the default output, the forge labels kept.
  E. ci-template v1.52 (kept): a pull request whose head repository is not
     this repository (a fork, or one since deleted) gets the hosted default
     with a ::notice and no call, even when self-hosted would win; a
     same-repository pull request and a push still balance.
  F. ci-template v1.63 (Tenant Agent order, 2026-11-28 02:48Z): a push to
     main with CI_MAIN_RUNNER_LABEL (ML) and CI_MAIN_RUNNER_LABEL_DOCKER
     (MLD) both set and matching ^[a-z0-9][a-z0-9-]{0,38}$ gets
     [self-hosted, linux, x64, ML] and [..., MLD] with a ::notice and no
     call. Either unset or empty is the pool balance; an invalid value is
     the pool balance with a ::warning naming it. A same-repository pull
     request with both set still balances and never gets the main label; a
     fork's pull request is hosted; off github.com nothing changes.
  V. ci-template v1.86.1 (owner order 12-11, ruling 1959; v1.64 made every
     value but `balanced` hosted): CI_RUNNER_POOL unset, empty or any value
     but `hosted`, `self-hosted` or `balanced` fails preflight with an
     ::error:: naming it, no output and no call, on every event;
     `balanced` is the selection below (every case above sets it).
     Every other event stays hosted (V11).
  T. ci-template v1.86.1: CI_RUNNER_POOL=hosted runs every job hosted and
     =self-hosted every job on the pools, with no count and no cap read; a
     fork and a refused event stay hosted; the main-only labels apply under
     self-hosted only.
  Q. ci-template v1.94.0: CI_QUEUE_RUNNER_LABEL (v1.67, v1.68, v1.82) is no
     longer read: a push to main, a pull request and a fork are placed as if
     it were unset.
  P. ci-template v1.88.0 (Tenant Agent order 2026-12-26): on a pull request
     and a push to main CI_PR_RUNNER_LABEL is appended to every self-hosted
     list, beside the pool label; a merge_group run, a fork, a hosted
     selection and the main-only lists never take it; unset, empty or
     invalid changes nothing.
  M. ci-template v1.94.0 withdrew v1.89.0's rule that a merge_group run takes
     the queue units first; the pull-request cases of that part stay.
  N. ci-template v1.94.0: every merge_group run is hosted, whatever
     CI_RUNNER_POOL, the labels and the counts say, with no API call.
  H. go-xkms (Tenant order 2026-11-27 17:18Z, #2434): the third output
     runner_integration is bigdisk-docker on a push to main and a
     same-repository pull request, under hosted, self-hosted and balanced,
     whatever the pick or whether a count was read; a fork, a refused event,
     a merge_group run (v1.94.0) and off github.com keep the hosted default; an invalid value fails with no output at all. It takes
     CI_PR_RUNNER_LABEL as part P's lists do.

The cases above follow the handbook's ci-template v1.90.0 suite; part H and
the runner_integration values are this repository's.

Run: python3 -I .github/workflows/testdata/runner-select-tests.py
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = HERE.parent / "ci.yml"
STEP = "      - name: Balanced runner pool (ruling 1137)\n"
TOKEN = "<fake-token-0123456789>"
FAILS = 0
HOSTED = '"ubuntu-latest"'


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def script():
    text = WORKFLOW.read_text()
    if text.count(STEP) != 1:
        fatal("the step `Balanced runner pool (ruling 1137)` is not in ci.yml exactly once")
    rest = text.split(STEP, 1)[1].split("\n")
    out, inside = [], False
    for line in rest:
        if not inside:
            if line == "        run: |":
                inside = True
            elif line.startswith("      - "):
                break
            continue
        if line.strip() and not line.startswith(" " * 10):
            break
        out.append(line[10:])
    if not out:
        fatal("the step's run block is not found")
    return "\n".join(out) + "\n"


SCRIPT = script()

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if any(os.environ["FAKE_TOKEN"] in a for a in args):
    print("token on the curl command line", file=sys.stderr)
    sys.exit(97)
out = args[args.index("-o") + 1]
url = args[-1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(url + "\n")
nth = open(os.environ["FAKE_LOG"]).read().splitlines().count(url)
for key, code, body, *only in json.load(open(os.environ["FAKE_RESP"])):
    if key in url and (not only or only[0] == nth):
        with open(out, "w") as f:
            f.write(body)
        sys.stdout.write(str(code))
        sys.exit(0)
with open(out, "w") as f:
    f.write('{"message":"Not Found"}')
sys.stdout.write("404")
'''


def iso(age):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age))


def jobj(run, status, labels, age=5):
    return {"run_id": run, "status": status, "labels": labels, "created_at": iso(age), "started_at": iso(age)}


def runs(*ids, total=None):
    return json.dumps({"total_count": len(ids) if total is None else total, "workflow_runs": [{"id": i} for i in ids]})


def jobs(*js, total=None):
    return json.dumps({"total_count": len(js) if total is None else total, "jobs": list(js)})


def run(resp, server="https://github.com", hs="10", c1="10", c2="10", event="push", head="", ref="refs/heads/main", private="false",
        ml="", mld="", pool="balanced", ql=None, pl=None):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "bin").mkdir()
        curl = d / "bin" / "curl"
        curl.write_text(FAKE_CURL)
        curl.chmod(0o755)
        (d / "resp.json").write_text(json.dumps(resp))
        (d / "out").write_text("")
        (d / "log").write_text("")
        (d / "tmp").mkdir()
        (d / "step.sh").write_text(SCRIPT)
        env = {
            "PATH": f"{d / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "FAKE_RESP": str(d / "resp.json"), "FAKE_LOG": str(d / "log"), "FAKE_TOKEN": TOKEN,
            "GITHUB_OUTPUT": str(d / "out"), "RUNNER_TEMP": str(d / "tmp"),
            "SERVER": server, "API": "https://api.github.com/repos/o/r/actions", "RUN_ID": "100",
            "JOB_TOKEN": TOKEN, "HS": hs, "C1": c1, "C2": c2,
            "EVENT": event, "HEAD_REPO": head, "REPO": "o/r", "REF": ref,
            "PRIVATE": private, "OW": "90", "ML": ml, "MLD": mld,
        }
        if pool is not None:
            env["POOL"] = pool
        if ql is not None:
            env["QL"] = ql
        if pl is not None:
            env["PL"] = pl
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(d / "step.sh")],
                           env=env, capture_output=True, text=True, timeout=60)
        outs = dict(l.split("=", 1) for l in (d / "out").read_text().splitlines() if "=" in l)
        return p.returncode, p.stdout + p.stderr, outs, (d / "log").read_text().splitlines()


def case(label, resp, runner, docker, want=(), not_want=(), calls=None, rc_want=0, integ=None, **kw):
    """runner and docker None with rc_want 1: the step fails and outputs nothing (v1.86.1).
    integ, when given, is the runner_integration output wanted (go-xkms,
    Tenant order 2026-11-27 17:18Z, withdrawn by the hosted move: Integration
    follows the balance); a failing step outputs no runner_integration either."""
    global FAILS
    rc, out, outs, log = run(resp, **kw)
    if rc_want != 0 and integ is None:
        integ = "absent"
    ok = (rc == rc_want and outs.get("runner") == runner and outs.get("runner_docker") == docker
          and (integ is None or outs.get("runner_integration", "absent") == integ)
          and all((w.search(out) if isinstance(w, re.Pattern) else w in out) for w in want)
          and not any(w in out for w in not_want)
          and (calls is None or len(log) == calls) and TOKEN not in out)
    print(f"{'PASS' if ok else 'FAIL'}: {label}")
    if not ok:
        FAILS += 1
        print(f"  exit {rc}; outputs {outs}; wanted runner={runner} runner_docker={docker}; calls {len(log)}")
        print("  " + out.replace("\n", "\n  "))


U = ["ubuntu-latest"]
SH = ["self-hosted", "linux", "x64", "bigdisk-docker"]


SELF = '["self-hosted","linux","x64","bigdisk"]'
SELF_D = '["self-hosted","linux","x64","bigdisk-docker"]'
B1 = ["self-hosted", "linux", "x64", "bigdisk"]


def pool(h=0, hq=0, s1=0, s1q=0, s2=0, s2q=0, extra=()):
    """Run 101 holds h hosted in progress and hq queued, s1/s1q bigdisk and
    s2/s2q bigdisk-docker; run 100 (this run) is listed but its jobs are
    never read (the fake answers 404 for them)."""
    js = ([jobj(101, "in_progress", U) for _ in range(h)] + [jobj(101, "queued", U) for _ in range(hq)]
          + [jobj(101, "in_progress", B1) for _ in range(s1)] + [jobj(101, "queued", B1) for _ in range(s1q)]
          + [jobj(101, "in_progress", SH) for _ in range(s2)] + [jobj(101, "queued", SH) for _ in range(s2q)]
          + list(extra))
    return [["runs?status=queued", 200, runs()], ["runs?status=in_progress", 200, runs(100, 101)],
            ["runs/101/jobs", 200, jobs(*js)]]


# A. what is counted (HS, C1 and C2 default to 10)
OWN, HFREE = "own runners free (v1.90.0)", "hosted free (v1.90.0)"
SHARE, BOTHW = "hosted share used (v1.90.0)", "both pools wait (v1.90.0)"
case("A9 queued jobs count with in-progress ones",
     pool(h=1, hq=3, s1=1, s1q=1, s2q=1), SELF, SELF_D, ["hosted 4 of", "(3 queued)", "bigdisk 2 of", "bigdisk-docker 1 of", "(2 self-hosted queued)", BOTHW])
case("A10 hosted jobs never count as self-hosted; completed, unlabelled and other self-hosted labels do not count",
     pool(h=10, extra=[jobj(101, "completed", SH) for _ in range(30)] + [jobj(101, "in_progress", []) for _ in range(5)]
          + [jobj(101, "in_progress", ["self-hosted", "linux", "x64", "release"])]
          + [jobj(101, "queued", ["self-hosted", "ubuntu-latest"])]),
     SELF, SELF_D, ["hosted 10 of", "bigdisk 0 of", "bigdisk-docker 0 of", "(0 self-hosted queued)"])
case("A11 a job on bigdisk-docker counts as S2 only",
     pool(h=10, extra=[jobj(101, "in_progress", ["self-hosted", "bigdisk", "bigdisk-docker"])]),
     SELF, SELF_D, ["bigdisk 0 of", "bigdisk-docker 1 of"])
case("A12 this run's jobs are not read or counted",
     pool(h=10) + [["runs/100/jobs", 200, jobs(*[jobj(100, "queued", SH) for _ in range(50)])]],
     SELF, SELF_D, ["bigdisk-docker 0 of", OWN])
case("A13 a run listed as queued and as in progress is read once",
     [["runs?status=queued", 200, runs(101)], ["runs?status=in_progress", 200, runs(100, 101)],
      ["runs/101/jobs", 200, jobs(*[jobj(101, "in_progress", U) for _ in range(10)])]],
     SELF, SELF_D, ["hosted 10 of"], calls=3)
case("A14 a second page is read",
     [["runs?status=queued", 200, runs()],
      ["runs?status=in_progress&per_page=100&page=1", 200, runs(100, total=2)],
      ["runs?status=in_progress&per_page=100&page=2", 200, runs(101, total=2)],
      ["runs/101/jobs", 200, jobs(*[jobj(101, "queued", SH) for _ in range(3)])]],
     HOSTED, HOSTED, ["bigdisk-docker 3 of", HFREE])

# R. the choice by the measured queues (v1.90.0).
def q(labels, age):
    return jobj(101, "queued", labels, age)


PRT = ["self-hosted", "linux", "x64", "bigdisk", "pr-tier"]
PRT_D = ["self-hosted", "linux", "x64", "bigdisk-docker", "pr-tier"]
QUEUE = ["self-hosted", "linux", "x64", "bigdisk-docker", "merge-queue"]
LIGHT = ["self-hosted", "linux", "x64", "light", "pr-tier"]
ON_PR = dict(event="pull_request", head="o/r", ref="refs/pull/1/merge", pl="pr-tier")
PR_SELF = '["self-hosted","linux","x64","bigdisk","pr-tier"]'
PR_SELF_D = '["self-hosted","linux","x64","bigdisk-docker","pr-tier"]'
case("R1 an idle repository: its own runners",
     pool(), SELF, SELF_D, [OWN, "run on the Dells"], ["::warning::"])
case("R2 own runners busy, none of their jobs queued, hosted below its share: own runners",
     pool(h=2, s1=5), SELF, SELF_D, [OWN, "hosted 2 of CI_HOSTED_SHARE=10"])
case("R3 more jobs in progress than the caps say, none queued: own runners, the caps do not decide",
     pool(s1=30, s2=30), SELF, SELF_D, [OWN, "bigdisk 30 of CI_SELF_HOSTED_BIGDISK=10"])
case("R4 a bigdisk job waits, no hosted job queued: hosted",
     pool(h=3, s1q=1), HOSTED, HOSTED, [HFREE, "1 self-hosted queued"], ["::warning::"])
case("R4b a bigdisk-docker job waits, no hosted job queued: hosted",
     pool(s2q=1), HOSTED, HOSTED, [HFREE])
case("R5 public, hosted far over its share but none queued, own jobs wait: hosted, the share does not decide",
     pool(h=124, s2q=5), HOSTED, HOSTED, [HFREE], hs="30")
case("R6 both have queued jobs, the hosted one waited less: hosted",
     pool(extra=[q(SH, 300), q(U, 30)]), HOSTED, HOSTED, [BOTHW])
case("R7 both have queued jobs, the own one waited less: own runners",
     pool(extra=[q(B1, 30), q(U, 300)]), SELF, SELF_D, [BOTHW])
case("R8 the longer of the two own waits counts (bigdisk-docker)",
     pool(extra=[q(B1, 20), q(SH, 400), q(U, 200)]), HOSTED, HOSTED, [BOTHW])
case("R8b the longer of the two own waits counts (bigdisk)",
     pool(extra=[q(SH, 20), q(B1, 400), q(U, 200)]), HOSTED, HOSTED, [BOTHW])
case("R9 the wait decides, not the number of queued jobs",
     pool(extra=[q(SH, 30) for _ in range(9)] + [q(U, 300)]), SELF, SELF_D, [BOTHW])
case("R10 an old own job in progress is no wait: own runners",
     pool(extra=[jobj(101, "in_progress", SH, 9000)]), SELF, SELF_D, [OWN])
case("R11 a created_at with fractional seconds is read",
     pool(extra=[dict(q(SH, 900), created_at=iso(900)[:-1] + ".250Z"), q(U, 60)]), HOSTED, HOSTED, [BOTHW])
for label, priv in (("private", "true"), ("visibility not read", "")):
    case(f"R12 {label}, below the hosted share, an own job waits: hosted",
         pool(h=9, s2q=1), HOSTED, HOSTED, [HFREE], private=priv)
    case(f"R13 {label}, at the hosted share, an own job waits: own runners, hosted minutes are paid",
         pool(h=10, s2q=1), SELF, SELF_D, [SHARE], private=priv)
    case(f"R14 {label}, at the hosted share, both queued, hosted waited less: own runners",
         pool(h=10, extra=[q(SH, 300), q(U, 30)]), SELF, SELF_D, [SHARE], private=priv)
    case(f"R15 {label}, idle: own runners", pool(), SELF, SELF_D, [OWN], private=priv)
case("R16 pull request, CI_PR_RUNNER_LABEL set, a merge queue job waits: it waits for other units, own runners",
     pool(extra=[q(QUEUE, 900)]), PR_SELF, PR_SELF_D, [OWN, "(0 self-hosted queued)"], **ON_PR)
case("R17 pull request, CI_PR_RUNNER_LABEL set, a bigdisk job with that label waits: hosted",
     pool(extra=[q(PRT, 20)]), HOSTED, HOSTED, [HFREE], **ON_PR)
case("R17b the same on bigdisk-docker",
     pool(extra=[q(PRT_D, 20)]), HOSTED, HOSTED, [HFREE], **ON_PR)
case("R17c the wait too counts that label's jobs only: the pool job without it does not lengthen it",
     pool(extra=[q(PRT, 20), q(B1, 900), q(SH, 900), q(U, 200)]), PR_SELF, PR_SELF_D,
     [BOTHW, "(1 self-hosted queued)"], **ON_PR)
case("R18 a waiting light job is no wait for the bigdisk pools: own runners",
     pool(extra=[q(LIGHT, 900)]), PR_SELF, PR_SELF_D, [OWN], **ON_PR)
case("R19 no label set: every bigdisk and bigdisk-docker job counts",
     pool(extra=[q(QUEUE, 900)]), HOSTED, HOSTED, [HFREE])

# R20 to R26: a queued job with no readable created_at has an unknown age, not
# 0. The waits are compared only when that age cannot change the result; else
# the hosted share decides.
UNKNOWN = "fallback to the hosted share, the queues cannot be compared: a queued job has no readable created_at"


def undated(labels, bad):
    j = q(labels, 0)
    if bad is None:
        del j["created_at"]
    else:
        j["created_at"] = bad
    return j


for what, bad in (("a missing created_at", None), ("a malformed created_at", "yesterday"), ("an empty created_at", ""),
                  ("a created_at that is a number", 1700000000), ("a date without a time", "2026-12-31")):
    for share, h, picked, picked_d in (("below the hosted share", 2, HOSTED, HOSTED), ("above the hosted share", 11, SELF, SELF_D)):
        case(f"R20 {what} in the own queue, a hosted job waits, {share}: the share",
             pool(h=h, extra=[undated(SH, bad), q(U, 300)]), picked, picked_d,
             [UNKNOWN, "self-hosted at least 0s (1 queued)"], [BOTHW, "::warning::"])
        case(f"R21 {what} in the hosted queue, an own job waits, {share}: the share",
             pool(h=h, extra=[undated(U, bad), q(B1, 300)]), picked, picked_d,
             [UNKNOWN, "hosted at least 0s (1 queued)"], [BOTHW, "::warning::"])
for share, h, picked, picked_d in (("below the hosted share", 2, HOSTED, HOSTED), ("above the hosted share", 11, SELF, SELF_D)):
    case(f"R22 an unknown age in both queues, {share}: the share, whatever the known ages say",
         pool(h=h, extra=[undated(SH, None), q(SH, 600), undated(U, None), q(U, 300)]), picked, picked_d, [UNKNOWN], [BOTHW])
    case(f"R23 an unknown own age beside a known one that waited less than hosted, {share}: the share",
         pool(h=h, extra=[undated(SH, None), q(B1, 100), q(U, 300)]), picked, picked_d, [UNKNOWN], [BOTHW])
    case(f"R24 an unknown own age beside a known one that waited longer than hosted, {share}: hosted, it cannot change that",
         pool(h=h, extra=[undated(SH, None), q(B1, 600), q(U, 300)]), HOSTED, HOSTED, [BOTHW, "self-hosted at least 60"], [UNKNOWN])
    case(f"R25 an unknown hosted age beside a known one that waited longer than the own, {share}: own runners, it cannot change that",
         pool(h=h, extra=[undated(U, None), q(U, 600), q(SH, 300)]), SELF, SELF_D, [BOTHW, "hosted at least 60"], [UNKNOWN])
    case(f"R25b an unknown hosted age beside a known one that waited less than the own, {share}: the share",
         pool(h=h, extra=[undated(U, None), q(U, 100), q(SH, 300)]), picked, picked_d, [UNKNOWN], [BOTHW])
    case(f"R26 an unknown own age, no hosted job queued, {share}: hosted free, no wait is compared",
         pool(h=h, extra=[undated(SH, None)]), HOSTED, HOSTED, [HFREE, "the oldest for at least 0s"], [UNKNOWN])
case("R26b an unknown hosted age, no own job queued: own runners free, no wait is compared",
     pool(h=2, extra=[undated(U, None)]), SELF, SELF_D, [OWN], [UNKNOWN])
case("R26c an unknown age on a job in progress or on a job for other units is no unknown wait",
     pool(extra=[dict(undated(B1, None), status="in_progress"), undated(QUEUE, None), q(PRT, 30), q(U, 300)]),
     PR_SELF, PR_SELF_D, [BOTHW], [UNKNOWN, "at least"], **ON_PR)

# C. no silent pick
# v1.86.1: under balanced a cap or share that is unset, 0 or not a whole
# number fails preflight with an ::error:: naming it, before any call; no
# output is written, so no job picks a pool by default.
for var, kw in (("CI_SELF_HOSTED_BIGDISK", "c1"), ("CI_SELF_HOSTED_BIGDISK_DOCKER", "c2"), ("CI_HOSTED_SHARE", "hs")):
    for label, v in (("unset", ""), ("0", "0"), ("not a number", "ten"), ("negative", "-3"), ("00", "00"), ("a decimal", "1.5")):
        case(f"C1 {var} {label} under balanced: preflight fails with an error naming it, no output, no call (v1.86.1)",
             pool(h=10), None, None, ["::error::", f"needs {var}, a whole number above 0; it is '{v}'", "ci-template v1.86.1"],
             ["::warning::", "HS=150"], calls=0, rc_want=1, **{kw: v})
case("C1b two invalid values: both named, one failure",
     pool(h=10), None, None, ["needs CI_SELF_HOSTED_BIGDISK,", "needs CI_HOSTED_SHARE,"], calls=0, rc_want=1, c1="", hs="x")
case("C2 a value 08 reads as 8, not octal",
     pool(h=10, s1=1), SELF, SELF_D, ["CI_SELF_HOSTED_BIGDISK=8"], c1="08")
for label, hs in (("unset", ""), ("0", "0"), ("not a number", "x12")):
    case(f"C3 CI_HOSTED_SHARE {label}: no default of 150 any more, preflight fails (v1.86.1)",
         pool(h=150, s1=1), None, None, ["::error::", "CI_HOSTED_SHARE"], ["HS=150", "hosted 150 of"], calls=0, rc_want=1, hs=hs)
case("C4 CI_HOSTED_SHARE 150 set, private: 150 hosted jobs use the share",
     pool(h=150, s1q=1), SELF, SELF_D, [SHARE, "hosted 150 of 150"], hs="150", private="true")
case("C4b CI_HOSTED_SHARE 150 set, private: 12 hosted jobs do not use it",
     pool(h=12, s1q=1), HOSTED, HOSTED, ["hosted 12 of CI_HOSTED_SHARE=150"], [SHARE], hs="150", private="true")
case("C5 a 403 on the run list: hosted, with a warning naming why",
     [["runs?status=queued", 403, '{"message":"Resource not accessible by integration"}']],
     HOSTED, HOSTED, ["::warning::runner selection: the Actions API gave no complete run list", "403", "ubuntu-latest"])
case("C6 a 500 on a job list: hosted, with a warning",
     pool(h=1)[:2] + [["runs/101/jobs", 500, "{}"]], HOSTED, HOSTED, ["::warning::", "no complete job list", "500"])
case("C7 a 200 with no total_count: hosted, with a warning",
     [["runs?status=queued", 200, '{"workflow_runs":[]}']], HOSTED, HOSTED, ["::warning::", "no total_count"])
# C8, C9, C12 to C20 (v1.59): a list short of its total_count on both reads
# is a lower bound, with a notice. A queue in which it shows no queued job is
# unknown, and then the hosted share decides (FB).
FB = "fallback to the hosted share, the queues cannot be compared: the listing is short and shows no queued "
AGAIN = "reading the listing once more"
case("C8 a run list short of its total, no queued job seen, hosted at its share: self-hosted by the share, with a notice",
     [["runs?status=queued", 200, runs()],
      ["runs?status=in_progress&per_page=100&page=1", 200, runs(101, total=5)],
      ["runs?status=in_progress&per_page=100&page=2", 200, runs(total=5)],
      ["runs/101/jobs", 200, jobs(*[jobj(101, "in_progress", U) for _ in range(10)])]],
     SELF, SELF_D, ["::notice::", "1 of 5 entries", "lower bound", "hosted 10 of CI_HOSTED_SHARE=10", FB + "self-hosted or hosted job"], ["::warning::", OWN])
case("C9 a job list short of its total, an own job queued, no hosted one seen, hosted below its share: hosted by the share, with a notice",
     pool(h=1)[:2] + [["runs/101/jobs?filter=latest&per_page=100&page=1", 200, jobs(jobj(101, "queued", SH), total=4)],
                      ["runs/101/jobs?filter=latest&per_page=100&page=2", 200, jobs(total=4)]],
     HOSTED, HOSTED, ["::notice::", "runs/101/jobs?filter=latest: 1 of 4 entries", "lower bound", FB + "hosted job"], ["::warning::", HFREE])
case("C12 go-qrdb #1680: runs?status=queued gives 1 of 2 entries, no own job seen queued, hosted at its share: self-hosted by the share",
     [["runs?status=queued&per_page=100&page=1", 200, runs(101, total=2)],
      ["runs?status=queued&per_page=100&page=2", 200, runs(total=2)],
      ["runs?status=in_progress", 200, runs(100)],
      ["runs/101/jobs", 200, jobs(*[jobj(101, "queued", U) for _ in range(10)])]],
     SELF, SELF_D, ["::notice::", "runs?status=queued: 1 of 2 entries", FB + "self-hosted job"],
     ["::warning::", "no complete run list", OWN])
case("C13 a short list with own jobs queued, no hosted one seen, hosted below its share: hosted by the share, no warning",
     [["runs?status=queued&per_page=100&page=1", 200, runs(101, total=2)],
      ["runs?status=queued&per_page=100&page=2", 200, runs(total=2)],
      ["runs?status=in_progress", 200, runs(100)],
      ["runs/101/jobs", 200, jobs(jobj(101, "in_progress", U), *[jobj(101, "queued", B1) for _ in range(5)])]],
     HOSTED, HOSTED, ["::notice::", "1 of 2 entries", "hosted 1 of CI_HOSTED_SHARE=10", FB + "hosted job"], ["::warning::", HFREE])


def short(*js, then=None):
    """Run 101's job list holds js under a total_count one higher. Without
    then, both reads are short; with it, the second read is complete and adds
    those jobs."""
    url, n = "runs/101/jobs?filter=latest&per_page=100&page=", len(js) + 1
    second = [] if then is None else [[url + "1", 200, jobs(*js, *then), 2]]
    return pool()[:2] + second + [[url + "1", 200, jobs(*js, total=n)], [url + "2", 200, jobs(total=n)]]


def busy(n):
    return [jobj(101, "in_progress", U) for _ in range(n)]


case("C14 short, complete on the second read, which shows an own job queued: hosted free, no fallback",
     short(*busy(2), then=[q(SH, 60)]), HOSTED, HOSTED, [AGAIN, HFREE, "hosted 2 of"], ["lower bound", FB, "::warning::"], calls=5)
case("C14b the same at the hosted share, public: the queues decide, not the share",
     short(*busy(10), then=[q(SH, 60)]), HOSTED, HOSTED, [AGAIN, HFREE, "hosted 10 of"], ["lower bound", FB], calls=5)
case("C14c short, complete on the second read, no own job queued, hosted below its share: own runners free",
     short(*busy(2), then=[q(U, 60)]), SELF, SELF_D, [AGAIN, OWN], ["lower bound", FB], calls=5)
case("C14d a run list short, complete on the second read: the run it adds is counted",
     [["runs?status=queued&per_page=100&page=1", 200, runs(total=1), 1], ["runs?status=queued&per_page=100&page=1", 200, runs(101), 2],
      ["runs?status=in_progress", 200, runs(100)], ["runs/101/jobs", 200, jobs(q(SH, 60))]],
     HOSTED, HOSTED, [AGAIN, HFREE], ["lower bound", FB], calls=4)
case("C14e a listing complete on the first read is read once",
     pool(s1q=1), HOSTED, HOSTED, [HFREE], [AGAIN], calls=3)
case("C15 short twice, no own job seen, a hosted one queued, below the hosted share: hosted by the share",
     short(*busy(2), q(U, 60)), HOSTED, HOSTED, [FB + "self-hosted job (hosted 3 of CI_HOSTED_SHARE=10)", "lower bound"], [OWN, "::warning::"], calls=6)
case("C15b the same at the hosted share: own runners by the share",
     short(*busy(9), q(U, 60)), SELF, SELF_D, [FB + "self-hosted job (hosted 10 of CI_HOSTED_SHARE=10)"], [OWN, "::warning::"])
case("C16 short twice, no hosted job seen queued, an own one queued, below the hosted share: hosted by the share",
     short(*busy(9), q(SH, 60)), HOSTED, HOSTED, [FB + "hosted job (hosted 9 of CI_HOSTED_SHARE=10)"], [HFREE, "::warning::"])
case("C16b the same at the hosted share: own runners by the share",
     short(*busy(10), q(SH, 60)), SELF, SELF_D, [FB + "hosted job (hosted 10 of CI_HOSTED_SHARE=10)"], [HFREE, "::warning::"])
case("C17 short twice, no queued job seen, below the hosted share: hosted by the share",
     short(*busy(2)), HOSTED, HOSTED, [FB + "self-hosted or hosted job"], [OWN, "::warning::"])
case("C18 short twice, both queues seen, hosted waited less, above the hosted share: both are queues, the shorter wait",
     short(*busy(10), q(SH, 300), q(U, 30)), HOSTED, HOSTED, [BOTHW, "lower bound"], [FB, "::warning::"])
case("C18b short twice, both queues seen, own waited less, below the hosted share: own runners",
     short(q(SH, 30), q(U, 300)), SELF, SELF_D, [BOTHW, "lower bound"], [FB, "::warning::"])
case("C19 short twice, private, at the hosted share: own runners",
     short(*busy(10), q(SH, 60)), SELF, SELF_D, [FB + "hosted job"], ["::warning::"], private="true")
case("C20 short, the second read answers 500: an unreadable listing, hosted, with a warning",
     pool()[:2] + [["runs/101/jobs?filter=latest&per_page=100&page=1", 500, "{}", 2]] + short(*busy(10))[2:], HOSTED, HOSTED, ["::warning::", "no complete job list", "500"], [FB])
case("C10 a job list that is not a list of objects: hosted, with a warning",
     pool(h=1)[:2] + [["runs/101/jobs", 200, '{"total_count":1,"jobs":[7]}']],
     HOSTED, HOSTED, ["::warning::", "could not be counted"])
case("C11 a route the API does not answer (404): hosted, with a warning",
     [], HOSTED, HOSTED, ["::warning::", "404"])

# D. off github.com
case("D1 Gitea: no call, the default output",
     [], HOSTED, HOSTED, ["not github.com"], ["::warning::"], calls=0, server="https://forge.example")
case("D2 Gitea with the self-hosted variables unset: no call, no warning",
     [], HOSTED, HOSTED, ["not github.com"], ["::warning::"], calls=0, server="https://forge.example", c1="", c2="")
case("D3 Gitea with CI_RUNNER_POOL unset: no selection, no error (the forge labels are kept)",
     [], HOSTED, HOSTED, ["not github.com"], ["::error::"], calls=0, server="https://forge.example", pool=None)

# E. a fork's pull request (v1.52, kept)
WIN = pool(h=10)   # nothing waits for the own runners: self-hosted
LOSE = pool(h=2, s1=5, s1q=1)   # a job waits there and none is queued hosted: hosted
case("E1 a fork's pull request where self-hosted would win: hosted, no call",
     WIN, HOSTED, HOSTED, ["::notice::", "a fork", "ci-template v1.52"], ["::warning::"], calls=0,
     event="pull_request", head="fork/r")
case("E2 a pull request whose head repository is gone: hosted, no call",
     WIN, HOSTED, HOSTED, ["a fork"], calls=0, event="pull_request", head="")
case("E3 a fork under pull_request_target: hosted, no call",
     WIN, HOSTED, HOSTED, ["a fork"], calls=0, event="pull_request_target", head="fork/r")
case("E4 a same-repository pull request still balances",
     WIN, SELF, SELF_D, ["::notice::", "run on the Dells"], ["a fork"], event="pull_request", head="o/r")
case("E5 a push still balances",
     WIN, SELF, SELF_D, ["run on the Dells"], ["a fork"])
case("E6 off github.com a fork keeps the forge labels: no call, no fork notice",
     [], HOSTED, HOSTED, ["not github.com"], ["a fork"], calls=0, server="gitea", event="pull_request", head="fork/r")

# F. main-only runner labels (v1.63): WIN balances to self-hosted, LOSE to hosted.
ML, MLD = "main-pool", "main-pool-docker"
MAIN = '["self-hosted","linux","x64","main-pool"]'
MAIN_D = '["self-hosted","linux","x64","main-pool-docker"]'
BOTH = dict(ml=ML, mld=MLD)
case("F1 a push to main with both labels valid: the main labels, a notice, no call",
     WIN, MAIN, MAIN_D, ["::notice::", "main-only runners", "ci-template v1.63"], ["::warning::"], calls=0, **BOTH)
case("F2 a push to main, both valid, where hosted would win: still the main labels, no call",
     LOSE, MAIN, MAIN_D, ["ci-template v1.63"], calls=0, **BOTH)
case("F3 a push to main, both valid, the C1/C2 counts unset: the main labels, no warning",
     WIN, MAIN, MAIN_D, [], ["::warning::"], calls=0, c1="", c2="", **BOTH)
case("F4 the 39-character label is valid",
     WIN, '["self-hosted","linux","x64","' + "a" * 39 + '"]', MAIN_D, ["ci-template v1.63"], calls=0, ml="a" * 39, mld=MLD)
for label, kw in (("CI_MAIN_RUNNER_LABEL unset", dict(mld=MLD)),
                  ("CI_MAIN_RUNNER_LABEL_DOCKER unset", dict(ml=ML)),
                  ("both unset", {})):
    case(f"F5 {label}: the pool balance, no notice or warning of v1.63",
         WIN, SELF, SELF_D, ["run on the Dells"], ["ci-template v1.63", "main-only"], **kw)
    case(f"F5 {label}, hosted free: the pool balance",
         LOSE, HOSTED, HOSTED, ["hosted 2 of CI_HOSTED_SHARE=10"], ["ci-template v1.63"], **kw)
for var, kw in (("CI_MAIN_RUNNER_LABEL", "ml"), ("CI_MAIN_RUNNER_LABEL_DOCKER", "mld")):
    for label, v, shown in (("upper case", "Main-Pool", "Main-Pool"), ("a leading dash", "-main", "-main"),
                            ("40 characters", "a" * 40, "a" * 40), ("a quote", 'main"x', "main?x"),
                            ("a newline", "main\nx", "main?x"), ("a space", "main pool", "main?pool")):
        kws = dict(BOTH, **{kw: v})
        case(f"F6 {var} {label}: a warning naming it and the pool balance",
             WIN, SELF, SELF_D, ["::warning::runner selection: " + f"{var}='{shown}' is not a runner label", "run on the Dells"],
             ["main-only runners, which", "::warning::runner selection: " + ("CI_MAIN_RUNNER_LABEL_DOCKER" if kw == "ml" else "CI_MAIN_RUNNER_LABEL='")],
             **kws)
case("F7 an invalid value, hosted free: a warning and the pool balance",
     LOSE, HOSTED, HOSTED, ["::warning::", "CI_MAIN_RUNNER_LABEL='Bad'", "hosted 2 of"], ml="Bad", mld=MLD)
case("F8 a same-repository pull request with both set: balances, never the main label",
     WIN, SELF, SELF_D, ["run on the Dells"], ["main-pool", "ci-template v1.63"], event="pull_request", head="o/r",
     ref="refs/pull/1/merge", **BOTH)
case("F9 a same-repository pull request with both set, hosted free: hosted",
     LOSE, HOSTED, HOSTED, [], ["main-pool"], event="pull_request", head="o/r", ref="refs/pull/1/merge", **BOTH)
case("F10 a same-repository pull request whose ref reads refs/heads/main: never the main label",
     WIN, SELF, SELF_D, [], ["main-pool"], event="pull_request", head="o/r", ref="refs/heads/main", **BOTH)
case("F11 a fork's pull request with both set: hosted, no call",
     WIN, HOSTED, HOSTED, ["a fork"], ["main-pool"], calls=0, event="pull_request", head="fork/r", **BOTH)
case("F12 a push of another branch with both set: hosted, no call, no main label",
     WIN, HOSTED, HOSTED, ["which the self-hosted runners refuse"], ["main-pool"], calls=0, ref="refs/heads/feature", **BOTH)
case("F13 a schedule on main with both set: hosted, no call",
     WIN, HOSTED, HOSTED, ["which the self-hosted runners refuse"], ["main-pool"], calls=0, event="schedule", **BOTH)
case("F14 off github.com with both set: no call, the forge labels kept",
     [], HOSTED, HOSTED, ["not github.com"], ["main-pool"], calls=0, server="https://forge.example", **BOTH)

# G. an event the self-hosted runners refuse (their job-started hook takes a
# push to main and a same-repository pull request): hosted, no call,
# even where self-hosted would win.
for label, event, ref in (("a schedule", "schedule", "refs/heads/main"),
                          ("a workflow_dispatch on main", "workflow_dispatch", "refs/heads/main"),
                          ("a push of another branch", "push", "refs/heads/feature"),
                          ("a same-repository pull_request_target", "pull_request_target", "refs/heads/main")):
    case(f"G1 {label}: hosted, no call", WIN, HOSTED, HOSTED,
         ["::notice::", f"event {event} on {ref}", "which the self-hosted runners refuse"], ["::warning::"],
         calls=0, event=event, ref=ref, head="o/r")
case("G2 a quiet schedule run (a tie at 0) stays hosted", pool(), HOSTED, HOSTED,
     ["self-hosted runners refuse"], calls=0, event="schedule")
case("G3 a push to main still balances", WIN, SELF, SELF_D, ["run on the Dells"], ref="refs/heads/main")

# V. v1.64 (owner direction 12-01) made every value but `balanced` hosted;
# v1.86.1 (owner order 12-11, ruling 1959): only hosted, self-hosted and
# balanced are values, and any other fails preflight with an ::error::,
# no output and no call, on every event, a fork's pull request included.
V64 = "ci-template v1.64"
V861 = "ci-template v1.86.1"
POOL_ERR = "is not hosted, self-hosted or balanced"
case("V1 CI_RUNNER_POOL unset, push to main: preflight fails, no output, no API call (v1.86.1)",
     pool(h=9, s1=0), None, None, ["::error::", "CI_RUNNER_POOL=''", POOL_ERR, V861], [V64, "overflow:"], calls=0, rc_want=1, pool=None)
case("V2 CI_RUNNER_POOL empty, same-repo pull request: preflight fails",
     pool(h=9), None, None, ["::error::", POOL_ERR], [V64], calls=0, rc_want=1, pool="", event="pull_request", head="o/r",
     ref="refs/pull/1/merge")
for label, v, shown in (("selfhosted", "selfhosted", "selfhosted"), ("self_hosted", "self_hosted", "self_hosted"),
                        ("Balanced", "Balanced", "Balanced"), ("HOSTED", "HOSTED", "HOSTED"),
                        ("a trailing space", "balanced ", "balanced?"), ("a newline", "hosted\nx", "hosted?x"),
                        ("a quote", 'balanced"', "balanced?"), ("on", "on", "on")):
    case(f"V4 CI_RUNNER_POOL {label}: preflight fails with an error naming the value",
         pool(h=9), None, None, ["::error::", f"CI_RUNNER_POOL='{shown}'", POOL_ERR], [V64], calls=0, rc_want=1, pool=v)
case("V4b a fork's pull request with CI_RUNNER_POOL invalid: preflight fails too (the value is checked first)",
     pool(h=9), None, None, ["::error::", POOL_ERR], ["a fork"], calls=0, rc_want=1, pool="x", event="pull_request", head="fork/r")
case("V5 CI_RUNNER_POOL unset, main labels set: preflight fails, the main labels unread",
     pool(h=9), None, None, ["::error::", POOL_ERR], ["main-only"], calls=0, rc_want=1, pool=None, ml="m1", mld="m1-docker")
QREF = "refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567"
case("V11 CI_RUNNER_POOL=balanced, schedule: hosted by the event case",
     pool(h=9, s1=0), HOSTED, HOSTED, ["not a push to main, a pull request or a merge queue run"], [V64],
     calls=0, pool="balanced", event="schedule", ref="refs/heads/main")
case("V7 CI_RUNNER_POOL=balanced, push to main, nothing waiting for own runners: self-hosted (v1.63 unchanged)",
     pool(h=10, s1=0), SELF, SELF_D, [], [V64], pool="balanced")

# T. v1.86.1 (owner order 12-11, ruling 1959): the toggle. `hosted`: every
# job hosted, no count, nothing else read. `self-hosted`: every job on the
# pools that can take it, no count, the caps unread; a fork's pull request
# and a refused event stay hosted; the main-only labels still apply.
# `balanced` is every case above.
HOSTED_NOTE = "CI_RUNNER_POOL=hosted; every job of this run but Integration takes the GitHub-hosted default"
SELF_NOTE = "CI_RUNNER_POOL=self-hosted; this run's jobs run on the self-hosted pools"
for label, kw in (("push to main", {}),
                  ("same-repository pull request", dict(event="pull_request", head="o/r", ref="refs/pull/1/merge"))):
    case(f"T1 hosted, {label}, where balanced would pick self-hosted: hosted, a notice, no call",
         pool(h=10), HOSTED, HOSTED, ["::notice::", HOSTED_NOTE, V861], ["::warning::", "::error::"], calls=0, pool="hosted", **kw)
    case(f"T2 self-hosted, {label}, where balanced would pick hosted: self-hosted, a notice, no call",
         LOSE, SELF, SELF_D, ["::notice::", SELF_NOTE, V861], ["::warning::", "::error::"], calls=0,
         pool="self-hosted", **kw)
case("T3 hosted with the caps and the share unset: hosted, no warning, no error",
     pool(h=1), HOSTED, HOSTED, [HOSTED_NOTE], ["::warning::", "::error::"], calls=0, pool="hosted", c1="", c2="", hs="")
case("T4 self-hosted with the caps and the share unset: self-hosted, the caps are not read",
     pool(h=1), SELF, SELF_D, [SELF_NOTE], ["::warning::", "::error::"], calls=0, pool="self-hosted", c1="", c2="", hs="")
case("T5 self-hosted, a fork's pull request: hosted, no call",
     pool(h=1), HOSTED, HOSTED, ["a fork"], [SELF_NOTE], calls=0, pool="self-hosted", event="pull_request", head="fork/r")
case("T6 self-hosted, a schedule run: hosted, the event the self-hosted runners refuse",
     pool(h=1), HOSTED, HOSTED, ["which the self-hosted runners refuse"], [SELF_NOTE], calls=0, pool="self-hosted", event="schedule")
case("T8 self-hosted, push to main with the main-only labels: the main-only lists",
     pool(h=1), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]',
     ["main-only runners"], [SELF_NOTE], calls=0, pool="self-hosted", ml="m1", mld="m1-docker")
case("T9 hosted, push to main with the main-only labels: hosted, the main labels unread",
     pool(h=1), HOSTED, HOSTED, [HOSTED_NOTE], ["main-only"], calls=0, pool="hosted", ml="m1", mld="m1-docker")
case("T11 self-hosted off github.com: no selection",
     [], HOSTED, HOSTED, ["not github.com"], [SELF_NOTE], calls=0, pool="self-hosted", server="https://forge.example")
case("T12 balanced reads the API (the count is made)",
     LOSE, HOSTED, HOSTED, [HFREE, "hosted 2 of"], [HOSTED_NOTE, SELF_NOTE], calls=3, pool="balanced")

# Q. v1.94.0: CI_QUEUE_RUNNER_LABEL is no longer read; the cases below set it
# and expect the placement of a run without it.
V68 = "ci-template v1.68"
V82 = "ci-template v1.82"
case("Q4 push to main, CI_QUEUE_RUNNER_LABEL set: the pool lists, no queue label (v1.68)",
     pool(h=10, s1=0), SELF, SELF_D, ["run on the Dells"], [V68, "merge-queue"], ql="merge-queue")
case("Q5 push to main, CI_QUEUE_RUNNER_LABEL unset: unchanged",
     pool(h=10, s1=0), SELF, SELF_D, [], [V68])
case("Q6 push to main, CI_QUEUE_RUNNER_LABEL empty: unchanged",
     pool(h=10, s1=0), SELF, SELF_D, [], [V68], ql="")
case("Q7 pull request, CI_QUEUE_RUNNER_LABEL set: never taken",
     pool(h=10, s1=0), SELF, SELF_D, [], [V68, "merge-queue"], event="pull_request", head="o/r",
     ref="refs/pull/1/merge", ql="merge-queue")
case("Q8 pull request, CI_QUEUE_RUNNER_LABEL unset: unchanged",
     pool(h=10, s1=0), SELF, SELF_D, [], [V68], event="pull_request", head="o/r", ref="refs/pull/1/merge")
case("Q11 push to main with the main-only labels and the queue label: the main-only lists unchanged, no queue label (v1.68)",
     pool(h=9), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]',
     ["main-only runners"], [V68, "merge-queue"], calls=0, ml="m1", mld="m1-docker", ql="merge-queue")
case("Q11b push to main with the main-only labels, queue label unset: the main-only lists (v1.63)",
     pool(h=9), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]',
     ["main-only runners"], [V68], calls=0, ml="m1", mld="m1-docker")
case("Q12b push to main, an invalid CI_QUEUE_RUNNER_LABEL: unchanged, never read, no warning",
     pool(h=10, s1=0), SELF, SELF_D, [], ["CI_QUEUE_RUNNER_LABEL", V68], ql='bad","x')
case("Q13 a fork's pull request, label set: hosted, no label",
     pool(h=9), HOSTED, HOSTED, [], [V68], calls=0, event="pull_request", head="f/r", ref="refs/pull/1/merge", ql="merge-queue")

# M. v1.94.0 withdrew the queue-units-first rule of v1.89.0; no run may name it.
MF, MO = "merge queue units first (v1.89.0)", "merge queue overflow (v1.89.0)"
case("M9 pull request, the queue label set, hosted free: hosted by the balance",
     LOSE, HOSTED, HOSTED, [HFREE], [MF, MO], integ=HOSTED, event="pull_request", head="o/r", ref="refs/pull/1/merge", ql="merge-queue")
# #3734: a count that cannot be read is no overflow.
R403 = [["runs?status=queued", 403, '{"message":"Resource not accessible by integration"}']]
MU, MH = "this merge queue run takes the queue runners", "takes the GitHub-hosted default"
case("M17 pull request, CI_PR_RUNNER_LABEL set, a 403 on the run list: hosted, as before",
     R403, HOSTED, HOSTED, ["::warning::", "no complete run list", "403", MH], [MU, "pr-tier"], integ=HOSTED,
     event="pull_request", head="o/r", ref="refs/pull/1/merge", pl="pr-tier")

# P. v1.88.0 (Tenant Agent order 2026-12-26 03:45Z): CI_PR_RUNNER_LABEL.
V88 = "ci-template v1.88.0"
PSELF = '["self-hosted","linux","x64","bigdisk","pr-tier"]'
PSELF_D = '["self-hosted","linux","x64","bigdisk-docker","pr-tier"]'
PR = dict(event="pull_request", head="o/r", ref="refs/pull/1/merge")
case("P1 pull request, CI_PR_RUNNER_LABEL set: the label beside each pool label, with a notice; no queue label",
     pool(h=10, s1=0), PSELF, PSELF_D, ["a pull_request run", "the label pr-tier", V88], ["merge-queue\"", V82], pl="pr-tier", ql="merge-queue", **PR)
case("P2 push to main, label set: the label beside each pool label",
     pool(h=10, s1=0), PSELF, PSELF_D, ["a push run", V88], [V82], pl="pr-tier", ql="merge-queue")
case("P5 pull request, label unset: unchanged", pool(h=10, s1=0), SELF, SELF_D, [], [V88], **PR)
case("P6 push to main, label empty: unchanged", pool(h=10, s1=0), SELF, SELF_D, [], [V88], pl="")
case("P7 pull request, an invalid label: unchanged, with a warning",
     pool(h=10, s1=0), SELF, SELF_D, ["CI_PR_RUNNER_LABEL=", "is not a runner label", V88], ["::notice::runner selection: a pull_request run"], pl='bad","x', **PR)
case("P8 push to main with the main-only labels: the main-only lists, never pr-tier",
     pool(h=9), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]',
     ["main-only runners"], ["pr-tier", V88], calls=0, ml="m1", mld="m1-docker", pl="pr-tier")
case("P9 a fork's pull request, label set: hosted, no label",
     pool(h=9), HOSTED, HOSTED, [], ["pr-tier", V88], calls=0, event="pull_request", head="f/r", ref="refs/pull/1/merge", pl="pr-tier")
case("P10 pull request, label set, hosted free: hosted, no label",
     pool(h=2, extra=[q(PRT, 20)]), HOSTED, HOSTED, [], ["pr-tier", V88], pl="pr-tier", **PR)
case("P11 pull request, CI_RUNNER_POOL=self-hosted: the label beside each pool label",
     pool(h=0), PSELF, PSELF_D, [V88], [], calls=0, pool="self-hosted", pl="pr-tier", **PR)

# H. go-xkms: Integration keeps bigdisk-docker (Tenant order 2026-11-27
# 17:18Z, #2434): a hosted runner's disk is too small for its integration
# image build. runner_integration is bigdisk-docker on a push to main and a
# same-repository pull request under every CI_RUNNER_POOL value and whatever
# the pick or the count; a fork, a refused event, a merge_group run (v1.94.0)
# and off github.com keep the hosted default.
PR = dict(event="pull_request", head="o/r", ref="refs/pull/7/merge")
for who, ekw in (("a push to main", {}), ("a same-repository pull request", PR)):
    case(f"H {who}, balanced, self-hosted picked: Integration on bigdisk-docker",
         pool(h=10), SELF, SELF_D, ["run on the Dells"], integ=SELF_D, **ekw)
    case(f"H {who}, balanced, hosted picked: Integration hosted too (hosted move)",
         LOSE, HOSTED, HOSTED, [], ["run on the Dells"], integ=HOSTED, **ekw)
    case(f"H {who}, balanced, a bigdisk-docker job waits: Integration hosted too (hosted move)",
         pool(h=9, s1=10, s2=10, s2q=1), HOSTED, HOSTED, [HFREE], integ=HOSTED, **ekw)
    case(f"H {who}, balanced, a count cannot be read (403): Integration hosted too (hosted move)",
         [["runs?status=queued", 403, '{"message":"no"}']], HOSTED, HOSTED, ["::warning::"], integ=HOSTED, **ekw)
    case(f"H {who}, hosted: every job hosted, Integration too (hosted move), no call",
         pool(h=10), HOSTED, HOSTED, [HOSTED_NOTE], calls=0, integ=HOSTED, pool="hosted", **ekw)
    case(f"H {who}, self-hosted: Integration on bigdisk-docker with the others, no call",
         pool(h=0), SELF, SELF_D, [SELF_NOTE], calls=0, integ=SELF_D, pool="self-hosted", **ekw)
    case(f"H {who}, balanced with a cap unset: preflight fails, no runner_integration",
         pool(h=10), None, None, ["::error::", "CI_SELF_HOSTED_BIGDISK"], calls=0, rc_want=1, c1="", **ekw)
    case(f"H {who}, CI_RUNNER_POOL unset: preflight fails, no runner_integration",
         pool(h=10), None, None, ["::error::", "is not hosted, self-hosted or balanced"], calls=0, rc_want=1, pool=None, **ekw)
case("H a push to main with the main-only labels: Integration on the docker main-only list",
     pool(h=1), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]', ["ci-template v1.63"], calls=0,
     integ='["self-hosted","linux","x64","m1-docker"]', ml="m1", mld="m1-docker")
# CI_PR_RUNNER_LABEL reaches runner_integration too.
for who, ekw in (("a push to main", {}), ("a same-repository pull request", PR)):
    case(f"H {who}, CI_PR_RUNNER_LABEL set: Integration asks for the label beside bigdisk-docker",
         pool(h=10), PSELF, PSELF_D, [V88], integ=PSELF_D, pl="pr-tier", **ekw)
    case(f"H {who}, self-hosted, CI_PR_RUNNER_LABEL set: Integration asks for the label, no call",
         pool(h=0), PSELF, PSELF_D, [V88], calls=0, integ=PSELF_D, pool="self-hosted", pl="pr-tier", **ekw)
    case(f"H {who}, CI_PR_RUNNER_LABEL set, hosted picked: Integration hosted, no label",
         pool(h=2, extra=[q(PRT, 20)]), HOSTED, HOSTED, [], ["pr-tier"], integ=HOSTED, pl="pr-tier", **ekw)
    case(f"H {who}, CI_PR_RUNNER_LABEL unset: Integration on bigdisk-docker alone",
         pool(h=10), SELF, SELF_D, [], ["pr-tier", V88], integ=SELF_D, **ekw)
case("H a push to main with the main-only labels and CI_PR_RUNNER_LABEL: Integration on the docker main-only list",
     pool(h=1), '["self-hosted","linux","x64","m1"]', '["self-hosted","linux","x64","m1-docker"]', ["ci-template v1.63"],
     ["pr-tier", V88], calls=0, integ='["self-hosted","linux","x64","m1-docker"]', ml="m1", mld="m1-docker", pl="pr-tier")
for p in ("balanced", "hosted", "self-hosted"):
    case(f"H {p}, a fork's pull request: Integration hosted, no call",
         pool(h=10), HOSTED, HOSTED, ["a fork"], calls=0, integ=HOSTED, pool=p, event="pull_request", head="fork/r")
    case(f"H {p}, a pull request whose head repository is gone: Integration hosted",
         pool(h=10), HOSTED, HOSTED, ["a fork"], calls=0, integ=HOSTED, pool=p, event="pull_request", head="")
    for label, ev, rf in [("a workflow_dispatch on main", "workflow_dispatch", "refs/heads/main"),
                          ("a schedule", "schedule", "refs/heads/main"),
                          ("a push to a branch other than main", "push", "refs/heads/row/1-x")]:
        case(f"H {p}, {label}: Integration hosted, no call",
             pool(h=10), HOSTED, HOSTED, ["self-hosted runners refuse"], calls=0, integ=HOSTED, pool=p, event=ev, ref=rf)
    case(f"H {p}, off github.com: Integration hosted default, no call",
         [], HOSTED, HOSTED, ["not github.com"], calls=0, integ=HOSTED, pool=p, server="https://forge.example")

# N. v1.94.0: every merge_group job is hosted, whatever CI_RUNNER_POOL and the
# runner labels say. The pool looks free and hosted full, so a balance would
# pick self-hosted.
MG_NOTE = "a merge_group run; every job of this run takes the GitHub-hosted default"
MG = dict(event="merge_group", ref=QREF)
for vlabel, v in (("hosted", "hosted"), ("self-hosted", "self-hosted"), ("balanced", "balanced"),
                  ("unset", None), ("empty", ""), ("invalid", "Balanced")):
    for qlabel, ql in (("unset", {}), ("set", dict(ql="merge-queue")), ("invalid", dict(ql='bad","x'))):
        case(f"N1 merge_group, CI_RUNNER_POOL {vlabel}, CI_QUEUE_RUNNER_LABEL {qlabel}: hosted, a notice, no call",
             pool(h=10, s1=0), HOSTED, HOSTED, ["::notice::", MG_NOTE, "ci-template v1.94.0"],
             ["::warning::", "::error::", "merge-queue"], calls=0, integ=HOSTED, pool=v, **ql, **MG)
case("N2 merge_group, balanced, nothing in flight: hosted, no call",
     pool(), HOSTED, HOSTED, [MG_NOTE], ["::warning::"], calls=0, integ=HOSTED, **MG)
case("N3 merge_group, self-hosted, the main-only, pull request and queue labels all set: hosted, no label",
     pool(h=10), HOSTED, HOSTED, [MG_NOTE], ["pr-tier", "merge-queue", "m1"], calls=0, integ=HOSTED, pool="self-hosted",
     ml="m1", mld="m1-docker", pl="pr-tier", ql="merge-queue", **MG)
case("N4 merge_group, balanced, the caps and the share unset: hosted, no error",
     pool(h=10), HOSTED, HOSTED, [MG_NOTE], ["::error::"], calls=0, integ=HOSTED, c1="", c2="", hs="", **MG)
case("N5 merge_group off a queue ref, self-hosted: hosted, no call",
     pool(h=1), HOSTED, HOSTED, [MG_NOTE], ["::error::"], calls=0, integ=HOSTED, pool="self-hosted", event="merge_group",
     ref="refs/heads/main")

print(f"{'ALL PASS' if not FAILS else f'{FAILS} FAILED'}")
sys.exit(1 if FAILS else 0)
