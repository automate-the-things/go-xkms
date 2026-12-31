#!/usr/bin/env python3
"""scripts/ci-selection-audit.py against API answers in the shape GitHub
gives them (ci-selection-audit.json), the fields the audit does not read left
out. Run 10 is a failed merge group of #5 and #6, run 90 the nightly.

  S1 a package failed in the merge group that no pull request selected is
     reported; a selected one is not
  S2 the nightly's own failures are judged the same way
  S3 a run without the full job, without the selection job, or with more jobs
     than the answer lists, is an error and not green
  S4 a pull request with ci:full tested everything
  S5 a pull request whose selection job or step was skipped selected nothing
  S6 a held run is passed over for the run before it
  S7 a selection step that recorded no ci-scope is an error
  S8 a miss opens one issue
  S9 no failure at all is green
  S10 a failed package is reported from the job of every coverage part, in the
     merge group and in the nightly
  S11 a group is compared with the revision it held: not with a later push, a
     run that had not ended, a red run, or a branch of the same name elsewhere
  S12 a pull request whose selection cannot be read is incomplete: exit 2, no
     "no failed test", its open packages undecided, other misses still filed
  S13 a selection with no package ran every package
"""
import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "..", "scripts", "ci-selection-audit.py")
FULL, SELECTION = "Devcontainer coverage [", "Devcontainer build ["
R, MOD = "o/m", "example.com/m"
SINCE = "2026-12-23T05:00:00Z"
failures = 0

with open(os.path.join(HERE, "ci-selection-audit.json"), encoding="utf-8") as fh:
    RECORDED = json.load(fh)


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += not ok


def audit(edit=None, full=FULL, selection=SELECTION, dry=True):
    """Run the script on the recorded answers, changed by edit."""
    data = copy.deepcopy(RECORDED)
    if edit:
        edit(data)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "fixtures.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        cmd = [sys.executable, "-I", SCRIPT, "--repo", R, "--module", MOD, "--since", SINCE, "--run-id", "90",
               "--full-job", full, "--selection-job", selection, "--fixtures", path]
        r = subprocess.run(cmd + (["--dry-run"] if dry else []), capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, check=False)
    return r.returncode, r.stdout + r.stderr


def missed(out):
    return {tuple(line.split("`")[1::2]) + (line.split(" failed in ")[1].split(";")[0],)
            for line in out.splitlines() if line.startswith("- `")}


def jobs(data, run):
    return data[f"/repos/{R}/actions/runs/{run}/jobs?per_page=100"]


def job(data, run, prefix):
    return next(j for j in jobs(data, run)["jobs"] if j["name"].startswith(prefix))


def branch_runs(data, pr):
    return next(v for k, v in data.items() if f"&branch=fix%2Fa%23{pr}&" in k)["workflow_runs"]


def head_runs(data, sha):
    return data.setdefault(
        f"/repos/{R}/actions/workflows/ci.yml/runs?event=pull_request&head_sha={sha}&status=success&per_page=20",
        {"total_count": 1, "workflow_runs": []})["workflow_runs"]


def add_run(data, pr, run, sha, created, ended, pkgs, like):
    """A later green run of a pull request's branch, with the jobs of run `like`."""
    entry = {"id": run, "head_sha": sha, "created_at": created, "run_attempt": 1,
             "head_repository": {"full_name": R}}
    branch_runs(data, pr).append(entry)
    head_runs(data, sha).append(entry)
    later = copy.deepcopy(jobs(data, like))
    data[f"/repos/{R}/actions/runs/{run}/jobs?per_page=100"] = later
    job(data, run, SELECTION)["id"] = run * 10
    job(data, run, "CI Gate")["completed_at"] = ended
    data[f"/repos/{R}/check-runs/{run * 10}/annotations?per_page=100"] = [
        {"title": "ci-scope", "message": f"scoped tests=1/99 tags=- pkgs={pkgs}"}]
    return entry


GROUP, NIGHT = "merge_group run 10", "the nightly full run"

rc, out = audit()
got = missed(out)
check(rc == 0 and (MOD + "/pkg/missed", GROUP) in got, f"S1 a failed package nobody selected is reported: {rc} {got}")
check((MOD + "/pkg/chosen", GROUP) not in got and (MOD + "/pkg/other", GROUP) not in got,
      f"S1 a failed package that a pull request selected is not: {got}")
check((MOD + "/pkg/night", NIGHT) in got and (MOD + "/pkg/chosen", NIGHT) not in got,
      f"S2 the nightly's failures are judged by the merged pull requests: {got}")
check(len(got) == 2, f"S1 S2 nothing else is reported: {got}")
check("#5, #6" in out, "S1 the report names the group's pull requests")

for run in (10, 90, 50):
    for prefix, what in ((FULL, "full"), (SELECTION, "selection")):
        if run != 50 and prefix == SELECTION:
            continue   # a full run's build job is not read

        def rename(data, run=run, prefix=prefix):
            for j in jobs(data, run)["jobs"]:
                j["name"] = j["name"].replace(prefix, "Renamed [")
        rc, out = audit(rename)
        check(rc == 2 and "::error::" in out and repr(prefix) in out, f"S3 run {run} without the {what} job: {rc}")
rc, out = audit(full="Devcontainer image [")
check(rc == 2 and "::error::" in out, f"S3 a prefix that names no job is an error: {rc}")
rc, out = audit(lambda d: jobs(d, 10).update(total_count=101))
check(rc == 2 and "::error::" in out, f"S3 a job list with a second page is an error: {rc}")


def labelled(data):
    for j in jobs(data, 60)["jobs"]:
        if j["name"].startswith(FULL):
            j["conclusion"] = "success"


rc, out = audit(labelled)
check(rc == 0 and not missed(out), f"S4 a green ci:full run covers every package: {rc} {missed(out)}")


def docs_only(data):
    j = job(data, 60, SELECTION)
    j["conclusion"], j["steps"] = "skipped", []


def sdkts_only(data):
    for s in job(data, 60, SELECTION)["steps"]:
        if s["name"].startswith("Affected packages"):
            s["conclusion"] = "skipped"


for edit, what in ((docs_only, "job"), (sdkts_only, "step")):
    rc, out = audit(edit)
    got = missed(out)
    check(rc == 0 and {(MOD + "/pkg/missed", GROUP), (MOD + "/pkg/other", GROUP)} <= got
          and (MOD + "/pkg/chosen", GROUP) not in got, f"S5 a skipped selection {what} selects nothing: {rc} {got}")


def held(data):
    add_run(data, 6, 61, "h6", "2026-12-23T20:30:00Z", "2026-12-23T20:31:00Z", "-", like=60)
    for j in jobs(data, 61)["jobs"]:
        j["conclusion"], j["steps"] = "skipped", []


rc, out = audit(held)
check(rc == 0 and missed(out) == missed(audit()[1]), f"S6 a held run is passed over: {rc} {missed(out)}")


def silent(data):
    data[f"/repos/{R}/check-runs/600/annotations?per_page=100"] = [{"title": "go-cache", "message": "x"}]


rc, out = audit(silent)
check(rc == 2 and "ci-scope" in out, f"S7 a selection step without ci-scope is an error: {rc}")

rc, out = audit(dry=False)
check(rc == 0, f"S8 a miss is filed as an issue: {rc} {out[-300:]}")
rc, out = audit(lambda d: d.pop(f"/repos/{R}/issues?state=open&labels=ci&per_page=100"), dry=False)
check(rc == 2, f"S8 an issue that cannot be filed is an error: {rc}")


def green(data):
    data[next(k for k in data if "event=merge_group" in k)]["workflow_runs"] = []
    for j in jobs(data, 90)["jobs"]:
        j["conclusion"] = "success"


rc, out = audit(green)
check(rc == 0 and not missed(out) and "no failed test" in out, f"S9 a green day is green: {rc}")

parts = [j["name"] for j in jobs(RECORDED, 10)["jobs"] if j["name"].startswith(FULL)]
check(len(parts) > 1 and len(set(parts)) == len(parts), f"S10 the group lists each coverage part: {parts}")
for part in parts:
    def only_this(data, part=part):
        for run in (10, 90):
            for j in jobs(data, run)["jobs"]:
                if j["name"].startswith(FULL):
                    j["conclusion"] = "failure" if j["name"] == part else "success"
            data[f"/repos/{R}/actions/jobs/{job(data, run, part)['id']}/logs"] = (
                f"2026-12-23T21:05:03.1234567Z FAIL\t{MOD}/pkg/part{run}\t0.412s\n")
    rc, out = audit(only_this)
    want = {(MOD + "/pkg/part10", GROUP), (MOD + "/pkg/part90", NIGHT)}
    check(rc == 0 and missed(out) == want, f"S10 a failed package of {part!r} is reported: {rc} {missed(out)}")

LATER = ("./pkg/missed ./pkg/other", 50)


def pushed(data):
    """The author of #5 pushed the repair after the group failed."""
    data[f"/repos/{R}/pulls/5"]["head"]["sha"] = "h5b"
    add_run(data, 5, 51, "h5b", "2026-12-23T21:30:00Z", "2026-12-23T21:50:00Z", *LATER)


def unfinished(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:58:00Z", "2026-12-23T21:20:00Z", *LATER)


def running(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:58:00Z", None, *LATER)


def red(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:00:00Z", "2026-12-23T20:20:00Z", *LATER)
    job(data, 51, "CI Gate")["conclusion"] = "failure"


def elsewhere(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:00:00Z", "2026-12-23T20:20:00Z", *LATER)["head_repository"] = {
        "full_name": "fork/m"}


def never_started(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:00:00Z", "2026-12-23T20:20:00Z", *LATER)
    jobs(data, 51).update(total_count=0, jobs=[])


for edit in (pushed, unfinished, running, red, elsewhere, never_started):
    rc, out = audit(edit)
    got = {m for m in missed(out) if m[1] == GROUP}
    check(rc == 0 and got == {(MOD + "/pkg/missed", GROUP)}, f"S11 {edit.__name__}: the older revision counts: {rc} {got}")


def newer(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:00:00Z", "2026-12-23T20:20:00Z", "./pkg/missed", 50)


rc, out = audit(newer)
check(rc == 0 and {m for m in missed(out) if m[1] == GROUP} == {(MOD + "/pkg/chosen", GROUP)},
      f"S11 of two green revisions the newer one counts: {rc} {missed(out)}")


def no_run(data):
    branch_runs(data, 5).clear()


def older_pr(data):
    data[f"/repos/{R}/pulls/5"]["created_at"] = "2026-12-23T19:30:00Z"


def run_again(data):
    branch_runs(data, 5)[0]["run_attempt"] = 2
    job(data, 50, "CI Gate")["completed_at"] = "2026-12-23T21:40:00Z"


def held_since(data):
    add_run(data, 5, 51, "h5b", "2026-12-23T20:00:00Z", "2026-12-23T20:01:00Z", "-", 50)
    for j in jobs(data, 51)["jobs"]:
        j["conclusion"], j["steps"] = "skipped", []


def unreadable(data):
    data.pop(next(k for k in data if "&branch=fix%2Fa%235&" in k))


for edit in (no_run, older_pr, run_again, held_since, unreadable):
    rc, out = audit(edit)
    got = missed(out)
    undecided = {line.split("`")[1] for line in out.splitlines() if line.startswith("undecided: ")}
    check(rc == 2 and "the selection of #5 is not known" in out and "#6 is not" not in out
          and "no failed test" not in out, f"S12 {edit.__name__}: #5 is incomplete: {rc}")
    check(got == {(MOD + "/pkg/night", NIGHT)} and undecided == {MOD + "/pkg/missed", MOD + "/pkg/chosen"},
          f"S12 {edit.__name__}: open packages are undecided, other misses reported: {got} {undecided}")


def all_open(data):
    no_run(data)
    for j in jobs(data, 90)["jobs"]:
        j["conclusion"] = "success"


rc, out = audit(all_open)
check(rc == 2 and not missed(out) and "no failed test" not in out and "undecided: " in out,
      f"S12 without a miss the audit is incomplete, not green: {rc}")


def empty(data):
    data[f"/repos/{R}/check-runs/500/annotations?per_page=100"][0]["message"] = "scoped tests=0/99 tags=- pkgs=-"


rc, out = audit(empty)
check(rc == 0 and not missed(out) and "no failed test" in out, f"S13 an empty selection ran every package: {rc} {missed(out)}")


def empty_not_run(data):
    empty(data)
    next(s for s in job(data, 50, SELECTION)["steps"] if s["name"].startswith("Unit tests"))["conclusion"] = "skipped"


rc, out = audit(empty_not_run)
check(rc == 0 and (MOD + "/pkg/chosen", GROUP) in missed(out), f"S13 with the test step skipped it ran none: {rc} {missed(out)}")

print(f"{failures} failure(s)")
sys.exit(1 if failures else 0)
