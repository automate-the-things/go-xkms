#!/usr/bin/env python3
"""The nightly audit of the affected-package selection, for go-xkms (#3841).

`ci-affected.py audit` finds the packages that failed in a full run and that
no pull request under test had selected. It takes ONE job name prefix for two
different jobs. In go-xkms the full suite runs in the coverage job and the
selection is recorded by the job that builds, so with either prefix the audit
found nothing. This script runs the same audit with a prefix for each:

  --full-job       the job whose log names the failed packages
  --selection-job  the pull request job that records `ci-scope`

The unit tests of the module sdk/go have a job of their own in a full run
(SDK_JOB); its failed packages are read as well.

It reads the jobs of a run more strictly than the template does. A run that
has no job of the name, and a job that selected packages but recorded no
`ci-scope`, are errors (exit 2), so a renamed job cannot turn the audit into
a green step that looks at nothing.

A failed merge group is compared with the revision it held, not with the pull
request's head of today: the author may have pushed the repair since. The
group's commits are squashed and name no revision, but the queue takes a pull
request only with a green CI Gate. So the revision is that of the branch's
newest run whose CI Gate was green before the group's run was created. In the
nightly the pull requests are merged, and their head is final.

A pull request run counts like this:
  - its full job succeeded (the label ci:full): it tested every package;
  - its selection step ran: the packages it recorded, or every package when it
    recorded an empty list, since the test step then runs them all;
  - its selection job or step, or the test step, was skipped (docs or sdk/ts
    alone): none;
  - preflight held it (a draft, a hold label): the run before it, of the same
    revision, counts.

The sdk/go suite runs whole or not at all, and not only for a selected package
of sdk/go. Whether a run had it is read from the selection, or from the log of
the job that ran it.

A pull request whose selection cannot be read is incomplete: it is named, the
audit ends with 2, and a failed package that no other pull request of the
group had selected is undecided. It is not a miss, and not "no miss". The
misses of the other groups are still reported.

Python standard library alone. The other arguments are ci-affected.py's.
"""
import argparse
import importlib.util
import pathlib
import sys
import urllib.parse

# The step of the selection job that runs `ci-affected.py select`.
SELECT_STEP = "Affected packages"
# A job that every run has that preflight did not hold.
UNHELD_JOB = "Devcontainer lint ["
# The step of the selection job that runs the selected packages' tests.
TEST_STEP = "Unit tests of the touched packages"
# The job the merge queue requires.
GATE_JOB = "CI Gate"
# The job of a full run that runs the unit tests of sdk/go, and the directory.
SDK_JOB = "Nested Module Tests ("
SDK_DIR = "sdk/go"
# What `make test-sdk-go` prints first: a short run had the suite.
SDK_RAN = "Testing Go SDK package"
# What scripts/nested-module-scope.sh prints when SDK_JOB leaves the suite out.
SDK_LEFT_OUT = "skipped on this pull request"


def load_template():
    """scripts/ci-affected.py as a module; its name is no Python identifier."""
    sys.dont_write_bytecode = True
    path = pathlib.Path(__file__).resolve().with_name("ci-affected.py")
    spec = importlib.util.spec_from_file_location("ci_affected", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_jobs(api, repo, run_id):
    """Every job of a run; an incomplete list is an error."""
    page = api.get(f"/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")
    jobs = page["jobs"]
    if page["total_count"] > len(jobs):
        raise RuntimeError(f"run {run_id} has {page['total_count']} jobs and the answer lists {len(jobs)}")
    return jobs


def named(jobs, prefix, run_id):
    """The jobs whose name starts with prefix; none is an error."""
    found = [j for j in jobs if j["name"].startswith(prefix)]
    if not found:
        raise RuntimeError(f"run {run_id} has no job named {prefix!r}: did ci.yml rename it?")
    return found


def job_log(api, repo, job):
    return api.get(f"/repos/{repo}/actions/jobs/{job['id']}/logs", raw=True)


def full_failures(template, full_job):
    """Replaces run_failures: the packages the full job and SDK_JOB reported failed."""
    def run_failures(api, repo, run_id):
        failed = set()
        jobs = run_jobs(api, repo, run_id)
        for job in named(jobs, full_job, run_id) + named(jobs, SDK_JOB, run_id):
            if job["conclusion"] is None:
                raise RuntimeError(f"run {run_id}: {job['name']!r} has not ended")
            if job["conclusion"] == "failure":
                failed |= template.failed_packages(job_log(api, repo, job))
        return failed
    return run_failures


class Selection:
    """What the run of one pull request tested."""

    def __init__(self, pr, dirs, sdk):
        self.pr = pr
        self.dirs = dirs   # package directories; None is every package
        self.sdk = sdk     # did the sdk/go suite run? asked for one of its packages alone

    def covers(self, directory):
        if directory == SDK_DIR or directory.startswith(SDK_DIR + "/"):
            return self.sdk()
        return self.dirs is None or directory in self.dirs


class Reader:
    """Reads the selections, and keeps what it could not read or judge."""

    def __init__(self, template, full_job, selection_job):
        self.template, self.full_job, self.selection_job = template, full_job, selection_job
        self.incomplete = {}     # pull request: why its selection is not known
        self.undecided = set()   # failed packages with such a pull request

    def step(self, job, prefix, run_id):
        found = [s for s in job["steps"] if s["name"].startswith(prefix)]
        if not found:
            raise RuntimeError(f"run {run_id}: {job['name']!r} has no step {prefix!r}")
        return found[0]

    def of_run(self, api, repo, pr, run_id, jobs):
        """The Selection of one run; None for a run that preflight held."""
        select = named(jobs, self.selection_job, run_id)[0]

        def sdk_job():
            return any(j["conclusion"] == "success" and SDK_LEFT_OUT not in job_log(api, repo, j)
                       for j in named(jobs, SDK_JOB, run_id))

        def sdk_step():
            return SDK_RAN in job_log(api, repo, select) or sdk_job()

        if all(j["conclusion"] == "success" for j in named(jobs, self.full_job, run_id)):
            return Selection(pr, None, sdk_job)
        if select["conclusion"] == "skipped":
            if all(j["conclusion"] == "skipped" for j in named(jobs, UNHELD_JOB, run_id)):
                return None
            return Selection(pr, set(), sdk_job)
        if "skipped" in (self.step(select, SELECT_STEP, run_id)["conclusion"],
                         self.step(select, TEST_STEP, run_id)["conclusion"]):
            return Selection(pr, set(), sdk_job)
        for note in api.get(f"/repos/{repo}/check-runs/{select['id']}/annotations?per_page=100"):
            if note.get("title") == "ci-scope":
                scoped, dirs = self.template.selection_of(note.get("message", ""))
                if not scoped or dirs == set():
                    return Selection(pr, None, lambda: True)
                if any(d == SDK_DIR or d.startswith(SDK_DIR + "/") for d in dirs or ()):
                    return Selection(pr, dirs, lambda: True)
                return Selection(pr, dirs, sdk_step)
        raise RuntimeError(f"run {run_id}: {select['name']!r} recorded no ci-scope")

    def runs_before(self, api, repo, pr, before):
        """The pull request's runs, newest first: those of its branch that a
        merge group created at `before` can rest on, or, for the nightly's
        "9999", those of the merged head."""
        pull = api.get(f"/repos/{repo}/pulls/{pr}")
        head = pull["head"]
        path = f"/repos/{repo}/actions/workflows/ci.yml/runs?event=pull_request"
        if before == "9999":
            runs = api.get(f"{path}&head_sha={head['sha']}&status=success&per_page=20")["workflow_runs"]
        else:
            branch = urllib.parse.quote(head["ref"], safe="")
            # Another fork, or an older pull request, may have a branch of the name.
            source = (head["repo"] or {}).get("full_name")
            runs = [r for r in api.get(f"{path}&branch={branch}&created=%3C%3D{before}&per_page=100")["workflow_runs"]
                    if (r["head_repository"] or {}).get("full_name") == source
                    and pull["created_at"] <= r["created_at"] <= before]
        return sorted(runs, key=lambda r: r["created_at"], reverse=True)

    def find(self, api, repo, pr, before):
        revision = None
        for run in self.runs_before(api, repo, pr, before):
            if revision not in (None, run["head_sha"]):
                break
            jobs = run_jobs(api, repo, run["id"])
            if not jobs:   # cancelled before it started
                continue
            gate = named(jobs, GATE_JOB, run["id"])[0]
            if (gate["completed_at"] or "9999") > before:
                if run["run_attempt"] > 1:
                    raise RuntimeError(f"run {run['id']} was run again after the merge group")
                continue
            if gate["conclusion"] not in ("success", "skipped"):
                continue
            revision = run["head_sha"]
            found = self.of_run(api, repo, pr, run["id"], jobs)
            if found is not None:
                return found
        raise RuntimeError("no green pull request run of the revision under test")

    def unknown(self, pr, error):
        self.incomplete.setdefault(pr, " ".join(f"{type(error).__name__}: {error}".split()))

    def pr_selection(self, api, repo, pr, before):
        """Replaces pr_selection: a Selection, or None for one that cannot be read."""
        try:
            return self.find(api, repo, pr, before)
        except Exception as e:   # whatever it is, this selection is not known
            self.unknown(pr, e)
            return None

    def covers(self, selection, directory):
        """True, False, or None when it cannot be told."""
        if selection is None:
            return None
        try:
            return selection.covers(directory)
        except Exception as e:   # the log that would tell
            self.unknown(selection.pr, e)
            return None

    def misses(self, failed, selections, module):
        """Replaces misses: the failed packages that no selection covered."""
        out = []
        for ip in sorted(failed):
            if ip != module and not ip.startswith(module + "/"):
                continue
            directory = ip[len(module) + 1:] or "."
            answers = [self.covers(s, directory) for s in selections]
            if True in answers:
                continue
            if None in answers:
                self.undecided.add(ip)
            else:
                out.append(ip)
        return out

    def report(self):
        for pr, why in sorted(self.incomplete.items()):
            print(f"::error title=selection audit incomplete::the selection of #{pr} is not known: {why}")
        for ip in sorted(self.undecided):
            print(f"undecided: `{ip}` failed, and no selection that could be read has it")


class Incomplete(Exception):
    """Nothing was missed as far as the audit could read."""


def main(argv):
    p = argparse.ArgumentParser(description="audit the day's package selections against the full suite")
    p.add_argument("--repo", required=True)
    p.add_argument("--module", required=True)
    p.add_argument("--since", required=True)
    p.add_argument("--run-id", required=True, help="this nightly run")
    p.add_argument("--full-job", required=True)
    p.add_argument("--selection-job", required=True)
    p.add_argument("--fixtures", default="")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    if not args.full_job or not args.selection_job:
        p.error("--full-job and --selection-job need a job name prefix")
    args.unit_job = args.nightly_log = ""
    template = load_template()
    reader = Reader(template, args.full_job, args.selection_job)
    template_audit = template.audit

    def audit(*a):
        found = template_audit(*a)
        if reader.incomplete and not found:   # cmd_audit would print "no failed test"
            raise Incomplete("the selection of " + ", ".join(f"#{pr}" for pr in sorted(reader.incomplete)))
        return found

    # The template looks these functions up in its module when it calls them.
    template.run_failures = full_failures(template, args.full_job)
    template.pr_selection = reader.pr_selection
    template.misses = reader.misses
    template.audit = audit
    rc = template.cmd_audit(args)
    reader.report()
    return 2 if reader.incomplete else rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
