#!/usr/bin/env python3
"""The nightly audit of the affected-package selection, for go-xkms (#3841).

`ci-affected.py audit` finds the packages that failed in a full run and that
no pull request under test had selected. It takes ONE job name prefix for two
different jobs. In go-xkms the full suite runs in the coverage job and the
selection is recorded by the job that builds, so with either prefix the audit
found nothing. This script runs the same audit with a prefix for each:

  --full-job       the job whose log names the failed packages
  --selection-job  the pull request job that records `ci-scope`

It reads the jobs of a run more strictly than the template does. A run that
has no job of the name, and a job that selected packages but recorded no
`ci-scope`, are errors (exit 2), so a renamed job cannot turn the audit into
a green step that looks at nothing.

A pull request run counts like this:
  - its full job succeeded (the label ci:full): it tested every package;
  - its selection step ran: the packages it recorded;
  - its selection job or step was skipped (docs or sdk/ts alone): none;
  - preflight held it (a draft, a hold label): the run before it counts.

Python standard library alone. The other arguments are ci-affected.py's.
"""
import argparse
import importlib.util
import pathlib
import sys

# The step of the selection job that runs `ci-affected.py select`.
SELECT_STEP = "Affected packages"
# A job that every run has that preflight did not hold.
UNHELD_JOB = "Devcontainer lint ["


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


def full_failures(template, full_job):
    """Replaces run_failures: the packages the full job reported failed."""
    def run_failures(api, repo, run_id):
        failed = set()
        for job in named(run_jobs(api, repo, run_id), full_job, run_id):
            if job["conclusion"] == "failure":
                log = api.get(f"/repos/{repo}/actions/jobs/{job['id']}/logs", raw=True)
                failed |= template.failed_packages(log)
        return failed
    return run_failures


def recorded_selection(template, full_job, selection_job):
    """Replaces pr_selection: (pr, scoped, directories) of a pull request."""
    def of_run(api, repo, pr, run_id):
        jobs = run_jobs(api, repo, run_id)
        select = named(jobs, selection_job, run_id)[0]
        if all(j["conclusion"] == "success" for j in named(jobs, full_job, run_id)):
            return pr, False, None
        if select["conclusion"] == "skipped":
            if all(j["conclusion"] == "skipped" for j in named(jobs, UNHELD_JOB, run_id)):
                return None
            return pr, True, set()
        steps = [s for s in select["steps"] if s["name"].startswith(SELECT_STEP)]
        if not steps:
            raise RuntimeError(f"run {run_id}: {select['name']!r} has no step {SELECT_STEP!r}")
        if steps[0]["conclusion"] == "skipped":
            return pr, True, set()
        for note in api.get(f"/repos/{repo}/check-runs/{select['id']}/annotations?per_page=100"):
            if note.get("title") == "ci-scope":
                scoped, dirs = template.selection_of(note.get("message", ""))
                return pr, scoped, dirs
        raise RuntimeError(f"run {run_id}: {select['name']!r} recorded no ci-scope")

    def pr_selection(api, repo, pr, before):
        head = api.get(f"/repos/{repo}/pulls/{pr}")["head"]["sha"]
        runs = api.get(f"/repos/{repo}/actions/workflows/ci.yml/runs"
                       f"?event=pull_request&head_sha={head}&status=success&per_page=20")["workflow_runs"]
        for run in sorted(runs, key=lambda r: r["created_at"], reverse=True):
            if run["created_at"] <= before:
                found = of_run(api, repo, pr, run["id"])
                if found is not None:
                    return found
        # As in the template: with no run to read, nothing is called a miss.
        print(f"::warning title=selection audit::no green pull request run of #{pr}: it counts as a full run")
        return pr, False, None
    return pr_selection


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
    # audit() looks both functions up in its module when it calls them.
    template.run_failures = full_failures(template, args.full_job)
    template.pr_selection = recorded_selection(template, args.full_job, args.selection_job)
    return template.cmd_audit(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
