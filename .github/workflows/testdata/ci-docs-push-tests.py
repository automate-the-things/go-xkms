"""ci.yml v1.87.0: a documentation-only push to main runs the docs checks alone.

The preflight step `Is every changed file docs or markdown?` is read out of
ci.yml and run under bash -e in a one-commit clone of a temporary repository;
CI Gate's `Fail closed on any non-success` is run with its needs' results
substituted.

  D1  a push to main whose whole diff is documentation: docs_push=true,
      docs_only=true, lint_gates=false, integration_paths=false.
  D2  one code file beside it, or code renamed to documentation: false.
  D3  no previous commit (empty, all zeros, malformed): false.
  D4  a previous commit that cannot be fetched: false.
  D5  an empty diff: false.
  D6  another branch, and every other event: false.
  D7  the token is masked and is printed nowhere else.
  J1  every job CI Gate may skip on such a push has a condition that skips it.
  G1  CI Gate passes those skips when docs_push is true.
  G2  each of them fails the gate when docs_push is false.
  G3  a failed or cancelled job fails the gate on such a push as well.
  G4  a skipped preflight or Lint fails the gate on such a push as well.
  G5  a skipped static-analysis fails on a docs-only pull request.
  P1  the paths-ignore lists of signatures.yml, codeql.yml and
      toolchain-image.yml say the same as DOCS_ONLY_PATTERN.

Run: python3 -I .github/workflows/testdata/ci-docs-push-tests.py [ci.yml]
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.dirname(HERE)
YML = sys.argv[1] if len(sys.argv) > 1 else os.path.join(DIR, "ci.yml")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


TEXT = open(YML).read()


def job_block(name):
    i = TEXT.find("\n  " + name + ":\n")
    if i < 0:
        sys.exit("FAIL: no job " + name)
    m = re.compile(r"\n  [a-z][\w-]*:\n").search(TEXT, i + 1)
    return TEXT[i:m.start() if m else len(TEXT)]


def step_script(text, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(?:        [^\n]*\n|          [^\n]*\n)*?        run: \|\n((?:          [^\n]*\n|\n)*)", text)
    if not m:
        sys.exit("FAIL: no step " + name)
    return "\n".join(line[10:] for line in m.group(1).splitlines()) + "\n"


m = re.search(r"\n  DOCS_ONLY_PATTERN: '([^'\n]+)'\n", TEXT)
if not m:
    sys.exit("FAIL: no DOCS_ONLY_PATTERN")
PATTERN = m.group(1)
DIFF = step_script(job_block("preflight"), "Is every changed file docs or markdown?")
TOKEN = "not-a-real-token"
GIT_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def git(d, *a):
    r = subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, text=True, env=GIT_ENV)
    return r.stdout.strip()


def scenario(change, event="push", ref="refs/heads/main", before=None):
    """The step's outputs and log for a push of one commit made by change."""
    with tempfile.TemporaryDirectory() as t:
        origin, clone = os.path.join(t, "origin"), os.path.join(t, "clone")
        os.mkdir(origin)
        git(origin, "init", "-q", "-b", "main")
        git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
        os.mkdir(os.path.join(origin, "docs"))
        for f in ("go.mod", "main.go", "README.md", "docs/a.txt"):
            with open(os.path.join(origin, f), "w") as h:
                h.write("base " + f + "\n")
        git(origin, "add", "-A")
        git(origin, "commit", "-qm", "base")
        base = git(origin, "rev-parse", "HEAD")
        change(origin)
        git(origin, "add", "-A")
        git(origin, "commit", "-q", "--allow-empty", "-m", "head")
        head = git(origin, "rev-parse", "HEAD")
        # The checkout of a push run: one commit, no credential.
        git(t, "clone", "-q", "--depth=1", "file://" + origin, clone)
        out = os.path.join(t, "out")
        env = dict(GIT_ENV, BASE="", HEAD="", EVENT=event, REF=ref, PUSH_SHA=head,
                   BEFORE=base if before is None else before, READ_TOKEN=TOKEN,
                   GITHUB_SERVER_URL="https://example.invalid", GITHUB_OUTPUT=out,
                   CI_FULL_TIER="true", MERGE_QUEUE="true", CI_COMPONENTS="",
                   CI_AFFECTED_ALL_PATTERN="", CODE_PATTERN=".", DOCS_ONLY_PATTERN=PATTERN,
                   LINT_GATES_PATTERN=".", INTEGRATION_PATTERN=".")
        r = subprocess.run(["bash", "-e", "-c", DIFF], cwd=clone, env=env, capture_output=True, text=True)
        o = dict(l.split("=", 1) for l in open(out).read().split()) if os.path.exists(out) else {}
        return r.returncode, o, r.stdout + r.stderr


def write(*files):
    def change(d):
        for f in files:
            p = os.path.join(d, f)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "a") as h:
                h.write("change\n")
    return change


def everything_runs(rc, o):
    return (rc == 0 and o.get("docs_push") == "false" and o.get("docs_only") == "false"
            and o.get("lint_gates") == "true" and o.get("integration_paths") == "true")


DOCS = write("README.md", "docs/a.txt", "pkg/x/NOTES.md")
rc, o, log = scenario(DOCS)
check(rc == 0 and o.get("docs_push") == "true" and o.get("docs_only") == "true"
      and o.get("lint_gates") == "false" and o.get("integration_paths") == "false",
      f"D1 a docs-only push to main sets docs_push ({rc}, {o})")
basic = [l for l in log.splitlines() if TOKEN in l or "basic" in l.lower()]
check("::add-mask::" in log and not basic, f"D7 the token is masked and not printed ({basic})")
rc, o, _ = scenario(write("README.md", "main.go"))
check(everything_runs(rc, o), f"D2 a push with one code file runs everything ({rc}, {o})")
rc, o, _ = scenario(lambda d: os.rename(os.path.join(d, "main.go"), os.path.join(d, "docs", "main.go")))
check(everything_runs(rc, o), f"D2 a code file moved into docs/ runs everything ({rc}, {o})")
for before in ("", "0" * 40, "main", "abc123"):
    rc, o, _ = scenario(DOCS, before=before)
    check(everything_runs(rc, o), f"D3 previous commit {before!r} runs everything ({rc}, {o})")
rc, o, _ = scenario(DOCS, before="1" * 40)
check(everything_runs(rc, o), f"D4 a previous commit that cannot be fetched runs everything ({rc}, {o})")
rc, o, _ = scenario(lambda d: None)
check(everything_runs(rc, o), f"D5 an empty diff runs everything ({rc}, {o})")
rc, o, _ = scenario(DOCS, ref="refs/heads/other")
check(everything_runs(rc, o), f"D6 a docs-only push to another branch runs everything ({rc}, {o})")
for event in ("merge_group", "schedule", "workflow_dispatch"):
    rc, o, _ = scenario(DOCS, event=event)
    check(everything_runs(rc, o), f"D6 {event} never sets docs_push ({rc}, {o})")

gate = job_block("ci-gate")
GATE = step_script(gate, "Fail closed on any non-success")
KIND = dict(re.findall(r'\n          check (\S+)\s+"\$\{\{ needs\.[\w-]+\.result \}\}" (\w+)', gate))
SKIPS = sorted(j for j, k in KIND.items() if k in ("once", "code", "scoped", "full", "sweep"))
OFF_PUSH = {j: "skipped" for j, k in KIND.items() if k in ("nightly", "diff")}
check(len(SKIPS) > 5 and sorted(j for j, k in KIND.items() if k == "pr") == ["lint", "preflight"],
      f"J1 only preflight and Lint must run on a docs-only push ({KIND})")
TERMS = ("docs_push != 'true'", "docs_only != 'true'", "lint_gates != 'false'", "integration_paths != 'false'")
for job in SKIPS:
    m = re.search(r"\n    if: \$\{\{(.*)\}\}", job_block(job))
    terms = m.group(1).split(" && ") if m else []
    check(any("needs.preflight.outputs." + t in [x.strip() for x in terms] for t in TERMS),
          f"J1 {job} skips on a docs-only push")
check("DOCS_PUSH: ${{ needs.preflight.outputs.docs_push == 'true' }}" in gate, "J1 CI Gate reads docs_push")
check("      docs_push: ${{ steps.diff.outputs.docs_push }}" in job_block("preflight"), "J1 preflight exports docs_push")


def run_gate(results, event="push", **kw):
    s = re.sub(r"\$\{\{ needs\.([\w-]+)\.result \}\}", lambda m: results.get(m.group(1), "success"), GATE)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FULL_TIER": "true", "NIGHTLY": "false",
           "DRAFT": "false", "SCHEDULE": "false", "SCHEDULE_GUARD": "run", "PROOF": "", "DOCS_ONLY": "true",
           "DOCS_PUSH": "true", "LINT_GATES_SEL": "false", "INTEGRATION_SEL": "false", "CODE_SEL": "true",
           "GO_SEL": "true", "IT_NONE": "false", "PULL": "true" if event == "pull_request" else "false",
           "DIFF_EVENT": "true" if event == "pull_request" else "false", "QUEUE": "false", "MQ_SKIP": "",
           "MQ_PROOF": "", "TOOLCHAIN_HIT": "false", "RUNNER_DOCKER": '"ubuntu-latest"',
           "SERVER_URL": "https://github.com"}
    env.update(kw)
    r = subprocess.run(["bash", "-e", "-c", s], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


FULL_RUN = {"DOCS_PUSH": "false", "DOCS_ONLY": "false", "LINT_GATES_SEL": "true", "INTEGRATION_SEL": "true"}
ALL = dict(OFF_PUSH, **{j: "skipped" for j in SKIPS})
rc, log = run_gate(ALL)
check(rc == 0 and all(f"SKIP {j} (docs-only push to main" in log for j in SKIPS), "G1 the gate passes the skips")
for job in SKIPS:
    rc, log = run_gate(dict(OFF_PUSH, **{job: "skipped"}), **FULL_RUN)
    check(rc != 0 and f"FAIL {job} (skipped)" in log, f"G2 docs_push false: a skipped {job} fails")
for job in sorted(SKIPS + ["preflight", "lint"]):
    for result in ("failure", "cancelled"):
        rc, log = run_gate(dict(ALL, **{job: result}))
        check(rc != 0 and f"FAIL {job} ({result})" in log, f"G3 docs_push true: {job} {result} fails")
for job in ("preflight", "lint"):
    rc, log = run_gate(dict(ALL, **{job: "skipped"}))
    check(rc != 0 and f"FAIL {job} (skipped)" in log, f"G4 docs_push true: a skipped {job} fails")
rc, log = run_gate({"soak": "skipped", "static-analysis": "skipped"}, event="pull_request", FULL_TIER="false", DOCS_PUSH="false")
check(rc != 0 and "FAIL static-analysis (skipped)" in log, "G5 a docs-only pull request may not skip static-analysis")


def as_regex(glob):
    """A paths-ignore entry as the DOCS_ONLY_PATTERN alternative it stands for."""
    if glob.startswith("**."):
        return re.escape(glob[2:]) + "$"
    if glob.endswith("/**"):
        return "^" + re.escape(glob[:-2])
    return "unknown glob " + glob


for name in ("signatures.yml", "codeql.yml", "toolchain-image.yml"):
    src = open(os.path.join(DIR, name)).read()
    m = re.search(r"\n  push:\n    branches: \[main\]\n(?:    #[^\n]*\n)*    paths-ignore: \[([^\]\n]*)\]\n", src)
    globs = re.findall(r"'([^']*)'", m.group(1)) if m else []
    got = "(" + "|".join(as_regex(g) for g in globs) + ")"
    check(got == PATTERN, f"P1 {name}: paths-ignore {globs} is {got}, DOCS_ONLY_PATTERN is {PATTERN}")
    check(src.count("paths-ignore:") == 1, f"P1 {name}: only the push trigger ignores paths")

print(f"ci-docs-push-tests: {len(FAILS)} failure(s)")
sys.exit(1 if FAILS else 0)
