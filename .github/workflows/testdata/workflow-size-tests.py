"""The workflow templates stay under GitHub's workflow file size limit.

GitHub refuses a workflow file over its size limit, and the refused
workflow runs no job at all: trusted-imx95's code-review.yml reached
540,506 bytes with its v5.16.0 carrier, and no Code Review job ran there
from 09:54Z on 2026-12-05 (Tenant Agent 12:12Z 2026-12-05). The ceiling
here is 480,000 bytes, below the limit, so that the template and a
repository's copy with its own lines both stay under it. Every workflow
template is held to it; code-review.yml is named so its line always prints.
Run: python3 -I software/templates/github-actions/testdata/workflow-size-tests.py
"""
import glob
import os
import sys

CEILING = 480_000
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

failed = 0
paths = sorted(glob.glob(os.path.join(HERE, "*.yml")))
named = os.path.join(HERE, "code-review.yml")
if named not in paths:
    print("FAIL code-review.yml: missing")
    failed += 1
for p in paths:
    size = os.path.getsize(p)
    ok = size <= CEILING
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {os.path.basename(p)}: {size} bytes (ceiling {CEILING})")
print(f"{len(paths)} templates, {failed} over the ceiling")
sys.exit(1 if failed else 0)
