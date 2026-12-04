#!/usr/bin/env python3
#
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# The table of digests of the post-quantum rules (PQ_RULES_DIGESTS in
# src/test/pq_script_tests.cpp) has one row for each revision of the rules.
# Its last row is for the current revision, and a row that is there is never
# changed or removed: a change to the rules gets a new revision and a new row.

import os
import re
import subprocess
import sys

TABLE = "src/test/pq_script_tests.cpp"
REVISION = "src/pqsig/retirement.h"


def rows(text):
    table = re.search(r"// BEGIN PQ_RULES_DIGESTS\n(.*?)// END PQ_RULES_DIGESTS", text, re.S)
    if table is None:
        return None
    return [(int(revision), digest) for revision, digest in re.findall(r'\{(\d+), "([0-9a-f]{64})"\}', table.group(1))]


def main():
    root = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    with open(os.path.join(root, TABLE), encoding="utf8") as table_file:
        current = rows(table_file.read())
    if not current:
        print(f"{TABLE}: no rows between the markers of PQ_RULES_DIGESTS")
        return 1
    if any(a[0] >= b[0] for a, b in zip(current, current[1:])):
        print(f"{TABLE}: the revisions of PQ_RULES_DIGESTS do not go up")
        return 1
    with open(os.path.join(root, REVISION), encoding="utf8") as revision_file:
        revision = re.search(r"PQ_RULES_REVISION\{(\d+)\}", revision_file.read())
    if revision is None or int(revision.group(1)) != current[-1][0]:
        print(f"{TABLE}: the last row of PQ_RULES_DIGESTS is for revision {current[-1][0]}, {REVISION} has {revision.group(1) if revision else 'none'}")
        return 1

    # The rows before this change: at the start of the range of commits being checked, and in the last commit
    commit_range = os.getenv("COMMIT_RANGE")
    bases = ["HEAD"] + ([re.split(r"\.\.\.?", commit_range)[0]] if commit_range else [])
    for base in bases:
        shown = subprocess.run(["git", "show", f"{base}:{TABLE}"], capture_output=True, text=True, cwd=root)
        before = rows(shown.stdout) if shown.returncode == 0 else None
        if before and current[:len(before)] != before:
            print(f"{TABLE}: a row of PQ_RULES_DIGESTS that {base} has was changed or removed. A change to the rules gets a new revision and a new row.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
