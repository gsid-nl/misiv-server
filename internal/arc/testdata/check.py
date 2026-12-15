# Copyright 2026 GSID
# SPDX-License-Identifier: AGPL-3.0-only
"""Compares the ARC results of this server with those of dkimpy (pip install dkimpy).

    MISIV_ARC_OUT=/tmp/arc go test -run TestOtherImplementation ./internal/arc
    python3 internal/arc/testdata/check.py /tmp/arc
"""
import collections
import json
import pathlib
import sys

import dkim

out = pathlib.Path(sys.argv[1])
expected = json.loads((out / "expected.json").read_text())
dns = expected["dns"]


def txt(name, timeout=5):
    records = dns.get(name.decode().rstrip("."))
    return records[0].encode() if records else None


count, wrong = collections.Counter(), 0
for name, ours in sorted(expected["results"].items()):
    theirs, _, reason = dkim.arc_verify((out / name).read_bytes(), dnsfunc=txt)
    theirs = (theirs or b"fail").decode()
    count[ours, theirs] += 1
    if ours != theirs:
        wrong += 1
        print(f"{name}: here {ours}, dkimpy {theirs} ({reason})")
print(dict(count))
sys.exit(1 if wrong else 0)
