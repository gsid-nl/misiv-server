# Copyright 2026 GSID
# SPDX-License-Identifier: AGPL-3.0-only
"""Compares the DKIM and ARC results of this server with those of dkimpy (pip install dkimpy).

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
    message = (out / name).read_bytes()
    theirs, _, reason = dkim.arc_verify(message, dnsfunc=txt)
    compared = [("arc", ours["arc"], (theirs or b"fail").decode(), reason)]
    for i, result in enumerate(ours["dkim"]):
        try:
            valid = dkim.DKIM(message).verify(idx=i, dnsfunc=txt)
        except dkim.DKIMException as e:
            valid, reason = False, e
        compared.append(("dkim", "pass" if result == "pass" else "fail", "pass" if valid else "fail", reason))
    for what, here, there, reason in compared:
        count[what, here, there] += 1
        if here != there:
            wrong += 1
            print(f"{name}: {what} here {here}, dkimpy {there} ({reason})")
print(dict(count))
sys.exit(1 if wrong else 0)
