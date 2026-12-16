# Copyright 2026 GSID
# SPDX-License-Identifier: AGPL-3.0-only
"""Writes the test suite of RFC 7208 (rfc7208-tests.yml, of the openspf project) as JSON, for
TestSuite. It has its own license, so it is not here; pyspf and other projects have a copy.

    python3 internal/spf/testdata/suite.py rfc7208-tests.yml > /tmp/suite.json
    MISIV_SPF_SUITE=/tmp/suite.json go test -run TestSuite ./internal/spf
"""
import json
import sys

import yaml

scenarios = []
for path in sys.argv[1:]:
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for scenario in filter(None, yaml.safe_load_all(f)):
            zone = {}
            for name, records in scenario.get("zonedata", {}).items():
                found = {}
                for r in records:
                    if isinstance(r, str):
                        found["TIMEOUT"] = []
                        continue
                    for kind, value in r.items():
                        if kind in ("TXT", "SPF") and isinstance(value, list):
                            value = "".join(value)
                        found.setdefault(kind, []).append(value)
                # Without TXT records the ones of the old type SPF are meant; NONE is none.
                if "TXT" not in found and "SPF" in found:
                    found["TXT"] = found["SPF"]
                found.pop("SPF", None)
                if found.get("TXT") == ["NONE"]:
                    del found["TXT"]
                zone[str(name).lower()] = found
            # DNS follows aliases, so the tests do not see them.
            for name, records in zone.items():
                target = records
                for _ in range(10):
                    target = zone.get(str(target["CNAME"][0]).lower().rstrip("."), {}) if "CNAME" in target else target
                if target is not records:
                    zone[name] = target
            tests = {}
            for name, t in scenario["tests"].items():
                result = t["result"] if isinstance(t["result"], list) else [t["result"]]
                tests[name] = {"ip": t["host"], "helo": t["helo"], "sender": t["mailfrom"] or "", "want": result}
            scenarios.append({"name": scenario.get("description") or scenario.get("comment", "").strip(), "zone": zone, "tests": tests})
json.dump(scenarios, sys.stdout, indent=1)
