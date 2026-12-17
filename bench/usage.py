#!/usr/bin/env python3
# usage.py cpu|memory name=pid...: per tree of processes, its CPU in ticks of 10 ms (of the living
# processes and of those they waited for), or its proportional memory in kB (shared pages divided
# by the processes that share them). Every process counts for the root it descends from.
import os
import sys

what = sys.argv[1]
roots = {}
for arg in sys.argv[2:]:
    name, _, pid = arg.partition("=")
    if pid:
        roots[int(pid)] = name
parent, fields = {}, {}
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        with open(f"/proc/{entry}/stat") as f:
            stat = f.read()
    except OSError:
        continue
    rest = stat[stat.rindex(")") + 2:].split()
    parent[int(entry)], fields[int(entry)] = int(rest[1]), rest
totals = {name: 0 for name in roots.values()}
for pid, f in fields.items():
    p = pid
    while p > 1 and p not in roots:
        p = parent.get(p, 0)
    if p not in roots:
        continue
    if what == "cpu":
        totals[roots[p]] += sum(int(x) for x in f[11:15])
        continue
    try:
        with open(f"/proc/{pid}/smaps_rollup") as m:
            for line in m:
                if line.startswith("Pss:"):
                    totals[roots[p]] += int(line.split()[1])
    except OSError:
        pass
for name, total in totals.items():
    print(name, total)
