#!/usr/bin/env python3
"""Minimal validator for formal/TASK-REGISTRY.yaml and formal/BATCHES.yaml.

Run from the repository root:
    python3 formal/governance/tools-pin/validate_registry.py [--registry F] [--batches F]
Exit code 0 when no error is found, 1 otherwise. Needs python3 and PyYAML only.
"""
import argparse
import sys

import yaml

TASK_STATUS = {"planned", "in_progress", "delivered", "accepted", "blocked"}
BATCH_STATUS = {"planned", "in_progress", "partial", "done"}
errors = []


def err(msg):
    errors.append(msg)


def find_cycle(graph):
    """Return one node on a cycle of graph {node: iterable(node)}, or None."""
    state = {}  # 1 = in progress, 2 = done
    for root in graph:
        stack = [(root, iter(graph.get(root, ())))]
        if state.get(root):
            continue
        state[root] = 1
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                state[node] = 2
                stack.pop()
            elif state.get(nxt) == 1:
                return nxt
            elif not state.get(nxt) and nxt in graph:
                state[nxt] = 1
                stack.append((nxt, iter(graph[nxt])))
    return None


def ancestors(graph, node, seen=None):
    seen = set() if seen is None else seen
    for parent in graph.get(node, ()):
        if parent not in seen:
            seen.add(parent)
            ancestors(graph, parent, seen)
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="formal/TASK-REGISTRY.yaml")
    ap.add_argument("--batches", default="formal/BATCHES.yaml")
    args = ap.parse_args()
    try:
        reg = yaml.safe_load(open(args.registry, encoding="utf-8"))
        bat = yaml.safe_load(open(args.batches, encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        print(f"ERROR cannot load YAML: {exc}")
        return 1

    tasks, phases = reg.get("tasks", []), reg.get("phases", {})
    default_status = reg.get("defaults", {}).get("status", "planned")
    ids = [t.get("id") for t in tasks]
    for dup in sorted({i for i in ids if ids.count(i) > 1}, key=str):
        err(f"duplicate task id {dup}")
    deps = {t["id"]: list(t.get("depends_on") or []) for t in tasks}
    phase_keys = set(phases)
    for k in phase_keys:
        if not isinstance(k, str):
            err(f"phase key {k!r} is not a string")
    for t in tasks:
        tid = t["id"]
        for d in deps[tid]:
            if d not in deps:
                err(f"{tid}: unknown dependency {d}")
        ph = t.get("phase")
        if not isinstance(ph, str):
            err(f"{tid}: phase {ph!r} is not a string")
        elif ph not in phase_keys:
            err(f"{tid}: phase {ph!r} is not declared in phases")
        if not t.get("write_scope"):
            err(f"{tid}: missing write_scope")
        status = t.get("status", default_status)
        if status not in TASK_STATUS:
            err(f"{tid}: invalid task status {status!r}")
    cyc = find_cycle(deps)
    if cyc:
        err(f"depends_on cycle through {cyc}")

    done_before = set(bat.get("done_before_batches") or [])
    batches = bat.get("batches", [])
    bids = [b["id"] for b in batches]
    for dup in sorted({i for i in bids if bids.count(i) > 1}):
        err(f"duplicate batch id {dup}")
    after = {b["id"]: list(b.get("after") or []) for b in batches}
    status_of = {b["id"]: b.get("status") for b in batches}
    last_batch = {}  # task -> last batch listing it
    for b in batches:
        if b.get("status") not in BATCH_STATUS:
            err(f"{b['id']}: invalid batch status {b.get('status')!r}")
        for a in after[b["id"]]:
            if a not in after:
                err(f"{b['id']}: unknown after {a}")
        for t in b.get("tasks") or []:
            if t not in deps:
                err(f"{b['id']}: unknown task {t}")
            last_batch[t] = b["id"]
    cyc = find_cycle(after)
    if cyc:
        err(f"after cycle through {cyc}")
    for t in deps:
        if t not in done_before and t not in last_batch:
            err(f"{t}: task is in no batch and not in done_before_batches")

    if not errors:  # after-graph is acyclic and well-formed from here on
        for b in batches:
            allowed = ancestors(after, b["id"]) | {b["id"]}
            for t in b.get("tasks") or []:
                for d in deps.get(t, ()):
                    if d not in done_before and last_batch.get(d) not in allowed:
                        err(f"{b['id']}: task {t} depends on {d}, whose last batch "
                            f"{last_batch.get(d)} is not {b['id']} or an ancestor")
            if b["status"] in {"done", "in_progress", "partial"}:
                bad = [a for a in after[b["id"]] if status_of.get(a) != "done"]
                if bad:
                    err(f"{b['id']} is {b['status']} but after {bad} is not done")

    print(f"tasks={len(tasks)} batches={len(batches)} errors={len(errors)}")
    for e in errors:
        print(f"ERROR {e}")
    if not errors:
        order = {"in_progress": 0, "partial": 1, "planned": 2}
        eligible = [b for b in batches if b["status"] in order
                    and all(status_of[a] == "done" for a in after[b["id"]])]
        eligible.sort(key=lambda b: order[b["status"]])  # stable: list order kept
        nxt = eligible[0]["id"] if eligible else None
        print(f"next eligible batch: {nxt}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
