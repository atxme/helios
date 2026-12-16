#!/usr/bin/env python3
"""Minimal validator for formal/TASK-REGISTRY.yaml and formal/BATCHES.yaml.

Run from the repository root:
    python3 formal/governance/tools-pin/validate_registry.py [--registry F] [--batches F] [--catalogue F]
DEC-09 check: each nature the catalogue declares for an obligation must be carried by at least
one task of the matching method family. The count is NOT proof coverage (arbitrage B01 N9).
Exit code 0 when no error is found, 1 otherwise. Needs python3 and PyYAML only.
"""
import argparse
import re
import sys

import yaml

TASK_STATUS = {"planned", "in_progress", "delivered", "accepted", "blocked"}
BATCH_STATUS = {"planned", "in_progress", "partial", "done"}
# DEC-09: nature declared by the catalogue -> task id prefixes of the method (catalogue, "Natures de
# propriété et méthodes envisagées"). Kept equal to dec09_nature_families of
# formal/properties/prop-schema/schema.yaml, which check_prop_schema.py verifies.
NATURE_FAMILIES = {
    "Secret": {"TAM"}, "Authentification": {"TAM"}, "Accord": {"TAM"}, "Accord injectif": {"TAM"},
    "Unicité": {"TAM", "TLA"}, "Équivalence": {"TAM"},
    "État": {"TLA"}, "Vivacité": {"TLA"}, "Atteignabilité": {"TLA"}, "Persistance": {"TLA"},
    "Temps": {"TIM"}, "Fonctions": {"RUST"}, "Composition": {"CMP"}, "Audit": {"RUST"}, "Cible": {"EXP"},
}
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


def catalogue_natures(path):
    """Return {obligation id: [natures]} read from the "Obligations" tables of the catalogue."""
    lines = open(path, encoding="utf-8").read().split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("## Obligations"))
    stop = next(i for i, l in enumerate(lines) if l.startswith("## Traçabilité"))
    out = {}
    for line in lines[start:stop]:
        m = re.match(r"^\| ([A-Z]+-\d\d) \|.*\| ([^|]+) \|$", line)
        if m:
            out[m[1]] = [n.strip() for n in m[2].split(",")]
    return out


def check_dec09(tasks, natures):
    """Report each (obligation, nature) pair that no task of the method family carries."""
    pairs = carried = 0
    for obl, nats in natures.items():
        for nat in nats:
            pairs += 1
            families = NATURE_FAMILIES.get(nat)
            if families is None:
                err(f"DEC-09: {obl}: nature {nat!r} has no method family")
                continue
            if any(obl in (t.get("obligations") or []) and t["id"].split("-")[0] in families for t in tasks):
                carried += 1
            else:
                err(f"DEC-09: {obl} nature {nat!r} is carried by no task of family {sorted(families)}")
    return len(natures), pairs, carried


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="formal/TASK-REGISTRY.yaml")
    ap.add_argument("--batches", default="formal/BATCHES.yaml")
    ap.add_argument("--catalogue", default="docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md")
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

    try:
        dec09 = check_dec09(tasks, catalogue_natures(args.catalogue))
    except (OSError, StopIteration) as exc:
        dec09 = None
        err(f"DEC-09: cannot read the catalogue obligations: {exc}")

    print(f"tasks={len(tasks)} batches={len(batches)} errors={len(errors)}")
    if dec09:
        print(f"DEC-09: {dec09[0]} obligations, {dec09[1]} (obligation, nature) pairs, {dec09[2]} carried by a task "
              "of the matching method family; this count is not a proof coverage (arbitrage B01 N9)")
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
