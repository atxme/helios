#!/usr/bin/env python3
"""Check code-map-gateway.yaml (and anchors of AUD-08-gateway.md) against the baseline. Run from the repo root."""
import re, subprocess, sys, collections, yaml
D = "formal/specification/audit/aud-08/"
errs = []
def err(m): errs.append(m)
doc = yaml.safe_load(open(D + "code-map-gateway.yaml"))
BASE = doc["meta"]["baseline"]
cache = {}
def src(path):
    if path not in cache:
        r = subprocess.run(["git", "show", f"{BASE}:{path}"], capture_output=True, text=True)
        cache[path] = r.stdout.split("\n") if r.returncode == 0 else None
        if r.returncode: err(f"missing at baseline: {path}")
    return cache[path]
norm = lambda s: " ".join(s.split())
def bounds(path, a, b, ctx):
    L = src(path)
    if L is not None and not (1 <= a <= b <= len(L) - (1 if L and L[-1] == "" else 0)): err(f"{ctx}: lines {a}-{b} outside {path} ({len(L)})")
ids = collections.Counter()
for sec in ("functions", "transitions", "await_points"):
    for e in doc[sec]: ids[e["id"]] += 1
for k, n in ids.items():
    if n > 1: err(f"duplicate id {k}")
for k in ("functions", "states", "transitions", "await_points", "order_at_commit", "handshake_observation", "trust_reads", "tests"):
    if k not in doc: err(f"missing section {k}")
need = {"functions": "id file lines signature visibility async role calls locks state_read state_written clauses tests",
        "transitions": "id from to trigger guard effects function file lines under_lock clauses",
        "await_points": "id file line function window state_at_await already_posed_or_persisted if_future_dropped_here",
        "tests": "name file line asserts exercises", "trust_reads": "p summary reads note"}
for sec, keys in need.items():
    for e in doc[sec]:
        for k in keys.split():
            if k not in e: err(f"{sec} {e.get('id') or e.get('name') or e.get('p')}: missing field {k}")
for f in doc["functions"]:
    a, b = f["lines"]; bounds(f["file"], a, b, f["id"]); L = src(f["file"])
    if L and norm(f["signature"]) not in norm(" ".join(L[a - 1:b])): err(f"{f['id']}: signature not in lines {a}-{b}")
    for c in f["calls"]:
        if c.startswith("F-") and c not in ids: err(f"{f['id']}: unknown call {c}")
for t in doc["transitions"]:
    a, b = t["lines"]; bounds(t["file"], a, b, t["id"])
    if t["function"] not in ids: err(f"{t['id']}: unknown function {t['function']}")
AWAIT = re.compile(r"\.await|select!|\btimeout\(")
COUNT = re.compile(r"\.await|select!")
for p in doc["await_points"]:
    L = src(p["file"])
    if L is None or not (1 <= p["line"] <= len(L)) or not AWAIT.search(L[p["line"] - 1]): err(f"{p['id']}: {p['file']}:{p['line']} has no await/select!/timeout")
    if p["function"] not in ids: err(f"{p['id']}: unknown function {p['function']}")
for t in doc["tests"]:
    L = src(t["file"])
    if L is None or f"fn {t['name']}" not in L[t["line"] - 1]: err(f"test {t['name']}: not at {t['file']}:{t['line']}")
    for e in t["exercises"]:
        if e not in ids: err(f"test {t['name']}: unknown id {e}")
ANCH = re.compile(r"(crates/[\w./-]+\.rs):(\d+)(?:-(\d+))?")
def walk(x):
    if isinstance(x, str): yield x
    else:
        for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else []): yield from walk(v)
nanch = 0
for s in walk(doc):
    for m in ANCH.finditer(s):
        nanch += 1; bounds(m.group(1), int(m.group(2)), int(m.group(3) or m.group(2)), "anchor " + m.group(0))
PRE = {"H": "crates/heliosd/src/key_negotiation/", "A": "crates/aether-key-negotiation/src/", "W": "crates/helios-wireguard/src/", "O": "crates/heliosd/src/orchestrator/"}
try:
    for m in re.finditer(r"\b([HAWO])/([\w/]+\.rs):(\d+)(?:-(\d+))?", open(D + "AUD-08-gateway.md").read()):
        nanch += 1; bounds(PRE[m.group(1)] + m.group(2), int(m.group(3)), int(m.group(4) or m.group(3)), "md anchor " + m.group(0))
except FileNotFoundError: pass
def prod(L):
    out, i = [], 0
    while i < len(L):
        if L[i].startswith("#[cfg(test)]"):
            j = i + 1
            while L[j].startswith("#["): j += 1
            if L[j].rstrip().endswith("{"): break
            i = j + 1; continue
        out.append((i + 1, L[i])); i += 1
    return out
ref = collections.defaultdict(set)
for p in doc["await_points"]: ref[p["file"]].add(p["line"])
print(f"{'file read':72} {'await lines':>11} {'referenced':>10} {'discarded':>9}")
tot = [0, 0]; noawait = 0
for f in doc["meta"]["files_read"]:
    L = src(f)
    if not L: continue
    n = {ln for ln, s in prod(L) if COUNT.search(s)}
    tot[0] += len(n); tot[1] += len(ref[f] & n)
    if n: print(f"{f.replace('crates/', ''):72} {len(n):11} {len(ref[f] & n):10} {len(n - ref[f]):9}")
    else: noawait += 1
print(f"(files read with no await line in non-test code: {noawait})")
print(f"{'TOTAL':72} {tot[0]:11} {tot[1]:10} {tot[0] - tot[1]:9}")
byfn = collections.Counter((p["function"], p["window"]) for p in doc["await_points"])
print("await points by function/window:", dict(sorted(byfn.items())))
print(f"functions={len(doc['functions'])} states={len(doc['states']['slot_state_enum']['variants'])} transitions={len(doc['transitions'])} await_points={len(doc['await_points'])} tests={len(doc['tests'])} anchors_checked={nanch}")
print(f"ERRORS: {len(errs)}"); [print("  " + e) for e in errs]
sys.exit(1 if errs else 0)
