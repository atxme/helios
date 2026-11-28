#!/usr/bin/env python3
"""Check a code map (default code-map-gateway.yaml; or code-map-orion.yaml) and the anchors of the report that goes with it
(AUD-08-gateway.md, AUD-08-orion.md) against the baseline. Run from the repo root:
    python3 formal/specification/audit/aud-08/check_code_map.py [code-map-gateway.yaml | code-map-orion.yaml]"""
import re, subprocess, sys, collections, yaml
D = "formal/specification/audit/aud-08/"
errs = []
err = errs.append
MAPFILE = sys.argv[1] if len(sys.argv) > 1 else D + "code-map-gateway.yaml"
if "code-map-" not in MAPFILE.split("/")[-1]: sys.exit(f"{MAPFILE}: expected a code-map-<part>.yaml file")
_d, _b = MAPFILE.rsplit("/", 1) if "/" in MAPFILE else (".", MAPFILE)
REPORT = (_d + "/" if "/" in MAPFILE else "") + "AUD-08-" + _b.split("code-map-")[-1].replace(".yaml", ".md")
doc = yaml.safe_load(open(MAPFILE))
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
    if L is not None and not (1 <= a <= b <= len(L) - (L[-1] == "")): err(f"{ctx}: lines {a}-{b} outside {path}")
ids = collections.Counter(e["id"] for sec in ("functions", "transitions", "await_points") for e in doc[sec])
err(f"duplicate id {[k for k, n in ids.items() if n > 1]}") if any(n > 1 for n in ids.values()) else None
need = {"functions": "id file lines signature visibility async role calls locks state_read state_written clauses tests",
        "transitions": "id from to trigger guard effects function file lines under_lock clauses",
        "await_points": "id file line function window state_at_await already_posed_or_persisted if_future_dropped_here",
        "discarded_awaits": "file line reason", "tests": "name file line asserts exercises", "trust_reads": "p summary reads note"}
PART = doc["meta"].get("part", "gateway")
REQUIRED = {"gateway": ("states", "order_at_commit", "handshake_observation"),
            "orion": ("states", "handshake_observation", "client_sequence", "client_failure_paths", "renewal_and_release", "floor", "enrollment", "trust_reads")}
for k in REQUIRED.get(PART, REQUIRED["gateway"]):
    if k not in doc: err(f"missing section {k}")
for sec, keys in need.items():
    for e in doc.get(sec, []):
        err(f"{sec} {e.get('id') or e.get('name') or e.get('p')}: missing {[k for k in keys.split() if k not in e]}") if any(k not in e for k in keys.split()) else None
for f in doc["functions"]:
    a, b = f["lines"]; bounds(f["file"], a, b, f["id"]); L = src(f["file"])
    if L and norm(f["signature"]) not in norm(" ".join(L[a - 1:b])): err(f"{f['id']}: signature not in lines {a}-{b}")
    err(f"{f['id']}: unknown call {[c for c in f['calls'] if c.startswith('F-') and c not in ids]}") if any(c.startswith("F-") and c not in ids for c in f["calls"]) else None
for t in doc["transitions"]:
    bounds(t["file"], *t["lines"], t["id"])
    if t["function"] not in ids: err(f"{t['id']}: unknown function {t['function']}")
AWAIT, COUNT = re.compile(r"\.await|select!|\btimeout\("), re.compile(r"\.await|select!")
for p in doc["await_points"]:
    L = src(p["file"])
    if L is None or not (1 <= p["line"] <= len(L)) or not AWAIT.search(L[p["line"] - 1]): err(f"{p['id']}: {p['file']}:{p['line']} has no await/select!/timeout")
    if p["function"] not in ids: err(f"{p['id']}: unknown function {p['function']}")
for t in doc["tests"]:
    L = src(t["file"])
    if L is None or f"fn {t['name']}" not in L[t["line"] - 1]: err(f"test {t['name']}: not at {t['file']}:{t['line']}")
    err(f"test {t['name']}: unknown id") if any(e not in ids for e in t["exercises"]) else None
CT = src("docs/specification/NEGOCIATION-DE-CLE-V5.md")
PRE = doc["meta"].get("anchor_prefixes") or {"H": "crates/heliosd/src/key_negotiation/", "A": "crates/aether-key-negotiation/src/", "W": "crates/helios-wireguard/src/", "O": "crates/heliosd/src/orchestrator/"}
PRE_RE = "[" + "".join(PRE) + "]"
def walk(x):
    if isinstance(x, str): yield x
    elif isinstance(x, (dict, list)):
        for v in (x.values() if isinstance(x, dict) else x): yield from walk(v)
try: md = open(REPORT).read()
except FileNotFoundError: md = ""; print(f"WARNING: report {REPORT} not found, anchors of the report are not checked")
nanch = 0
for s in list(walk(doc)) + [md]:
    for m in re.finditer(r"(crates/[\w./-]+\.rs):(\d+)(?:-(\d+))?", s): nanch += 1; bounds(m[1], int(m[2]), int(m[3] or m[2]), "anchor " + m[0])
    for m in re.finditer(r"\b(" + PRE_RE + r")/([\w/]+\.rs):(\d+)(?:-(\d+))?", s): nanch += 1; bounds(PRE[m[1]] + m[2], int(m[3]), int(m[4] or m[3]), "md anchor " + m[0])
    for m in re.finditer(r"§[\w.]*:(\d+)(?:-(\d+))?", s): nanch += 1; bounds("docs/specification/NEGOCIATION-DE-CLE-V5.md", int(m[1]), int(m[2] or m[1]), "contract anchor " + m[0])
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
ref = collections.defaultdict(set); dis = collections.defaultdict(set)
for p in doc["await_points"]: ref[p["file"]].add(p["line"])
for d in doc["discarded_awaits"]:
    dis[d["file"]].add(d["line"])
    if d["line"] in ref[d["file"]]: err(f"discarded await also in await_points: {d['file']}:{d['line']}")
print(f"{'file read':72} {'await lines':>11} {'referenced':>10} {'discarded':>9}")
tot = [0, 0, 0]; noawait = 0
for f in doc["meta"]["files_read"]:
    L = src(f)
    n = {ln for ln, s in prod(L or []) if COUNT.search(s)}
    for ln in sorted(n - ref[f] - dis[f]): err(f"await neither in await_points nor in discarded_awaits: {f}:{ln}")
    for ln in sorted(dis[f] - n): err(f"discarded_awaits entry is not an await line: {f}:{ln}")
    tot = [tot[0] + len(n), tot[1] + len(ref[f] & n), tot[2] + len(dis[f] & n)]
    if n: print(f"{f.replace('crates/', ''):72} {len(n):11} {len(ref[f] & n):10} {len(dis[f] & n):9}")
    else: noawait += 1
print(f"(files read with no await line in non-test code: {noawait})")
print(f"{'TOTAL':72} {tot[0]:11} {tot[1]:10} {tot[2]:9}")
print("await points by window:", dict(collections.Counter(p["window"] for p in doc["await_points"])))
print(f"functions={len(doc['functions'])} states={len(doc['states']['slot_state_enum']['variants']) if 'slot_state_enum' in doc['states'] else len(doc['states']['tunnel_state']['variants'])} transitions={len(doc['transitions'])} await_points={len(doc['await_points'])} discarded={len(doc['discarded_awaits'])} tests={len(doc['tests'])} anchors_checked={nanch}")
print(f"ERRORS: {len(errs)}"); [print("  " + e) for e in errs]
sys.exit(1 if errs else 0)
