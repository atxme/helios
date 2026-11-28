#!/usr/bin/env python3
"""Check clauses-*.yaml against the v5 contract at the baseline revision.
Run from the repository root: python3 formal/specification/audit/aud-01/check_index.py [DIR_OR_FILE ...]"""
import collections, glob, os, re, subprocess, sys
import yaml

DIR = "formal/specification/audit/aud-01"
SRC = "docs/specification/NEGOCIATION-DE-CLE-V5.md"
KINDS = {"requirement", "prohibition", "parameter", "format", "ordering", "state", "error",
         "security-claim", "definition", "assumption", "rationale-only"}
MODS = {"must", "must-not", "should", "may", "is"}
ACTORS = {"gateway", "orion", "both", "operator", "backend", "astra", "adversary", "n/a"}
FIELDS = ["id", "section", "lines", "quote", "kind", "modality", "actor", "summary", "refs", "obligations"]
ID_RE = re.compile(r"^C-(\d{2}|P)(\.\d+)?-(\d{2,})$")
# Sections: "P" = preamble (lines before the first numbered heading), then "0", "1", ... as in the contract.
ORDER = ["P"] + [str(i) for i in range(0, 100)]


def idpre(sec):
    top, _, rest = sec.partition(".")
    return (top if top == "P" else top.zfill(2)) + ("." + rest if rest else "")

errors, warns = [], []
err = errors.append

base = yaml.safe_load(open("formal/TASK-REGISTRY.yaml", encoding="utf-8"))["baseline_revision"]
text = subprocess.run(["git", "show", "%s:%s" % (base, SRC)], capture_output=True, check=True).stdout.decode("utf-8")
src = text.split("\n")
if src and src[-1] == "":
    src.pop()
N = len(src)

# Section owning each line, from numbered ## / ### headings only.
sec_of, cur, head_line = {}, "P", {"P": 1}
for i, ln in enumerate(src, 1):
    m = re.match(r"^(##|###) (\d+(?:\.\d+)?)[. ]", ln)
    if m:
        cur = m.group(2)
        head_line[cur] = i
    sec_of[i] = cur

clauses, tops = [], set()
args = sys.argv[1:] or [DIR]
paths = sorted(f for a in args for f in (glob.glob(os.path.join(a, "clauses-*.yaml")) if os.path.isdir(a) else [a]))
for path in paths:
    data = yaml.safe_load(open(path, encoding="utf-8"))["clauses"]
    ids, prev = set(), 0
    for c in data:
        cid = c.get("id", "?")
        for f in FIELDS:
            if f not in c:
                err("%s: missing field %s" % (cid, f))
        if any(f not in c for f in FIELDS):
            continue
        if not isinstance(c["section"], str):
            err("%s: section must be a quoted string, got %r (write section: '0', not 0)" % (cid, c["section"]))
            continue
        m = ID_RE.match(cid)
        if not m:
            err("%s: malformed id" % cid)
        elif not isinstance(c["section"], str) or idpre(c["section"]) != cid[2:].rsplit("-", 1)[0]:
            err("%s: id does not match section %r" % (cid, c["section"]))
        if cid in ids:
            err("%s: duplicate id" % cid)
        ids.add(cid)
        if c["kind"] in ("requirement", "prohibition") and c["modality"] == "is":
            err("%s: %s cannot have modality is" % (cid, c["kind"]))
        if c["kind"] == "prohibition" and c["modality"] != "must-not":
            err("%s: prohibition must have modality must-not" % cid)
        if c["kind"] == "security-claim" and c["modality"] != "is":
            err("%s: security-claim must have modality is" % cid)
        for key, allowed in (("kind", KINDS), ("modality", MODS), ("actor", ACTORS)):
            if c[key] not in allowed:
                err("%s: bad %s %r" % (cid, key, c[key]))
        if not all(isinstance(c[k], list) for k in ("refs", "obligations")):
            err("%s: refs and obligations must be lists" % cid)
        if not str(c["summary"]).strip():
            err("%s: empty summary" % cid)
        a, b = (c["lines"] + [0, 0])[:2] if isinstance(c["lines"], list) else (0, 0)
        if not (1 <= a <= b <= N):
            err("%s: lines out of bounds %r" % (cid, c["lines"]))
            continue
        if a < prev:
            err("%s: lines start %d before previous start %d" % (cid, a, prev))
        prev = a
        q = c["quote"]
        if "\n" in q or len(q) > 200 or len(q) < 1:
            err("%s: quote multi-line or longer than 200" % cid)
        hits = [i for i in range(a, b + 1) if q in src[i - 1]]
        if not hits:
            where = [i for i in range(1, N + 1) if q in src[i - 1]]
            err("%s: quote not found in lines %d-%d (found at %s)" % (cid, a, b, where[:3]))
        elif len(q) < 30 and len(src[hits[0] - 1].strip()) >= 30:
            err("%s: quote under 30 chars though its line is longer" % cid)
        for i in (a, b):
            if sec_of[i] != c["section"]:
                err("%s: declared section %s but line %d is in section %s" % (cid, c["section"], i, sec_of[i]))
        words = set(re.findall(r"\w{5,}", c["summary"].lower())) if isinstance(c["summary"], str) else set()
        if words and not any(w in " ".join(src[a - 1:b]).lower() for w in words):
            warns.append("%s: no significant summary word found in lines %d-%d" % (cid, a, b))
        tops.add(c["section"].split(".")[0])
        clauses.append(c)

print("clauses: %d" % len(clauses))
by_sec = collections.Counter(c["section"] for c in clauses)
print("by section:", ", ".join("%s=%d" % (k, by_sec[k]) for k in sorted(by_sec, key=lambda s: [ORDER.index(s.split(".")[0])] + [int(x) for x in s.split(".")[1:]])))
print("by kind:", ", ".join("%s=%d" % kv for kv in sorted(collections.Counter(c["kind"] for c in clauses).items())))
print("quotes under 30 chars (entire short line): %d" % sum(len(c["quote"]) < 30 for c in clauses))
if tops:
    lo = head_line[min(tops, key=ORDER.index)]
    nxt = head_line.get(ORDER[ORDER.index(max(tops, key=ORDER.index)) + 1], N + 1)
    scope = [i for i in range(lo, nxt) if src[i - 1].strip()]
    cov = set(i for c in clauses for i in range(c["lines"][0], c["lines"][1] + 1))
    print("scope lines %d-%d: non-blank covered %d/%d = %.1f%%" % (lo, nxt - 1, len([i for i in scope if i in cov]), len(scope), 100.0 * len([i for i in scope if i in cov]) / len(scope)))
    run, gaps = [], []
    for i in scope + [None]:
        if i is not None and i not in cov:
            run.append(i)
            continue
        if run and run[-1] - run[0] + 1 > 25:
            gaps.append((run[0], run[-1]))
        run = []
    print("uncovered ranges over 25 lines: %s" % (gaps if gaps else "none"))
for w in warns:
    print("WARN", w)
print("warnings: %d" % len(warns))
for e in errors:
    print("ERROR", e)
print("errors: %d" % len(errors))
sys.exit(1 if errors else 0)
