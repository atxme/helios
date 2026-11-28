#!/usr/bin/env python3
"""Check decisions.yaml (AUD-02) against the ADR-005 and the v5 contract at the baseline. Run from the repo root."""
import glob, re, subprocess, sys, yaml
D = 'formal/specification/audit/aud-02/decisions.yaml'
ADR, SPEC = 'docs/adr/ADR-005-NEGOCIATION-DE-CLE.md', 'docs/specification/NEGOCIATION-DE-CLE-V5.md'
TOPICS = set('modes authentication derivation sequence session-liveness floor client-identity enrollment persistence anti-replay algorithms release renewal threat-model limits transport other'.split())
STATUS = {'in-force', 'superseded', 'historical', 'unclear'}
REL = {'same', 'refined', 'diverges', 'absent', 'n/a'}
KEYS = {'id', 'adr_lines', 'quote', 'topic', 'summary', 'status_v5', 'basis', 'contract', 'relation'}
OPT = {'superseded_by', 'note', 'partial'}
SCOPE = {'subject', 'detail', 'none'}
errs = []
def err(m): errs.append(m); print('ERROR', m)
def git(path):
    return subprocess.run(['git', 'show', f'{base}:{path}'], capture_output=True, text=True, check=True).stdout.split('\n')
reg = yaml.safe_load(open('formal/TASK-REGISTRY.yaml'))
base = reg['baseline_revision']
adr, spec = git(ADR), git(SPEC)
nspec = len(spec) - (1 if spec[-1] == '' else 0)
heads = {k: next(i + 1 for i, l in enumerate(adr) if l.startswith('## Amendement du ' + k)) for k in ('6 août', '8 août', '9 octobre')}
bounds = [('A-AM1', heads['6 août'], heads['8 août'] - 1), ('A-AM2', heads['8 août'], heads['9 octobre'] - 1), ('A-AM3', heads['9 octobre'], len(adr))]
def part_of(n):
    return next((p for p, a, b in bounds if a <= n <= b), 'A-V4')
clauses = set()
for f in glob.glob('formal/specification/audit/aud-01/clauses-*.yaml'):
    clauses |= {c['id'] for c in yaml.safe_load(open(f))['clauses']}
doc = yaml.safe_load(open(D))
dec = doc['decisions']
ids = {d['id'] for d in dec}
def check_ref(who, r):
    m = re.fullmatch(r'§[^:\s]+:(\d+)(?:-(\d+))?', r)
    if m:
        if not 1 <= int(m[1]) <= int(m[2] or m[1]) <= nspec: err(f'{who}: line range out of contract bounds {r}')
    elif r not in clauses: err(f'{who}: unknown clause {r}')
last, seen = {}, set()
for d in dec:
    i = d.get('id', '?')
    v4 = str(i).startswith('A-V4')
    req = KEYS | ({'basis_scope'} if v4 else set())
    if set(d) - req - OPT or req - set(d): err(f'{i}: bad keys {sorted(set(d) ^ req)}'); continue
    if i in seen: err(f'{i}: duplicate id')
    seen.add(i)
    a, b = d['adr_lines']
    if not (isinstance(a, int) and isinstance(b, int) and 1 <= a <= b <= len(adr)): err(f'{i}: bad adr_lines'); continue
    p = part_of(a)
    if not re.fullmatch(re.escape(p) + r'-\d{2,3}[a-z]?', i): err(f'{i}: id prefix does not match part {p}')
    if p in last and a < last[p][0]: err(f'{i}: lines not ordered ({a} after {last[p][0]})')
    m_ = re.fullmatch(r'.*-(\d+)([a-z]?)', i)
    n, sf = int(m_[1]), m_[2]
    ln, ls = last.get(p, (0, 0, ''))[1:]
    if not ((n == ln + 1 and sf in ('', 'a')) or (n == ln and sf and sf > ls)): err(f'{i}: number not sequential')
    last[p] = (a, n, sf)
    q = d['quote']
    if not 30 <= len(q) <= 200: err(f'{i}: quote length {len(q)}')
    if not any(q in adr[k - 1] for k in range(a, b + 1)): err(f'{i}: quote not found verbatim on lines {a}-{b}')
    if d['topic'] not in TOPICS: err(f'{i}: bad topic')
    if d['status_v5'] not in STATUS: err(f'{i}: bad status')
    if d['relation'] not in REL: err(f'{i}: bad relation')
    s, r = d['status_v5'], d['relation']
    if s == 'superseded':
        sb = d.get('superseded_by')
        if sb not in ids or not str(sb).startswith('A-AM'): err(f'{i}: superseded_by {sb} missing or not an amendment id')
    elif 'superseded_by' in d: err(f'{i}: superseded_by on a non superseded entry')
    if s in ('historical', 'superseded') and r != 'n/a': err(f'{i}: {s} requires relation n/a')
    if s in ('in-force', 'unclear') and r == 'n/a': err(f'{i}: {s} forbids relation n/a')
    if (r == 'absent') != (d['contract'] == []) and r != 'n/a': err(f'{i}: relation absent iff contract empty')
    if r in ('same', 'refined', 'diverges') and not d['contract']: err(f'{i}: relation {r} needs contract refs')
    if r in ('diverges', 'absent', 'refined') and not d.get('note'): err(f'{i}: note required for {r}')
    if not d['basis'] or not d['summary']: err(f'{i}: empty basis or summary')
    if v4:
        if d['basis_scope'] not in SCOPE: err(f'{i}: bad basis_scope')
        if s == 'in-force':
            ls_ = [int(x) for x in re.findall(r'l\.(\d+)', d['basis'])]
            if d['basis_scope'] == 'none' or not any(x >= 748 or 9 <= x <= 13 for x in ls_): err(f'{i}: in-force v4 needs basis_scope != none and a basis in the amendments or header')
    if d.get('partial') and not d.get('note'): err(f'{i}: partial needs a note')
    if p.startswith('A-AM') and s == 'historical': err(f'{i}: amendment decision cannot be historical')
    for r_ in d['contract']: check_ref(i, r_)
for b_ in doc.get('contract_beyond_adr', []):
    if set(b_) != {'id', 'theme', 'clauses', 'adds', 'why_it_matters', 'adr'}: err(f"{b_.get('id')}: bad keys")
    for r_ in b_['clauses']: check_ref(b_['id'], r_)
def runs(ps):
    out, cur = [], []
    for k in ps:
        if cur and k != cur[-1] + 1: out.append(cur); cur = []
        cur.append(k)
    return out + ([cur] if cur else [])
cov = {k for d in dec for k in range(d['adr_lines'][0], d['adr_lines'][1] + 1)}
print('decisions by part:', {p: sum(1 for d in dec if d['id'].startswith(p + '-')) for p, _, _ in [('A-V4', 0, 0)] + bounds})
for key in ('status_v5', 'relation'):
    print(key + ':', {v: sum(1 for d in dec if d[key] == v) for v in sorted({d[key] for d in dec})})
for p, a, b in bounds:
    ne = [k for k in range(a, b + 1) if adr[k - 1].strip()]
    un = [k for k in ne if k not in cov]
    print(f'coverage {p} (l.{a}-{b}): {len(ne) - len(un)}/{len(ne)} non-blank lines covered')
    for r_ in runs(un):
        if len(r_) > 15: print(f'  uncovered range > 15 lines: {r_[0]}-{r_[-1]}')
print(f'beyond-ADR items: {len(doc.get("contract_beyond_adr", []))}; baseline {base[:8]}; errors: {len(errs)}')
sys.exit(1 if errs else 0)
