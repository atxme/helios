#!/usr/bin/env python3
"""Contrôle mécanique de semantics.yaml (SPEC-SEMANTICS, batch B13).

Vérifie : une ligne et une valeur par outil pour chacun des 156 événements d'events.yaml ;
énumérations ; case « abstrait » avec une condition existante (PRJ-xx de state.yaml ou SEM-Cnn
de ce lot) ; case « hors portée » avec un motif ; règle de portée recalculée depuis events.yaml
et state.yaml ; conditions nouvelles complètes et employées ; sections de chaque outil ; table
par domaine de variables (8 domaines par 5 outils) cohérente avec les projections ; observables
(OBS-01, OBS-02, CLE-03, TAM-11, décisions CT-36, CT-37, CT-56 présentes dans gate.yaml, deux
affectations instruites) ; règles de portée, de non-vacuité, de nommage et de temps ; règles de
transfert ; chaque identifiant cité (événement, IFC et clause, lot, obligation, HYP/HC/fiche, PRJ,
CT, AMB, D, Q) existe dans son registre, dans le YAML comme dans le .md ; concordance avec le .md.
Sortie finale « errors: N », code de sortie non nul si N > 0.
Dépendances : Python 3, PyYAML, git.
"""
import collections
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = subprocess.run(['git', '-C', HERE, 'rev-parse', '--show-toplevel'],
                      capture_output=True, text=True, check=True).stdout.strip()
AUDIT = os.path.join(ROOT, 'formal/specification/audit')
REF = os.path.join(ROOT, 'formal/specification/reference')
ERRORS = []


def err(msg):
    ERRORS.append(msg)
    print('ERROR', msg)


def load(path):
    with open(path, encoding='utf-8') as f:
        return yaml.safe_load(f)


FAM = {'tamarin': 'TAM', 'tla': 'TLA', 'timed': 'TIM', 'rust': 'RUST', 'target': 'EXP'}


def main():
    doc = load(os.path.join(HERE, 'semantics.yaml'))
    events = load(os.path.join(REF, 'spec-events/events.yaml'))['events']
    state = load(os.path.join(REF, 'spec-state/state.yaml'))
    ifc = load(os.path.join(REF, 'spec-interfaces/interfaces.yaml'))
    hyps = load(os.path.join(REF, 'spec-hypotheses/hypotheses.yaml'))
    gate = load(os.path.join(AUDIT, 'aud-gate/gate.yaml'))
    coverage = {o['id'] for o in load(os.path.join(AUDIT, 'aud-03/coverage.yaml'))['obligations']}
    tasks = {t['id'] for t in load(os.path.join(ROOT, 'formal/TASK-REGISTRY.yaml'))['tasks']}
    proj = state['projection']
    trig = {t['trigger'] for t in state['transitions']}
    noeff = {x['event'] for x in state['events_without_state_effect']}
    prj = {c['id'] for c in proj['conditions']}
    ev_by = {e['id']: e for e in events}
    tools = doc['enumerations']['tools']
    values = doc['enumerations']['values']
    if tools != ['tamarin', 'tla', 'timed', 'rust', 'target']:
        err(f'outils inattendus {tools}')
    sem = {c['id']: c for c in doc['conditions']['new']}
    for c in doc['conditions']['new']:
        if not re.fullmatch(r'SEM-C\d\d', c['id']):
            err(f"{c['id']}: forme de l'identifiant")
        if c.get('tool') not in tools:
            err(f"{c['id']}: outil inconnu")
        if not c.get('applies') and not any(r.get(t, {}).get('c') == c['id'] for r in doc['domains_table'] for t in tools):
            err(f"{c['id']}: liste applies vide et condition absente de la table par domaine")
        for k in ('subject', 'condition', 'risk', 'lots'):
            if not c.get(k):
                err(f"{c['id']}: champ {k} vide")
        for lot in c.get('lots', []):
            if lot not in tasks:
                err(f"{c['id']}: lot inconnu {lot}")
    if len(sem) != len(doc['conditions']['new']):
        err('conditions SEM dupliquées')

    # outils
    tl = {t['id']: t for t in doc['tools']}
    for t in tools:
        if t not in tl:
            err(f'outil sans section {t}')
            continue
        x = tl[t]
        for k in ('name', 'versions', 'lots', 'translation', 'cannot_express', 'scope_statement', 'to_verify'):
            if not x.get(k):
                err(f'{t}: section {k} vide')
        for c in doc['enumerations']['concepts']:
            if not x.get('translation', {}).get(c):
                err(f'{t}: traduction du concept {c} absente')
        for lot in x.get('lots', []):
            if lot not in tasks:
                err(f'{t}: lot inconnu {lot}')
        for tv in x.get('to_verify', []):
            if tv['lot'] not in tasks:
                err(f"{t}: lot à vérifier inconnu {tv['lot']}")

    # table événement par outil
    rows = {}
    used_cond = collections.Counter()
    counts = collections.Counter()
    for r in doc['events_table']:
        if r['event'] in rows:
            err(f"ligne dupliquée {r['event']}")
        rows[r['event']] = r
    for e in ev_by:
        if e not in rows:
            err(f'événement sans ligne : {e}')
    for e in rows:
        if e not in ev_by:
            err(f'ligne pour un événement inconnu : {e}')
    for e, r in rows.items():
        if e not in ev_by:
            continue
        if r['group'] != ev_by[e]['group'] or bool(r['exogenous']) != bool(ev_by[e]['exogenous']):
            err(f'{e}: groupe ou exogénéité différents de events.yaml')
        for t in tools:
            c = r.get(t)
            if not c:
                err(f'{e}: case vide pour {t}')
                continue
            v = c.get('v')
            if v not in values:
                err(f'{e}/{t}: valeur hors énumération {v}')
                continue
            counts[(t, v)] += 1
            if v == 'abstrait':
                cd = c.get('c')
                if not cd:
                    err(f'{e}/{t}: abstrait sans condition')
                elif cd not in prj and cd not in sem:
                    err(f'{e}/{t}: condition inconnue {cd}')
                else:
                    used_cond[cd] += 1
                    if cd in sem and e not in sem[cd].get('applies', []):
                        err(f'{e}/{t}: condition {cd} ne vise pas cet événement (applies)')
                    if cd in sem and sem[cd]['tool'] != t:
                        err(f'{e}/{t}: condition {cd} de l\'outil {sem[cd]["tool"]}')
                    if cd in prj:
                        ptool = next(p['tool'] for p in proj['conditions'] if p['id'] == cd)
                        okt = {'tamarin': {'tamarin', 'all'}, 'tla': {'tla', 'all'}, 'timed': {'timed', 'all'}, 'rust': {'all'}, 'target': {'all'}}[t]
                        if ptool not in okt:
                            err(f'{e}/{t}: condition {cd} propre à l\'outil {ptool}')
            elif v == 'hors portée':
                if len(c.get('r', '')) < 20:
                    err(f'{e}/{t}: hors portée sans motif')
            else:
                if c.get('c') or c.get('r'):
                    err(f'{e}/{t}: case {v} avec condition ou motif')
            # règle de portée
            x = ev_by[e]
            fams = {l.split('-')[0] for l in x['consumer_lots']}
            if t in ('tamarin', 'tla', 'timed'):
                if e in set(proj[t]['must_keep_events']):
                    rule = 'porté'
                elif FAM[t] in fams and e not in set(proj[t]['may_abstract_events']):
                    rule = 'porté' if (e in trig or e in noeff) else 'consommé'
                else:
                    rule = None
            else:
                rule = 'consommé' if FAM[t] in fams else None
            if rule is not None and v != rule:
                err(f'{e}/{t}: valeur {v} contraire à la règle de portée (attendu : {rule})')
            if rule is None and v in ('porté', 'consommé'):
                err(f'{e}/{t}: valeur {v} sans fondement dans la règle de portée')
    for cid in sem:
        if not used_cond.get(cid) and not any(d.get(t, {}).get('c') == cid for d in doc['domains_table'] for t in tools):
            err(f'condition {cid} jamais employée')

    # domaines
    doms = {d['id'] for d in state['domains']}
    vdom = {v['id']: v['domain'] for v in state['variables']}
    drows = {r['domain']: r for r in doc['domains_table']}
    if set(drows) != doms:
        err(f'domaines : {sorted(set(drows) ^ doms)}')
    for d, r in drows.items():
        for t in tools:
            c = r.get(t)
            if not c or c.get('v') not in values:
                err(f'domaine {d}/{t}: case absente ou hors énumération')
                continue
            if c['v'] == 'abstrait' and (c.get('c') not in prj and c.get('c') not in sem):
                err(f'domaine {d}/{t}: abstrait sans condition existante')
            if c['v'] == 'hors portée' and len(c.get('note', '')) < 20:
                err(f'domaine {d}/{t}: hors portée sans motif')
            if t in ('tamarin', 'tla', 'timed'):
                kept = [v for v in proj[t]['must_keep_vars'] if vdom.get(v) == d]
                if kept and c['v'] != 'porté':
                    err(f'domaine {d}/{t}: variables conservées {kept} mais valeur {c["v"]}')
                if not kept and c['v'] == 'porté':
                    err(f'domaine {d}/{t}: porté sans variable conservée par la projection')
                if sorted(c.get('kept_vars', [])) != sorted(kept):
                    err(f'domaine {d}/{t}: kept_vars différent de la projection')

    # observables
    ob = doc['observables']
    if set(ob['kinds']) != set(doc['enumerations']['observable_kinds']):
        err('types d\'observables incomplets')
    for t in tools:
        bt = ob['by_tool'].get(t, {})
        for k in list(ob['kinds']) + ['equivalence']:
            if not bt.get(k):
                err(f'observables {t}/{k} absent')
    props = {p['id']: p for p in ob['properties']}
    for need in ('OBS-01', 'OBS-02', 'CLE-03', 'TAM-11'):
        if need not in props:
            err(f'observable de {need} absent')
    cts = {c['id'] for c in gate['contradictions']}
    for p in ob['properties']:
        for d in p['decisions']:
            if d not in cts:
                err(f"{p['id']}: décision {d} absente de gate.yaml")
    for need in ('CT-36', 'CT-37', 'CT-56'):
        if not any(need in p['decisions'] for p in ob['properties']):
            err(f'décision {need} non reprise')
    a1 = props.get('OBS-01', {}).get('assignments', {})
    if not ({'A', 'B'} <= set(a1.get('CT_36', {})) and {'A', 'B'} <= set(a1.get('CT_56', {}))):
        err('OBS-01 : deux affectations (A et B) attendues pour CT-36 et CT-56')
    a2 = props.get('OBS-02', {}).get('assignments', {}).get('CT_37', {})
    if not {'A', 'B'} <= set(a2):
        err('OBS-02 : deux lectures (A et B) attendues pour CT-37')

    # portée, non-vacuité, nommage, temps, transfert
    sr = {r['id'] for r in doc['scope_rules']}
    for k in range(1, 12):
        if f'SR-{k:02d}' not in sr:
            err(f'règle de portée absente SR-{k:02d}')
    if values != ['porté', 'consommé', 'abstrait', 'hors portée']:
        err(f'valeurs inattendues {values}')
    for x in doc.get('rule_exceptions', []):
        if ev_by.get(x['event'], {}).get('id') is None or rows[x['event']][x['tool']]['v'] != x['value']:
            err(f"exception de règle incohérente {x}")
    if not any('ETAT-03 se réduit à la garde de la gateway' in r['rule'] for r in doc['scope_rules']):
        err('SR-10 : règle IFC-04-strict absente')
    nv = {r['id'] for r in doc['nonvacuity']}
    for k in ('NV-R1', 'NV-R2', 'NV-R3'):
        if k not in nv:
            err(f'règle de non-vacuité absente {k}')
    nm = doc['naming']
    if 'DEC-02' not in nm['rule'] or not all(t in nm['map'] for t in tools + ['registre']):
        err('règle de nommage DEC-02 ou correspondance des symboles incomplète')
    ev_ids = set(ev_by)
    tm = doc['time']
    tev = set()
    for r in tm['rows']:
        for e in r['events']:
            tev.add(e)
            if e not in ev_ids:
                err(f"temps : événement inconnu {e}")
        for lot in r['lots']:
            if lot not in tasks:
                err(f'temps : lot inconnu {lot}')
        if not r.get('discrete') or not r.get('timed_automata'):
            err(f"temps : traduction absente pour {r.get('concept')}")
    for e in ev_ids:
        if ev_by[e]['group'] == 'horloge' and e not in tev:
            err(f"temps : événement d'horloge absent des traductions : {e}")
    for p in tm['properties']:
        for lot in p['lots']:
            if lot not in tasks:
                err(f'propriété temporelle : lot inconnu {lot}')
    tids = set()
    for t in doc['transfer']:
        if t['id'] in tids:
            err(f"transfert dupliqué {t['id']}")
        tids.add(t['id'])
        for k in ('frm', 'to', 'what', 'condition', 'forbidden'):
            if not t.get(k):
                err(f"{t['id']}: champ {k} vide")

    # identifiants cités : YAML et .md
    ifc_contracts = {c['id'] for c in ifc['contracts']}
    ifc_clauses = {c['id'] for c in ifc['clauses']}
    hyp_ids = {h['id'] for h in hyps['hypotheses']} | {c['id'] for c in hyps['candidates']} | {f['id'] for f in hyps['h_etat03']}
    text_d = ''
    for p in ('aud-08/AUD-08-gateway.md', 'aud-08/AUD-08-orion.md'):
        text_d += open(os.path.join(AUDIT, p), encoding='utf-8').read()
    ds = set(re.findall(r'\bD-\d{2}\b', text_d))
    qs = set(re.findall(r'\|\s*(Q-\d{2})\s*\|', open(os.path.join(ROOT, 'formal/governance/OPEN-QUESTIONS.md'), encoding='utf-8').read()))
    amb = {a['id'] for a in load(os.path.join(AUDIT, 'aud-05/ambiguities.yaml'))['ambiguities']}
    md_raw = open(os.path.join(HERE, 'SPEC-SEMANTICS.md'), encoding='utf-8').read()
    md_body = md_raw.split('\n---\n', 2)[-1] if md_raw.startswith('---') else md_raw
    raw = open(os.path.join(HERE, 'semantics.yaml'), encoding='utf-8').read()
    obl_pre = {o.split('-')[0] for o in coverage}
    lot_re = re.compile(r'\b((?:TAM|TLA|TIM|CMP|RUST|EXP|PROP|REV|SPEC|AUD)-(?:[A-Z]+-)?(?:\d{2}|[A-Z]+))\b')
    for name, txt in (('semantics.yaml', raw), ('SPEC-SEMANTICS.md', md_body)):
        for m in sorted(set(re.findall(r'\bIFC-\d\d\.[cgn]\d+\b', txt))):
            if m not in ifc_clauses:
                err(f'{name}: clause inconnue {m}')
        for m in sorted(set(re.findall(r'\bIFC-\d\d\b(?![.\-\w])', txt))):
            if m not in ifc_contracts:
                err(f'{name}: contrat inconnu {m}')
        for m in sorted(set(re.findall(r'\b(?:HYP-\d{2}|HC-\d{2}|H-ETAT03-[a-z]+-[a-z_]+)\b', txt))):
            if m not in hyp_ids:
                err(f'{name}: hypothèse inconnue {m}')
        for m in sorted(set(re.findall(r'\bPRJ-\d{2}\b', txt))):
            if m not in prj:
                err(f'{name}: condition PRJ inconnue {m}')
        for m in sorted(set(re.findall(r'\bSEM-C\d\d\b', txt))):
            if m not in sem:
                err(f'{name}: condition SEM inconnue {m}')
        for m in sorted(set(re.findall(r'\bCT-\d{2}\b', txt))):
            if m not in cts:
                err(f'{name}: décision CT inconnue {m}')
        for m in sorted(set(re.findall(r'\bD-\d{2}\b', txt))):
            if m not in ds:
                err(f'{name}: écart inconnu {m}')
        for m in sorted(set(re.findall(r'\bQ-\d{2}\b', txt))):
            if m not in qs:
                err(f'{name}: question inconnue {m}')
        for m in sorted(set(re.findall(r'\bAMB-\d{2}\b', txt))):
            if m not in amb:
                err(f'{name}: ambiguïté inconnue {m}')
        for m in sorted(set(re.findall(r'\b(AUT|CLE|ENR|ETAT|FIL|FRA|IDE|OBS|VIE)-(\d{2})\b', txt))):
            if f'{m[0]}-{m[1]}' not in coverage:
                err(f'{name}: obligation inconnue {m[0]}-{m[1]}')
        for m in sorted(set(lot_re.findall(txt))):
            if m not in tasks:
                err(f'{name}: lot inconnu {m}')
        for w in ('TODO', 'FIXME', 'TBD'):
            if re.search(r'\b' + w + r'\b', txt):
                err(f'{name}: mot interdit {w}')

    # concordance avec le .md
    m = re.search(r'\*\*Chiffres\.\*\* (\d+) événements, (\d+) outils, (\d+) conditions nouvelles', md_body)
    if not m:
        err('SPEC-SEMANTICS.md : ligne « Chiffres » introuvable')
    elif tuple(int(x) for x in m.groups()) != (len(rows), len(tools), len(sem)):
        err(f'SPEC-SEMANTICS.md : chiffres {m.groups()} différents du YAML')
    for e in ev_ids:
        if f"\n| `{e}` | {ev_by[e]['group']} | " not in md_body:
            err(f'SPEC-SEMANTICS.md : événement {e} absent de la table')
    for t in tools:
        if f"`{t}`" not in md_body:
            err(f'SPEC-SEMANTICS.md : outil {t} absent')
    for c in sem:
        if f'`{c}`' not in md_body:
            err(f'SPEC-SEMANTICS.md : condition {c} absente')

    tot = len(rows) * len(tools)
    print(f'events: {len(rows)} of {len(ev_ids)}; tools: {len(tools)}; cells: {sum(counts.values())} of {tot}')
    for t in tools:
        print(f"  {t}: " + ', '.join(f"{v} {counts[(t, v)]}" for v in values))
    print(f"domains: {len(drows)} x {len(tools)}; new conditions: {len(sem)}; inherited PRJ used: {sum(1 for k in used_cond if k in prj)} of {len(prj)}")
    print(f"observable properties: {len(props)}; scope rules: {len(sr)}; non-vacuity rules: {len(nv)}; transfer rules: {len(doc['transfer'])}")
    print(f'errors: {len(ERRORS)}')
    return 1 if ERRORS else 0


if __name__ == '__main__':
    sys.exit(main())
