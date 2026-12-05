#!/usr/bin/env python3
"""Contrôle mécanique de state.yaml (SPEC-STATE, batch B11).

Vérifie : unicité et forme des identifiants, champs obligatoires, énumérations,
événements référencés présents dans events.yaml, citations retrouvées sur une
ligne physique à la baseline (git show), clauses dans l'index AUD-01,
obligations, lots, ambiguïtés, conflits, exigences implicites, écarts du code
et questions existants, chaque état de slot du contrat initial ou atteint par au
moins une transition, quatre variables de génération distinctes, couverture des
ambiguïtés, conflits, écarts et exigences adressés à SPEC-STATE.
Sortie finale « errors: N », code de sortie non nul si N > 0.
Dépendances : Python 3, PyYAML, git.
"""
import glob
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = subprocess.run(['git', '-C', HERE, 'rev-parse', '--show-toplevel'],
                      capture_output=True, text=True, check=True).stdout.strip()
AUDIT = os.path.join(ROOT, 'formal/specification/audit')
BASELINE = 'fced071d8946c6a9c04ce050b06a9d36b11aafc3'
ERRORS = []


def err(msg):
    ERRORS.append(msg)
    print('ERROR', msg)


def load(path):
    with open(path, encoding='utf-8') as f:
        return yaml.safe_load(f)


_git_cache = {}


def git_lines(sha, path):
    key = (sha, path)
    if key not in _git_cache:
        r = subprocess.run(['git', '-C', ROOT, 'show', f'{sha}:{path}'],
                           capture_output=True, text=True)
        _git_cache[key] = r.stdout.split('\n') if r.returncode == 0 else None
    return _git_cache[key]


def check_citation(owner, c, index):
    for k in ('clause', 'file', 'lines', 'sha', 'quote'):
        if k not in c:
            err(f'{owner}: citation sans champ {k}')
            return
    if c['sha'] != BASELINE:
        err(f"{owner} {c['clause']}: SHA {c['sha']} différent de la baseline")
    if c['clause'] not in index:
        err(f"{owner}: clause {c['clause']} absente de l'index AUD-01")
    elif list(c['lines']) != list(index[c['clause']]['lines']):
        err(f"{owner} {c['clause']}: lignes {c['lines']} différentes de l'index")
    txt = git_lines(c['sha'], c['file'])
    if txt is None:
        err(f"{owner} {c['clause']}: fichier {c['file']} introuvable à {c['sha'][:8]}")
        return
    if not isinstance(c['lines'], list) or len(c['lines']) != 2:
        err(f"{owner} {c['clause']}: lines doit être [début, fin]")
        return
    a, b = c['lines']
    if '\n' in c['quote'] or not c['quote'].strip():
        err(f"{owner} {c['clause']}: citation vide ou sur plusieurs lignes")
        return
    if not any(c['quote'] in txt[i - 1] for i in range(a, min(b, len(txt)) + 1)):
        err(f"{owner} {c['clause']}: citation introuvable sur une ligne de {a}-{b}")


def main():
    doc = load(os.path.join(HERE, 'state.yaml'))
    events = load(os.path.join(ROOT, doc['events_file']))
    ev_ids = {e['id'] for e in events['events']}
    index = {}
    for f in sorted(glob.glob(os.path.join(AUDIT, 'aud-01/clauses-*.yaml'))):
        for c in load(f)['clauses']:
            index[c['id']] = c
    coverage = {o['id'] for o in load(os.path.join(AUDIT, 'aud-03/coverage.yaml'))['obligations']}
    tasks = {t['id'] for t in load(os.path.join(ROOT, 'formal/TASK-REGISTRY.yaml'))['tasks']}
    ambs = {a['id']: a for a in load(os.path.join(AUDIT, 'aud-05/ambiguities.yaml'))['ambiguities']}
    cts = {c['id'] for c in load(os.path.join(AUDIT, 'aud-04/conflicts.yaml'))['conflicts']}
    imps = {e['id'] for e in load(os.path.join(AUDIT, 'aud-06/implicit.yaml'))['entries']}
    gate = load(os.path.join(AUDIT, 'aud-gate/gate.yaml'))
    text_d = ''
    for p in ('aud-08/AUD-08-gateway.md', 'aud-08/AUD-08-orion.md'):
        with open(os.path.join(AUDIT, p), encoding='utf-8') as f:
            text_d += f.read()
    ds = set(re.findall(r'\bD-\d{2}\b', text_d))
    with open(os.path.join(ROOT, 'formal/governance/OPEN-QUESTIONS.md'), encoding='utf-8') as f:
        qs = set(re.findall(r'\|\s*(Q-\d{2})\s*\|', f.read()))

    domains = {d['id'] for d in doc['domains']}
    persist = set(doc['persistence_values'])
    survive = set(doc['survival_values'])
    layers = set(doc['layers'])
    statuses = doc['statuses']

    def check_common(i, e):
        st = e.get('status')
        if st not in statuses:
            err(f'{i}: statut hors énumération {st}')
        if st == 'lecture de travail (gate)' and not e.get('status_ref'):
            err(f'{i}: lecture de travail sans référence de décision')
        if st == 'ouvert' and e.get('open_question') not in qs:
            err(f"{i}: statut ouvert sans question Q-xx valide ({e.get('open_question')})")
        if st == 'défini par le texte' and not e.get('clauses'):
            err(f'{i}: défini par le texte sans clause')
        if not e.get('clauses') and not e.get('external_sources'):
            err(f'{i}: ni clause ni source externe')
        for c in e.get('clauses', []):
            check_citation(i, c, index)
        for o in e.get('obligations', []):
            if o not in coverage:
                err(f'{i}: obligation inconnue {o}')
        if not e.get('consumer_lots'):
            err(f'{i}: aucun lot consommateur')
        for l in e.get('consumer_lots', []):
            if l not in tasks:
                err(f'{i}: lot inconnu {l}')
        lk = e.get('links', {})
        for a in lk.get('ambiguities', []):
            if a not in ambs:
                err(f'{i}: ambiguïté inconnue {a}')
        for c in lk.get('conflicts', []):
            if c not in cts:
                err(f'{i}: conflit inconnu {c}')
        for m in lk.get('implicit', []):
            if m not in imps:
                err(f'{i}: exigence implicite inconnue {m}')
        for d in lk.get('rust_divergences', []):
            if d not in ds:
                err(f'{i}: écart du code inconnu {d}')
        for q in lk.get('questions', []):
            if q not in qs:
                err(f'{i}: question inconnue {q}')
        if lk.get('rust_divergences') and not e.get('implementation_variant'):
            err(f"{i}: écart du code cité sans variante « implémentation »")

    # variables
    var_ids = set()
    for v in doc['variables']:
        i = v.get('id', '?')
        if i in var_ids:
            err(f'variable dupliquée {i}')
        var_ids.add(i)
        for k in ('id', 'domain', 'type', 'description', 'persistence', 'writers', 'survives',
                  'survival_note', 'status', 'clauses', 'obligations', 'consumer_lots', 'links'):
            if k not in v:
                err(f'{i}: champ obligatoire absent {k}')
        if v.get('domain') not in domains:
            err(f"{i}: domaine inconnu {v.get('domain')}")
        if v.get('persistence') not in persist:
            err(f"{i}: persistance hors énumération {v.get('persistence')}")
        sv = v.get('survives', {})
        for k in ('restart', 'crash', 'hot_reload'):
            if sv.get(k) not in survive:
                err(f"{i}: survives.{k} hors énumération {sv.get(k)}")
        if not v.get('writers'):
            err(f'{i}: aucun écrivain')
        for w in v.get('writers', []):
            if w not in ev_ids:
                err(f'{i}: événement écrivain inconnu {w}')
        if v.get('persistence') == 'durable' and v.get('survives', {}).get('restart') == 'non':
            err(f'{i}: variable durable qui ne survit pas à un redémarrage')
        if v.get('persistence') == 'volatile' and v.get('survives', {}).get('restart') == 'oui':
            err(f'{i}: variable volatile qui survit à un redémarrage')
        check_common(i, v)

    # transitions
    tr_ids = set()
    for t in doc['transitions']:
        i = t.get('id', '?')
        if i in tr_ids:
            err(f'transition dupliquée {i}')
        tr_ids.add(i)
        for k in ('id', 'name', 'layer', 'from', 'to', 'triggers', 'guard', 'effect',
                  'variables_written', 'status', 'clauses', 'obligations', 'consumer_lots', 'links'):
            if k not in t:
                err(f'{i}: champ obligatoire absent {k}')
        if t.get('layer') not in layers:
            err(f"{i}: couche hors énumération {t.get('layer')}")
        if not t.get('triggers'):
            err(f'{i}: aucun événement déclencheur')
        for e in t.get('triggers', []):
            if e not in ev_ids:
                err(f'{i}: événement déclencheur inconnu {e}')
        for v in t.get('variables_written', []):
            if v not in var_ids:
                err(f'{i}: variable inconnue {v}')
        if len(t.get('guard', '')) < 20 or len(t.get('effect', '')) < 20:
            err(f'{i}: garde ou effet trop court')
        check_common(i, t)

    # séparation logique, effet backend, acquittement : une transition de couche
    # effet_backend n'écrit aucune variable du domaine gateway_app
    var_dom = {v['id']: v['domain'] for v in doc['variables']}
    for t in doc['transitions']:
        if t['layer'] == 'effet_backend':
            for v in t['variables_written']:
                if var_dom.get(v) == 'gateway_app':
                    err(f"{t['id']}: transition d'effet backend qui écrit l'état logique {v}")
        if t['layer'] == 'logique' and any(var_dom.get(v) in ('wg_gateway',) for v in t['variables_written']):
            err(f"{t['id']}: transition logique qui écrit le plan de données gateway")

    # états de slot du contrat
    contract_states = set()
    for c in index.values():
        if c['id'] in ('C-11.1-20', 'C-11.1-21', 'C-11.1-22', 'C-11.1-23', 'C-11.1-24'):
            m = re.match(r'État `(\w+)`', c['summary'])
            if m:
                contract_states.add(m.group(1))
    if contract_states != {'empty', 'configured_static', 'committed', 'preparing', 'revoked'}:
        err(f'états du contrat lus dans l\'index : {sorted(contract_states)}')
    ss = {s['state']: s for s in doc['slot_states']}
    for st in contract_states:
        if st not in ss:
            err(f"état de slot du contrat absent : {st}")
            continue
        s = ss[st]
        incoming = s.get('incoming_transitions', [])
        if not s.get('initial') and not incoming:
            err(f'état {st}: ni initial ni transition entrante')
        for t in incoming:
            if t not in tr_ids:
                err(f'état {st}: transition entrante inconnue {t}')
            else:
                tt = next(x for x in doc['transitions'] if x['id'] == t)
                if 'gw.slot_state' not in tt['variables_written']:
                    err(f'état {st}: la transition {t} n\'écrit pas gw.slot_state')
                if st not in tt['to']:
                    err(f"état {st}: la transition {t} ne mentionne pas l'état dans « to »")
        for c in s.get('clauses', []):
            check_citation(f'état {st}', c, index)
    for st in ss:
        if st not in contract_states:
            err(f'état de slot hors contrat : {st}')

    # générations et activations
    gv = [g['variable'] for g in doc['generation_senses']]
    if len(gv) != 4 or len(set(gv)) != 4:
        err('quatre variables de génération distinctes attendues')
    for g in doc['generation_senses']:
        if g['variable'] not in var_ids:
            err(f"sens de génération : variable inconnue {g['variable']}")
    for a in doc['activation_senses']:
        if a['variable'] not in var_ids:
            err(f"sens d'activation : variable inconnue {a['variable']}")
        if a['event'] not in ev_ids:
            err(f"sens d'activation : événement inconnu {a['event']}")
    if len({a['variable'] for a in doc['activation_senses']}) < 4:
        err("au moins quatre variables d'activation distinctes attendues")

    # états initiaux
    isd = doc['initial_states']
    need = {'bootstrap et enrôlement', 'pair déjà admis en `ml_kem`', 'pair `static_psk` à plancher abaissé', 'après redémarrage de la gateway'}
    names = {s['name'] for s in isd}
    for n in need:
        if n not in names:
            err(f'état initial absent : {n}')
    iseen = set()
    for s in isd:
        i = s['id']
        if i in iseen:
            err(f'état initial dupliqué {i}')
        iseen.add(i)
        for v in s.get('values', {}):
            if v not in var_ids:
                err(f'{i}: variable inconnue {v}')
        for c in s.get('clauses', []):
            check_citation(i, c, index)
        for g in s.get('imported_guarantees', []):
            for k in ('id', 'statement', 'producer', 'obligations', 'status'):
                if k not in g:
                    err(f"{i}: garantie importée sans {k}")
            for l in g.get('producer', []):
                if l not in tasks:
                    err(f"{g.get('id')}: lot producteur inconnu {l}")
            for o in g.get('obligations', []):
                if o not in coverage:
                    err(f"{g.get('id')}: obligation inconnue {o}")
            if g.get('status') != 'à instruire':
                err(f"{g.get('id')}: une garantie importée n'est jamais « acquise » par ce lot")
        if i in ('IS-2', 'IS-3', 'IS-4', 'IS-5') and not s.get('imported_guarantees'):
            err(f'{i}: état non initial sans garantie importée déclarée')
    ig = [g['id'] for s in isd for g in s.get('imported_guarantees', [])]
    if len(ig) != len(set(ig)):
        err('identifiants de garanties importées dupliqués')

    # invariants candidats : IMP-05, IMP-12, IMP-13, IMP-19, jamais acquis
    ci = doc['candidate_invariants']
    srcs = {c['source'] for c in ci}
    for need_imp in ('IMP-05', 'IMP-12', 'IMP-13', 'IMP-19'):
        if need_imp not in srcs:
            err(f'invariant candidat absent pour {need_imp}')
    for c in ci:
        if c['source'] not in imps:
            err(f"{c['id']}: exigence implicite inconnue {c['source']}")
        if 'jamais acquis' not in c['status'] and 'variante' not in c['status']:
            err(f"{c['id']}: statut d'invariant candidat invalide : {c['status']}")
        for v in c['variables']:
            if v not in var_ids:
                err(f"{c['id']}: variable inconnue {v}")
        for e in c['events']:
            if e not in ev_ids:
                err(f"{c['id']}: événement inconnu {e}")
        for l in c['verify_by']:
            if l not in tasks:
                err(f"{c['id']}: lot inconnu {l}")

    # projection
    pj = doc['projection']
    for tool in ('tamarin', 'tla', 'timed'):
        p = pj.get(tool)
        if not p:
            err(f'projection absente : {tool}')
            continue
        for k in ('may_abstract_vars', 'must_keep_vars'):
            for v in p.get(k, []):
                if v not in var_ids:
                    err(f'projection {tool}.{k}: variable inconnue {v}')
        for k in ('may_abstract_events', 'must_keep_events'):
            for e in p.get(k, []):
                if e not in ev_ids:
                    err(f'projection {tool}.{k}: événement inconnu {e}')
        if set(p.get('may_abstract_vars', [])) & set(p.get('must_keep_vars', [])):
            err(f"projection {tool}: variable à la fois abstraite et conservée {sorted(set(p['may_abstract_vars']) & set(p['must_keep_vars']))}")
        if set(p.get('may_abstract_events', [])) & set(p.get('must_keep_events', [])):
            err(f"projection {tool}: événement à la fois abstrait et conservé {sorted(set(p['may_abstract_events']) & set(p['must_keep_events']))}")
    pids = set()
    for c in pj.get('conditions', []):
        if c['id'] in pids:
            err(f"condition de projection dupliquée {c['id']}")
        pids.add(c['id'])
        if c['tool'] not in ('tamarin', 'tla', 'timed', 'all'):
            err(f"{c['id']}: outil inconnu {c['tool']}")
        for k in ('subject', 'condition', 'risk', 'lots'):
            if not c.get(k):
                err(f"{c['id']}: champ {k} vide")
        for l in c.get('lots', []):
            if l not in tasks:
                err(f"{c['id']}: lot inconnu {l}")
    # règle de fond : projection TLA et temporelle conservent les événements du handshake séparés
    for tool in ('tla',):
        for e in ('HandshakeStarted', 'HandshakeCompleted', 'HandshakePublished', 'HandshakeReadByGateway'):
            if e not in pj[tool]['must_keep_events']:
                err(f'projection {tool}: {e} doit être conservé (ETAT-03)')
    for e in ('InstallCallIssued', 'InstallEffectApplied', 'InstallAcknowledged'):
        if e not in pj['tla']['must_keep_events']:
            err(f'projection tla: {e} doit être conservé (ETAT-02)')

    # TODO/FIXME/TBD
    raw = open(os.path.join(HERE, 'state.yaml'), encoding='utf-8').read()
    for w in ('TODO', 'FIXME', 'TBD'):
        if re.search(r'\b' + w + r'\b', raw):
            err(f'mot interdit {w} dans state.yaml')

    # ambiguïtés, conflits, exigences, écarts adressés à SPEC-STATE
    allitems = doc['variables'] + doc['transitions']
    cited = {}
    for e in allitems:
        for a in e.get('links', {}).get('ambiguities', []):
            cited.setdefault(a, []).append(e['id'])
    unhandled = {u['id']: u for u in doc.get('unhandled_ambiguities', [])}
    addressed = [a for a in ambs.values() if 'SPEC-STATE' in a.get('lots', [])]
    for a in addressed:
        if a['id'] not in cited and a['id'] not in unhandled:
            err(f"ambiguïté adressée à SPEC-STATE non citée et non listée : {a['id']}")
    for u in unhandled.values():
        if not u.get('reason'):
            err(f"ambiguïté non traitée sans motif : {u.get('id')}")
    ct_cited = {c for e in allitems for c in e.get('links', {}).get('conflicts', [])}
    for c in gate['contradictions']:
        if 'SPEC-STATE' in c.get('lots', []) and c['id'] not in ct_cited:
            err(f"conflit adressé à SPEC-STATE non cité : {c['id']}")
    d_cited = {d for e in allitems for d in e.get('links', {}).get('rust_divergences', [])}
    for g in gate['rust_divergences']:
        if 'SPEC-STATE' in g['carried_by'] and not (set(g['ids']) & d_cited):
            err(f"groupe d'écarts porté par SPEC-STATE sans variante : {g['ids']}")
    imp_cited = {m for e in allitems for m in e.get('links', {}).get('implicit', [])} | srcs
    for m in gate['implicit']:
        if 'SPEC-STATE' in m['to'] and m['id'] not in imp_cited:
            err(f"exigence implicite adressée à SPEC-STATE non citée : {m['id']}")
    # écarts demandés pour les transitions
    for d in ('D-05', 'D-19', 'D-20', 'D-26', 'D-27'):
        if d not in d_cited:
            err(f'écart {d} attendu sur une transition ou une variable')

    # couverture des événements
    used = set()
    for e in doc['variables']:
        used |= set(e['writers'])
    for t in doc['transitions']:
        used |= set(t['triggers'])
    print(f"variables: {len(doc['variables'])} {dict(sorted({d: sum(1 for v in doc['variables'] if v['domain'] == d) for d in domains}.items()))}")
    print(f"transitions: {len(doc['transitions'])} by layer {dict(sorted({l: sum(1 for t in doc['transitions'] if t['layer'] == l) for l in layers}.items()))}")
    print(f"slot states: {len(ss)} (contract {len(contract_states)}); initial states: {len(isd)}; imported guarantees: {len(ig)}")
    print(f"events used by state: {len(used)} of {len(ev_ids)}")
    print(f"candidate invariants: {len(ci)}; projection conditions: {len(pj.get('conditions', []))}")
    print(f"ambiguities addressed to SPEC-STATE: {len(addressed)}, cited: {sum(1 for a in addressed if a['id'] in cited)}, unhandled: {len(unhandled)}")
    print(f"citations: {sum(len(e['clauses']) for e in allitems)}")
    print(f'errors: {len(ERRORS)}')
    return 1 if ERRORS else 0


if __name__ == '__main__':
    sys.exit(main())
