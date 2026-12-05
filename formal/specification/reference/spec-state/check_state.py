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


def gate_ids(gate):
    """Identifiants de décisions présents dans gate.yaml, avec les lectures nommées."""
    ids = {}
    for c in gate['contradictions']:
        ids[c['id']] = set(c.get('choice', []))
    for a in gate['blocking_ambiguities']:
        letters = set(a.get('permissive', [])) | set(a.get('variants', [])) | {a.get('target'), a.get('implementation')}
        ids[a['id']] = {x for x in letters if x}
    for a in gate['gate_ambiguities']:
        ids[a['id']] = {a['retained']} | set(a.get('set_aside', []))
    for m in gate['implicit']:
        ids[m['id']] = set()
    for g in gate['rust_divergences']:
        for d in g['ids']:
            ids[d] = set()
    return ids


def check_status_ref(owner, e, gids):
    """Une lecture de travail (gate) exige une décision présente dans gate.yaml."""
    ref = e.get('status_ref', '')
    toks = re.findall(r'\b(?:CT|AMB|IMP|D)-\d{2}\b', ref)
    valid = [t for t in toks if t in gids]
    if not valid:
        err(f"{owner}: status_ref sans décision présente dans gate.yaml ({ref!r})")
        return
    rest = re.sub(r'\b(?:CT|AMB|IMP|D|Q)-\d{2}\b', '', ref)
    for t in valid:
        letters = gids[t]
        if not letters:
            continue
        if t.startswith('AMB'):
            for n in re.findall(r'\bL(\d)\b', rest):
                if 'L' + n not in letters:
                    err(f"{owner}: lecture L{n} absente de la décision {t} de gate.yaml")
        elif t.startswith('CT'):
            for n in re.findall(r"\b([A-C])\b", rest):
                if n not in letters:
                    err(f"{owner}: option {n} absente de la décision {t} de gate.yaml")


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
    lin_ids = {l['id'] for l in events['linearization_points']}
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

    gids = gate_ids(gate)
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
        if st == 'lecture de travail (gate)':
            check_status_ref(i, e, gids)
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
        for k in ('id', 'name', 'layer', 'from', 'to', 'trigger', 'related_events', 'guard', 'effect',
                  'variables_written', 'status', 'clauses', 'obligations', 'consumer_lots', 'links'):
            if k not in t:
                err(f'{i}: champ obligatoire absent {k}')
        if t.get('layer') not in layers:
            err(f"{i}: couche hors énumération {t.get('layer')}")
        if 'triggers' in t:
            err(f'{i}: champ triggers remplacé par trigger (un seul événement déclencheur)')
        trg = t.get('trigger')
        if not isinstance(trg, str) or trg not in ev_ids:
            err(f'{i}: événement déclencheur absent ou inconnu {trg}')
        for e in t.get('related_events', []):
            if e not in ev_ids:
                err(f'{i}: événement lié inconnu {e}')
            if e == trg:
                err(f'{i}: événement lié identique au déclencheur')
        for g in t.get('linearization_group', []):
            if g not in lin_ids:
                err(f'{i}: point de linéarisation inconnu {g}')
        if t.get('related_events') and any(re.search(r'atomique', t.get(k, '')) and 'pas atomique' not in t.get(k, '') and 'non atomique' not in t.get(k, '') and "n'affirme" not in t.get(k, '') for k in ('guard', 'effect')) and not t.get('linearization_group'):
            err(f"{i}: atomicité évoquée sans point de linéarisation LIN-xx")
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

    # événements sans effet d'état : exactement ceux listés, avec motif
    noeff = {x['event']: x for x in doc.get('events_without_state_effect', [])}
    used_ev = set()
    for v in doc['variables']:
        used_ev |= set(v['writers'])
    for t in doc['transitions']:
        used_ev |= {t.get('trigger')} | set(t.get('related_events', []))
    for e in sorted(ev_ids - used_ev):
        if e not in noeff:
            err(f'événement sans effet d\'état ni motif : {e}')
    for e, x in noeff.items():
        if e in used_ev:
            err(f'événement listé sans effet d\'état mais utilisé : {e}')
        if e not in ev_ids:
            err(f'événement sans effet inconnu : {e}')
        if not x.get('reason') or not x.get('category'):
            err(f'{e}: motif ou catégorie absent')
    # chaque variable est écrite par une transition ou citée
    cited_vars = set()
    for t in doc['transitions']:
        cited_vars |= set(t['variables_written'])
    for s_ in isd:
        cited_vars |= set(s_.get('values', {}))
    for c_ in ci:
        cited_vars |= set(c_['variables'])
    for tool in ('tamarin', 'tla', 'timed'):
        cited_vars |= set(pj[tool]['may_abstract_vars']) | set(pj[tool]['must_keep_vars'])
    for v in doc['variables']:
        if v['id'] not in cited_vars:
            err(f"variable sans transition ni usage : {v['id']}")
        if not any(v['id'] in t['variables_written'] for t in doc['transitions']):
            err(f"variable écrite par aucune transition : {v['id']}")
    # transitions entrantes recalculées depuis « to »
    for st, s_ in ss.items():
        derived = sorted(t['id'] for t in doc['transitions']
                         if 'gw.slot_state' in t['variables_written'] and re.search(r'(?<![\w])' + st + r'(?![\w])', t['to']))
        if derived != sorted(s_.get('incoming_transitions', [])):
            err(f"état {st}: transitions entrantes déclarées {sorted(s_.get('incoming_transitions', []))} différentes de celles dérivées de « to » {derived}")
    # circularité : aucune garde ni description ne lie un handshake au candidat
    pat = re.compile(r"prouve que|a nécessairement utilisé|fait avec le PSK candidat|utilise le candidat")
    for e in doc['variables'] + doc['transitions']:
        for k in ('description', 'guard', 'effect', 'survival_note'):
            if k in e and pat.search(e[k]) and 'handshake' in (e['id'] + e.get('name', '') + e.get(k, '')).lower():
                err(f"{e['id']}: {k} lie un handshake au candidat")
    for v in doc['variables']:
        if v['id'].endswith('handshake_log') and re.search(r'porte le PSK candidat|PSK du candidat', v['description']):
            err(f"{v['id']}: le journal fantôme est décrit comme portant le PSK candidat")
    # garde de l'admission : jamais la durabilité réelle (ENR-04, CT-21)
    for t in doc['transitions']:
        if t['id'] == 'TR-D08':
            if 'InvitationConsumeSyncReturned' not in t.get('related_events', []):
                err(f"{t['id']}: la garde doit porter sur InvitationConsumeSyncReturned")
    # N-01 (B11, seconde passe) : une transition sans groupe de linéarisation n'écrit que ce que son
    # déclencheur écrit ; les événements liés d'une telle transition ne portent aucune écriture dans le pas
    var_writers = {v['id']: set(v['writers']) for v in doc['variables']}
    for t in doc['transitions']:
        if t['related_events'] and not t.get('linearization_group'):
            for v in t['variables_written']:
                if v not in var_writers:
                    continue
                if t['trigger'] not in var_writers[v]:
                    err(f"{t['id']}: écrit {v} dont le déclencheur {t['trigger']} n'est pas écrivain (effet de plusieurs événements sans groupe LIN : scinder, restreindre ou rattacher à un LIN-xx)")
    # P1-6 (B13) : une variable n'est écrite, au nom d'un événement lié, que par la transition de cet événement
    for t in doc['transitions']:
        if not t.get('linearization_group'):
            for v in t['variables_written']:
                both = var_writers.get(v, set()) & set(t.get('related_events', []))
                if both:
                    err(f"{t['id']}: écrit {v} dont l'événement lié {sorted(both)} est aussi écrivain (sa propre transition doit l'écrire)")
    # chaque écrivain déclaré d'une variable est déclencheur d'une transition qui l'écrit, ou dans un LIN, ou listé avec motif
    cov = set()
    for t in doc['transitions']:
        for v in t['variables_written']:
            if t['trigger'] in var_writers.get(v, ()):
                cov.add((v, t['trigger']))
            if t.get('linearization_group'):
                for e in t.get('related_events', []):
                    if e in var_writers.get(v, ()):
                        cov.add((v, e))
    exc = {}
    for x in doc.get('writer_exceptions', []):
        k = (x.get('variable'), x.get('event'))
        if k in exc:
            err(f'exception d\'écrivain dupliquée {k}')
        exc[k] = x
        if len(x.get('reason', '')) < 20:
            err(f'{k}: exception d\'écrivain sans motif')
        if k in cov:
            err(f'{k}: exception inutile, l\'écrivain est couvert par une transition')
        if x.get('variable') not in var_writers or x.get('event') not in var_writers.get(x.get('variable'), ()):
            err(f'{k}: exception sur un couple variable-écrivain inexistant')
    for v, ws in var_writers.items():
        for e in sorted(ws):
            if (v, e) not in cov and (v, e) not in exc:
                err(f"écrivain sans transition ni motif : {e} pour {v}")
    # une transition qui n'écrit rien porte un motif
    for t in doc['transitions']:
        if not t['variables_written'] and len(t.get('no_write_reason', '')) < 20:
            err(f"{t['id']}: n'écrit aucune variable sans no_write_reason")
    # deux transitions de même déclencheur se distinguent par une garde sur des variables d'état
    by_trig = {}
    for t in doc['transitions']:
        by_trig.setdefault(t['trigger'], []).append(t)
    for trg, ts in by_trig.items():
        if len(ts) > 1:
            sets = []
            for t in ts:
                toks = frozenset(re.findall(r'`([^`]+)`', t['guard']))
                ids_ = toks
                if not any(x in var_writers for x in toks):
                    err(f"{t['id']}: déclencheur {trg} partagé, garde sans variable d'état")
                sets.append(ids_)
            if len(set(sets)) != len(sets):
                err(f"déclencheur {trg} partagé par {[t['id'] for t in ts]} : gardes sur les mêmes variables d'état")
    # un LIN rattaché contient le déclencheur ou un événement lié
    lin_events = {l['id']: set(l['events']) for l in events['linearization_points']}
    for t in doc['transitions']:
        for g in t.get('linearization_group', []):
            if g in lin_events and not ({t['trigger']} | set(t.get('related_events', []))) & lin_events[g]:
                err(f"{t['id']}: {g} ne contient ni le déclencheur ni un événement lié")
    # effets quasi identiques
    import difflib
    ts_ = doc['transitions']
    for i_ in range(len(ts_)):
        for j_ in range(i_ + 1, len(ts_)):
            a_, b_ = ts_[i_]['effect'], ts_[j_]['effect']
            if len(a_) > 60 and len(b_) > 60 and difflib.SequenceMatcher(None, a_, b_).ratio() >= 0.9:
                err(f"{ts_[i_]['id']} et {ts_[j_]['id']}: effets quasi identiques")
    # N-02 : deux transitions ne partagent pas le même texte d'effet
    seen_eff = {}
    for t in doc['transitions']:
        k = t['effect'].strip()
        if k in seen_eff:
            err(f"{t['id']}: effet identique à celui de {seen_eff[k]}")
        seen_eff[k] = t['id']
    # N-03 : la garde et le déclencheur de l'admission ne portent aucun événement de durabilité réelle
    real_durable = {e for e in ev_ids if re.search(r'Durab|Persisted|Persist', e)}
    for t in doc['transitions']:
        if t['id'] == 'TR-D08':
            if t['trigger'] in real_durable:
                err(f"{t['id']}: déclencheur de durabilité réelle {t['trigger']}")
            allowed = re.search(r"L'ordre « consommation durable.*?ENR-04 à vérifier\.", t['guard'], re.S)
            gprobe = t['guard'].replace(allowed.group(0), '') if allowed else t['guard']
            for e in sorted(real_durable):
                if e in gprobe:
                    err(f"{t['id']}: la garde nomme l'événement de durabilité réelle {e}")
            if not allowed:
                err(f"{t['id']}: la phrase qui dit que l'ordre durable n'est pas une garde est absente")
            if re.search(r'(?i)durab|persist|sur disque|relu |écrit sur|synchronis', re.sub(r'`[^`]*`', '', gprobe)):
                err(f"{t['id']}: la garde mentionne durabilité, écriture ou relecture hors de la phrase admise")
            if set(t.get('related_events', [])) & real_durable:
                err(f"{t['id']}: événement lié de durabilité réelle")
    # concordance avec le .md
    md = open(os.path.join(HERE, 'SPEC-STATE.md'), encoding='utf-8').read()
    m = re.search(r'\*\*Chiffres\.\*\* (\d+) variables d.état dans (\d+) domaines, (\d+) transitions', md)
    if not m:
        err('SPEC-STATE.md : ligne « Chiffres » introuvable')
    elif tuple(int(x) for x in m.groups()) != (len(doc['variables']), len(domains), len(doc['transitions'])):
        err(f"SPEC-STATE.md : chiffres {m.groups()} différents du YAML")
    for v in doc['variables']:
        if f"`{v['id']}`" not in md:
            err(f"SPEC-STATE.md : variable {v['id']} absente du document")
    for t in doc['transitions']:
        if f"| {t['id']} |" not in md:
            err(f"SPEC-STATE.md : transition {t['id']} absente du document")

    # couverture des événements
    used = set()
    for e in doc['variables']:
        used |= set(e['writers'])
    for t in doc['transitions']:
        used |= {t.get('trigger')} | set(t.get('related_events', []))
    print(f"variables: {len(doc['variables'])} {dict(sorted({d: sum(1 for v in doc['variables'] if v['domain'] == d) for d in domains}.items()))}")
    print(f"transitions with a linearization group: {sum(1 for t in doc['transitions'] if t.get('linearization_group'))}; related events: {sum(len(t['related_events']) for t in doc['transitions'])}")
    print(f"transitions: {len(doc['transitions'])} by layer {dict(sorted({l: sum(1 for t in doc['transitions'] if t['layer'] == l) for l in layers}.items()))}")
    print(f"slot states: {len(ss)} (contract {len(contract_states)}); initial states: {len(isd)}; imported guarantees: {len(ig)}")
    print(f"events used by state: {len(used)} of {len(ev_ids)}; without state effect (justified): {len(noeff)}")
    print(f"candidate invariants: {len(ci)}; projection conditions: {len(pj.get('conditions', []))}")
    print(f"ambiguities addressed to SPEC-STATE: {len(addressed)}, cited: {sum(1 for a in addressed if a['id'] in cited)}, unhandled: {len(unhandled)}")
    print(f"citations: {sum(len(e['clauses']) for e in allitems)}")
    print(f'errors: {len(ERRORS)}')
    return 1 if ERRORS else 0


if __name__ == '__main__':
    sys.exit(main())
