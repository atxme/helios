#!/usr/bin/env python3
"""Contrôle mécanique de events.yaml (SPEC-EVENTS, batch B11).

Vérifie : unicité et forme des identifiants, champs obligatoires, énumérations,
citations retrouvées sur une ligne physique à la baseline (git show), clauses
présentes dans l'index AUD-01, obligations, lots, ambiguïtés, conflits,
exigences implicites, écarts du code et questions existants, correspondance
avec MODEL-SEMANTICS, couverture des ambiguïtés adressées à SPEC-EVENTS.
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
    """Une citation : clause d'index, fichier, lignes, SHA, citation sur une ligne physique."""
    for k in ('clause', 'file', 'lines', 'sha', 'quote'):
        if k not in c:
            err(f'{owner}: citation sans champ {k}')
            return
    if c['sha'] != BASELINE:
        err(f"{owner} {c['clause']}: SHA {c['sha']} différent de la baseline")
    if c['clause'] not in index:
        err(f"{owner}: clause {c['clause']} absente de l'index AUD-01")
    else:
        ic = index[c['clause']]
        if list(c['lines']) != list(ic['lines']):
            err(f"{owner} {c['clause']}: lignes {c['lines']} différentes de l'index {ic['lines']}")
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
    doc = load(os.path.join(HERE, 'events.yaml'))
    index = {}
    for f in sorted(glob.glob(os.path.join(AUDIT, 'aud-01/clauses-*.yaml'))):
        for c in load(f)['clauses']:
            index[c['id']] = c
    coverage = {o['id'] for o in load(os.path.join(AUDIT, 'aud-03/coverage.yaml'))['obligations']}
    tasks = {t['id'] for t in load(os.path.join(ROOT, 'formal/TASK-REGISTRY.yaml'))['tasks']}
    amb_doc = load(os.path.join(AUDIT, 'aud-05/ambiguities.yaml'))
    ambs = {a['id']: a for a in amb_doc['ambiguities']}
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
    actors = doc['actors']
    statuses = doc['statuses']
    groups = set(doc['groups'])
    events = doc['events']
    required = ['id', 'group', 'actor', 'exogenous', 'params', 'instant', 'status', 'clauses',
                'obligations', 'consumer_lots', 'links']

    # unicité et forme
    seen = set()
    for e in events:
        i = e.get('id', '?')
        if i in seen:
            err(f'identifiant dupliqué {i}')
        seen.add(i)
        if not re.fullmatch(r'[A-Z][A-Za-z0-9]+', i) or '_' in i:
            err(f'{i}: identifiant non PascalCase')
        for k in required:
            if k not in e:
                err(f'{i}: champ obligatoire absent {k}')
        if e.get('actor') not in actors:
            err(f"{i}: acteur hors énumération {e.get('actor')}")
        if e.get('group') not in groups:
            err(f"{i}: groupe hors énumération {e.get('group')}")
        st = e.get('status')
        if st not in statuses:
            err(f'{i}: statut hors énumération {st}')
        if st == 'lecture de travail (gate)' and not e.get('status_ref'):
            err(f'{i}: lecture de travail sans référence de décision')
        if st == 'lecture de travail (gate)':
            check_status_ref(i, e, gids)
        if st == 'ouvert' and not (e.get('open_question') in qs):
            err(f"{i}: statut ouvert sans question Q-xx valide ({e.get('open_question')})")
        if st == 'défini par le texte' and not e.get('clauses'):
            err(f'{i}: défini par le texte sans clause')
        if not e.get('clauses') and not e.get('external_sources'):
            err(f'{i}: ni clause ni source externe')
        if not isinstance(e.get('exogenous'), bool):
            err(f'{i}: exogenous doit être booléen')
        if not e.get('params') or not isinstance(e['params'], list):
            err(f'{i}: params vide')
        if len(e.get('instant', '')) < 40:
            err(f"{i}: définition de l'instant trop courte")
        # citations
        for c in e.get('clauses', []):
            check_citation(i, c, index)
        # obligations, lots
        for o in e.get('obligations', []):
            if o not in coverage:
                err(f'{i}: obligation inconnue {o}')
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
        if e.get('implementation_variant') and not lk.get('rust_divergences') and 'AUD-08' not in e['implementation_variant']:
            err(f"{i}: variante « implémentation » sans écart D-xx ni renvoi AUD-08")
        if lk.get('rust_divergences') and not e.get('implementation_variant'):
            # un écart cité doit être expliqué sur l'événement
            err(f"{i}: écart du code cité sans variante « implémentation »")
        # règle de fond : un événement de handshake ne porte aucun lien au candidat
        if e.get('group') == 'handshake':
            for p in e.get('params', []):
                if 'candidate' in p or 'psk' in p.lower():
                    err(f'{i}: paramètre {p} lie le handshake au candidat (ETAT-03 à établir)')
            if re.search(r'prouve que|établit que le handshake|a nécessairement utilisé|fait avec le PSK candidat|utilise le candidat', e.get('instant', '')):
                err(f"{i}: l'instant affirme l'appartenance au candidat")
        if e.get('refines') and e['refines'] not in {x['id'] for x in events}:
            err(f"{i}: refines vers un événement inconnu {e['refines']}")

    ids = {e['id'] for e in events}

    # TODO/FIXME/TBD
    raw = open(os.path.join(HERE, 'events.yaml'), encoding='utf-8').read()
    for w in ('TODO', 'FIXME', 'TBD'):
        if re.search(r'\b' + w + r'\b', raw):
            err(f'mot interdit {w} dans events.yaml')

    # correspondance MODEL-SEMANTICS
    with open(os.path.join(ROOT, 'formal/specification/MODEL-SEMANTICS.md'), encoding='utf-8') as f:
        ms = f.read()
    start = ms.index('## Catalogue initial des événements')
    end = ms.index('## Correspondances par outil')
    old = re.findall(r'^\|\s*`([A-Za-z]+)`\s*\|', ms[start:end], re.M)
    mapped = {}
    for m in doc['model_semantics_map']:
        mapped[m['old']] = m
        if not m.get('new') or not m.get('action') or not m.get('note'):
            err(f"correspondance {m['old']}: new, action ou note manquant")
        for n in m.get('new', []):
            if n not in ids:
                err(f"correspondance {m['old']}: événement inconnu {n}")
    for o in old:
        if o not in mapped:
            err(f'événement de MODEL-SEMANTICS sans correspondance : {o}')
    for o in mapped:
        if o not in old:
            err(f"correspondance pour un nom absent de MODEL-SEMANTICS : {o}")
    if len(old) != 20:
        err(f'MODEL-SEMANTICS : 20 événements attendus, {len(old)} trouvés')
    for e in events:
        for lg in e.get('legacy_names', []):
            if lg not in mapped or e['id'] not in mapped[lg]['new']:
                err(f"{e['id']}: legacy_names {lg} non repris dans la correspondance")

    # ambiguïtés adressées à SPEC-EVENTS
    addressed = [a for a in ambs.values() if 'SPEC-EVENTS' in a.get('lots', [])]
    cited = {}
    for e in events:
        for a in e.get('links', {}).get('ambiguities', []):
            cited.setdefault(a, []).append(e['id'])
    unhandled = {u['id']: u for u in doc.get('unhandled_ambiguities', [])}
    for a in addressed:
        if a['id'] not in cited and a['id'] not in unhandled:
            err(f"ambiguïté adressée à SPEC-EVENTS non citée et non listée : {a['id']}")
        if a['id'] in unhandled and not unhandled[a['id']].get('reason'):
            err(f"ambiguïté non traitée sans motif : {a['id']}")
    # conflits adressés à SPEC-EVENTS
    ct_cited = {c for e in events for c in e.get('links', {}).get('conflicts', [])}
    for c in load(os.path.join(AUDIT, 'aud-gate/gate.yaml'))['contradictions']:
        if 'SPEC-EVENTS' in c.get('lots', []) and c['id'] not in ct_cited:
            err(f"conflit adressé à SPEC-EVENTS non cité : {c['id']}")
    # écarts du code portés par SPEC-EVENTS
    d_cited = {d for e in events for d in e.get('links', {}).get('rust_divergences', [])}
    for g in gate['rust_divergences']:
        if 'SPEC-EVENTS' in g['carried_by'] and not (set(g['ids']) & d_cited):
            err(f"groupe d'écarts porté par SPEC-EVENTS sans variante : {g['ids']}")
    # exigences implicites adressées à SPEC-EVENTS
    imp_cited = {m for e in events for m in e.get('links', {}).get('implicit', [])}
    for m in gate['implicit']:
        if 'SPEC-EVENTS' in m['to'] and m['id'] not in imp_cited:
            err(f"exigence implicite adressée à SPEC-EVENTS non citée : {m['id']}")

    # cinq événements de pose, quatre par handshake (AUD-GATE §3)
    for need in ('ReferenceObservationRead', 'InstallCallIssued', 'InstallEffectApplied',
                 'InstallAcknowledged', 'OrionProfileInstalled', 'HandshakeStarted',
                 'HandshakeCompleted', 'HandshakePublished', 'HandshakeReadByGateway',
                 'ChallengeConsumed', 'RequestAccepted', 'PeerAdmitted', 'PeerRemovedFromDataPlane',
                 'SlotRevoked', 'ProcessStopped', 'PowerLost', 'SnapshotRestored',
                 'FloorSyncCallReturned', 'FloorDurabilityEffective', 'CommitSigned',
                 'CommitReceivedByOrion', 'CommitVerifiedByOrion'):
        if need not in ids:
            err(f'événement imposé par AUD-GATE absent : {need}')

    # points de linéarisation
    lin = doc.get('linearization_points', [])
    if not lin:
        err('aucun point de linéarisation')
    lseen = set()
    for l in lin:
        i = l.get('id', '?')
        if i in lseen:
            err(f'point de linéarisation dupliqué {i}')
        lseen.add(i)
        for k in ('subject', 'events', 'clauses', 'rust_reading', 'to_verify', 'verify_by', 'questions'):
            if not l.get(k):
                err(f'{i}: champ {k} vide')
        if l.get('atomicity_asserted') is not False:
            err(f'{i}: atomicity_asserted doit être faux')
        for n in l.get('events', []):
            if n not in ids:
                err(f'{i}: événement inconnu {n}')
        for c in l.get('clauses', []):
            check_citation(i, c, index)
        for t in l.get('verify_by', []):
            if t not in tasks:
                err(f'{i}: lot inconnu {t}')
        for d in l.get('rust_divergences', []):
            if d not in ds:
                err(f'{i}: écart inconnu {d}')
        for q in l.get('questions', []):
            if q not in qs:
                err(f'{i}: question inconnue {q}')
        for c in l.get('conflicts', []):
            if c not in cts:
                err(f'{i}: conflit inconnu {c}')
        if not any(re.fullmatch(r'(TLA|RUST|EXP)-\d+', t) for t in l.get('verify_by', [])):
            err(f'{i}: aucun lot TLA, RUST ou EXP pour la vérification')

    # VIE-08
    v = doc.get('vie08', {})
    sts = v.get('statements', [])
    if [s.get('id') for s in sts] != ['VIE-08-S', 'VIE-08-A', 'VIE-08-I']:
        err('VIE-08 : trois énoncés S, A, I attendus')
    for s in sts:
        for n in s.get('events', []):
            if n not in ids:
                err(f"{s['id']}: événement inconnu {n}")
        if not s.get('candidate') or not s.get('nature'):
            err(f"{s['id']}: énoncé ou nature absent")
    for p in v.get('nominal_paths', []):
        for n in p.get('events', []):
            if n not in ids:
                err(f"{p['id']}: événement inconnu {n}")

    # événements exogènes imposés par le gate (CT-27, AMB-30, AMB-02)
    exo = {e['id']: e['exogenous'] for e in events}
    for need in ('ProcessStopped', 'ProcessStarted', 'PowerLost', 'SnapshotRestored', 'InstallEffectApplied',
                 'FloorDurabilityEffective', 'InvitationConsumeDurable', 'PeerRemovedFromDataPlane',
                 'OrionProfileInstalled', 'BackendSyncPeersFailed', 'NetworkDeliveryFault'):
        if exo.get(need) is not True:
            err(f'{need}: doit être exogène')
    # chemins nominaux : ensembles, non ordonnés
    if not v.get('nominal_paths_note') or 'aucun ordre total' not in v['nominal_paths_note']:
        err("nominal_paths_note absent ou n'exclut pas un ordre total")
    # concordance avec le .md
    md = open(os.path.join(HERE, 'SPEC-EVENTS.md'), encoding='utf-8').read()
    m = re.search(r'\*\*Chiffres\.\*\* (\d+) événements \((\d+) définis par le texte, (\d+) en lecture de travail du gate, (\d+) ouverts', md)
    if not m:
        err('SPEC-EVENTS.md : ligne « Chiffres » introuvable')
    else:
        got = tuple(int(x) for x in m.groups())
        want = (len(events), sum(1 for e in events if e['status'] == 'défini par le texte'),
                sum(1 for e in events if e['status'] == 'lecture de travail (gate)'),
                sum(1 for e in events if e['status'] == 'ouvert'))
        if got != want:
            err(f'SPEC-EVENTS.md : chiffres {got} différents du YAML {want}')
    for e in events:
        if f"`{e['id']}`" not in md:
            err(f"SPEC-EVENTS.md : événement {e['id']} absent du document")

    # récapitulatif
    by_status = {}
    for e in events:
        by_status[e['status']] = by_status.get(e['status'], 0) + 1
    print(f'events: {len(events)} {by_status}')
    print(f"clauses cited: {sum(len(e['clauses']) for e in events)} citations on {len({c['clause'] for e in events for c in e['clauses']})} distinct clauses")
    print(f"model-semantics mapped: {len(mapped)} of {len(old)}")
    print(f"ambiguities addressed to SPEC-EVENTS: {len(addressed)}, cited: {sum(1 for a in addressed if a['id'] in cited)}, unhandled: {len(unhandled)}")
    print(f"linearization points: {len(lin)}; VIE-08 statements: {len(sts)}; nominal paths: {len(v.get('nominal_paths', []))}")
    print(f'errors: {len(ERRORS)}')
    return 1 if ERRORS else 0


if __name__ == '__main__':
    sys.exit(main())
