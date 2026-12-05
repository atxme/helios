#!/usr/bin/env python3
"""Contrôle mécanique de interfaces.yaml (SPEC-INTERFACES, batch B13).

Vérifie : identifiants uniques ; IFC-01 à IFC-09 présents (IFC-10 et suivants admis) ;
champs et énumérations ; citations du contrat retrouvées à la baseline par
`git show <sha>:<fichier>` (une ligne physique, lignes et SHA conformes à l'index AUD-01) ;
citations de fichiers d'audit retrouvées à la révision de campagne ; chaque événement,
variable, HYP/HC/fiche, obligation, lot, IMP, écart D-xx, lecture AMB et décision CT cités existe
dans son registre ; chaque IMP orientée vers SPEC-INTERFACES par gate.yaml portée par une clause
ou listée avec motif ; IFC-04 en trois contrats nommés, le permissif marqué premier ; test de
circularité et effet du retrait renseignés pour chaque clause ; aucune clause « mesure sur cible
requise » (ni aucune autre) marquée satisfaite ; aucune clause d'interface qui reprend la
conclusion d'ETAT-03 ; concordance avec SPEC-INTERFACES.md.
Sortie finale « errors: N », code de sortie non nul si N > 0.
Dépendances : Python 3, PyYAML, git.
"""
import collections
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


_git = {}


def git_lines(sha, path):
    k = (sha, path)
    if k not in _git:
        r = subprocess.run(['git', '-C', ROOT, 'show', f'{sha}:{path}'], capture_output=True, text=True)
        _git[k] = r.stdout.split('\n') if r.returncode == 0 else None
    return _git[k]


_wt = {}


def wt_lines(path):
    if path not in _wt:
        p = os.path.join(ROOT, path)
        _wt[path] = open(p, encoding='utf-8').read().split('\n') if os.path.exists(p) else None
    return _wt[path]


CIRC_ENR = re.compile(r"consommation durable (précède|avant)|ne rouvre jamais|durable avant l.admission|avant l.émission d.un certificat")
CIRCULAR = re.compile(r"provient d.un handshake (fait )?avec le (PSK )?candidat|a nécessairement utilisé le candidat|prouve un handshake avec le candidat|handshake (fait )?avec le PSK candidat")


def main():
    doc = load(os.path.join(HERE, 'interfaces.yaml'))
    events = load(os.path.join(ROOT, 'formal/specification/reference/spec-events/events.yaml'))
    state = load(os.path.join(ROOT, 'formal/specification/reference/spec-state/state.yaml'))
    hyps = load(os.path.join(ROOT, 'formal/specification/reference/spec-hypotheses/hypotheses.yaml'))
    ev_ids = {e['id'] for e in events['events']}
    var_ids = {v['id'] for v in state['variables']}
    hyp_ids = {h['id'] for h in hyps['hypotheses']} | {c['id'] for c in hyps['candidates']} | {f['id'] for f in hyps['h_etat03']}
    coverage = {o['id'] for o in load(os.path.join(AUDIT, 'aud-03/coverage.yaml'))['obligations']}
    tasks = {t['id'] for t in load(os.path.join(ROOT, 'formal/TASK-REGISTRY.yaml'))['tasks']}
    imps = {e['id'] for e in load(os.path.join(AUDIT, 'aud-06/implicit.yaml'))['entries']}
    gate = load(os.path.join(AUDIT, 'aud-gate/gate.yaml'))
    ambs = {a['id']: {r['id'] for r in a['readings']} for a in load(os.path.join(AUDIT, 'aud-05/ambiguities.yaml'))['ambiguities']}
    cts = {c['id'] for c in gate['contradictions']}
    text_d = ''
    for p in ('aud-08/AUD-08-gateway.md', 'aud-08/AUD-08-orion.md'):
        with open(os.path.join(AUDIT, p), encoding='utf-8') as f:
            text_d += f.read()
    ds = set(re.findall(r'\bD-\d{2}\b', text_d))
    index = {}
    for f in sorted(glob.glob(os.path.join(AUDIT, 'aud-01/clauses-*.yaml'))):
        for c in load(f)['clauses']:
            index[c['id']] = c
    enums = doc['enumerations']
    obl_dir = {m['id'] for m in gate['implicit'] if 'SPEC-INTERFACES' in m['to']}

    # contrats
    cids = []
    for c in doc['contracts']:
        i = c.get('id', '?')
        if i in cids:
            err(f'contrat dupliqué {i}')
        cids.append(i)
        for k in ('id', 'title', 'producer', 'consumers', 'events', 'variables', 'origin', 'status', 'hypotheses',
                  'obligations', 'refused_clauses', 'clause_ids'):
            if k not in c:
                err(f'{i}: champ obligatoire absent {k}')
        if c.get('producer', {}).get('modeled') is not False:
            err(f'{i}: le producteur doit être une dépendance non modélisée')
        if c.get('producer', {}).get('kind') not in enums['producer_kinds']:
            err(f'{i}: nature du producteur hors énumération')
        if not c.get('consumers'):
            err(f'{i}: aucun consommateur')
        for x in c.get('consumers', []):
            if x['lot'] not in tasks:
                err(f"{i}: lot consommateur inconnu {x['lot']}")
        for e in c.get('events', []):
            if e not in ev_ids:
                err(f'{i}: événement inconnu {e}')
        for v in c.get('variables', []):
            if v not in var_ids:
                err(f'{i}: variable inconnue {v}')
        for h in c.get('hypotheses', []):
            if h not in hyp_ids:
                err(f'{i}: hypothèse inconnue {h}')
        for o in c.get('obligations', []):
            if o not in coverage:
                err(f'{i}: obligation inconnue {o}')
        for m in c.get('imp', []):
            if m not in imps:
                err(f'{i}: IMP inconnue {m}')
        for d in c.get('rust_divergences', []):
            if d not in ds:
                err(f'{i}: écart du code inconnu {d}')
        if c.get('status') != 'à instruire':
            err(f"{i}: le statut d'un contrat est « à instruire » à ce lot")
        for r in c.get('refused_clauses', []):
            if r.get('equivalent_to') not in coverage:
                err(f"{r.get('id')}: obligation équivalente inconnue {r.get('equivalent_to')}")
            if not r.get('reason'):
                err(f"{r.get('id')}: refus sans motif")
    need = [f'IFC-{n:02d}' for n in range(1, 10)]
    for n in need:
        if n not in cids:
            err(f'contrat absent {n}')
    nums = sorted(int(x[4:]) for x in cids if re.fullmatch(r'IFC-\d\d', x))
    if nums != list(range(1, len(nums) + 1)):
        err(f'numérotation des contrats non continue : {nums}')

    # IFC-04 : trois contrats nommés
    c4 = next((c for c in doc['contracts'] if c['id'] == 'IFC-04'), None)
    if c4:
        vs = {v['id']: v for v in c4.get('variants', [])}
        for n in ('IFC-04-permissive', 'IFC-04-strict', 'IFC-04-implementation'):
            if n not in vs:
                err(f'{n} absent')
        perm = vs.get('IFC-04-permissive')
        if perm:
            if not (perm.get('first') is True and perm.get('order') == 1):
                err('IFC-04-permissive doit être marqué premier (order 1, first true)')
        if sorted(v['order'] for v in c4.get('variants', [])) != [1, 2, 3]:
            err('IFC-04 : ordre des variantes différent de 1, 2, 3')
        if [v['id'] for v in sorted(c4.get('variants', []), key=lambda v: v['order'])][:1] != ['IFC-04-permissive']:
            err('IFC-04 : le contrat permissif n\'est pas le premier')
        for n, v in vs.items():
            for k in ('summary', 'readings', 'etat03_expected', 'h_etat03'):
                if not v.get(k):
                    err(f'{n}: champ {k} vide')
            for r in v.get('readings', []):
                a, _, l = r.partition(':')
                if l not in ambs.get(a, set()):
                    err(f'{n}: lecture {r} absente de ambiguities.yaml')
            if 'attendu' not in v.get('etat03_expected', '').lower() or 'résultat' not in v.get('etat03_expected', '').lower() and 'verdict' not in v.get('etat03_expected', '').lower() and 'à vérifier' not in v.get('etat03_expected', '').lower():
                err(f"{n}: le contre-exemple à ETAT-03 doit être énoncé comme attendu à vérifier")
        for f in ('H-ETAT03-linux-ml_kem', 'H-ETAT03-linux-static_psk', 'H-ETAT03-wgnt-ml_kem', 'H-ETAT03-wgnt-static_psk'):
            if f not in c4.get('h_etat03_fiches', []):
                err(f'IFC-04 : fiche {f} non liée')
        st = vs.get('IFC-04-strict', {})
        if 'ETAT-03 se réduit à la garde de la gateway' not in st.get('etat03_expected', '') or 'sous la fiche H-ETAT03' not in st.get('etat03_expected', '') or not st.get('conjunction_note'):
            err('IFC-04-strict : la conjonction qui contient r1 doit être dite (etat03_expected, conjunction_note)')
        if len(c4.get('inclusion_argument', '')) < 200:
            err('IFC-04 : argument d\'inclusion du permissif absent')
        by_id = {x['id']: x for x in doc['clauses']}
        for x in doc['clauses']:
            if x['contract'] == 'IFC-04' and x['variant'] in ('strict', 'implementation') and x.get('permissive_counterpart') is None and x['id'] not in ('IFC-04.c19',):
                err(f"{x['id']}: clause non permissive sans permissive_counterpart")
            for pc in x.get('permissive_counterpart', []):
                if pc not in by_id or by_id[pc]['variant'] not in ('permissive', 'all') or by_id[pc]['contract'] != 'IFC-04':
                    err(f"{x['id']}: contrepartie permissive inconnue {pc}")
        perm_events = {e for x in doc['clauses'] if x['contract'] == 'IFC-04' and x['variant'] == 'permissive' for e in x['events']}
        if not {'HandshakeReadByOrion', 'OrionPoseReferenceTaken', 'WallClockStepped'} <= perm_events:
            err('IFC-04-permissive : les deux bouts ne sont pas couverts')
        for b in c4.get('backend_restrictions', []):
            if b.get('id') not in ('IFC-04-linux', 'IFC-04-wgnt'):
                err('IFC-04 : restriction par backend sans identifiant de contrat nommé')
        if len(c4.get('refused_clauses', [])) < 3:
            err('IFC-04 : les clauses refusées pour circularité doivent être listées')
        bks = {b['backend'] for b in c4.get('backend_restrictions', [])}
        if bks != {'linux', 'wgnt'}:
            err(f'IFC-04 : restrictions par backend {sorted(bks)}')
        used = {c['variant'] for c in doc['clauses'] if c['contract'] == 'IFC-04'}
        for v in ('permissive', 'strict', 'implementation', 'all'):
            if v not in used:
                err(f'IFC-04 : aucune clause de variante {v}')

    # clauses
    ids = set()
    per_contract = collections.defaultdict(list)
    imp_cov = collections.defaultdict(list)
    counts = collections.Counter()
    kinds = collections.Counter()
    for c in doc['clauses']:
        i = c.get('id', '?')
        if i in ids:
            err(f'clause dupliquée {i}')
        ids.add(i)
        for k in ('id', 'contract', 'variant', 'kind', 'statement', 'source', 'hypotheses', 'obligations', 'justification',
                  'justification_note', 'circularity_verdict', 'circularity_test', 'removal_effect', 'satisfied', 'modes', 'backends'):
            if k not in c:
                err(f'{i}: champ obligatoire absent {k}')
        if not re.fullmatch(r'IFC-\d\d\.[cgn]\d+', i):
            err(f'{i}: forme de l\'identifiant')
        if c.get('contract') not in cids:
            err(f"{i}: contrat inconnu {c.get('contract')}")
        elif not i.startswith(c['contract'] + '.'):
            err(f'{i}: identifiant sans le préfixe du contrat')
        per_contract[c.get('contract')].append(i)
        if c.get('variant') not in enums['variants']:
            err(f"{i}: variante hors énumération {c.get('variant')}")
        if c.get('kind') not in enums['clause_kinds']:
            err(f"{i}: nature hors énumération {c.get('kind')}")
        if c.get('justification') not in enums['justification_states']:
            err(f"{i}: état de justification hors énumération {c.get('justification')}")
        if c.get('circularity_verdict') not in enums['circularity_verdicts']:
            err(f"{i}: verdict de circularité hors énumération")
        for m in c.get('modes', []):
            if m not in enums['modes']:
                err(f'{i}: mode inconnu {m}')
        for b in c.get('backends', []):
            if b not in enums['backends']:
                err(f'{i}: backend inconnu {b}')
        if len(c.get('circularity_test', '')) < 30:
            err(f'{i}: test de circularité absent ou trop court')
        if len(c.get('removal_effect', '')) < 20:
            err(f'{i}: effet du retrait absent ou trop court')
        if len(c.get('statement', '')) < 40:
            err(f'{i}: énoncé trop court')
        if c.get('satisfied') is not False:
            err(f'{i}: une clause n\'est jamais marquée satisfaite à ce lot')
        if c.get('justification') == 'mesure sur cible requise' and c.get('satisfied'):
            err(f'{i}: clause « mesure sur cible requise » marquée satisfaite')
        for e in c.get('events', []):
            if e not in ev_ids:
                err(f'{i}: événement inconnu {e}')
        for v in c.get('variables', []):
            if v not in var_ids:
                err(f'{i}: variable inconnue {v}')
        for h in c.get('hypotheses', []):
            if h not in hyp_ids:
                err(f'{i}: hypothèse inconnue {h}')
        for o in c.get('obligations', []):
            if o not in coverage:
                err(f'{i}: obligation inconnue {o}')
        if not c.get('obligations'):
            err(f"{i}: aucune obligation qui l'importe")
        for m in c.get('imp', []):
            if m not in imps:
                err(f'{i}: IMP inconnue {m}')
            imp_cov[m].append(i)
        for d in c.get('rust_divergences', []):
            if d not in ds:
                err(f'{i}: écart du code inconnu {d}')
        if c.get('rust_divergences') and c.get('variant') not in ('implementation', 'all') and c['contract'] not in ('IFC-08',):
            if c.get('variant') not in ('permissive', 'strict'):
                err(f'{i}: écart du code hors variante « implémentation »')
        # sources
        if not c.get('source'):
            err(f'{i}: aucune source (ni « aucune source »)')
        kinds_src = set()
        for s in c.get('source', []):
            kinds_src.add(s.get('kind'))
            k = s.get('kind')
            if k not in enums['source_kinds']:
                err(f'{i}: source de nature inconnue {k}')
            elif k == 'contract':
                cl = s['clause']
                if s.get('sha') != BASELINE:
                    err(f'{i} {cl}: SHA différent de la baseline')
                if cl not in index:
                    err(f"{i}: clause {cl} absente de l'index AUD-01")
                elif list(s['lines']) != list(index[cl]['lines']):
                    err(f"{i} {cl}: lignes {s['lines']} différentes de l'index")
                txt = git_lines(s['sha'], s['file'])
                if txt is None:
                    err(f"{i} {cl}: fichier introuvable à {s['sha'][:8]}")
                else:
                    a, b = s['lines']
                    if '\n' in s['quote'] or not s['quote'].strip():
                        err(f'{i} {cl}: citation vide ou sur plusieurs lignes')
                    elif not any(s['quote'] in txt[n - 1] for n in range(a, min(b, len(txt)) + 1)):
                        err(f'{i} {cl}: citation introuvable sur une ligne de {a}-{b}')
            elif k == 'file':
                txt = wt_lines(s['file'])
                if txt is None:
                    err(f"{i}: fichier introuvable {s['file']}")
                else:
                    n = s['lines'][0]
                    if '\n' in s['quote'] or n > len(txt) or s['quote'] not in txt[n - 1]:
                        err(f"{i}: citation introuvable à la ligne {n} de {s['file']}")
            elif k == 'ref':
                r = s['ref']
                if r.startswith('IMP-'):
                    if r not in imps:
                        err(f'{i}: IMP inconnue {r}')
                elif r.startswith('D-'):
                    if r not in ds:
                        err(f'{i}: écart inconnu {r}')
                elif r.startswith('AMB-'):
                    a, _, l = r.partition(':')
                    if a not in ambs or (l and l not in ambs[a]):
                        err(f'{i}: lecture inconnue {r}')
                elif r.startswith('CT-'):
                    if r not in cts:
                        err(f'{i}: décision inconnue {r}')
                else:
                    err(f'{i}: référence de forme inconnue {r}')
            elif k == 'none':
                if 'aucune source' not in s.get('note', ''):
                    err(f'{i}: source « none » sans la mention « aucune source »')
        # cohérence justification / source
        j = c.get('justification')
        if j == 'écrite dans le texte':
            if not any(s['kind'] == 'contract' for s in c['source']):
                err(f'{i}: « écrite dans le texte » exige une citation du contrat à la baseline')
        if j == "relayée d'un audit":
            if not c.get('audit_ref'):
                err(f'{i}: « relayée d\'un audit » sans identifiant de l\'audit (audit_ref)')
            if 'audit_mark' not in c:
                err(f'{i}: « relayée d\'un audit » sans marque (audit_mark)')
            if re.search(r'(^|[ ,;])(L|I)([ ,;]|$)', c.get('audit_mark', '')) and c['kind'] != 'non_guarantee':
                err(f'{i}: une marque L ou I n\'est jamais une garantie')
        elif c.get('audit_ref'):
            err(f'{i}: audit_ref sur une clause qui n\'est pas « relayée d\'un audit »')
        if CIRC_ENR.search(c.get('statement', '')) and c['kind'] == 'guarantee':
            err(f"{i}: l'énoncé reprend ENR-04 (ordre ou non-réouverture)")
        if c['contract'] == 'IFC-04':
            asp, md_ = c.get('aspect'), c.get('mode')
            if asp not in enums.get('aspects', []):
                err(f'{i}: aspect absent ou hors énumération')
            if md_ not in enums.get('ifc04_modes', []):
                err(f'{i}: mode absent ou hors énumération')
            if asp == 'membership' and md_ != 'ml_kem':
                err(f"{i}: une clause d'appartenance ne vaut qu'en ml_kem")
            if md_ in ('ml_kem', 'static_psk'):
                other = 'static_psk' if md_ == 'ml_kem' else 'ml_kem'
                if any(h.startswith('H-ETAT03') and h.endswith(other) for h in c.get('hypotheses', [])):
                    err(f'{i}: fiche du mode {other} citée par une clause du mode {md_}')
                if sorted(c.get('modes', [])) != [md_]:
                    err(f'{i}: modes différents du champ mode')
            if c.get('variant') == 'permissive' and any(h.startswith('H-ETAT03') for h in c.get('hypotheses', [])):
                err(f'{i}: le contrat permissif n\'importe pas la fiche H-ETAT03')
        if j == 'lecture du code':
            if not any((s['kind'] == 'file' and '/aud-08/' in s['file']) or (s['kind'] == 'ref' and s['ref'].startswith('D-')) or
                       (s['kind'] == 'file' and 'implicit.yaml' in s['file']) for s in c['source']):
                err(f'{i}: « lecture du code » sans source AUD-08 ni écart D-xx')
            if 'aucune exécution' not in c.get('justification_note', '').lower() and 'jamais' not in c.get('justification_note', ''):
                err(f"{i}: « lecture du code » doit dire qu'elle n'est pas une exécution")
        if j == 'mesure sur cible requise' and c['kind'] != 'transfer_condition':
            if not re.search(r'mesure|EXP-', c.get('justification_note', '')):
                err(f'{i}: justification « mesure sur cible requise » sans protocole ni mention de mesure')
        # circularité : la conclusion d'ETAT-03 n'est jamais une clause d'interface
        if CIRCULAR.search(c.get('statement', '')):
            if not (c['kind'] == 'non_guarantee' and 'ETAT-03' in c['statement']):
                err(f"{i}: l'énoncé reprend la conclusion d'ETAT-03")
        if c['contract'] == 'IFC-04' and c['kind'] == 'guarantee' and 'static_psk' in c.get('modes', []) \
                and re.search(r'appartenance', c['statement']) and "n'est pas énoncée" not in c['statement']:
            err(f"{i}: l'appartenance au PSK candidat est énoncée en static_psk")
        if c['contract'] == 'IFC-04' and 'static_psk' in c.get('modes', []) and 'ml_kem' in c.get('modes', []):
            pass
        counts[j] += 1
        kinds[c.get('kind')] += 1

    for ct in doc['contracts']:
        if sorted(ct.get('clause_ids', [])) != sorted(per_contract.get(ct['id'], [])):
            err(f"{ct['id']}: clause_ids différent des clauses du contrat")
        if not ct.get('clause_ids'):
            err(f"{ct['id']}: aucune clause")

    # IMP orientées vers SPEC-INTERFACES
    listed = {x['imp']: x for x in doc.get('imp_directed', [])}
    for m in sorted(obl_dir):
        if m not in listed:
            err(f'{m}: exigence orientée vers SPEC-INTERFACES absente de imp_directed')
            continue
        if not imp_cov.get(m) and not listed[m].get('reason'):
            err(f'{m}: ni clause ni motif')
        if sorted(listed[m].get('clauses', [])) != sorted(imp_cov.get(m, [])):
            err(f'{m}: clauses listées différentes des clauses qui la portent')
    for m in listed:
        if m not in obl_dir:
            err(f'{m}: listée dans imp_directed sans être orientée vers SPEC-INTERFACES')

    # écarts demandés en variante « implémentation » pour IFC-04
    d4 = {d for c in doc['clauses'] if c['contract'] == 'IFC-04' and c['variant'] == 'implementation' for d in c['rust_divergences']}
    for d in ('D-01', 'D-03', 'D-21', 'D-33', 'D-34'):
        if d not in d4:
            err(f'{d}: attendu dans une clause de IFC-04-implementation')
    d11 = {d for c in doc['clauses'] if c['contract'] == 'IFC-11' for d in c['rust_divergences']}
    for d in ('D-26', 'D-27'):
        if d not in d11:
            err(f'{d}: attendu dans IFC-11')
    if 'D-42' not in {d for c in doc['clauses'] if c['contract'] == 'IFC-02' for d in c['rust_divergences']}:
        err('D-42: attendu dans IFC-02')

    # IFC-02 : G-A01 à G-A17 et N-A01 à N-A20
    g = {c.get('aud07_id') for c in doc['clauses'] if c['contract'] == 'IFC-02' and c['kind'] == 'guarantee'}
    n = {c.get('aud07_id') for c in doc['clauses'] if c['contract'] == 'IFC-02' and c['kind'] == 'non_guarantee'}
    for k in range(1, 18):
        if f'G-A{k:02d}' not in g:
            err(f'G-A{k:02d} non importée par IFC-02')
    for k in range(1, 21):
        if f'N-A{k:02d}' not in n:
            err(f'N-A{k:02d} non listée par IFC-02')
    if len([r for r in next(c for c in doc['contracts'] if c['id'] == 'IFC-02')['refused_clauses']]) != 4:
        err('IFC-02 : les quatre énoncés C-01 à C-04 écartés doivent être listés')
    c2_ = next(c for c in doc['contracts'] if c['id'] == 'IFC-02')
    ndm = {x['nd']: x for x in c2_.get('nd_map', [])}
    refused_ids = {r['id'] for c in doc['contracts'] for r in c['refused_clauses']}
    for k in range(1, 18):
        x = ndm.get(f'ND-{k:02d}')
        if not x:
            err(f'ND-{k:02d} absent de nd_map')
        elif x['carried_by'] not in ids and x['carried_by'] not in refused_ids:
            err(f"ND-{k:02d}: {x['carried_by']} inconnu")
    # IFC-08 : trois types de propriété
    pt = {c.get('property_type') for c in doc['clauses'] if c['contract'] == 'IFC-08'}
    for t in ('invariant', 'temporal_liveness', 'observational_equivalence'):
        if t not in pt:
            err(f'IFC-08 : type de propriété absent {t}')
    # registre des garanties importées
    reg = doc.get('import_register', {})
    need_f = {'import_id', 'clause', 'contract_variant', 'producer', 'producer_revision', 'verdict', 'transitive_hypotheses', 'backend', 'mode', 'tool', 'bounds', 'hypotheses_status'}
    if not need_f <= {f['field'] for f in reg.get('card_fields', [])}:
        err('registre des garanties importées : champs de la fiche incomplets')
    # mots interdits
    raw = open(os.path.join(HERE, 'interfaces.yaml'), encoding='utf-8').read()
    for w in ('TODO', 'FIXME', 'TBD'):
        if re.search(r'\b' + w + r'\b', raw):
            err(f'mot interdit {w}')
    # concordance avec le .md
    md = open(os.path.join(HERE, 'SPEC-INTERFACES.md'), encoding='utf-8').read()
    m = re.search(r'\*\*Chiffres\.\*\* (\d+) contrats, (\d+) clauses', md)
    if not m:
        err('SPEC-INTERFACES.md : ligne « Chiffres » introuvable')
    elif (int(m.group(1)), int(m.group(2))) != (len(doc['contracts']), len(doc['clauses'])):
        err(f'SPEC-INTERFACES.md : chiffres {m.groups()} différents du YAML')
    for c in doc['contracts']:
        if f"`{c['id']}`" not in md:
            err(f"SPEC-INTERFACES.md : contrat {c['id']} absent")
    for c in doc['clauses']:
        if f"`{c['id']}`" not in md:
            err(f"SPEC-INTERFACES.md : clause {c['id']} absente")

    print(f"contracts: {len(doc['contracts'])} {dict(sorted(collections.Counter(c['contract'] for c in doc['clauses']).items()))}")
    print(f"clauses: {len(doc['clauses'])} by justification {dict(sorted(counts.items()))}")
    print(f"clauses by kind: {dict(sorted(kinds.items()))}")
    allr = [r for c in doc['contracts'] for r in c['refused_clauses']]
    print(f"refused for circularity: {len(allr)} listed, {len({r['statement'] for r in allr})} distinct statements")
    print(f"IFC-04 variants: {[v['id'] for v in sorted(c4['variants'], key=lambda v: v['order'])] if c4 else []}")
    print(f"IMP directed to SPEC-INTERFACES: {len(obl_dir)}, carried by a clause: {sum(1 for m in obl_dir if imp_cov.get(m))}")
    print(f"citations: {sum(len(c['source']) for c in doc['clauses'])}")
    print(f'errors: {len(ERRORS)}')
    return 1 if ERRORS else 0


if __name__ == '__main__':
    sys.exit(main())
