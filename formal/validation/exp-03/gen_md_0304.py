"""Génère EXP-03.md, EXP-04.md et les résultats depuis exp-03.yaml et exp-04.yaml (B47).

Le validateur check_exp_0304.py rejoue ce rendu et refuse tout .md qui s'en écarte (règle E-31) : on corrige le
fichier machine ou ce générateur, puis on régénère avec `python3 -I formal/validation/exp-03/gen_md_0304.py`.
"""
import yaml,json,sys,os,hashlib
R=os.environ.get("EXP_0304_ROOT") or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","..",".."))+"/"
if not R.endswith("/"): R+="/"
V=R+'formal/validation/'
def blob(path):
    data=open(path,'rb').read()
    return hashlib.sha1(b"blob %d\0"%len(data)+data).hexdigest()
def esc(x):
    return str(x).replace('|','/').replace('\n',' ')
def table(head,rows):
    out='| '+' | '.join(head)+' |\n|'+'|'.join(['---']*len(head))+'|\n'
    for r in rows: out+='| '+' | '.join(esc(c) for c in r)+' |\n'
    return out
plan=yaml.safe_load(open(V+'exp-plan/exp-plan.yaml',encoding='utf-8'))
PQ={q['id']:q for q in plan['quantities']}
BASE_INPUTS=['formal/TASK-REGISTRY.yaml','formal/BATCHES.yaml','formal/governance/CORRECTIONS.md','formal/governance/gov-approval/APPROVAL.md','formal/governance/tools-pin/TOOLS-PIN.md','formal/properties/prop-schema/PROP-SCHEMA.md','formal/specification/reference/spec-interfaces/interfaces.yaml','formal/specification/reference/spec-hypotheses/hypotheses.yaml','formal/specification/reference/spec-events/events.yaml','docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md','docs/testing/TESTING.md','formal/validation/exp-plan/EXP-PLAN.md','formal/validation/exp-plan/exp-plan.yaml','Cargo.lock','formal/governance/corrections/fixes.yaml','formal/governance/checkpoints/B61.md','docs/specification/NEGOCIATION-DE-CLE-V5.md','formal/validation/exp-01/EXP-01.md','formal/validation/exp-01/exp-01.yaml','formal/validation/exp-02/EXP-02.md','formal/validation/exp-02/exp-02.yaml']
LIMITS_COMMON=("Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE. "
 "Module noyau WireGuard (TP-04), pilote WireGuardNT et wireguard.dll (TP-05) et wireguard-tools (TP-06) non lu : tout énoncé sur leur comportement est « à vérifier ». "
 "Les crates defguard_wireguard_rs 0.12.6, wireguard-nt 0.5.0 et netlink-packet-wireguard 0.5.1 sont lus aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. "
 "Le classement « périmé » d'IND-01 pour l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l'importeur IND-01 ; TOOLS-PIN n'est pas modifié (DEC-20). "
 "Les ancres du code sont celles de 8b55c431 (Helios 6.7.16, Orion 7.7.12) ; le code sous crates/ est identique à 66eac551 : rien n'est repris des cartes d'AUD-08.")
PROSE={
'EXP-03':{
'title':"EXP-03 — Effet d'un changement de PSK sur la session de transport",
'intro':("Ce protocole dit comment mesurer, sur WireGuard Linux et WireGuard-NT, ce que devient la session de transport quand le PSK d'un pair change : écriture sur place côté gateway, retrait puis réinscription côté Orion Linux, remplacement des pairs côté Orion Windows ; la valeur du handshake publiée avant et après ; l'interruption applicative ; et ce qu'une observation permet ou non de conclure sur des clés de transport qu'on ne lit pas. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), les traces d'exemple sont synthétiques."),
'base':("Obligations : ETAT-03 (un commit signé implique un handshake avec le candidat ; distinguer l'instant du handshake, de la pose et de l'observation) et VIE-09 (un échec de négociation côté Orion conserve la protection de routage annoncée ; la durée et l'effet de la coupure au renouvellement relèvent d'un essai sur WireGuard Linux et WireGuard-NT). Le lot dépend d'EXP-01 (instrument et horloges Linux) et d'EXP-02 (WireGuard-NT) : leur contrat d'observation et leurs contre-épreuves CE-04 sont repris, pas modifiés. "
 "Le contrat (NEGOCIATION-DE-CLE-V5.md §12.3) fixe les seuils : handshake après la réinitialisation en moins de 5 s, interruption applicative en moins de 1 s, aucune session TCP rompue (un seul iperf3), 20 renouvellements consécutifs sur 20 ; la gateway pose le PSK avant Orion, d'où une fenêtre de désaccord de quelques dizaines de millisecondes, et Orion force le handshake en retirant puis réinscrivant le pair. Le code de la gateway affirme qu'un PSK posé sur place ne sert qu'au prochain handshake (CP-04) : c'est une affirmation à mesurer, non un fait."),
'open_extra':("Le commentaire de la gateway sur l'absence de coupure (CP-04) est placé dans observation.rs au-dessus de observe_peer_handshake, avec deux autres blocs de documentation (mise en service, install_peer_psk) fusionnés : écart de forme hors périmètre, signalé au coordinateur."),
},
'EXP-04':{
'title':"EXP-04 — Observations anciennes ou retardées de la valeur du handshake",
'intro':("Ce protocole dit comment mesurer, sur WireGuard Linux et WireGuard-NT, le délai de publication de la valeur du dernier handshake, la valeur publiée après un saut d'horloge murale, la remise à zéro d'un pair recréé et la provenance d'une valeur ancienne (dont un handshake antérieur à la pose, garde de D-56). Il propose l'outil d'injection d'horloge INS-11 avec sa restauration (AC-06) sur une cible dédiée (AC-07), et il fait du domaine temporel de la valeur publiée (CK-DRV-LINUX, CK-DRV-NT) des hypothèses nommées avec un test de départage. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), les traces d'exemple sont synthétiques."),
'base':("Obligations : ETAT-03 (distinguer l'instant du handshake, de la pose et de l'observation) et VIE-06 (la récupération d'un pair absent dépend d'une observation valide ; un instantané antérieur au commit ne doit pas retirer le slot prématurément). Le lot dépend d'EXP-01 et d'EXP-02 : la lecture de référence, la série brute et la capture au point de la gateway sont reprises de leurs contrats d'observation. "
 "Côté code, trois lectures du temps décident de l'état observé : l'âge du handshake chez Orion, sur l'horloge murale (CP-14, CP-17), l'état Up ou Connecting de la gateway, sur l'horloge qui inclut la veille et l'horloge murale (CP-03, CP-04), et la récupération d'un PSK négocié (CP-06, CP-07, CP-08). Ce lot ne juge aucun de leurs seuils (EXP-12) : il relève leur état sous saut d'horloge en observations de frontière (BO-01 à BO-04)."),
'open_extra':("Hypothèse non confirmée, dépendant du domaine temporel du noyau (TD-01) : un saut d'horloge murale en avant J sur l'hôte de la gateway, dont le dernier handshake date de s secondes, pourrait donner un silence apparent de s + J et faire effacer le PSK d'un pair vivant dès J ≥ 300 − s (CP-07, CP-08 ; 300 s est suffisant, non nécessaire) ; un saut en arrière de plus de 150 s ferait tenir pour périmé un handshake chez Orion et à la gateway, et un tunnel mort redeviendrait récent chez Orion quand l'horloge revient à moins de 150 s de la valeur (BO-01). Ces points sont des observations à relever avec un slot commité et un pair vivant (S-06), pas des verdicts. La suspension de l'hôte n'est pas couverte (G-10)."),
},
}
def render(lot,d=None,blobs=None):
    """Rend (md, résultat) ; blobs impose les empreintes d'entrées (le validateur reprend celles de l'en-tête du .md)."""
    n=lot[-2:]; ld=V+f'exp-{n}/'
    if d is None: d=yaml.safe_load(open(ld+f'exp-{n}.yaml',encoding='utf-8'))
    pr=PROSE[lot]
    qs={}
    for q in d['plan_quantities']: qs[q]=dict(PQ[q],origin='plan')
    for b in d.get('borrowed_quantities',[]): qs[b['id']]=dict(PQ[b['id']],origin='empruntée ('+b['gap']+')')
    for q in d['local_quantities']: qs[q['id']]=dict(q,origin='locale')
    files=sorted({c['file'] for c in d['code_path']})
    inputs=[{'path':p,'git_blob_or_sha256':(blobs[p] if blobs and p in blobs else blob(R+p))} for p in BASE_INPUTS+files]
    seen=set(); inp=[]
    for i in inputs:
        if i['path'] in seen: continue
        seen.add(i['path']); inp.append(i)
    hdr={'task':lot,'batch':'B47','repo_sha':d['baseline']['repo_sha'],'inputs':inp,
     'tool':{'name':'python3 + PyYAML','version':"3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)"},
     'command':f'python3 -I formal/validation/exp-03/check_exp_0304.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py',
     'bounds':"n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau, aucune cible)",
     'verdict':'ouverte','limits':LIMITS_COMMON,'reviewer':'à désigner','artifacts':[],
     'producer':'Claude Sonnet 5.5 (B47, tâche 2)','label':'protocole'}
    md='---\n'+yaml.safe_dump(hdr,allow_unicode=True,sort_keys=False,width=120)+'---\n\n'
    md+=f"# {pr['title']}\n\n{pr['intro']}\n\n"
    md+="## 1. Base et périmètre\n\n"+pr['base']+"\n\n"
    md+=f"- Lot : {lot}, batch B47, label protocole, verdict ouverte ; dépend de {', '.join(d['depends_on'])}.\n"
    md+=f"- Ligne d'EXP-PLAN : contrats {', '.join(d['contracts'])} ; variantes {', '.join(d['variants'])} ; clauses {', '.join(d['clauses'])}.\n"
    md+=f"- Hypothèses : {', '.join(d['hypotheses'])}.\n- Plateformes : {', '.join(d['platforms'])} (la gateway est Linux dans les deux cas).\n"
    md+=f"- Base de code : {d['baseline']['repo_sha']} ; {d['baseline']['note']}\n\n"
    md+="## 2. Contrat d'observation\n\n### 2.1 Grandeurs\n\n"
    md+=table(['Grandeur','Plateforme','Genre','Événement','Horloge','Instrument','Observabilité','Origine'],
      [[k,v.get('platform'),v.get('kind'),v.get('event'),v.get('clock'),v.get('instrument'),v.get('observability'),v['origin']] for k,v in qs.items()])
    md+="\n### 2.2 Ce que chaque mesure permet et interdit\n\n"
    md+=table(['Grandeur','Instrument','Résolution','Permet','Interdit'],[[o['quantity'],o['instrument'],o['resolution'],o['allows'],o['forbids']] for o in d['observation_contract']])
    md+="\n### 2.3 Intervalles locaux, ponts d'horloge et conversions\n\n"
    md+=table(['Intervalle','De','À','Pont','Note'],[[i['id'],i['from'],i['to'],i['clock_bridge'],i.get('name','')+' : '+i.get('note','')] for i in d['local_intervals']])
    md+="\n"+table(['Conversion','De','Vers','Facteur (ns par unité)','Décalage (100 ns)','Zéro signifie'],[[c['id'],c['from'],c['to'],c['factor_ns_per_unit'],c['offset_100ns'],c['zero_means']] for c in d['conversions']])
    if d.get('local_bridges'): md+="\n"+table(['Pont','Énoncé','Portée'],[[b['id'],b['statement'],b['scope']] for b in d['local_bridges']])
    md+="\n### 2.4 Ordres\n\n"+table(['Ordre','Genre','Chaîne','Conclut','Ne conclut pas'],[[o['id'],o['kind'],' < '.join(o['chain']),o['concludes'],o['cannot_conclude']] for o in d['orderings']])
    md+="\n### 2.5 Symétrie Linux et Windows\n\n"
    md+=table(['Linux','Windows'],[[p['linux'],p['wgnt']] for p in d['platform_symmetry']['pairs']])
    md+="\n"+table(['Identifiant','Plateforme unique','Raison'],[[s['id'],s['platform'],s['reason']] for s in d['platform_symmetry']['single_platform']])
    md+="\n### 2.6 Manques d'EXP-PLAN\n\n"+"\n".join(f"- **{g['id']}** : {g['text']}" for g in d['gaps_in_exp_plan'])+"\n"
    if lot=='EXP-03':
        md+="\n### 2.7 Modes de changement de PSK\n\n"+table(['Mode','Genre','Plateformes','Acteur','Code','Lectures tierces','Énoncé','Statut'],
          [[m['id'],m['kind'],', '.join(m['platforms']),m['actor'],', '.join(m['code_path']),', '.join(m['third_party']),m['claim'],m['claim_status']] for m in d['psk_change_modes']])
        md+="\nAsymétrie à retenir : sous WireGuard-NT, la configuration d'un pair par defguard est vide et wireguard-nt 0.5.0 remplace toujours les pairs (TPR-06, TPR-08) : le mode sur place MD-01 n'existe que pour la gateway Linux, et les contre-épreuves sur place sont sans objet sous Windows.\n"
        md+="\n### 2.8 Ce que l'observation permet de dire des clés de transport\n\nLes clés de transport ne sont pas lues : elles restent dans le noyau et dans le pilote. Chaque inférence dit ce que l'observation permet et ce qu'elle interdit.\n\n"
        md+=table(['Inférence','Observation','Permet','Interdit'],[[x['id'],x['observation'],x['allows'],x['forbids']] for x in d['inferences']])
        md+="\n### 2.9 Série annexe de continuité applicative\n\n"+table(['Série','Instrument','Contenu','Jointure','Dérivé','Interdit'],[[s['id'],s['instrument'],s['content'],s['join']+' par '+s['join_bridge'],s['derived'],s['forbids']] for s in d['side_series']])+"\n"
    else:
        ci=d['clock_injection']
        md+="\n### 2.7 Injection de saut d'horloge (INS-11, proposition)\n\n"
        md+=f"L'outil {ci['tool']['id']} est une **proposition**, jamais un outil choisi : Linux, {ci['tool']['linux']} ; Windows, {ci['tool']['windows']} ; sources : {ci['tool']['sources']}.\n\n"
        md+=table(['Saut','Sens','Grandeur (s)','Raison'],[[c['id'],c['direction'],c['magnitude_s'],c['purpose']] for c in ci['steps']])
        r=ci['restoration']
        md+=f"\nRestauration : accès {', '.join(r['access'])} ; étape {r['step']} ; tolérance {r['tolerance_ms']} ms ; référence : {r['reference']}.\n"
        md+="\n### 2.8 Domaines temporels des valeurs publiées\n\n"+table(['Domaine','Horloge','Statut','Hypothèses','Test de départage','Sources'],
          [[t['id'],t['clock'],t['status'],' ; '.join(c['id']+' : '+c['statement'] for c in t['candidates']),t['discriminating_test'],t['sources']] for t in d['time_domains']])
        md+="\n### 2.9 Classes de valeur et provenance\n\n"+table(['Classe','Définition'],[[c['id'],c['definition']] for c in d['value_classes']])
        md+="\n"+table(['Cas','Genre','Classe attendue','Plateformes','Attendu','Gardes'],[[p['id'],p['kind'],p['expected_class'],', '.join(p['platforms']),p['expected'],p.get('guarded_by','')] for p in d['provenance_cases']])
        md+="\n### 2.10 Scénarios\n\n"+table(['Scénario','Genre','Étapes','Saut','Attendu écrit avant exécution'],[[s['id'],s['kind'],', '.join(s['steps']),s.get('injection',''),s['expected']] for s in d['scenarios']])
        md+="\n### 2.11 Observations de frontière avec EXP-12\n\n"+"\n".join(f"- **{b['id']}** : {b['text']}" for b in d['boundary_observations'])+"\n"
    md+="\n## 3. Chemin dans le code\n\nChaque point est relu au fichier et à la ligne de la base de code ; le validateur vérifie que le symbole figure à la ligne (à trois lignes près).\n\n"
    md+=table(['Point','Côté','Fichier','Ligne','Symbole','Rôle'],[[c['id'],c['side'],c['file'],c['line'],c['symbol'],c['role']] for c in d['code_path']])
    md+="\n### 3.1 Sources tierces lues localement\n\n"+table(['Lecture','Source','Fichier','Ligne','Symbole','Version','SHA-256','Lu'],[[t['id'],t['tp'],t['file'],t['line'],t['symbol'],t['version'],t['sha256'],t['reads']+(' (hors plan : additional)' if t.get('additional') else '')] for t in d['third_party_reads']])
    md+="\n### 3.2 Sources non lues\n\n"+"\n".join(f"- **{u['tp']}** : {u['what']} — {u['status']}." for u in d['unread_sources'])+"\n"
    p=d['protocol']
    md+="\n## 4. Protocole\n\n"+p['scope']+"\n\nOrdre des phases : "+', '.join(p['phase_order'])+".\n\n### 4.1 Préconditions\n\n"+"\n".join(f"- **{x['id']}** : {x['text']}" for x in p['preconditions'])
    md+=f"\n\n### 4.2 Population\n\nPar mode et par plateforme : {p['population']['nominal_per_mode']} essais nominaux ; par contre-épreuve : {p['population']['counter_test_each']}. {p['population']['note']}\n\n"
    md+="### 4.3 Étapes\n\nChaque attendu est écrit avant l'exécution.\n\n"+table(['Étape','Phase','Plateformes','Action','Instruments','Grandeurs','Attendu'],[[s['id'],s['phase'],', '.join(s['platforms']),s['action'],', '.join(s['instrument']),', '.join(s['records']),s['expected']] for s in p['steps']])
    md+="\n### 4.4 Critères\n\nRéussite :\n\n"+"\n".join(f"- **{c['id']}** : {c['text']}" for c in p['criteria']['success'])+"\n\nÉchec :\n\n"+"\n".join(f"- **{c['id']}** : {c['text']}" for c in p['criteria']['failure'])+"\n\nQualification : "+p['criteria']['qualification']+"\n"
    md+="\n### 4.5 Contre-épreuves\n\nUne contre-épreuve ne détecte que ce que son instrument peut voir : la colonne « Ne peut pas détecter » est aussi importante que la colonne « Détecte ».\n\n"
    md+=table(['Contre-épreuve','Plateformes','Cible','Mutation','Attendu (écrit avant exécution)','Détecte','Ne peut pas détecter'],[[c['id'],', '.join(c['platforms'])+(' ; sans objet : '+'; '.join(f'{k} ({v})' for k,v in c.get('not_applicable',{}).items()) if c.get('not_applicable') else ''),c['target'],c['mutation'],c['expected_failure'],c['detects'],c['cannot_detect']] for c in p['counter_tests']])
    md+="\nLes gardes de la logique de preuve d'Orion sont les tests unitaires de D-56, pas ces contre-épreuves.\n"
    md+="\n### 4.6 Reproduction\n\n"+p['reproduction']['text']+"\n"
    t=d['trace_schema']
    md+="\n## 5. Trace attendue\n\nFormat : "+t['format']+". Horloge de référence : "+t['clock_reference']+".\n\n"
    md+=table(['Champ','Type','Note'],[[f['name'],f['type'],f['note']] for f in t['fields']])
    md+="\n"+table(['Grandeur','Événement','Famille','Horloge'],[[e['quantity'],e['event'],e['family'],e['clock']] for e in t['event_types']])
    md+="\nDurées calculées à l'analyse, jamais écrites dans la trace :\n\n"+table(['Durée','Intervalle','De','À','Note'],[[x['id'],x['interval'],x['from'],x['to'],x['note']] for x in t['derived_durations']])
    ex=t['synthetic_example']
    md+="\n### 5.1 Exemple synthétique\n\n**"+ex['banner']+"**\n\n```json\n"+"\n".join(json.dumps(r,ensure_ascii=False) for r in ex['rows'])+"\n```\n"
    md+="\n## 6. Ce qui reste ouvert\n\n"+d['open']+"\n\n"+pr['open_extra']+"\n"
    md+="\n## 7. Limites\n\n"+LIMITS_COMMON+"\n\nAucune exécution n'a eu lieu : aucune valeur de ce document n'est un résultat, la vérification porte sur la cohérence du protocole avec le plan, le référentiel et le code relu, pas sur le comportement du noyau ou du pilote.\n"
    # result
    hyps=[{'id':h,'state':('mesure sur cible requise' if not h.startswith('H-ETAT') else 'non déchargée'),'conditions_result':True,'discharged_by':None} for h in d['hypotheses']]
    res={'schema_version':1,'kind':'result','example':False,'result_id':f'RES-{lot}-01','task':lot,'batch':'B47','repo_sha':d['baseline']['repo_sha'],'inputs':inp,
     'tool':hdr['tool'],'command':f'python3 -I formal/validation/exp-03/check_exp_0304.py','bounds':hdr['bounds'],'verdict':'ouverte','limits':LIMITS_COMMON,'reviewer':'à désigner','artifacts':[],'producer':hdr['producer'],'label':'protocole','target_real':False,
     'status':{'operational':'prêt','reviewed_by':None,'stale_reason':None,'stale_inputs':[]},'property_ids':[],'natures':['Cible'],'modes':['ml_kem','static_psk'],'backend':'n/a',
     'model':{'path':f'formal/validation/exp-{n}/exp-{n}.yaml','revision':d['baseline']['repo_sha'],'configuration':'protocole de mesure, aucun modèle exécuté'},
     'scope':{'kind':'mesure','bounds_detail':{'mesures':0,'plateformes':2,'grandeurs':len(qs)},'excluded_states':['toute exécution sur cible','toute trace mesurée'],'interruption_cause':'cible absente'},
     'gate_readings':[],'fairness':[],'deviations':[],'hypotheses':hyps,'imports':[],'static_psk':{'preconditions':['NV-01','NV-02'],'population_may_be_empty':True},
     'components':[{'id':'C1','nature':'Cible','verdict':'ouverte','depends_on_imports':[],'hypotheses':['HYP-09','HYP-18','HC-01'],'target_trace':{'executed_on_real_target':False,'ref':None}}],
     'objections':[],'flags':[],'validity':{'counterexample':{'found':None},'nonvacuity':[],'sensitivity':[],'circularity':[],'reproduction':{}},
     'open':{'tried':"Lecture du contrat IFC-04, du code actuel aux points relevés, des sources Cargo locales du backend et de TESTING.md ; rédaction du protocole, de son fichier machine et du validateur commun.",
       'reason':"Aucune cible réelle autorisée (APPROVAL.md) ; module noyau WireGuard et pilote WireGuardNT non lu.",
       'resume':f"Obtenir une décision du responsable sur une cible autorisée (AC-01), écrire les lecteurs INS-02 et INS-09 et l'outil d'écriture d'essai, puis exécuter formal/validation/exp-{n}/exp-{n}.yaml avec les conditions VC-01 à VC-10."}}
    return md,res

def gen(lot):
    n=lot[-2:]; ld=V+f'exp-{n}/'
    md,res=render(lot)
    open(ld+f'EXP-{n}.md','w',encoding='utf-8').write(md)
    open(ld+f'result-{lot}.yaml','w',encoding='utf-8').write("# Résultat de "+lot+" au format PROP-SCHEMA. Protocole : aucune cible réelle, aucune mesure, verdict ouverte.\n"+yaml.safe_dump(res,allow_unicode=True,sort_keys=False,width=120))
if __name__=='__main__':
    for lot in ('EXP-03','EXP-04'): gen(lot)
