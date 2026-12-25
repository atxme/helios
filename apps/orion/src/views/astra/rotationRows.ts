import type {
  CampaignScope,
  GatewayDomainRead,
  OperatorAuthorityStatus,
  OperatorPendingOperation,
  Reach,
  RotationJournalView,
  RotationsOverview,
} from '../../types'

export type RotationAction =
  | 'finish_ca_tls'
  | 'finish_ca_pq'
  | 'resume'
  | 'renew_fleet'
  | 'replace_ca_pq'
  | 'replace_ca_pq_without_campaign'
  | 'replace_ca_tls'
  | 'renew_delegation'

export interface RotationRow {
  action: RotationAction
  title: string
  state: string
  due: boolean
  disabledReason: string | null
  /** The verb on the row's button. */
  button: string
  /** A second line of fact worth keeping in view, such as the incoming anchor. */
  detail: string | null
}

export interface Prerequisite {
  label: string
  ok: boolean
  /** The corrective action in a word; `null` when nothing can be done from here. */
  fix: string | null
  fixAction: 'send_vault_copy' | null
  /** What was found, when it is more than red or green (« Absente », « Ancienne »). */
  detail: string | null
}

const DAY = 86_400
/**
 * « Expire bientôt »: the screen's own threshold. It is a prompt for the operator, not a
 * rule of the authority, which renews on its own schedule.
 */
export const EXPIRING_SOON_SECS = 30 * DAY

export const OVERLAP_PQ = 'Recouvrement CA-PQ en cours'
export const AUTHORITY_UNREAD = 'Autorité non lue'
const OVERLAP_TLS = 'Recouvrement CA TLS en cours'
const ROTATION_PENDING = 'Rotation à reprendre'
/** The refusal the vault gives an anchor rotation while the outgoing CA-PQ is kept. */
const PQ_KEPT = "Terminer d'abord la rotation CA-PQ précédente."
const VAULT_AHEAD = 'Le coffre a une époque d’avance'
/**
 * To check, not a dead end, on the journal and this machine's clock alone: a Signed journal
 * past `activation_at` (Astra may never have received it), or any journal from `not_after`
 * on. A Signed journal Astra never heard of is discarded, and an Applied one the gateway
 * already holds only sends its copy. The resumption's own answer says which.
 */
export const INSTALL_DEADLINE_TO_CHECK = 'Délai d’installation passé : à vérifier à la connexion'

/**
 * The install wording once `activation_at` has passed on this clock (`now >= activationAt`;
 * callers keep their own « avant le » wording before it). Until `not_after` (exclusive) an
 * Accepted or Applied install is late, not refused, and may still go through: the gateway
 * takes it, the workstations refuse the transition from `activation_at` on. A Signed
 * journal only asks to be checked, and from `not_after` on the gateway refuses the install.
 */
export function installLine(
  journal: Pick<RotationJournalView, 'stage' | 'activationAt' | 'notAfter'>,
  now: number,
): string {
  if (journal.stage === 'signed' || now >= journal.notAfter) return INSTALL_DEADLINE_TO_CHECK
  return `Installation en retard : possible jusqu’au ${formatDateTime(journal.notAfter)}. Les postes qui n’ont pas déjà la nouvelle ancre refuseront la transition.`
}

const TITLES: Record<RotationAction, string> = {
  finish_ca_tls: 'Terminer la rotation CA TLS',
  finish_ca_pq: 'Terminer la rotation CA-PQ',
  resume: 'Reprendre une rotation',
  renew_fleet: 'Renouveler les postes',
  replace_ca_pq: 'Remplacer la CA-PQ',
  replace_ca_pq_without_campaign: 'Remplacer la CA-PQ sans campagne',
  replace_ca_tls: 'Remplacer la CA TLS',
  renew_delegation: 'Renouveler la délégation',
}

const BUTTONS: Record<RotationAction, string> = {
  finish_ca_tls: 'Terminer',
  finish_ca_pq: 'Terminer',
  resume: 'Reprendre',
  renew_fleet: 'Renouveler',
  replace_ca_pq: 'Remplacer',
  replace_ca_pq_without_campaign: 'Remplacer',
  replace_ca_tls: 'Remplacer',
  renew_delegation: 'Renouveler',
}

const SCOPES: Record<RotationAction, CampaignScope | null> = {
  finish_ca_tls: null,
  finish_ca_pq: null,
  resume: null,
  renew_fleet: 'fleet_leafs',
  replace_ca_pq: 'trust_authorities',
  // No campaign: nothing is opened at the authority, so no operation to resume.
  replace_ca_pq_without_campaign: null,
  replace_ca_tls: 'trust_authorities',
  renew_delegation: 'issuer_delegation',
}

const STAGES: Record<RotationJournalView['stage'], string> = {
  signed: 'Signée',
  accepted: 'Acceptée',
  applied: 'Appliquée',
  installed: 'Installée',
}

const KINDS: Record<RotationJournalView['kind'], string> = {
  ca_pq: 'CA-PQ',
  ca_tls: 'CA TLS',
}

/** The value of a read, when it went through. */
export function valueOf<T>(reach: Reach<T>): T | null {
  return reach.state === 'ok' ? reach.value : null
}

/**
 * Fingerprints reach the page in two spellings: grouped by four with spaces on the vault
 * side, plain hexadecimal everywhere else. Compared only once both are plain.
 */
export function plainFingerprint(value: string): string {
  return value.replace(/\s+/g, '').toLowerCase()
}

const sameFingerprint = (a: string, b: string) => plainFingerprint(a) === plainFingerprint(b)

export function formatDate(seconds: number): string {
  return new Intl.DateTimeFormat('fr-FR', { dateStyle: 'medium', timeZone: 'Europe/Paris' }).format(
    new Date(seconds * 1_000),
  )
}

/** A fingerprint read aloud, four digits at a time. */
export function groupFingerprint(value: string): string {
  return plainFingerprint(value).replace(/(.{4})(?=.)/g, '$1 ')
}

/** The time of day, to the second, for a wait that ends by itself. */
export function formatTime(seconds: number): string {
  return new Intl.DateTimeFormat('fr-FR', {
    timeStyle: 'medium',
    timeZone: 'Europe/Paris',
  }).format(new Date(seconds * 1_000))
}

export function formatDateTime(seconds: number): string {
  return new Intl.DateTimeFormat('fr-FR', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Europe/Paris',
  }).format(new Date(seconds * 1_000))
}

/**
 * The instant the screen reasons from: the gateway's clock when it gave one. The
 * operator's own clock only stands in when the gateway did not answer with its time.
 */
export function effectiveNow(o: RotationsOverview, local: number): number {
  return valueOf(o.domain)?.now_unix ?? local
}

/** Why a read that did not go through did not, in a few words. */
export function reachLabel(reach: Reach<unknown>): string | null {
  switch (reach.state) {
    case 'ok':
      return null
    case 'not_admin':
      return 'Poste non administrateur'
    case 'astra_unavailable':
      return 'Astra indisponible'
    case 'throttled':
      return 'Gateway saturée'
    case 'unreachable':
      return 'Gateway injoignable'
    // A 404 is an older gateway, but any refusal looks the same from here.
    case 'refused':
      return `Gateway ancienne ou refus (${reach.value})`
  }
}

/** Why a CA-PQ overlap, or not knowing about one, suspends a launch; `null` when it does not. */
export function overlapReason(caPqOverlap: boolean | null): string | null {
  if (caPqOverlap === true) return OVERLAP_PQ
  if (caPqOverlap === null) return AUTHORITY_UNREAD
  return null
}

/**
 * The live operation of the scope an action opens, if the gateway lists one.
 *
 * The two CA rotations share a scope: the campaign covers both authorities and the CA-PQ
 * signature binds which one, so the row shows the operation's reason and nothing signed
 * can be the wrong one.
 */
export function liveOperation(
  o: RotationsOverview,
  action: RotationAction,
  local: number = Math.floor(Date.now() / 1000),
): OperatorPendingOperation | null {
  const scope = SCOPES[action]
  const pending = valueOf(o.pending)
  if (!scope || !pending) return null
  // An operation past its expiry on the gateway's clock is no longer one to resume.
  const now = effectiveNow(o, local)
  return pending.find((operation) => operation.scope === scope && operation.expires_at > now) ?? null
}

/** The activation keys the vault holds, whichever their role. */
export function keyCount(o: RotationsOverview): number {
  return (o.vault?.slots ?? []).filter((slot) => slot.state === null || slot.state === 'active')
    .length
}

/** A CA TLS overlap is open: the gateway says so, or the rotation awaits its end. */
function caTlsWindowOpen(o: RotationsOverview): boolean {
  return valueOf(o.domain)?.client_tls_ca_transition_pending === true || o.caTlsCloseAt !== null
}

function finishRow(o: RotationsOverview, now: number): RotationRow | null {
  if (o.caTlsCloseAt === null || now < o.caTlsCloseAt) return null
  return {
    action: 'finish_ca_tls',
    title: TITLES.finish_ca_tls,
    state: `À faire · fin le ${formatDate(o.caTlsCloseAt)}`,
    due: true,
    disabledReason: null,
    button: BUTTONS.finish_ca_tls,
    detail: null,
  }
}

/**
 * « Terminer la rotation CA-PQ », due at the end of the outgoing key's validity: the same
 * rule as « Terminer » for the CA TLS.
 */
function finishPqRow(o: RotationsOverview, now: number): RotationRow | null {
  if (o.retainedCaPqNotAfter === null || now < o.retainedCaPqNotAfter) return null
  return {
    action: 'finish_ca_pq',
    title: TITLES.finish_ca_pq,
    state: `À faire · fin le ${formatDate(o.retainedCaPqNotAfter)}`,
    due: true,
    disabledReason: null,
    button: BUTTONS.finish_ca_pq,
    detail: null,
  }
}

function resumeRow(o: RotationsOverview, now: number): RotationRow | null {
  if (!o.resumable) return null
  const journal = o.journal
  let state = 'À reprendre'
  if (journal) {
    const parts = [KINDS[journal.kind], STAGES[journal.stage]]
    if (journal.stage !== 'installed') {
      parts.push(
        now >= journal.activationAt
          ? installLine(journal, now)
          : `installation avant le ${formatDateTime(journal.activationAt)}`,
      )
    }
    state = parts.join(' · ')
  }
  return {
    action: 'resume',
    title: TITLES.resume,
    state,
    due: true,
    disabledReason: null,
    button: BUTTONS.resume,
    detail: null,
  }
}

function fleetRow(o: RotationsOverview, now: number): RotationRow {
  const domain = valueOf(o.domain)
  let state: string
  let due = false
  if (!domain) {
    state = reachLabel(o.domain) ?? 'Postes non lus'
  } else {
    const count = domain.peers.length
    const noun = count > 1 ? 'postes' : 'poste'
    if (count === 0) {
      state = `0 ${noun}`
    } else {
      const nearest = Math.min(...domain.peers.map((peer) => peer.not_after))
      due = nearest - now < EXPIRING_SOON_SECS
      state = due
        ? `${count} ${noun} · Expire bientôt (${formatDate(nearest)})`
        : `${count} ${noun} · échéance le ${formatDate(nearest)}`
    }
  }
  return {
    action: 'renew_fleet',
    title: TITLES.renew_fleet,
    state,
    due,
    // An approval under the local document is refused after the touch, during the overlap.
    disabledReason: overlapReason(o.caPqOverlap),
    button: BUTTONS.renew_fleet,
    detail: null,
  }
}

/**
 * A CA-PQ transition is open: Astra says so, or the gateway still holds one. The gateway
 * promotes on its own clock after Astra, and a transition it holds and Astra does not would
 * make it refuse the next one's installation, past which nothing repairs (spec §5.4).
 */
function caPqWindowOpen(o: RotationsOverview): boolean {
  const domain = valueOf(o.domain)
  return (
    o.caPqOverlap === true ||
    domain?.ca_transition_pending === true ||
    Boolean(domain?.next_ca_fingerprint)
  )
}

/** One CA rotation at a time, read from the gateway and the vault alone. */
function localReplaceBlock(o: RotationsOverview): string | null {
  if (caPqWindowOpen(o)) return OVERLAP_PQ
  if (o.retainedCaPqNotAfter !== null) return PQ_KEPT
  if (caTlsWindowOpen(o)) return OVERLAP_TLS
  if (o.resumable) return ROTATION_PENDING
  return null
}

/** One CA rotation at a time: the reason the other is not offered, if there is one. */
function replaceBlock(o: RotationsOverview): string | null {
  return localReplaceBlock(o) ?? (o.caPqOverlap === null ? AUTHORITY_UNREAD : null)
}

function keysLabel(o: RotationsOverview): string {
  if (o.vaultError === 'illisible') return 'Coffre illisible'
  if (o.vaultError === 'emplacement') return 'Emplacement illisible'
  if (!o.vault?.exists) return 'Coffre absent'
  const count = keyCount(o)
  return `${count} ${count > 1 ? 'clés' : 'clé'}`
}

function replacePqRow(o: RotationsOverview): RotationRow {
  const incoming =
    o.caPqOverlap === true
      ? (valueOf(o.authority)?.next_ca_fingerprint || valueOf(o.domain)?.next_ca_fingerprint || null)
      : null
  const retireAt = valueOf(o.domain)?.ca_retire_active_at ?? null
  const state =
    o.caPqOverlap === true
      ? retireAt !== null
        ? `Recouvrement jusqu’au ${formatDate(retireAt)}`
        : OVERLAP_PQ
      : keysLabel(o)
  return {
    action: 'replace_ca_pq',
    title: TITLES.replace_ca_pq,
    state,
    due: false,
    disabledReason: replaceBlock(o),
    button: BUTTONS.replace_ca_pq,
    // The journal that carried it is gone by the end: Astra and the gateway still name it.
    detail: incoming === null ? null : `Ancre entrante ${groupFingerprint(incoming)}`,
  }
}

/**
 * « Remplacer la CA-PQ sans campagne », in place of « Remplacer la CA-PQ » when the relay names
 * no origin. Astra is never read for it, so an unread authority does not block it.
 */
function replacePqWithoutCampaignRow(o: RotationsOverview): RotationRow {
  return {
    ...replacePqRow(o),
    action: 'replace_ca_pq_without_campaign',
    title: TITLES.replace_ca_pq_without_campaign,
    button: BUTTONS.replace_ca_pq_without_campaign,
    disabledReason: localReplaceBlock(o),
  }
}

function replaceTlsRow(o: RotationsOverview): RotationRow {
  let state: string
  if (caTlsWindowOpen(o)) {
    // The relay's certificate names the outgoing CA in a window: it is not an expiry.
    state =
      o.caTlsCloseAt !== null
        ? `Recouvrement jusqu’au ${formatDate(o.caTlsCloseAt)}`
        : OVERLAP_TLS
  } else if (o.localCaTlsNotAfter !== null) {
    state = `Expire le ${formatDate(o.localCaTlsNotAfter)} · ${keysLabel(o)}`
  } else {
    state = keysLabel(o)
  }
  return {
    action: 'replace_ca_tls',
    title: TITLES.replace_ca_tls,
    state,
    due: false,
    disabledReason: replaceBlock(o),
    button: BUTTONS.replace_ca_tls,
    detail: null,
  }
}

function delegationRow(o: RotationsOverview, now: number): RotationRow {
  const authority = valueOf(o.authority)
  const domain = valueOf(o.domain)
  const issuer = authority?.issuer ?? null
  const notes: string[] = []
  let due = false
  let disabledReason: string | null = null

  if (!authority) {
    notes.push(reachLabel(o.authority) ?? AUTHORITY_UNREAD)
  } else if (!issuer) {
    notes.push('Aucune délégation')
  } else {
    notes.push(`échéance le ${formatDate(issuer.not_after)}`)
    if (issuer.not_after - now < EXPIRING_SOON_SECS) due = true
    if (issuer.serving_epoch !== issuer.recorded_epoch) {
      notes.push(
        issuer.serving_epoch === null
          ? `époque servie absente, inscrite ${issuer.recorded_epoch}`
          : `époque servie ${issuer.serving_epoch}, inscrite ${issuer.recorded_epoch}`,
      )
    }
    if (domain) {
      const behind =
        issuer.ca_epoch !== domain.ca_epoch || issuer.ca_tls_epoch !== domain.ca_tls_epoch
      const same =
        o.localCaEpoch === domain.ca_epoch &&
        (o.localCaTlsEpoch === null || o.localCaTlsEpoch === domain.ca_tls_epoch)
      if (behind && same) due = true
      if (behind) notes.push('ne suit plus la CA')
    }
  }

  if (domain) {
    const ahead =
      (o.localCaEpoch !== null && o.localCaEpoch > domain.ca_epoch) ||
      (o.localCaTlsEpoch !== null && o.localCaTlsEpoch > domain.ca_tls_epoch)
    if (ahead) {
      disabledReason = VAULT_AHEAD
      due = false
    }
  }
  // Its request came only in the answer to the opening: an open delegation cannot be
  // resumed, and a new opening is offered once the window closes.
  const open = liveOperation(o, 'renew_delegation', now)
  if (open) disabledReason ??= `Opération ouverte jusqu’au ${formatDateTime(open.expires_at)}`
  // Every approval under the local document is refused during a CA-PQ overlap.
  disabledReason ??= overlapReason(o.caPqOverlap)

  const state = due ? `À faire · ${notes.join(' · ')}` : notes.join(' · ')
  return {
    action: 'renew_delegation',
    title: TITLES.renew_delegation,
    state,
    due,
    disabledReason,
    button: BUTTONS.renew_delegation,
    detail: null,
  }
}

/** The rows in the order of the spec; a row to do comes first, the order kept otherwise. */
export function rotationRows(o: RotationsOverview, local: number): RotationRow[] {
  const now = effectiveNow(o, local)
  const rows = [
    finishRow(o, now),
    finishPqRow(o, now),
    resumeRow(o, now),
    fleetRow(o, now),
    o.relayNamesOrigin === false ? replacePqWithoutCampaignRow(o) : replacePqRow(o),
    replaceTlsRow(o),
    delegationRow(o, now),
  ].filter((row): row is RotationRow => row !== null)
  return [...rows.filter((row) => row.due), ...rows.filter((row) => !row.due)]
}

function adminPrerequisites(o: RotationsOverview): [Prerequisite, Prerequisite] {
  const state = o.pending.state
  const reached = state === 'ok' || state === 'throttled'
  const down = state === 'unreachable' || state === 'refused'
  const detail = down ? reachLabel(o.pending) : null
  return [
    {
      label: 'Administrateur du tunnel',
      ok: reached || state === 'astra_unavailable',
      fix: state === 'not_admin' ? 'Utiliser un poste administrateur' : down ? 'Vérifier' : null,
      fixAction: null,
      detail: state === 'not_admin' ? null : detail,
    },
    {
      label: 'Service Astra',
      ok: reached,
      fix: state === 'astra_unavailable' ? 'Démarrer Astra' : down ? 'Vérifier' : null,
      fixAction: null,
      detail: state === 'astra_unavailable' ? null : detail,
    },
  ]
}

function vaultPrerequisite(o: RotationsOverview): Prerequisite {
  const ok = o.vault?.exists === true
  let fix: string | null = null
  let detail: string | null = null
  if (!ok) {
    if (o.vaultError === 'illisible') detail = 'Illisible'
    else if (o.vaultError === 'emplacement') detail = 'Emplacement illisible'
    else detail = 'Absent'
    fix = o.vaultError === null ? 'Créer le coffre' : 'Vérifier l’emplacement'
  }
  return { label: 'Coffre présent', ok, fix, fixAction: null, detail }
}

function keysPrerequisite(o: RotationsOverview): Prerequisite {
  const ok = o.vault?.credentials_complete === true && keyCount(o) >= 2
  return {
    label: 'Deux clés enregistrées',
    ok,
    fix: ok ? null : 'Enregistrer une seconde clé',
    fixAction: null,
    detail: null,
  }
}

/**
 * The keys line of the replacement without a campaign: two keys in the vault, nothing more.
 * A domain without Astra has usually never issued a credential document, and the ceremony
 * accepts it absent (the backend still refuses keys a present document marks lost).
 */
function keysInVaultPrerequisite(o: RotationsOverview): Prerequisite {
  const count = keyCount(o)
  const ok = count >= 2
  return {
    label: 'Deux clés enregistrées',
    ok,
    fix: ok ? null : count === 1 ? 'Enregistrer une seconde clé' : 'Enregistrer deux clés',
    fixAction: null,
    detail: null,
  }
}

/**
 * Whether the credential document beside the vault is ahead of the one Astra serves, where
 * « Envoyer » would carry it: a key added, removed or marked lost changes the document, and
 * a marking leaves the vault bytes as they were. Not during a CA-PQ overlap, where Astra
 * adopts its own document at the promotion, nor with a rotation to resume, which replaces
 * the document beside the vault: the send leaves it out in both.
 */
function documentAhead(o: RotationsOverview, authority: OperatorAuthorityStatus): boolean {
  const local = o.localCredentialRegistryEpoch
  if (local === null || o.resumable || authority.next_ca_fingerprint !== null) return false
  const served = authority.credential_registry_epoch
  return served === null || local > served
}

/** « Copie du coffre »: the vault copy Astra holds, and the credential document with it. */
export function vaultCopyPrerequisite(o: RotationsOverview): Prerequisite {
  const label = 'Copie du coffre'
  const authority: OperatorAuthorityStatus | null = valueOf(o.authority)
  if (!authority) {
    return { label, ok: false, fix: null, fixAction: null, detail: reachLabel(o.authority) }
  }
  const held = authority.vault_copy_fingerprint
  const local = o.localVaultFingerprint
  const sameVault = held !== null && local !== null && sameFingerprint(held, local)
  const ahead = documentAhead(o, authority)
  if (sameVault && !ahead) {
    return { label, ok: true, fix: null, fixAction: null, detail: null }
  }
  // Nothing to send when the vault itself cannot be read.
  const sendable = local !== null
  return {
    label,
    ok: false,
    fix: sendable ? 'Envoyer' : null,
    fixAction: sendable ? 'send_vault_copy' : null,
    detail: copyDetail(o, authority, held, sameVault),
  }
}

/**
 * What the copy line says when it is red. A copy Astra holds at a newer revision wins over the
 * rest: the send is then refused unless forced, so it is the first thing to know.
 */
function copyDetail(
  o: RotationsOverview,
  authority: OperatorAuthorityStatus,
  held: string | null,
  sameVault: boolean,
): string {
  const astraRevision = authority.vault_copy_revision
  const localRevision = o.localVaultRevision
  // Astra refuses a copy that is not above the one it holds, so an equal revision of another
  // vault is the same divergence: two workstations each wrote once since the last send.
  if (
    astraRevision !== null &&
    localRevision !== null &&
    astraRevision > 0 &&
    astraRevision >= localRevision &&
    (astraRevision > localRevision || (held !== null && !sameVault))
  ) {
    return 'Plus récente sur Astra'
  }
  if (held === null) return 'Absente'
  return sameVault ? 'Document ancien' : 'Ancienne'
}

function domainPrerequisite(o: RotationsOverview): Prerequisite {
  const label = 'Domaine concordant'
  const domain: GatewayDomainRead | null = valueOf(o.domain)
  const authority = valueOf(o.authority)
  const vaultAnchor = o.vault?.domain?.ca_pq_fingerprint ?? null
  if (!domain && !authority) {
    return { label, ok: false, fix: 'Vérifier', fixAction: null, detail: reachLabel(o.domain) }
  }
  if (vaultAnchor === null) {
    return { label, ok: false, fix: 'Vérifier le coffre', fixAction: null, detail: 'Coffre sans domaine' }
  }
  // The current anchor, or the next one while a CA-PQ overlap is running.
  const served = [
    domain?.ca_fingerprint,
    domain?.next_ca_fingerprint,
    authority?.ca_fingerprint,
    authority?.next_ca_fingerprint,
  ].filter((anchor): anchor is string => typeof anchor === 'string' && anchor !== '')
  const ok = served.some((anchor) => sameFingerprint(anchor, vaultAnchor))
  return {
    label,
    ok,
    fix: ok ? null : 'Vérifier le domaine',
    fixAction: null,
    detail: ok ? null : 'Autre domaine',
  }
}

/**
 * A resumption past `Accepted` speaks to the gateway alone: it installs, or sends the copy,
 * whose failure undoes nothing. The automatic resumption at tunnel-up does not wait for
 * Astra there, and neither does the button.
 */
function resumesOnTheGatewayAlone(o: RotationsOverview): boolean {
  return (
    o.journal?.withoutCampaign === true ||
    o.journal?.stage === 'applied' ||
    o.journal?.stage === 'installed'
  )
}

/** The checks before an action, one line each. A red line stops the next step. */
export function prerequisites(o: RotationsOverview, action: RotationAction): Prerequisite[] {
  const [admin, astra] = adminPrerequisites(o)
  const tunnel: Prerequisite = {
    label: 'Tunnel connecté',
    ok: o.tunnel,
    fix: o.tunnel ? null : 'Connecter',
    fixAction: null,
    detail: null,
  }
  // « Terminer » asks the key and moves the vault; its copy afterwards may fail.
  if (action === 'finish_ca_tls' || action === 'finish_ca_pq') {
    return [tunnel, vaultPrerequisite(o)]
  }
  // Two keys and the vault: nothing is asked of Astra, and no copy is sent to it.
  if (action === 'replace_ca_pq_without_campaign') {
    return [tunnel, admin, vaultPrerequisite(o), keysInVaultPrerequisite(o), domainPrerequisite(o)]
  }
  if (action === 'resume' && resumesOnTheGatewayAlone(o)) {
    return [tunnel, admin, vaultPrerequisite(o)]
  }
  const lines: Prerequisite[] = [tunnel, admin, astra, vaultPrerequisite(o)]
  if (action === 'replace_ca_pq' || action === 'replace_ca_tls') {
    lines.push(keysPrerequisite(o), vaultCopyPrerequisite(o))
  }
  // The door asks for the copy of the vault for every scope but the workstations'.
  if (action === 'renew_delegation') lines.push(vaultCopyPrerequisite(o))
  lines.push(domainPrerequisite(o))
  return lines
}

export const allGreen = (lines: Prerequisite[]) => lines.every((line) => line.ok)

/**
 * The terms « Remplacer » proposes at « Approuver » (`RotationSteps`). The warning measures
 * the window they open, before the operator has changed any of them.
 */
export const PROPOSED_TERMS = { prepare_days: 7, overlap_days: 30 } as const

/** « 12/01/2027 », the day-month-year form the warning uses. */
function formatDayMonthYear(seconds: number): string {
  return new Intl.DateTimeFormat('fr-FR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    timeZone: 'Europe/Paris',
  }).format(new Date(seconds * 1_000))
}

/**
 * One line per workstation whose certificate ends before the planned window of « Remplacer
 * la CA-PQ » closes, measured on the gateway clock. The gateway lists only the workstations
 * it has not revoked. A warning only: it blocks nothing.
 */
export function expiringWorkstationWarnings(o: RotationsOverview, local: number): string[] {
  const workstations = valueOf(o.workstations)
  if (!workstations) return []
  const windowEnd =
    effectiveNow(o, local) + (PROPOSED_TERMS.prepare_days + PROPOSED_TERMS.overlap_days) * DAY
  return workstations
    .filter((workstation) => workstation.not_after < windowEnd)
    .map(
      (workstation) =>
        `${workstation.name} expire le ${formatDayMonthYear(workstation.not_after)}, pendant le changement.`,
    )
}

/**
 * The sentence of a stop that gives its cause and its recourse. It names no command: the
 * retired `astra-signer rotate-ca-pq` was once named for a rotation signed offline only.
 */
export function stopSentence(
  refusal: 'domain_conflict' | 'install_deadline_passed' | 'gateway_names_no_anchor',
  journal: RotationJournalView | null,
): string {
  if (refusal === 'install_deadline_passed') {
    // The gateway refuses the install from `not_after` on: that is the date that passed.
    return journal
      ? `Délai dépassé le ${formatDateTime(journal.notAfter)}. Intervention manuelle requise.`
      : 'Délai dépassé. Intervention manuelle requise.'
  }
  if (refusal === 'gateway_names_no_anchor') {
    // Not an update as the only cause: an up-to-date gateway with no CA TLS reads the same.
    return journal?.kind === 'ca_pq'
      ? 'Gateway sans CA-PQ suivante, ou mise à jour requise. Rotation conservée.'
      : 'Gateway sans CA TLS, ou mise à jour requise. Rotation conservée.'
  }
  // Without a campaign the domain named no origin when the rotation began: a conflict
  // means the relay has gained one, and the signer would only conflict with the journal.
  if (journal?.withoutCampaign) {
    return 'Le relais nomme désormais une origine Astra : rotation conservée.'
  }
  return 'Domaine en désaccord. Intervention manuelle requise.'
}

/**
 * What a journal in flight says wherever the operator is, with no session to carry it:
 * the install deadline, or that it passed. Blocking only once a resumption has answered
 * `install_deadline_passed` (`deadlineStop`): no repair exists any more.
 */
export function journalLine(
  journal: RotationJournalView,
  now: number,
  deadlineStop = false,
): { text: string; blocking: boolean } {
  const kind = KINDS[journal.kind]
  if (journal.stage === 'installed') {
    return { text: `Rotation ${kind} · copie du coffre en attente`, blocking: false }
  }
  if (deadlineStop) {
    return { text: stopSentence('install_deadline_passed', journal), blocking: true }
  }
  if (now >= journal.activationAt) {
    return { text: `Rotation ${kind} · ${installLine(journal, now)}`, blocking: false }
  }
  return {
    text: `Rotation ${kind} · à installer avant le ${formatDateTime(journal.activationAt)}`,
    blocking: false,
  }
}
