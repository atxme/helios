# D-47 review (commits 3473b931, bde7cfbf)

Spec compliance: ❌ (one wording defect in the contract row; code part compliant)
Quality: Changes requested

## What Orion does when the commit does not arrive within 5 s (verified)
- client.rs:60-62: `timeout(COMMIT_TIMEOUT, read_frame)` -> `TransportError::CommitTimeout`, after the confirmation was sent and the send side finished.
- orion-core key_negotiation.rs:239-250: `NegotiatedKey::confirm` only adds context and propagates. No rollback of the PSK.
- backend/negotiation.rs:601: `.context(ConfirmationSent)`. Before this point, `progress.confirmation_leaving` (l.596) recorded the pose. The PSK is already installed on the WireGuard peer and a handshake with it has succeeded (l.572-580). Nothing removes it.
- negotiation.rs:~340-400: the attempt is logged "non confirmée", with `gateway_slot_after` saying the gateway may have committed or cancelled and Orion cannot know. The loop then retries (up to KEY_NEGOTIATION_ATTEMPTS full negotiations, with a delay). After the last attempt, on a fresh connection "Le PSK du dernier essai reste posé côté client"; on a renewal, "reste posé : la gateway a pu le valider".
- slot_renewal.rs:200-203 (commit 95823c30): renewal -> `Renewed::Unconfirmed`; the renewed PSK is kept (restore disarmed after the handshake proof), a new renewal is scheduled.
- Contract: §11.5 (l.1688-1712) states exactly this case (commit lost, gateway slot definitive, both PSK identical, tunnel working, "verdict applicatif : négociation échouée", Orion "renégocie"). §11.4 covers the retries (three full negotiations, two seconds apart). §11.3 says rollback happens only BEFORE the commit signature. §7.4 is silent on a missing commit.

## Verdict on "au-delà, la négociation échoue"
Not false, but ambiguous in a way a formal model will misread, so it fails the "exactly what the code does" rule:
- Too strong/imprecise as "la négociation": a single 5 s expiry fails one attempt, which Orion retries (§11.4). The negotiation as a whole fails only after the last attempt.
- Too weak by omission: "échoue" suggests a failed negotiation is undone. Here it is not: the PSK stays posed, the gateway may have committed (§11.5, divergence tolérée), no rollback on either side is implied. A model reading "échoue" as "no PSK in force / rollback" would be wrong. It also sits near §11.3, whose "rollback ... avant la signature du commit" a reader could wrongly extend to this case.
- The accurate statement needs more than a short clause (retry, PSK kept, unknown gateway state), so per the rule the row keeps only the value and refers to the sections.

Required replacement (first new row, §4.5, NEGOCIATION-DE-CLE-V5.md:749):

| attente du commit par Orion, après l'envoi de sa confirmation | 5 secondes, traité en [§11.5](#115-perte-du-commit--divergence-tolérée) |

(The value cell may alternatively read `5 secondes ; effet d'une expiration : [§11.5](#115-perte-du-commit--divergence-tolérée)`.) Keep the second row as is.

## Findings

### Critical
None.

### Important
1. NEGOCIATION-DE-CLE-V5.md:749: wording above, replace as given. Without it the table states a normative consequence that is incomplete and partly misleading.
2. NEGOCIATION-DE-CLE-V5.md §11.5 (l.1710): says "Orion, ne recevant rien, épuise le délai" without naming the delay. Optional but recommended: add "(5 secondes, [§4.5](#45-délais-et-limites))" so the table row and the section reference each other. Not required to approve if the row points to §11.5.

### Minor
1. endpoint.rs:~143-148: the doc of `COMMIT_TIMEOUT` says "the negotiation fails with CommitTimeout". Accurate for the attempt only; suggest "the attempt fails with `TransportError::CommitTimeout`; the PSK already posed stays (see §11.5)". Same imprecision as the row.
2. endpoint.rs:~143: doc says "the value is the one §4.5 states", fine; the test (limits.rs, `commit_delays_match_the_specification_table`) pins both at 5 s, is consistent with the existing neighbours (RESPONSE_TIMEOUT etc. already imported there), and cites §4.5.
3. The `COMMIT_DELIVERY_TIMEOUT` doc line ("This is the gateway's side of the commit; §4.5 ... lists it") is accurate (server.rs:668-673, failure logged and swallowed, hence "informatif" is right).

## Checks passed
- No value changed (both 5 s); two separate constants; `Duration` import cleanly removed from client.rs; no TODO; code/comments in English, contract in French.
- Second row: informative, correctly phrased, matches `drain_then_close` (log and swallow after the point of no return).
- Rows inserted after the WireGuard confirmation row, no other row or section touched.
- Commits: conventional (`refactor(key-negotiation)`, `docs(protocol)`), both end with `Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>` as the brief required; commit 2 body cites D-47.
- Report concern ("only says the negotiation fails") understated the issue: it is the defect above.

## Re-review round 1 (commit eea921f8)

Spec compliance: ✅. Quality: Approved.

- Important 1 (row wording): resolved. NEGOCIATION-DE-CLE-V5.md:749 now reads exactly the replacement given, with the anchor `#115-perte-du-commit--divergence-tolérée` identical to the ones already used in the document. No stronger or weaker claim remains.
- Important 2 (name the 5 s in §11.5): optional, not applied. Not blocking: the row now points to §11.5, which describes the handling.
- Minor 1 (COMMIT_TIMEOUT doc, endpoint.rs:142-148): resolved. "this attempt ends with CommitTimeout, PSK already posed stays, divergence handled as §11.5" matches the code. Lines stay within the width.
- Nothing new wrong: only the row and the doc comment changed, no value touched, trailer present. Nit only: a `docs(protocol)` commit also edits a Rust doc comment; harmless.
