# B61 contract follow-up (after the code parts)

Worktree ~/helios-wt/fix-formal-lot5. Only docs/specification/NEGOCIATION-DE-CLE-V5.md. French, same style
as the surrounding text, wrap at the file's width; no other file; ADR untouched; one commit per item,
message `docs(spec): … (D-xx)` in English with the trailer `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.

1. D-17 (code review of D-17, finding on the contract): l. ~1584-1588 says the removed peer's slot is
   revoked and its PSK cache cleared « au plus tard à la publication de la configuration qui le retire ».
   The code (accepted: revoking inside the publication would deadlock the orchestrator loop that serves
   PSK acknowledgements) records the removal at publication and revokes the slot and clears the cache
   before any request of that peer is served (and at the latest at the next sweep). Reword so the
   guarantee is the observable one: the removal is recorded at publication; the slot is revoked and its
   cache cleared before any request of the peer is served, so a removal followed by a readmission starts
   from an empty slot even without a negotiation or sweep in between. Do not weaken « une réadmission ne
   réutilise jamais la baseline de l'ancienne admission ».
2. N-1 (D-56, contract re-review): l. ~1708-1710 « « Aucun handshake », pair fixé et aucune valeur
   enregistrée, admet le premier handshake non nul » → « pair fixé avec le candidat posé », and rewrap the
   bullet (irregular short lines after « Aucun »).
Check anchors still resolve (`grep -n '](#' …` for any anchor you touch). Report: ~/.cache/helios-formal/b61/contract-followup-report.md.
3. D-56 (code review, ruling in the ledger): §11.2 Orion bullet (l. ~1695-1712) and §13 step 8: state that Orion's
   reference is established at the pose of the candidate: when the pose (re)creates the peer with the candidate
   PSK, the fresh peer has no handshake and the reference is « aucun handshake » at that instant, without a later
   read; otherwise it is read right after the pose. Unknown still fails the proof. Same for the slot renewal path.
   Keep: never an arbitrary non-null value; never a handshake from before the pose or with the old PSK.
