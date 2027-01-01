---------------------------- MODULE Slot ----------------------------
(* TLA-01: reservation and ownership of one peer's PSK slot.          *)
(* Modelled code: crates/heliosd/src/key_negotiation/protocol.rs      *)
(* (prepare, confirm) and transaction.rs (install_candidate, abandon, *)
(* release_owned_slot, clear_slot, settle_admission).                 *)
(* Each action is one section under the transaction lock; the backend *)
(* write made under that lock is part of the section.                 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Tx,        \* one negotiation per connection: identifier and challenge
          Twins,     \* members of Tx that present the same identifier
          MaxGen,    \* bounded generation counter (HYP-15)
          MaxRestarts,
          Mutation   \* "none" or the name of one injected defect

None == "none"
NoSnap == MaxGen + 1
\* The identifier the client chose. The challenge is the connection's own, so
\* comparing it amounts to comparing the member of Tx itself.
Tid(t) == IF t \in Twins THEN Twins ELSE t

VARIABLES
  g,     \* the gateway state of one peer, as a record
  tk,    \* one task per transaction, as a record
  h      \* history ghosts, written from emitted events only (never read by a guard
         \* of an unmutated action)

vars == <<g, tk, h>>

InitGateway ==
  [gen |-> 0, slot |-> "empty", owner |-> None, prevSlot |-> "empty",
   prevOwner |-> None, reserved |-> {}, active |-> {}, replay |-> {},
   admitted |-> TRUE, retired |-> FALSE, rest |-> FALSE, snap |-> NoSnap,
   attempted |-> {}, restarts |-> 0]

Init ==
  /\ g = InitGateway
  /\ tk = [t \in Tx |-> [pc |-> "new", gen |-> 0, rb |-> None]]
  /\ h = [open |-> {}, gen |-> [t \in Tx |-> 0], last |-> 0,
          exhausted |-> FALSE, bad |-> {}, seen |-> {}, refused |-> {}]

-----------------------------------------------------------------------------
(* Events. Each one updates the ghosts and records the violations it causes. *)
See(hh, name) == [hh EXCEPT !.seen = @ \cup {name}]
Flag(hh, cond, name) == IF cond THEN [hh EXCEPT !.bad = @ \cup {name}] ELSE hh

\* A logical mutation announcing generation a (ETAT-01-P03).
Mutated(hh, a, revocation) ==
  [Flag(hh, a <= hh.last /\ ~(revocation /\ a = hh.last /\ a = MaxGen), "P03")
     EXCEPT !.last = a]

EvRevoked(hh, a) == [Mutated(hh, a, TRUE) EXCEPT !.open = {}]

EvReserved(hh, t, a) ==
  LET h1 == Flag(Flag(hh, hh.open # {}, "P01"), hh.exhausted, "P04")
      h2 == Mutated(h1, a, FALSE)
  IN [h2 EXCEPT !.open = @ \cup {t}, !.gen[t] = a]

EvEnded(hh, t, a) == [Mutated(hh, a, FALSE) EXCEPT !.open = @ \ {t}]

\* InstallCallIssued and CommitSigned carry the generation of the task.
EvOwnerCall(hh, t, a) == Flag(hh, t \notin hh.open \/ hh.gen[t] # a, "P02")

EvSigned(hh, t, a) ==
  Flag(Flag(EvOwnerCall(hh, t, a), a >= MaxGen, "P04"), hh.exhausted, "P04")

-----------------------------------------------------------------------------
(* settle_admission, folded at the head of every section that acts on a slot. *)
(* A retired peer is revoked first, then revived if it is admitted again.     *)
Settle(gg, hh) ==
  LET revoke == (gg.retired \/ ~gg.admitted) /\ gg.slot # "revoked"
      next == IF gg.gen < MaxGen THEN gg.gen + 1 ELSE gg.gen
      g1 == IF revoke
            THEN [gg EXCEPT !.slot = "revoked", !.owner = None,
                            !.prevSlot = "empty", !.prevOwner = None,
                            !.gen = next, !.reserved = {}, !.active = {},
                            !.rest = FALSE]
            ELSE gg
      h1 == IF revoke THEN See(EvRevoked(hh, next), "revoked") ELSE hh
      g2 == [g1 EXCEPT !.retired = FALSE]
      revive == g2.admitted /\ g2.slot = "revoked" /\ g2.gen < MaxGen
      g3 == IF revive
            THEN [g2 EXCEPT !.slot = "empty", !.gen = @ + 1]
            ELSE g2
      h2 == IF revive THEN See(h1, "revived") ELSE h1
  IN [g |-> g3, h |-> h2]

Put(r) == g' = r.g /\ h' = r.h

-----------------------------------------------------------------------------
(* prepare: the reservation section (protocol.rs). *)
Free(gg, t) ==
  /\ gg.slot # "revoked" /\ \A u \in gg.replay : Tid(u) # Tid(t)
  /\ gg.reserved = {} /\ ~gg.rest

\* The two checked_add of prepare.
NoRoom(gg) ==
  IF Mutation = "late_exhaustion" THEN gg.gen + 1 > MaxGen
  ELSE gg.gen + 2 > MaxGen

ReserveSection(t, r) ==
  IF NoRoom(r.g)
  THEN /\ g' = r.g
       /\ h' = See([r.h EXCEPT !.exhausted = TRUE], "E03")
       /\ tk' = [tk EXCEPT ![t].pc = "done"]
  ELSE LET a == r.g.gen + 1 IN
       /\ g' = [r.g EXCEPT !.gen = a, !.slot = "preparing", !.owner = t,
                           !.prevSlot = r.g.slot, !.prevOwner = r.g.owner,
                           !.reserved = @ \cup {t}, !.replay = @ \cup {t},
                           !.rest = FALSE]
       /\ h' = LET h1 == EvReserved(r.h, t, a)
                   h2 == IF r.g.slot = "committed" THEN See(h1, "renewal") ELSE h1
               IN IF \E u \in Tx \ {t} : r.h.gen[u] > 0 THEN See(h2, "second") ELSE h2
       /\ tk' = [tk EXCEPT ![t].pc = "reserved", ![t].gen = a]

Reserve(t) ==
  LET r == Settle(g, h) IN
  /\ Mutation # "split_reserve" /\ tk[t].pc = "new"
  /\ IF Free(r.g, t) THEN ReserveSection(t, r)
     ELSE /\ g' = r.g /\ h' = See(r.h, "refusedReserve")
          /\ tk' = [tk EXCEPT ![t].pc = "done"]

\* Mutation: the "slot is free" test and the reservation are two sections.
TestFree(t) ==
  LET r == Settle(g, h) IN
  /\ Mutation = "split_reserve" /\ tk[t].pc = "new" /\ Free(r.g, t)
  /\ Put(r) /\ tk' = [tk EXCEPT ![t].pc = "tested"]

ReserveAfterTest(t) ==
  /\ Mutation = "split_reserve" /\ tk[t].pc = "tested"
  /\ ReserveSection(t, Settle(g, h))

-----------------------------------------------------------------------------
(* Ownership guards. The mutation names say which comparison is removed; the *)
(* test that the slot is `preparing` is never removed.                       *)
Preparing(gg) == gg.slot = "preparing"
OwnerOk(gg, t) == Tid(gg.owner) = Tid(t)          \* the code compares identifiers
Recorded(gg, t) == \E u \in gg.active : Tid(u) = Tid(t)  \* `active` is keyed by them
GenOk(gg, t) == gg.gen = tk[t].gen

InstallGuard(gg, t) ==
  /\ Preparing(gg)
  /\ (Mutation \notin {"install_no_gen", "install_no_gen_no_owner"}) => GenOk(gg, t)
  /\ (Mutation \notin {"install_no_owner", "install_no_gen_no_owner"}) => OwnerOk(gg, t)

\* A refusal leaves through the rollback guard, which knows no generation
\* while prepare has not returned.
Fail(t, gen) == [tk EXCEPT ![t].pc = "done", ![t].rb = gen]

(* install_candidate: ownership check, pose, active record. The pose itself  *)
(* may fail, which the caller answers by a rollback.                         *)
Install(t) ==
  LET r == Settle(g, h) IN
  /\ tk[t].pc = "reserved"
  /\ IF InstallGuard(r.g, t)
     THEN \E ok \in BOOLEAN :
            /\ g' = [r.g EXCEPT !.attempted = @ \cup {t},
                                !.active = IF ok THEN @ \cup {t} ELSE @]
            /\ h' = EvOwnerCall(r.h, t, tk[t].gen)
            /\ tk' = IF ok THEN [tk EXCEPT ![t].pc = "installed"]
                     ELSE Fail(t, "known")
     ELSE /\ g' = r.g /\ h' = See(r.h, "staleInstallRefused")
          /\ tk' = Fail(t, "known")

(* confirm, first and second sections: owned and still ours. *)
CheckGuard(gg, t) ==
  /\ Recorded(gg, t)
  /\ GenOk(gg, t) /\ Preparing(gg) /\ OwnerOk(gg, t)
  /\ gg.gen < MaxGen \/ Mutation = "late_exhaustion"

Check(t) ==
  LET r == Settle(g, h) IN
  /\ tk[t].pc = "installed"
  /\ Put(r)
  /\ tk' = IF CheckGuard(r.g, t) THEN [tk EXCEPT ![t].pc = "checked"]
           ELSE Fail(t, "known")

(* confirm, last section: signature and transition (point of no return). *)
SignGuard(gg, t) ==
  /\ (Mutation \notin {"sign_no_active", "sign_no_gen_no_active"}) => Recorded(gg, t)
  /\ (Mutation \notin {"sign_no_gen", "sign_no_gen_no_active"}) => GenOk(gg, t)
  /\ gg.gen < MaxGen \/ Mutation = "late_exhaustion"

Sign(t) ==
  LET r == Settle(g, h) IN
  /\ tk[t].pc = "checked"
  /\ IF SignGuard(r.g, t)
     THEN \E mode \in {"committed", "static"} :
          LET a == IF Mutation = "no_inc_commit" \/ r.g.gen = MaxGen
                   THEN r.g.gen ELSE r.g.gen + 1
              h1 == EvSigned(r.h, t, tk[t].gen)
          IN
          /\ g' = [r.g EXCEPT !.gen = a, !.slot = mode,
                              !.owner = IF mode = "committed" THEN t ELSE None,
                              !.prevSlot = "empty", !.prevOwner = None,
                              !.active = {u \in @ : Tid(u) # Tid(t)},
                              !.reserved = @ \ {t}]
          /\ h' = LET h2 == See(EvEnded(h1, t, a), "E01")
                  IN IF t \in h.refused THEN See(h2, "commitAfterRefusedRestore") ELSE h2
          /\ tk' = [tk EXCEPT ![t].pc = "committed"]
     ELSE /\ g' = r.g /\ h' = See(r.h, "staleSignRefused")
          /\ tk' = Fail(t, "known")

-----------------------------------------------------------------------------
(* The connection ends before the commit (close, timeout, refusal, task      *)
(* destroyed): the rollback guard owes a rollback, run later.                *)
Drop(t) ==
  /\ tk[t].pc \in {"reserved", "installed", "checked"}
  /\ tk' = Fail(t, IF tk[t].pc = "reserved" THEN "unknown" ELSE "known")
  /\ UNCHANGED <<g, h>>

(* Any further rollback a connection may ask, while its process lives:      *)
(* the guard after prepare already called abandon, the guard of a refused   *)
(* reservation, a rollback while the owner can still confirm, or a late one *)
(* after the commit. Over-approximation: the generation may be known or not. *)
ExtraRollback(t) ==
  /\ tk[t].pc \in {"installed", "checked", "committed", "done"} /\ tk[t].rb = None
  /\ \E k \in {"known", "unknown"} :
       /\ k = "known" => tk[t].gen > 0
       /\ tk' = [tk EXCEPT ![t].rb = k]
  /\ UNCHANGED <<g, h>>

(* abandon: one section; the restore write is acknowledged or refused. *)
Abandon(t) ==
  LET r == Settle(g, h)
      genRead == Mutation \notin {"restore_no_gen", "restore_no_gen_no_owner"}
      ownerRead == Mutation \notin {"restore_no_owner", "restore_no_gen_no_owner"}
      genStale == genRead /\ tk[t].rb = "known" /\ ~GenOk(r.g, t)
      \* transaction identifier and challenge; the mutation drops the challenge
      same == IF Mutation = "restore_no_challenge"
              THEN OwnerOk(r.g, t) ELSE r.g.owner = t
      mine == Preparing(r.g) /\ (ownerRead => same)
      done == [tk EXCEPT ![t].rb = None]
  IN
  /\ tk[t].rb # None
  /\ IF genStale \/ ~mine
     THEN /\ g' = [r.g EXCEPT !.active = IF genStale THEN @ ELSE @ \ {t}]
          /\ h' = LET h1 == See(r.h, "staleRollbackRefused")
                  IN IF Preparing(r.g) /\ r.g.owner # t /\ OwnerOk(r.g, t)
                     THEN See(h1, "twinRollbackRefused") ELSE h1
          /\ tk' = done
     ELSE IF r.g.gen = MaxGen
     THEN /\ Put(r) /\ tk' = done
     ELSE \E ok \in BOOLEAN :
          LET a == r.g.gen + 1
              h1 == Flag(r.h, t \notin r.h.open, "P02")  \* RestoreCallIssued
              h2 == IF t \in r.h.open THEN See(h1, "E02") ELSE h1
          IN
          IF ~ok
          THEN \* refused write: the slot stays preparing; the reclaimer asks
               \* again with no generation (resume_refused_restores)
               /\ g' = r.g
               /\ h' = [See(h2, "restoreRefused") EXCEPT !.refused = @ \cup {t}]
               /\ tk' = [tk EXCEPT ![t].rb = "unknown"]
          ELSE /\ g' = [r.g EXCEPT !.gen = a, !.slot = r.g.prevSlot,
                                   !.owner = r.g.prevOwner,
                                   !.prevSlot = "empty", !.prevOwner = None,
                                   !.active = @ \ {t}, !.reserved = @ \ {t},
                                   !.rest = t \in r.g.attempted]
               /\ h' = EvEnded(h2, t, a)
               /\ tk' = done

RestEnds ==
  /\ g.rest /\ g' = [g EXCEPT !.rest = FALSE] /\ UNCHANGED <<tk, h>>

-----------------------------------------------------------------------------
(* Withdrawals of a committed PSK: in-tunnel release and reclamation.       *)
Withdraw(r) ==
  LET a == r.g.gen + 1 IN
  /\ g' = [r.g EXCEPT !.gen = a, !.slot = "empty", !.owner = None]
  /\ h' = Mutated(r.h, a, FALSE)                  \* SlotClearedLogically

Release(t) ==
  LET r == Settle(g, h) IN
  /\ tk[t].pc = "committed"
  /\ r.g.slot = "committed" /\ r.g.owner = t /\ r.g.gen < MaxGen
  /\ Withdraw(r) /\ UNCHANGED tk

Observe ==
  /\ g.slot = "committed" /\ g.snap = NoSnap
  /\ g' = [g EXCEPT !.snap = g.gen] /\ UNCHANGED <<tk, h>>

Reclaim ==
  LET r == Settle(g, h)
      cleared == [r EXCEPT !.g.snap = NoSnap]
  IN
  /\ g.snap # NoSnap /\ UNCHANGED tk
  /\ IF r.g.gen = g.snap /\ r.g.slot = "committed" /\ r.g.gen < MaxGen
     THEN Withdraw(cleared)
     ELSE Put(cleared)

-----------------------------------------------------------------------------
(* Admission and restart. *)
Remove ==
  /\ g.admitted /\ g' = [g EXCEPT !.admitted = FALSE, !.retired = TRUE]
  /\ UNCHANGED <<tk, h>>

Readmit ==
  /\ ~g.admitted /\ g' = [g EXCEPT !.admitted = TRUE]
  /\ UNCHANGED <<tk, h>>

Sweep ==
  LET r == Settle(g, h) IN
  /\ (g.retired \/ (g.admitted /\ g.slot = "revoked" /\ g.gen < MaxGen))
  /\ Put(r) /\ UNCHANGED tk

Restart ==
  /\ g.restarts < MaxRestarts
  /\ g' = [InitGateway EXCEPT !.restarts = g.restarts + 1, !.admitted = g.admitted]
  /\ tk' = [t \in Tx |-> IF tk[t].pc = "new" THEN tk[t]
                          ELSE [pc |-> "dead", gen |-> tk[t].gen, rb |-> None]]
  /\ h' = See([h EXCEPT !.open = {}, !.last = 0, !.exhausted = FALSE], "restart")

Next ==
  \/ \E t \in Tx : Reserve(t) \/ TestFree(t) \/ ReserveAfterTest(t) \/ Install(t)
                   \/ Check(t) \/ Sign(t) \/ Drop(t) \/ ExtraRollback(t)
                   \/ Abandon(t) \/ Release(t)
  \/ RestEnds \/ Observe \/ Reclaim \/ Remove \/ Readmit \/ Sweep \/ Restart

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK ==
  /\ g.gen \in 0..MaxGen
  /\ g.slot \in {"empty", "static", "committed", "preparing", "revoked"}
  /\ g.owner \in Tx \cup {None}
  /\ g.reserved \subseteq Tx /\ g.active \subseteq Tx

ETAT_01_P01 == "P01" \notin h.bad
ETAT_01_P02 == "P02" \notin h.bad
ETAT_01_P03 == "P03" \notin h.bad
ETAT_01_P04 == "P04" \notin h.bad

\* Reachability: TLC must violate each of these.
Not_ETAT_01_E01 == "E01" \notin h.seen
Not_ETAT_01_E02 == "E02" \notin h.seen
Not_ETAT_01_E03 == "E03" \notin h.seen
Not_Second == "second" \notin h.seen
Not_Renewal == "renewal" \notin h.seen
Not_Revoked == "revoked" \notin h.seen
Not_Revived == "revived" \notin h.seen
Not_Restart == "restart" \notin h.seen
Not_RefusedReserve == "refusedReserve" \notin h.seen
Not_StaleInstallRefused == "staleInstallRefused" \notin h.seen
Not_StaleSignRefused == "staleSignRefused" \notin h.seen
Not_StaleRollbackRefused == "staleRollbackRefused" \notin h.seen
Not_RestoreRefused == "restoreRefused" \notin h.seen
Not_CommitAfterRefusedRestore == "commitAfterRefusedRestore" \notin h.seen
Not_TwinRollbackRefused == "twinRollbackRefused" \notin h.seen
\* A transaction committed after the peer was revoked and admitted again.
Not_CommitAfterRevival == ~("revived" \in h.seen /\ "E01" \in h.seen)
=============================================================================
