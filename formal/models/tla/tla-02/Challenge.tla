--------------------------- MODULE Challenge ---------------------------
(* TLA-02: concurrent negotiations and the consumption of the connection  *)
(* challenge. One admitted peer, two gateways, several QUIC connections.  *)
(* Modelled code: crates/aether-key-negotiation/src/server.rs             *)
(* (handle_connection, consume_challenge) and                             *)
(* crates/heliosd/src/key_negotiation/protocol.rs (prepare: target and    *)
(* signature checks, then the reservation under the transaction lock,     *)
(* whose ownership rules are TLA-01's).                                   *)
EXTENDS Naturals, FiniteSets

CONSTANTS Conns,        \* connection numbers; each one is opened at most once
          FirstGw,      \* the connections of gateway 1, the others reach gateway 2
          MaxReq,       \* distinct signed requests the peer or adversary produces
          MaxRestarts,
          Mutation

Gateways == {1, 2}
GwOf(s) == IF s \in FirstGw THEN 1 ELSE 2
MaxChal == Cardinality(Conns) + 1

\* A signed request: the challenge it carries, the gateway it names, whether
\* its signature verifies.
Requests == [chal : 1..MaxChal, tgt : Gateways, ok : BOOLEAN]
NoReq == [chal |-> 0, tgt |-> 1, ok |-> FALSE]
NoHandler == [stage |-> "none", req |-> NoReq, c |-> 0]

VARIABLES
  cx,       \* per connection: state, challenge, timer, two request handlers
  signed,   \* requests in existence (replayable at will)
  nextC,    \* next fresh challenge value (HYP-04)
  table,    \* every challenge the gateways issued (read only by mutations)
  slot,     \* per gateway: connection holding the peer's reservation, or 0
  restarts,
  h         \* history ghosts, written from emitted events only

vars == <<cx, signed, nextC, table, slot, restarts, h>>

Idle == [st |-> "idle", chal |-> 0, asked |-> FALSE, expired |-> FALSE,
         h1 |-> NoHandler, h2 |-> NoHandler]

Init ==
  /\ cx = [s \in Conns |-> Idle]
  /\ signed = {} /\ nextC = 1 /\ table = {}
  /\ slot = [g \in Gateways |-> 0]
  /\ restarts = 0
  /\ h = [issued |-> {}, consumed |-> {}, accepted |-> {}, rejected |-> {},
          passed |-> {}, late |-> {}, closed |-> {}, restarted |-> {},
          expAfterIssue |-> {}, expAfterAccept |-> {}, bad |-> {}, seen |-> {}]

-----------------------------------------------------------------------------
Flag(hh, cond, name) == IF cond THEN [hh EXCEPT !.bad = @ \cup {name}] ELSE hh
See(hh, cond, name) == IF cond THEN [hh EXCEPT !.seen = @ \cup {name}] ELSE hh

\* ChallengeIssued(g, s, c, b, p)
EvIssued(hh, s, c) ==
  LET h1 == Flag(hh, \E e \in hh.issued : e.c = c, "F1P01")
      h2 == Flag(h1, \E e \in h1.issued : e.s = s, "F1P03")
  IN [h2 EXCEPT !.issued = @ \cup {[s |-> s, c |-> c, after |-> GwOf(s) \in h.restarted]}]

Issued(hh, s, c) == \E e \in hh.issued : e.s = s /\ e.c = c

\* ChallengeConsumed(s, c, t)
EvConsumed(hh, s, c, req) ==
  LET h1 == Flag(hh, ~Issued(hh, s, c), "F1P02")
      h2 == Flag(h1, \E e \in h1.consumed : e.s = s /\ e.c = c, "F2P01")
      h3 == Flag(h2, s \in h2.closed, "F1P07")
      h4 == IF cx[s].expired THEN [h3 EXCEPT !.late = @ \cup {<<s, req>>}] ELSE h3
  IN [h4 EXCEPT !.consumed = @ \cup {[s |-> s, c |-> c, req |-> req]}]

ConsumedBy(hh, s, req) == \E e \in hh.consumed : e.s = s /\ e.req = req

\* RequestChecksPassed(s, t, ck); n is the handler, 1 for the first request.
EvPassed(hh, s, n, req) ==
  LET h1 == Flag(hh, n = 1 /\ ~ConsumedBy(hh, s, req), "F2P09")
      h2 == See(h1, \E e \in h1.rejected : e.s # s /\ e.stage = "signature", "F2E05")
  IN [h2 EXCEPT !.passed = @ \cup {s}]

\* RequestAccepted(g, p, s, c, t, m; tgt, ts, req)
EvAccepted(hh, s, c, req) ==
  LET g == GwOf(s)
      h1 == Flag(hh, \E e \in hh.accepted : e.g = g /\ e.c = c, "F2P02")
      h2 == Flag(h1, ~Issued(h1, s, c), "F2P03")
      h3 == Flag(h2, req.tgt # g, "F2P04")
      h4 == Flag(h3, g \in h3.restarted
                     /\ ~\E e \in h3.issued : e.s = s /\ e.c = c /\ e.after, "F2P05")
      h5 == Flag(h4, ~\E e \in h4.consumed : e.s = s /\ e.c = c /\ e.req = req, "F2P06")
      h6 == Flag(h5, req.chal # c, "F2P08")
      h7 == Flag(h6, <<s, req>> \in h6.late, "F1P04")
      h8 == Flag(h7, \E e \in h7.rejected : e.s = s, "F1P06")
      \* Reachability witnesses.
      w1 == See(h8, \E e \in h8.issued :
                      e.s # s /\ GwOf(e.s) = g /\ e.c # c
                      /\ e.after = (g \in h8.restarted), "F1E01")
      w2 == See(w1, req.ok /\ req.tgt = g /\ req.chal = c, "F2E01")
      w3 == See(w2, g \in w2.restarted /\ \E e \in w2.accepted : e.g = g /\ ~e.after,
                "F2E03")
  IN [w3 EXCEPT !.accepted = @ \cup {[g |-> g, s |-> s, c |-> c, req |-> req,
                                      after |-> g \in hh.restarted,
                                      late |-> cx[s].expired]}]

\* RequestRejected(s, stage, code, why)
EvRejected(hh, s, n, stage, req, why) ==
  LET first == Flag(hh, n = 1 /\ stage # "challenge" /\ ~ConsumedBy(hh, s, req), "F2P09")
      replayed == \E e \in first.accepted : e.s # s /\ e.req = req
      w1 == See(first, stage = "challenge" /\ why = "other" /\ replayed
                       /\ Issued(first, s, cx[s].chal), "F2E02")
      w2 == See(w1, /\ stage = "challenge" /\ why = "expired"
                    /\ s \in w1.expAfterIssue
                    /\ \E e \in w1.accepted :
                         e.s # s /\ e.req = req /\ e.s \in w1.expAfterAccept, "F1E02")
      w3 == See(w2, stage = "target" /\ req.ok /\ req.tgt # GwOf(s)
                    /\ ConsumedBy(w2, s, req) /\ req.chal = cx[s].h1.c, "F2E04")
      w4 == See(w3, stage = "signature" /\ ConsumedBy(w3, s, req)
                    /\ \E u \in w3.passed : u # s, "F2E05")
      w5 == See(w4, stage = "confirmation" /\ \E e \in w4.accepted : e.s = s, "F1E06")
      w6 == See(w5, stage = "protocol" /\ \E e \in w5.issued : e.s = s, "F1Second")
  IN [w6 EXCEPT !.rejected = @ \cup {[s |-> s, stage |-> stage]}]

-----------------------------------------------------------------------------
Free(g, s) == [slot EXCEPT ![g] = IF @ = s THEN 0 ELSE @]

\* A closed connection keeps nothing: its task and its challenge are gone.
Closed(s) ==
  IF Mutation = "survive_close"
  THEN [cx[s] EXCEPT !.st = "closed", !.h1 = NoHandler, !.h2 = NoHandler]
  ELSE [Idle EXCEPT !.st = "closed"]

\* refuse(): the gateway answers rejected and closes (spec 5.3).
Refuse(s, n, stage, req, why) ==
  /\ h' = [EvRejected(h, s, n, stage, req, why) EXCEPT
             !.closed = IF Mutation = "refusal_keeps_open" THEN @ ELSE @ \cup {s}]
  /\ cx' = IF Mutation = "refusal_keeps_open"
           THEN [cx EXCEPT ![s].h1 = NoHandler, ![s].h2 = NoHandler]
           ELSE [cx EXCEPT ![s] = Closed(s)]
  /\ slot' = Free(GwOf(s), s)
  /\ UNCHANGED <<signed, nextC, table, restarts>>

-----------------------------------------------------------------------------
\* Connections of one gateway are interchangeable: they open in order.
Open(s) ==
  /\ cx[s].st = "idle"
  /\ \A u \in Conns : (u < s /\ GwOf(u) = GwOf(s)) => cx[u].st # "idle"
  /\ cx' = [cx EXCEPT ![s].st = "open"]
  /\ UNCHANGED <<signed, nextC, table, slot, restarts, h>>

(* A challenge_request frame read before the request. *)
ChallengeRequest(s) ==
  /\ cx[s].st = "open" /\ cx[s].h1.stage = "none"
  /\ IF cx[s].asked /\ Mutation # "replace_challenge"   \* challenge_requests > 0
     THEN Refuse(s, 0, "protocol", NoReq, "second")
     ELSE LET cached == Mutation = "cached_challenge"
                        /\ \E e \in h.issued : GwOf(e.s) = GwOf(s)
              c == IF cached
                   THEN (CHOOSE e \in h.issued : GwOf(e.s) = GwOf(s)).c
                   ELSE nextC
          IN /\ nextC <= MaxChal
             /\ cx' = [cx EXCEPT ![s].chal = c, ![s].asked = TRUE]
             /\ nextC' = IF cached THEN nextC ELSE nextC + 1
             /\ table' = table \cup {c}
             /\ h' = EvIssued(h, s, c)
             /\ UNCHANGED <<signed, slot, restarts>>

(* The peer signs a request over an issued challenge, naming any gateway.    *)
(* An honest request is one instance of it; an adversary replays any of them.*)
Sign(r) ==
  /\ r \notin signed /\ Cardinality(signed) < MaxReq
  /\ r.chal \in table
  /\ signed' = signed \cup {r}
  /\ UNCHANGED <<cx, nextC, table, slot, restarts, h>>

-----------------------------------------------------------------------------
(* consume_challenge: the first request of a connection. *)
Expected(s, r) ==
  IF Mutation = "global_table" /\ r.chal \in table THEN r.chal ELSE cx[s].chal

Matches(s, r) ==
  Mutation = "no_challenge_compare" \/ Expected(s, r) = r.chal

Nonatomic == Mutation \in {"nonatomic_consume", "nonatomic_no_slot",
                           "nonatomic_end_keeps_open"}
Deferred == Mutation \in {"consume_at_reserve", "consume_after_accept"}

Receivable(s) ==
  \/ cx[s].st = "open"
  \/ Mutation = "survive_close" /\ cx[s].st = "closed" /\ cx[s].chal # 0

Handle(s, n) == IF n = 1 THEN cx[s].h1 ELSE cx[s].h2
With(s, n, v) == IF n = 1 THEN [cx EXCEPT ![s].h1 = v] ELSE [cx EXCEPT ![s].h2 = v]

\* Only one frame reader exists per connection: a second handler can only be
\* created by the non-atomic mutation.
CanRead(s, n) ==
  /\ Receivable(s) /\ Handle(s, n).stage = "none"
  /\ n = 2 => Nonatomic /\ cx[s].h1.stage = "tested"

Receive(s, n, r) ==
  /\ r \in signed /\ CanRead(s, n)
  /\ LET e == Expected(s, r)
         expired == cx[s].expired /\ Mutation # "no_expiry_check"
     IN IF e = 0 \/ expired \/ ~Matches(s, r)
        THEN Refuse(s, n, "challenge", r,
                    IF e = 0 THEN "none" ELSE IF expired THEN "expired" ELSE "other")
        ELSE IF Nonatomic
        THEN \* the test, without the removal
             /\ cx' = With(s, n, [stage |-> "tested", req |-> r, c |-> e])
             /\ UNCHANGED <<signed, nextC, table, slot, restarts, h>>
        ELSE IF Deferred
        THEN /\ cx' = With(s, n, [stage |-> "checking", req |-> r, c |-> e])
             /\ UNCHANGED <<signed, nextC, table, slot, restarts, h>>
        ELSE /\ cx' = [With(s, n, [stage |-> "checking", req |-> r, c |-> e])
                       EXCEPT ![s].chal = IF Mutation = "no_consume" THEN @ ELSE 0]
             /\ h' = EvConsumed(h, s, e, r)
             /\ UNCHANGED <<signed, nextC, table, slot, restarts>>

\* Mutation: the removal is a second step, on the value tested before.
Take(s, n) ==
  /\ Handle(s, n).stage = "tested"
  /\ cx' = [With(s, n, [Handle(s, n) EXCEPT !.stage = "checking"]) EXCEPT ![s].chal = 0]
  /\ h' = EvConsumed(h, s, Handle(s, n).c, Handle(s, n).req)
  /\ UNCHANGED <<signed, nextC, table, slot, restarts>>

(* The later checks of prepare: target, then signature. *)
Check(s, n) ==
  LET v == Handle(s, n) IN
  /\ v.stage = "checking"
  /\ IF v.req.tgt # GwOf(s) /\ Mutation # "no_target_check"
     THEN Refuse(s, n, "target", v.req, "none")
     ELSE IF ~v.req.ok
     THEN Refuse(s, n, "signature", v.req, "none")
     ELSE /\ cx' = With(s, n, [v EXCEPT !.stage = "passed"])
          /\ h' = EvPassed(h, s, n, v.req)
          /\ UNCHANGED <<signed, nextC, table, slot, restarts>>

(* The reservation under the transaction lock: one negotiation of the peer   *)
(* at a time on a gateway (TLA-01).                                          *)
Reserve(s, n) ==
  LET v == Handle(s, n)
      g == GwOf(s)
  IN
  /\ v.stage = "passed"
  /\ IF slot[g] # 0 /\ Mutation # "nonatomic_no_slot"
     THEN Refuse(s, n, "slot", v.req, "none")
     ELSE /\ slot' = [slot EXCEPT ![g] = s]
          /\ cx' = IF Mutation = "consume_at_reserve"
                   THEN [With(s, n, [v EXCEPT !.stage = "accepted"]) EXCEPT ![s].chal = 0]
                   ELSE With(s, n, [v EXCEPT !.stage = "accepted"])
          /\ h' = EvAccepted(IF Mutation = "consume_at_reserve"
                             THEN EvConsumed(h, s, v.c, v.req) ELSE h,
                             s, v.c, v.req)
          /\ UNCHANGED <<signed, nextC, table, restarts>>

\* Mutation: the removal happens after the acceptance.
TakeAfterAccept(s) ==
  /\ Mutation = "consume_after_accept"
  /\ cx[s].h1.stage = "accepted" /\ cx[s].chal # 0
  /\ cx' = [cx EXCEPT ![s].chal = 0]
  /\ h' = EvConsumed(h, s, cx[s].h1.c, cx[s].h1.req)
  /\ UNCHANGED <<signed, nextC, table, slot, restarts>>

(* Waiting for the confirmation: any other frame is refused. *)
SecondFrame(s, r) ==
  /\ r \in signed /\ cx[s].st = "open" /\ cx[s].h1.stage = "accepted"
  /\ Refuse(s, 2, "confirmation", r, "none")

(* The confirmation commits; the transaction ends and the connection closes. *)
Commit(s) ==
  /\ cx[s].st = "open"
  /\ cx[s].h1.stage = "accepted" \/ cx[s].h2.stage = "accepted"
  /\ cx' = [cx EXCEPT ![s] = Closed(s)]
  /\ slot' = Free(GwOf(s), s)
  /\ h' = [h EXCEPT !.closed = @ \cup {s}]
  /\ UNCHANGED <<signed, nextC, table, restarts>>

\* Mutation: the first transaction ends and frees the reservation without
\* closing the connection, so the second reader goes on.
EndWithoutClose(s, n) ==
  /\ Mutation = "nonatomic_end_keeps_open" /\ Handle(s, n).stage = "accepted"
  /\ cx' = With(s, n, [Handle(s, n) EXCEPT !.stage = "ended"])
  /\ slot' = Free(GwOf(s), s)
  /\ UNCHANGED <<signed, nextC, table, restarts, h>>

-----------------------------------------------------------------------------
Close(s) ==
  /\ cx[s].st = "open"
  /\ cx' = [cx EXCEPT ![s] = Closed(s)]
  /\ slot' = Free(GwOf(s), s)
  \* A signed request over this connection's live challenge is still in flight.
  /\ h' = [See(h, cx[s].h1.stage = "none"
                  /\ \E r \in signed : r.ok /\ r.chal = cx[s].chal, "F1E04")
            EXCEPT !.closed = @ \cup {s}]
  /\ UNCHANGED <<signed, nextC, table, restarts>>

\* A request injected on a connection refused for a second challenge_request:
\* nothing reads it.
InjectOnClosed(s) ==
  /\ cx[s].st = "closed" /\ signed # {}
  /\ \E e \in h.rejected : e.s = s /\ e.stage = "protocol"
  /\ "F1E03" \notin h.seen
  /\ h' = See(h, "F1Second" \in h.seen, "F1E03")
  /\ UNCHANGED <<cx, signed, nextC, table, slot, restarts>>

\* The 45 s validity elapses; the timer may fire at any instant.
Expire(s) ==
  /\ cx[s].st = "open" /\ ~cx[s].expired
  /\ cx' = [cx EXCEPT ![s].expired = TRUE]
  /\ h' = [h EXCEPT
             !.expAfterIssue = IF \E e \in h.issued : e.s = s THEN @ \cup {s} ELSE @,
             !.expAfterAccept = IF \E e \in h.accepted : e.s = s THEN @ \cup {s} ELSE @]
  /\ UNCHANGED <<signed, nextC, table, slot, restarts>>

Restart(g) ==
  /\ restarts < MaxRestarts /\ restarts' = restarts + 1
  /\ slot' = [slot EXCEPT ![g] = 0]
  /\ cx' = [s \in Conns |->
              IF GwOf(s) # g \/ cx[s].st # "open" THEN cx[s]
              ELSE IF Mutation = "persist_challenge"
              THEN [cx[s] EXCEPT !.h1 = NoHandler, !.h2 = NoHandler]
              ELSE [Idle EXCEPT !.st = "closed"]]
  /\ h' = [h EXCEPT !.restarted = @ \cup {g},
             !.closed = IF Mutation = "persist_challenge" THEN @
                        ELSE @ \cup {s \in Conns : GwOf(s) = g /\ cx[s].st = "open"}]
  /\ UNCHANGED <<signed, nextC, table>>

Next ==
  \/ \E s \in Conns : \/ Open(s) \/ ChallengeRequest(s) \/ Commit(s) \/ Close(s)
                      \/ Expire(s) \/ TakeAfterAccept(s) \/ InjectOnClosed(s)
                      \/ \E n \in {1, 2} : Take(s, n) \/ Check(s, n) \/ Reserve(s, n)
                                        \/ EndWithoutClose(s, n)
                      \/ \E r \in signed : \/ SecondFrame(s, r)
                                           \/ Receive(s, 1, r) \/ Receive(s, 2, r)
  \/ \E r \in Requests : Sign(r)
  \/ \E g \in Gateways : Restart(g)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK ==
  /\ nextC \in 1..(MaxChal + 1)
  /\ \A g \in Gateways : slot[g] \in Conns \cup {0}
  /\ signed \subseteq Requests

FRA_01_P01 == "F1P01" \notin h.bad
FRA_01_P02 == "F1P02" \notin h.bad
FRA_01_P03 == "F1P03" \notin h.bad
FRA_01_P04 == "F1P04" \notin h.bad
FRA_01_P06 == "F1P06" \notin h.bad
FRA_01_P07 == "F1P07" \notin h.bad
FRA_02_P01 == "F2P01" \notin h.bad
FRA_02_P02 == "F2P02" \notin h.bad
FRA_02_P03 == "F2P03" \notin h.bad
FRA_02_P04 == "F2P04" \notin h.bad
FRA_02_P05 == "F2P05" \notin h.bad
FRA_02_P06 == "F2P06" \notin h.bad
FRA_02_P08 == "F2P08" \notin h.bad
FRA_02_P09 == "F2P09" \notin h.bad

\* Reachability: TLC must violate each of these.
Not_FRA_01_E01 == "F1E01" \notin h.seen
Not_FRA_01_E02 == "F1E02" \notin h.seen
Not_FRA_01_E03 == "F1E03" \notin h.seen
Not_FRA_01_E04 == "F1E04" \notin h.seen
Not_FRA_01_E06 == "F1E06" \notin h.seen
Not_FRA_02_E01 == "F2E01" \notin h.seen
Not_FRA_02_E02 == "F2E02" \notin h.seen
Not_FRA_02_E03 == "F2E03" \notin h.seen
Not_FRA_02_E04 == "F2E04" \notin h.seen
Not_FRA_02_E05 == "F2E05" \notin h.seen
=============================================================================
