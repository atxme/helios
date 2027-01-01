---- MODULE Ticks ----
\* Discrete time with a 1 s tick: what integer clocks can tell apart.
EXTENDS Naturals

VARIABLE x

Init == x = 0
Next == x < 47 /\ x' = x + 1
Spec == Init /\ [][Next]_x

NoInstantBetween45And46 == ~(x > 45 /\ x < 46)
Not_At45 == x # 45
Not_At46 == x # 46
====
