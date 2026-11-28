---- MODULE Counter ----
EXTENDS Naturals
VARIABLE
  \* @type: Int;
  x
Init == x = 0
Next == (x < 3 /\ x' = x + 1) \/ (x = 3 /\ x' = x)
InvOk == x <= 3
InvBad == x < 3
====
