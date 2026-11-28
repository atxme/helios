---- MODULE Load ----
EXTENDS Naturals
VARIABLES a, b, c, d, e, f, g, h
vars == <<a, b, c, d, e, f, g, h>>
Init == a = 0 /\ b = 0 /\ c = 0 /\ d = 0 /\ e = 0 /\ f = 0 /\ g = 0 /\ h = 0
Next == \/ a < 9 /\ a' = a + 1 /\ UNCHANGED <<b, c, d, e, f, g, h>>
        \/ b < 9 /\ b' = b + 1 /\ UNCHANGED <<a, c, d, e, f, g, h>>
        \/ c < 9 /\ c' = c + 1 /\ UNCHANGED <<a, b, d, e, f, g, h>>
        \/ d < 9 /\ d' = d + 1 /\ UNCHANGED <<a, b, c, e, f, g, h>>
        \/ e < 9 /\ e' = e + 1 /\ UNCHANGED <<a, b, c, d, f, g, h>>
        \/ f < 9 /\ f' = f + 1 /\ UNCHANGED <<a, b, c, d, e, g, h>>
        \/ g < 9 /\ g' = g + 1 /\ UNCHANGED <<a, b, c, d, e, f, h>>
        \/ h < 9 /\ h' = h + 1 /\ UNCHANGED <<a, b, c, d, e, f, g>>
Inv == a + b + c + d + e + f + g + h <= 72
====
