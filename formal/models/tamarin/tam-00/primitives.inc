// IFC-03. Public constructors, typed by their use in honest rules.
// Only the successful, well-formed KEM case. No malicious-key binding claim.
builtins: signing, hashing
functions: kem_pk/1, kem_ct/3, decap/2, extract512/2, expand512/2, mac256/2
equations: decap(kem_ct(kem_pk(k),s,r),k) = s

macros:
  negotiated(s,c,t,o,g,z,n,a,b) =
    expand512(extract512(<c,t,o,g>,s),<'helios-key-negotiation-psk-v5','5','ml_kem',z,n,a,b>),
  commitment(k,t,o,c,a,b) =
    mac256(k,<'helios-static-psk-commitment-v5',t,o,c,a,b>)
