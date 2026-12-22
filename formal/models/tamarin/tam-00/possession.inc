// Optional enrollment extension to primitives.inc. Honest DH inputs only.
builtins: diffie-hellman
macros:
  possession(z,i,t,w,csr,pq,n) =
    mac256(z,<'helios-key-negotiation-wireguard-pop-v5',i,t,w,h(csr),h(pq),n>)
