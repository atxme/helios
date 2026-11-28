#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn pos_add_commutes() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        kani::assume(a < 100 && b < 100);
        assert!(a + b == b + a);
    }

    #[kani::proof]
    fn neg_false_assertion() {
        let a: u8 = kani::any();
        assert!(a < 255);
    }
}
