# shbtc-halo2-proofs

The crate `halo2_proofs` 0.3.5 ([crates.io](https://crates.io/crates/halo2_proofs/0.3.5); source
<https://github.com/zcash/halo2>) as [shielded-bitcoin](https://github.com/77ph/shielded-bitcoin)'s variant A
builds it, from `experiments/halo2_proofs-patched`: read-only accessors made public, and an earlier proof's
deferred claim opened inside a later proof (`create_proof_with_openings`, `verify_proof_with_openings`).
`CHANGES.md` lists every file changed and every file added; `NOTICE` and the two licence files say under
which terms.

The library's name is still `halo2_proofs`. It is published so that shielded-bitcoin's crates build from
crates.io against exactly the code its deployment uses; it is not offered as a replacement for upstream's
crate. `shbtc-halo2-gadgets` is upstream's `halo2_gadgets` built on it.
