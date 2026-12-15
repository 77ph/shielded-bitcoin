# shbtc-halo2-gadgets

The crate `halo2_gadgets` 0.5.0 exactly as published on [crates.io](https://crates.io/crates/halo2_gadgets/0.5.0)
(the `.crate` file's SHA-256 is `fb2a697cad929f706b7987fe804ad57d43622cd37463ba7e4d662a926fdcfea3`; source
<https://github.com/zcash/halo2>), with one change, in its manifest: its dependency `halo2_proofs` is
[`shbtc-halo2-proofs`](https://crates.io/crates/shbtc-halo2-proofs), shielded-bitcoin's modified
`halo2_proofs` 0.3.5, in place of upstream's. Upstream's README is replaced by this one; the code is upstream's.

[shielded-bitcoin](https://github.com/77ph/shielded-bitcoin)'s variant A passes `halo2_proofs` types to this
crate's chips, so both have to be built on the same `halo2_proofs`; in the repository a `[patch.crates-io]`
does that, which a published crate cannot carry. The library's name is still `halo2_gadgets`. Its
`scripts/publish-crates.sh` assembles this crate from the bytes its `Cargo.lock` pins.

Licence: upstream's, MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`); Copyright (c) 2020-2022 The
Electric Coin Company, (c) 2022 The Halo 2 developers.
