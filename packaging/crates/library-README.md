# {name}

A library of [shielded-bitcoin](https://github.com/77ph/shielded-bitcoin), an independent
implementation of [Shielded Bitcoin: Private Transfers on the Bitcoin L1](https://eprint.iacr.org/2026/2749)
(IACR ePrint 2026/2749). What this crate holds: {description}.

> **Status: pre-alpha.** Nothing here has had an external audit, the paper-family deployments use a
> trusted setup from a published seed (anyone can forge proofs), the variant-A deployment has no setup but
> is development-grade code, and the only peg is a custodial development vault. Do not hold value with it.

The library keeps the repository's name, so code that depends on `{name}` uses `{lib}`:

```toml
[dependencies]
{name} = "{version}"
```

Most readers want the command line, `sb`, which is built from these libraries:

```sh
cargo install shbtc --version {version} --locked
```

[docs/RELEASES.md](https://github.com/77ph/shielded-bitcoin/blob/main/docs/RELEASES.md) lists the crates,
says how a published crate differs from the repository's, and which sources are official.
