# The witness carrier's reveal under a drafted post-quantum leaf

Backs `docs/POST-QUANTUM.md` §5.1d (its size tables) and §5.1e. One
script, Python standard library only.

What it does:

1. Reads this project's own commit and reveal from public signet
   (block 328973, `docs/RUNS.md`, 1 November 2026; `data/`), and checks
   its signature-message and leaf-hash code against them: the mined
   BIP 340 signature verifies, the commit output is the tweak of the
   leaf.
2. Rebuilds the pair as the drafts of December 2026 would have it: a
   P2MR-like output over a single leaf, the CHECKSIGMUX leaf version
   `0xc2`, a key `flag ‖ SHRINCS public key`, a signature followed by a
   mandatory hash type. Signs with the SHRINCS reference code, verifies,
   and compares the reveal's virtual size with the study's table.
3. Derives the reveal's key from everything that fixes its one message,
   and shows that the same inputs give the same signature and any
   change gives another key.
4. Prints the reference's timings and the stateful signature's size by
   counter.

What it is not: nothing here was accepted by a node, because no node
implements these drafts. The flag byte for SHRINCS is a placeholder of
this script; no draft assigns one. P-521 is not exercised.

## Running

The reference implementation is not vendored. Take
`github.com/SHRINCS/shrincs-bip` at commit `9a04e76` and pass its path:

```sh
python3 -I reveal_check.py /path/to/shrincs-bip            # about 30 s
python3 -I reveal_check.py /path/to/shrincs-bip --stateless # about a minute
```

The times are the pure-Python reference's on one core and say nothing
about an optimised implementation.
