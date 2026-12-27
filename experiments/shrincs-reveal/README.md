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

What `reveal_check.py` is not: nothing in it was accepted by a node
(for that, see "On a node" below). The flag byte for SHRINCS is a placeholder of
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

## On a node

`regtest_hashcover.py` has a node accept the pair: a regtest of the
Bitcoin Core branch that implements P2MR with `OP_CHECKSHRINCS`
(`github.com/bitcoin-hashcover/bitcoin` at `81b42da`, and again at
`6c4ad6b` after the branch was rewritten on 12 December; built with
`cmake -B build -DBUILD_GUI=OFF -DBUILD_TESTS=OFF -DENABLE_IPC=OFF`
and the targets `bitcoind bitcoin-cli`).

```sh
python3 -I regtest_hashcover.py /path/to/shrincs-bip /path/to/build/bin /an/empty/datadir --stateless
```

It starts its own node, mines the commit and the reveal for a 4 924-
and a 700-byte envelope, checks that block validation refuses four
tampered signatures, and prints what the node reports. The node's
mempool refuses these reveals as non-standard (an 80-byte limit on
tapscript stack items in that branch), so the script hands them to
block assembly.

With `hashcover-relay.patch` applied to the node's source (`git apply`,
then rebuild) the limit is lifted for leaves that use the new opcodes,
and `--relay` adds a second node and requires each reveal to reach its
mempool over the peer connection. The patch is a local experiment and
was not proposed upstream.

`--envelope-file <file>` carries any file as the envelope (for example
a batch of transfers with its proof, `experiments/plonky2-zk-shrink`,
`--bin envelope`) and writes what the block gives back to
`<file>.mined`.

`--chunk <bytes>` sets the size of the envelope's pushes (520 by
default; 6 000 is allowed by the branch from `f546324` on, 6 001 is
refused).

`--envelope-file` may be given several times: one commit and reveal a
file, in that order, in one chain of blocks.

From the branch's head `4c336d6` (13 December) on, the node relays
these spends by its own rule and `hashcover-relay.patch` is not
needed; it is kept for the earlier heads.

## The swap's HTLC on a node

`regtest_htlc.py` backs `docs/POST-QUANTUM.md` §5.1h. On a regtest
node of the same branch it builds the Bitcoin HTLC of `docs/SWAP.md`
§9 as a P2MR output of two leaves (hash-lock with the claimer's
SHRINCS key, time-lock with the funder's), claims one with the
preimage, refunds another after its height, claims a second output on
the same script through the key's stateless half, and asks the node
to validate blocks with six spends that must fail.

```sh
python3 -I regtest_htlc.py /path/to/shrincs-bip /path/to/build/bin /empty/datadir   # a few minutes
```

The refund key is derived as the reveal's (from everything that fixes
its message but the key); the claim key from the swap's identifier,
and it signs one fixed spend. Both are derived in the script, not in
a wallet. Run on 18 December 2026 on the branch at `4c336d6` with no
local change.

## The product's transactions on a node (`regtest_sb.py`)

```sh
cargo build --release -p sb-common --example shrincs_regtest
python3 -I regtest_sb.py /path/to/build/bin /empty/datadir ../../target/release/examples/shrincs_regtest [out.json]   # a minute
```

Backs `docs/POST-QUANTUM.md` §5.1k ("On the node"). The transactions
are the product's: the vault payout of `sb_common::funding::build_tx_spending`
(a leaf of the key, or the stateless half), the HTLC claim and refund
of `sb_common::htlc::HtlcPq::spend`, and the witness carrier's commit
and reveal of `sb_common::witness::build_pair_pq`
(`docs/WITNESS-CARRIER.md` §9: three pairs of one envelope from three
coins give three keys and three commit addresses; the reveal is mined
and the envelope read back out of its witness), built by the Rust
example from fixed seeds. Each is offered with `testmempoolaccept`,
sent and mined; a leaf's signature moved onto another coin, a refund
before its height, a reveal's signature over another message, its
control bit cleared and another pair's reveal on its commit must be
refused. Results: 25 December 2026 in `data/regtest-sb.json` (vault
and HTLC), 26 December 2026 in `data/regtest-sb2.json` (with the
carrier).

## The vault's key rotating through its change (`regtest_vault.py`)

```sh
python3 -I regtest_vault.py /path/to/shrincs-bip /path/to/build/bin /empty/datadir [--depth 15]   # about ten minutes
```

Backs `docs/POST-QUANTUM.md` §5.1k. One vault script a key (a single
leaf `<key> OP_CHECKSHRINCS`, an unbalanced tree of 16 leaves). Phase
A: sixteen payouts, the last two returning their change to the next
key's script, then the stateless half moving what is left and a late
deposit to the retired script. Phase B: a payout signed and withheld,
a restore that reads the chain's count of spends, the stateless move
of every coin, and the withheld payout refused afterwards. It also
has the node validate two payouts signed under one counter (both
pass: the reuse consensus cannot see) and refuse three bad spends.
Run on 24 December 2026 on `4c336d6` with `9a04e76` signing; the
results are `data/regtest-vault.json`.

## The fee vault's authorisation under the stateless half (`feeauth_stateless.py`)

    python3 -I feeauth_stateless.py <shrincs-bip checkout> [data/feeauth-stateless.json]

`sb` names an authorisation key's signature scheme since `FEE-VAULT.md`
v0.2 and signs a 32-byte tagged hash, the same message for every scheme.
The script builds a draw's and a reclaim's message as `sb` does, signs
both with the reference's stateless half under one key (no counter: one
key, any number of draws), verifies, refuses what must be refused (the
draw's signature over the reclaim's message, a damaged signature,
another key's), and measures the request against the vault's 32 KiB cap
and the relayer's 16 KiB. It also computes the key hash that
`C(scheme, P)` feeds to Poseidon. No node, no `sb`: it shows the slot's
message and sizes admit the scheme (`POST-QUANTUM.md` §5.1l); the
scheme itself is not in `sb`.

## Two versions of the reference (`xref.py`)

    python3 -I xref.py <old checkout> <new checkout> [--stateless]

Loads `impl/shrincs.py` from both, derives keys from one seed under
three tree structures, signs at several counters and prints whether
the keys and the signature bytes are the same and whether each
version verifies the other's signatures. Run on 19 December 2026 for
`shrincs-bip` at `9a04e76` against BIP 363's pull request at
`19e3902`: all the same (`docs/POST-QUANTUM.md` §5.1h, v2.41).

## The test vectors of crypto-notes 000011 (`notes_vectors.py`)

    python3 -I notes_vectors.py <checkout> verify.csv

Runs the 156 SHRINCS 0.2.0 vectors of `anthropics/crypto-notes`
(`notes/000011-bitcoin-upgrade/scripts/vectors/verify.csv`) through
a checkout's `impl/shrincs.py`. On 23 December 2026: `9a04e76` agrees
on all 156; BIP 363's `19e3902` rejects 17 valid vectors with trees
of depth 33–65, which its 32-bit depth and index no longer admit
(`docs/POST-QUANTUM.md` §5.5).

## The same vectors through the node's verifier (`notes_vectors_node.cpp`)

    g++ -std=c++20 -O2 -I <node>/src -DDISABLE_OPTIMIZED_SHA256 \
        -o node_vectors notes_vectors_node.cpp \
        <node>/src/crypto/shrincs.cpp <node>/src/crypto/sha256.cpp
    ./node_vectors verify.csv

A harness around `shrincs::Verify` of the SHRINCSnet node
(`hashcover` at `7c25529`). On 23 December 2026 it agreed with all
156 vectors and the ten long ones: the node keeps SHRINCS 0.2.0's
64-bit index and depth up to 255 (`docs/POST-QUANTUM.md` §5.5,
v2.49).

## A key with one half disabled (`disabled_half.py`)

    python3 -I disabled_half.py <checkout>/bip-0363/impl/shrincs.py

BIP 363's text lets a key-generation variant replace one of a key's
two roots by a public constant. The script makes both variants from
one seed by replacing the root in the secret key with sixteen zero
bytes, signs on both paths and prints which signatures verify, under
the variant and under the ordinary key. Run on 22 December 2026
against the pull request at `19e3902`: only the enabled half
verifies, and no signature carries over between the ordinary key and
a variant (`docs/POST-QUANTUM.md` §5.1h, v2.44).

## On a public network

`shrincsnet.py` puts the reveal on SHRINCSnet, a public custom signet
with these rules (`docs/POST-QUANTUM.md` §5.1i). No node is needed:
the network's faucet funds the first output and its explorer's API
takes the transactions and gives back what was mined.

```sh
python3 -I shrincsnet.py /path/to/shrincs-bip state.json --self-check   # sizes by counter, on a throwaway key
python3 -I shrincsnet.py /path/to/shrincs-bip state.json                # about ten minutes, most of it waiting for blocks
```

One key signs four reveals in a chain (counters 0, 1, 2, then
stateless) and the spend of a one-leaf output (counter 3). **Keep the
state file**: it records which message each counter signed, before
the signature is made, and the script refuses a counter recorded for
another message. A second run with a new state file would sign other
messages under the same counters of the same key; change the run
label in the script first. The output of the run of 22 December 2026
is `data/shrincsnet-run1.json`.

Afterwards the network's node was built from source
(`shrincsnet/bitcoin-dev`, branch `hashcover` at `7c25529`, no local
change), synchronised from the genesis block with `assumevalid=0`
and asked for the run's transactions; its answers are
`data/shrincsnet-node1.json`.

`shrincsnet_node.py` continues the run on that node:

    python3 -I shrincsnet_node.py /path/to/shrincs-bip state.json /path/to/bitcoin-cli -datadir=<the node's>

One more spend by the same key (counter 4, recorded in the same
state file before signing). Five damaged copies made from that one
signature go to `testmempoolaccept`, which names a reason and
broadcasts nothing; the sound one is sent through the node and
waited for. Run on 23 December 2026: `data/shrincsnet-node2.json`.

`shrincsnet_p521.py` puts P-521 keys beside the SHRINCS one, under
bip-p521-tapscript as the network's node enforces it from height
6990 (`docs/POST-QUANTUM.md` §5.1j):

    python3 -I shrincsnet_p521.py /path/to/shrincs-bip state.json [--no-wait] /path/to/bitcoin-cli -datadir=<the node's>

The coin is split into four one-leaf outputs (a hybrid
`<p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS` leaf and a
`<p521> OP_CHECKSIG` leaf, each with and without the 700-byte inert
branch) and each is spent once; SHRINCS counters 5, 6 and 7 are used
and recorded as before. Ten damaged copies go to `testmempoolaccept`;
none needs a second SHRINCS signature. `p521_packed.py` is the P-521
signer (bip-p521-schnorr's packed encoding), checked against the
node's vectors with `python3 -I p521_packed.py <vectors.json>`. Run
on 23 December 2026: `data/shrincsnet-p521.json`.
