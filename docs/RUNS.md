# Runs

Every end-to-end run of `sb` against a real `bitcoind`, with the transactions
it produced. Amounts in satoshi. Runs dated before the profile v0.2 change
used 668-byte envelopes (144-byte `ct_out`); those envelopes are not valid
under v0.2 (see PROFILE.md §13).

## Private signet, 28 October 2026 (profile `localsignet-dev`, activation 100)

Chain: `scripts/localsignet.sh` (signet with `signetchallenge=51`, Bitcoin
Core v30.2, blocks mined on demand). Not publicly explorable; reproducible.
Wallets alice, bob, operator; the dev vault is the operator's funding address.

| Step | Height | Carrier | Size |
|---|---|---|---|
| alice funded with 1 BTC from the miner | 131 | `4cb30aee3c49e9573b9718e145d0a5e10840ea1d0c6b762a97229863285bbc98` | — |
| mint 50 000 to alice (89-byte envelope, vault paid) | 132 | `66f1bf90f1d5a44656f8e71c295cd80f66f04245d6336230ca4c2ef904450075` | 242 vB |
| alice pays bob 20 000 shielded, change 30 000 (668-byte envelope, anchor 132) | 135 | `0e9264e8f26c0d9a5878de41ee3736a11f3411aab096b8c049cef462d2301dbb` | 793 vB |
| bob's first withdraw attempt: carrier built with no inputs (bug, fixed in the same commit), node rejected it | — | — | — |
| bob funded with 0.1 BTC for fees | 140 | `0a07e1f02e935d5fdb9826dfb50902a9486f5d250b2e1af74f2a1307d07a7a44` | — |
| bob withdraws 5 000 to `tb1q57j…`: shielded transfer to the operator + payout memo, change 15 000 (anchor 138) | 141 | `18cb6f1403181bf0c712db58044b883247e30e36780e85f9a3265d0da837142c` | 838 vB |
| operator pays 5 000 from the vault (`sb payouts`) | 142 | `951b7047abdcb56dbd062ae7d59ce0e5e67389ec7d76292f0f2678b4ad353ec4` | — |

End state: tree 5 leaves, 4 nullifiers, 3 accepted events, 0 rejections.
Wallet views after scanning: alice 30 000 (one spent, one change note), bob
15 000, operator 5 000 shielded; destination received 5 000 sat on L1; vault
holds 44 859 sat (50 000 deposit − 5 000 payout − 141 fee).

Timings on the laptop (16 threads): `sb send` ≈ 3.5 s including the insecure
setup regeneration (1.5 s) and proving (1.5 s); indexer verification per
envelope ≈ 4 ms.

## Private signet, 28 October 2026, profile v0.2 (700-byte envelopes)

Same chain and wallets as the first private run, replayed from scratch under
v0.2: the mint (89 bytes, unchanged format) is accepted, the two v0.1
transfers are rejected (`parse: bad length 668, expected 700`), so alice's
mint note is unspent again and bob's view is empty. Then:

| Step | Height | Carrier | Size |
|---|---|---|---|
| alice pays bob 20 000 shielded, change 30 000 (700-byte envelope, key-committing `ct_out`) | 143 | `ba3671e2b9dc51b7f64ac66cb86e6de8c2e1d1e50fb1ecf0b9cabae6ecf4a178` | 825 vB |
| bob withdraws 5 000 to `tb1q57j…`, change 15 000 | 146 | `73ea981a9a4f1a1692b95e234564808f16b485410ccca58947a08546dd60855c` | 870 vB |
| operator pays 5 000 from the vault | 147 | `ff4e2933e422bf4445139c10b4b5b8ad6508d12a89dde58aa71a1dc4786c6d93` | — |

End state: 3 accepted events, 2 rejections (the v0.1 envelopes), alice 30 000,
bob 15 000, operator 5 000; the destination received 5 000 sat.

## Public signet, 28 October 2026 (profile `signet-dev-1`, activation 328289, envelope format v0.1)

Block source and publisher: mempool.space Esplora. Funding: faucets
(bitcoinsignetfaucet.com, signet.dcorral.com, faucet.coinbin.org) to alice's
funding address; bob's fee coins sent from alice with `sb fund-send`.
Every transaction is public on [mempool.space/signet](https://mempool.space/signet).

| Step | Height | Carrier | Size |
|---|---|---|---|
| mint 5 000 to alice (89-byte envelope, vault paid) | 328292 | `ae97279ffdc91b8deba63c1f86585fc2a68afc9ec9f4867e2767236b89a9f855` | 241 vB, fee 242 |
| bob funded with 2 000 for fees | 328292 | `2d82a5f63eafa897723a6daed70e8842810816d24a0b68710f5ac8dabe81fb5a` | 141 vB |
| alice pays bob 2 000 shielded, change 3 000 (668-byte envelope, anchor 328292) | 328295 | `b494ea0e62abf716278ba39c3456246e8a8a9380c57c1edb8ddd994795f3542c` | 793 vB |
| bob withdraws 1 000 to `tb1qxtws5pnknuvxqhp9w6uvvcq6uyc3frszw83xjz`: transfer to the operator + payout memo, change 1 000 (anchor 328295) | 328298 | `cc6132cbc1c00773097051ddab98bb4d5f1ccaba3d34d1ec10f15f29ce889bfc` | 838 vB |
| operator pays 1 000 from the vault (`sb payouts`) | 328300 | `57e792fe3371c6ff48a0e1ee5d5af2e6698f5f45fca79e89abd6fa46996206d2` | — |

End state at 328300: tree 5 leaves, 3 accepted events (tx 144 of 328292,
tx 38 of 328295, tx 126 of 328298), 0 rejections. Wallet views: alice 3 000,
bob 1 000, operator 1 000 shielded; the destination received 1 000 sat on L1.
Both 668-byte and 838-vB carriers were relayed by mempool.space's node with
default policy. One operational lesson: Esplora's tip height can run ahead of
its block-hash lookup for a few seconds, so the scripts replay until the
indexer actually reaches the required height before building a transfer.

## Public signet, 28 October 2026, profile v0.2 (deployment `signet-dev-2`, activation 328300)

Fresh deployment (new `const_salt`), same wallets. First 700-byte envelopes
on the public network.

| Step | Height | Carrier | Size |
|---|---|---|---|
| mint 1 000 to alice | 328301 | `56897dd859abf93f0807cac786c3689e8988a603e1e1480c7e2efecd99907aeb` | 242 vB |
| alice pays bob 400 shielded, change 600 (700-byte envelope, anchor 328301) | 328304 | `73eefe2b82cc744214ab3bdc8abbac237c1d627145c935b6328888e98c742d31` | 892 vB |
| bob withdraws 200 to `tb1qxtws5pnknuvxqhp9w6uvvcq6uyc3frszw83xjz`, change 200 (anchor 328304) | 328308 | `131f8973769192e2ecd02a3e7d32e6cee9ee8a3c985f68866ae876af415e837a` | 839 vB |
| operator payout of 200 | — | refused: 200 sat is below the P2WPKH dust limit, mempool.space rejected the transaction (HTTP 400) | — |

All three envelopes were relayed and accepted (3 events, 0 rejections);
alice 600, bob 200, operator 200 shielded. The payout failed on a test-design
mistake, not on the protocol: the requested amount was dust. `sb withdraw`
now refuses amounts below 546 sat and `sb payouts` records such requests as
refused instead of retrying them; Esplora rejection texts are surfaced.


## Private signet, 28 October 2026: fee-funding models

Same chain and wallets, continued at height 147 (alice 30 000, bob 15 000,
operator 5 000 shielded). Two carriers that the sending wallet did **not**
pay for:

| Step | Height | Carrier | Size |
|---|---|---|---|
| alice pays bob 7 000 shielded, change 23 000, built with `--no-broadcast`; the unfunded template was funded, signed and sent by the node's own Bitcoin Core wallet (`fundrawtransaction` → `signrawtransactionwithwallet` → `sendrawtransaction`, taproot change) | 148 | `c1ae15857f6e7cfe86a7bc8b4d239da8750dc7bc85fbc4bc3cb66831396b2981` | 837 vB |
| bob pays alice 4 000 shielded, change 18 000, handed to `sb relay-serve` run from the operator wallet (`sb send --relay http://127.0.0.1:8787`); the relayer replayed to 148, checked the envelope against the next block, paid and broadcast it | 149 | `66ec8c2cb395e18a5cd3690bd7da49ac08e40a55087e95fc79dabca893e27735` | 825 vB |

End state at 149: 5 accepted events, alice 27 000, bob 18 000, operator
5 000. Neither carrier spends a coin of the wallet that built the transfer.
One lesson from the first attempt: a transaction with no inputs must be
framed the legacy way (version, empty input list, outputs, lock time); the
segwit framing puts a marker and flag where Core expects the input count
and `fundrawtransaction` answers `TX decode failed`. `sb` now writes the
template as Core's `createrawtransaction` does.

## Private signet, 28 October 2026: verified sync from an indexer

`sb serve` was run over the node (RPC, cookie auth) on the data directory
of the runs above, and an **empty** data directory replayed the deployment
from its API with `--chain light:http://127.0.0.1:8788|rpc-cookie:…`: 50
blocks (activation 100 to 149), 5 accepted events and 2 rejections, the
block hashes cross-checked against the node, each block's carriers checked
against its header through the partial merkle tree, and the indexer's
claimed `R[h]` compared with local replay for all 50 blocks. The resulting
state file is byte-identical to the full replay's. Block 149, for example,
is served as 2 transactions with carrier index 1 and a 71-byte partial
merkle tree instead of the full block. The 23 seconds it took were spent
by the server fetching full blocks from the node through an SSH tunnel,
not by the client.

## Private signet, 28 October 2026: parameters from a ceremony

`sb ceremony` end to end on the transfer circuit (domain `2^17`), two
participants per phase plus a beacon, on one laptop (16 threads), file to
file with full validation on every read:

| Step | Time | File |
|---|---|---|
| `phase1-new` | seconds | 37.7 MB |
| `phase1-contribute` (×2) | ≈ 50 s each, incl. reading and validating the input | 37.7 MB |
| `phase1-verify` (×2) | ≈ 50 s each (two files to validate, checks ≈ 4 s) | — |
| `phase2-new` (key derivation) | ≈ 8 min (four inverse FFTs over curve points) | 26.3 MB |
| `phase2-contribute` (×2), `phase2-beacon` | ≈ 30 s each, mostly validation | 26.3 MB |
| `phase2-verify` | ≈ 9 min (recomputes the initial key) | — |
| `export` | seconds | `transfer.pk` 52.6 MB, `transfer.vk` 1.2 KB |

A deployment `localsignet-ceremony` (activation 150) was then pinned to
the exported verifying key (`profile-new --ceremony-vk --ceremony-pk`):

| Step | Height | Carrier | Size |
|---|---|---|---|
| mint 5 000 to alice | 151 | `71a0d327b73fffd4248769d60d9f5cefeb25d87c8637cd044cc1259c64e57285` | 242 vB |
| alice pays herself 1 000, change 4 000, proven with the ceremony key (2.6 s wall, key loaded from the file) | 154 | `48f64826a8c6eea4eff2aa2a91f79f8b2579657dcd43a3ebcb181fdafa70c626` | 825 vB |

The older `localsignet-dev` deployment, replaying the same blocks with its
insecure-seed verifying key and its own vault, rejects both: `proof does
not verify` at 154 and `mint: vault output missing` at 151, as it must.
The keys of this run are **not** secure parameters: both participants were
the same machine and the beacon was a constant. The point was the
tooling, see `docs/CEREMONY.md`.

## Server, 28 October 2026: the static binary

`sb` built with the musl target on the laptop (12 MB, static-pie) runs on
the server (glibc 2.35, where the glibc build did not) and replayed the
private signet from the node there directly: 55 blocks, 5 accepted events,
4 rejections (the two v0.1 envelopes and the two carriers of the ceremony
deployment, which this deployment's key and vault refuse).

## Drill, 28 October 2026: a two-role ceremony with a real beacon

`scripts/ceremony.sh sb-data-drill mainnet:973580 "<entropy 1>" "<entropy 2>"`,
both roles played on one laptop (the owner's drill format: the commands
are those of a distributed ceremony, only the holder of the secrets is
the same). 26 minutes end to end, every transition verified before the
next role's turn, the full log with every digest in `sb-data-drill/LOG.md`
(local, not committed):

| Step | Result |
|---|---|
| phase 1, initial accumulator | digest `0863cd70…a32dee` |
| phase 1, role 1 | digest `f971d51a…d97b55`, transition valid |
| phase 1, role 2 | digest `0b4e77d7…e2a216`, transition valid |
| key derivation | from digest `0b4e77d7…e2a216` |
| phase 2, role 1 | contribution `35ad19df…50aae55` |
| phase 2, role 2 | contribution `3aa9f44d…5df4fa` |
| beacon | mainnet block 973580, hash `000000000000000000001b1ebd09f8cc443853440687acd474b0196c40681c98`, fetched after the last contribution; contribution `8967f221…b24a53` |
| phase 2 verification against phase 1 | valid, 3 contributions |
| export | `transfer.vk` sha256 `aa1303eb79d654343d8716a5af6c5acf9c0efdec370a91900b92cffd05900b03` |

What the drill checks is the procedure and the tooling: that each file
verifies against the previous one, that the beacon can be a public
value chosen by height before anyone contributed, and that the log is
enough for a third party to re-verify. What it does not give is secure
keys: one person held every secret.

## Drill, 28 October 2026: three roles, run by the owner

`scripts/ceremony.sh sb-data-drill-2 mainnet:973586 …` with three entropy
strings, started by the owner at 19:00 UTC with the beacon height chosen
one block ahead of the tip, finished 19:18 UTC:

| Step | Result |
|---|---|
| phase 1, roles 1–3 | digests `ca6f8a83…3767ea`, `a928ea37…cb0ca7`, `4432a1d9…e8bc35`, every transition valid |
| key derivation | initial key digest `07d8b041…a8543e` |
| phase 2, roles 1–3 | contributions `23c93b3c…67278a`, `b605147d…d8f138`, `89b11e87…0ecf07` |
| beacon | mainnet block 973586, hash `00000000000000000001a86209d92c442d35a81f4d5fd60e27df60801b80a82c`; contribution `f57ec38e…ead172` |
| phase 2 verification against phase 1 | valid, 4 contributions |
| export | `transfer.vk` sha256 `166d80bfd0261ae7a89cb2adc9dcc16bbcef87aaa8abf9dc9989fcca27f8b798` |

Same caveat as the first drill: one person held every secret, so the keys
prove the procedure, not anything else.

## Private signet, 29 October 2026: two atomic swaps with real HTLCs

`scripts/swap-drill.sh` on a fresh deployment `localsignet-swap`
(activation 155, swap extension with the insecure setup), both roles on
one laptop in separate data directories, Bitcoin Core 30.2 validating the
HTLC scripts, 9 minutes end to end. Swap envelopes are 764 bytes in
889 vB carriers.

**Swap one, completed** (7 000 sat shielded for 50 000 sat, `t_htlc` 171,
`t_refund` 183):

| Step | Height | Transaction |
|---|---|---|
| alice (X) locks 7 000 to lp under the hash-lock, change 13 000 | 160 | swap envelope `684f1b1a…` |
| lp (Y) checks the locked note (value and recomputed `h_aux`) and funds the P2WSH HTLC with 50 000 | 161 | `63c092b2…:0`, 153 vB |
| alice claims the HTLC with the preimage (witness `sig, s, 1, script`), 49 840 to her | 162 | `73865834…`, 139 vB |
| lp reads `s` from that spend and claims the note | 163 | swap envelope `45f88caf…` |
| alice's `swap refund` | — | refused: "the counterparty already claimed this note with the preimage" |

**Swap two, nobody claims** (5 000 for 40 000, `t_htlc` 169, `t_refund` 181):

| Step | Height | Transaction |
|---|---|---|
| alice locks 5 000 | 164 | swap envelope `a5b60827…` |
| lp funds the HTLC with 40 000 | 165 | `1b3820e3…:0` |
| alice's `swap refund` before the height | — | refused: "wait for height 183" |
| lp refunds the HTLC after `t_htlc` (`OP_CLTV`, lock time 169, non-final sequence), 39 840 back | 170 | `129ce506…`, 130 vB |
| alice refunds the note at anchor 182 ≥ `t_refund` | 185 | swap envelope `ffea1cfb…` |

End state: 5 accepted events, no rejections; alice 13 000 shielded (change
and the refunded 5 000), lp 7 000 shielded; on Bitcoin, alice received
49 840 sat for the first swap and lp got its 39 840 back from the second.
Every value-moving step of `docs/SWAP.md` §9 happened on chain and the
two mixed endings were refused by the tools and would be rejected by
replay (the refund of a claimed note) or by the node (an HTLC claim
without the preimage).

## Private signet, 29 October 2026: a witness-carrier deployment

Deployment `localsignet-wit` (`--carrier witness`, activation 187) on the
same node, Bitcoin Core 30.2 validating the taproot script-path spends.
Every envelope went out as a commit-and-reveal pair; the indexer read it
from the reveal's witness.

| Step | Heights (commit, reveal) | Pair | Size |
|---|---|---|---|
| mint 20 000 to alice (89-byte envelope, vault paid by the reveal) | 187 | `b0aa7a9b…` + `6e05758b…` | 153 + 171 = 324 vB |
| alice pays bob 7 000 shielded, change 13 000 (700-byte envelope) | 190 | `9743ed4a…` + `451238be…` | 153 + 294 = 447 vB |
| bob withdraws 2 000 to alice's funding address (envelope + payout memo in an OP_RETURN output of the reveal) | 198 | `4f1485ee…` + `7e44f345…` | 153 + 339 = 492 vB |
| operator pays 2 000 (`sb payouts`) | 199 | `8707c353…` | — |

3 accepted events, 0 rejections; alice 13 000, bob 5 000 shielded. The
same envelopes cost 242 / 825–892 / 839–870 vB in the OP_RETURN runs
above. One operational note: the first withdraw attempt failed for want
of fee coins in bob's wallet and left its input locked, as designed;
`sb unlock` released it before the second attempt.

## Private signet, 29 October 2026: the fee vault, both endings and every refusal

`scripts/fee-vault-drill.sh` on the `localsignet-dev` deployment (OP_RETURN
carrier, `K_min` 1), the client and the vault on one laptop in separate
data directories, Bitcoin Core 30.2 validating the carriers, 8 minutes end
to end (`sb-data-fv/LOG.md`, the vault's log and ledger beside it). The
vault ran at 1 sat/vB with a 10-sat margin; `/info` quoted
`fee_estimate: {transfer: 833, withdraw: 890}`.

**Deposit.** Alice minted 20 000 sat, then deposited 2 500 sat
(`032ba25a…`, an 825-vB carrier indistinguishable from any transfer).
In the mempool and one block deep the vault reported
`deposited 0 (unsettled 2500), credit 0`; two blocks later
`deposited 2500, credit 2500`. Before the deposit the client refused a
`--fee-vault` send without asking (`no deposit at …`).

**Draws.** A send with `--max-fee 1` was refused by the vault
(`fee 833 exceeds max_fee 1`), nothing charged. A 1 000-sat transfer to
Bob was published by the vault in `d4f4bc43…` for **833 sat** (823 vB at
1 sat/vB plus the margin), credit left 1 667; Bob's balance 1 000 after
three blocks. A 2 000-sat withdraw to Bob's Bitcoin address, its payout
memo signed into the draw, was published in `d79f7f09…` for **878 sat**
(a 34-byte P2WPKH memo, 12 bytes under the estimate's P2TR assumption),
credit left 789.

**Restart with a pending draw (I3).** The vault was stopped with the
withdraw still in the mempool and started again on another port. It
settled nothing (the draw was not yet accepted), re-broadcast the raw
carrier (Core already had it), rebuilt its pending set, and answered the
client's `accounts --vault <new url>` with the same credit 789: the
account is identified by the vault's deposit address, not its URL. After
three blocks the withdraw was accepted and the ledger entry settled.

**Refusals on the rule.** With 789 sat of credit, a transfer posted with
`--max-fee 5000` was refused `insufficient credit: 789, need 833`; a
reclaim was refused `credit 789 does not cover the reclaim fee 833`.
Nothing was charged for either.

**The operator's backing guard (I2).** With the vault stopped,
`fee-vault status` showed received 2 500, released 1 711, outstanding
789, shielded balance 2 500, `backing: ok`. A 2 400-sat send from the
vault's wallet was refused (`leaves 100 sat against 789 sat of
outstanding client credit (under-backed by 689 sat)`); a 100-sat send was
built without a question.

**Top-up and reclaim.** A 2 000-sat deposit under the same key
(`--index 0`, `0dc6fa29…`) brought the credit to 2 789. The reclaim paid
**1 956 sat** to a fresh address of Alice's in `d2de8d48…` (credit 2 789
less the 833-sat fee of the returning transfer), accepted three blocks
later; Alice's balance rose by exactly that, the account's credit went to
0. The vault's final state: received 4 500, released 1 711, reclaimed
2 789, earned 2 544, outstanding 0, shielded balance 2 544, `backing: ok`.
The ledger holds the two draws and the reclaim, all settled, raw
transactions and nullifiers dropped.

What the run shows: the rule released exactly the fees of the carriers
it published plus the margin, never more than the credit; the one draw a
restart found pending was neither lost nor charged twice; the credit
that remained was returned by the same key; and the operator's wallet
refused to spend below what it still owed.

## Public signet, 29 October 2026: a transfer published through a proxy, with a delay

Deployment `signet-dev-2` (anchor depth 3, the default), mempool.space
Esplora as the chain source, every connection through an SSH dynamic
forward to the project's Hetzner server (`ssh -D 127.0.0.1:1080`), given
to `sb` as `--proxy socks5://127.0.0.1:1080` (`docs/PUBLICATION.md` §2.1).

**The route.** From the laptop, `ifconfig.me` answered the laptop's own
public address directly and the server's address through the forward
(two different addresses on two different networks; neither is recorded
here). The sync (`sb sync`, two blocks of catch-up) and the scans
of both wallets ran through the same forward; nothing left the laptop
directly.

**The transfer.** Alice paid Bob 300 sat (`sb --proxy … --delay 60-180
send`): proving at anchor 328 524 (tip 328 526 at the time, depth 3
before the next block),
then `holding the carrier for 156 s before publishing (--delay 60-180)`,
then the broadcast of `6d062107321a48015b321ae8f74251321039e71eeae684e817db74ab1b365fb5` (825 vB, 1 sat/vB) at 15:00:25 UTC.
The anchor was re-checked against the tip when the hold ended (window
`W` 100). The carrier was in block **328 527**, 43 seconds after the
broadcast; replay accepted it as the first transfer of that block seen by
this deployment (`accepted: 1`). Anchor age at acceptance: 3 blocks, the
deployment's depth plus nothing, because no block came in during the
156-second hold.

Bob's balance 200 → 500 sat, Alice's 600 → 300. What mempool.space saw of
the submission was the server's address; what the chain shows is an
825-vB carrier with anchor age 3, like every carrier of this deployment.

## Public signet, 29 October 2026: replay proofs for the whole deployment history, a light client synced from them

Deployment `signet-dev-2` (activation 328 300), its profile extended with
a batch circuit of 4 slots (`--batch-insecure 4`; every other field of
the profile byte-identical). The indexer's state (245 blocks replayed,
4 accepted envelopes: the mint at 328 301, transfers at 328 304,
328 308 and 328 527) was proven on the laptop, served locally, and
synced by a light client in a fresh data directory holding only the two
wallet files (`docs/REPLAY-PROOF.md` §4.5).

**Proving** (`sb prove-batches`, release build): the insecure batch setup
for 4 slots in about 36 s, then one fragment per block with carriers:
43.3 s, 31.2 s, 42.7 s and 53.6 s; the 241 empty blocks written without
a proof in under 2 s each (the builder rebuilds the trees before every
block from the history, so the time grows with it). 4 min 39 s wall
clock for the 245 blocks, 4.6 GB of memory at peak. The proven blocks
weigh **110 KB** together (hex JSON).

**The light client** (`--chain proof:http://127.0.0.1:…`): 245 blocks in
23.8 s, `accepted: 4`, the state digest chain verified end to end, the
four envelope proofs batch-verified under the transfer key; a second
sync found nothing new. Both wallets report the same balances as the
full indexer (Bob 500 sat over 3 notes, Alice 300 sat), and the light
state file keeps no envelope bytes and no nullifier tree. The 3.6 GB
peak is the insecure batch setup run to derive the verifying key: a
deployment with a ceremony ships the key as a file.

**What the client downloaded instead of the chain:** 110 KB of proven
blocks against **35.2 MB** of full blocks for the same 245 heights
(about 320 times less), or against the 2 189 bytes of envelopes plus
their carriers' partial Merkle trees that the `light:` verified sync of
`README.md` fetches, with the difference that here the client also
skipped every nullifier-set check and never held the set. What it still
trusts the indexer for is the enumeration of carriers (§3 of the design):
that these four were all of them.


## Public signet, 1 November 2026: variant A on the witness carrier (deployment `signet-a-1`, activation 328966)

The first run of a family-A deployment (`VARIANT-A.md`, `PROFILE-A.md`):
Halo 2 transfer proofs of 4 416 bytes with no trusted setup, 4 924-byte
envelopes in the witness of a reveal transaction. Profile
`signet-a-1` (profile a-0.1, `transfer_vk_id` as `TEST_VECTORS-A.md`
pinned it then; the file is in git history at f3aa38f, since the profile
moved to a-0.2 after the review's parity finding of 3 November), mempool.space Esplora as the chain
source, 1 sat/vB, anchor depth 3. The development vault is alice's own
funding script, as in the swap drill, so the mint's vault payment
returned to her fee coins; those came from the paper deployment's
operator wallet (4 150 sat in `54bef760f0dd0129f774174d43a65439d5f63080dd55aec9e0669a364580f88e`, block 328 966: the family's
funding keys are its own, so a paper-profile wallet could only fund it
transparently). On the laptop a `send` took 11.4–11.7 s and 535 MB: the
proving key is derived from the deterministic parameters at every call
(about 8 s, no key file), the proof itself about 2 s.

| Step | Heights (commit, reveal) | Pair | Size |
|---|---|---|---|
| mint 1 000 to alice (89-byte envelope, vault paid by the reveal) | 328969 | `671d5399e7cd4c7caeebce2a1105d3a4d3fa0938ed6bfe20e3b6fbf943c341ed` + `c3981a2f4afcceee6d6bba441b10fd92b616b4422f1a00c346abbb5aa73780c3` | 153 + 171 = 324 vB |
| alice pays bob 400 shielded, change 600 (4 924-byte envelope, anchor 328970) | 328973 | `6ad5c4f61ffd8ad2b8eca8f4b326d2d10ec69f472c88a9a277603487357926fd` + `2a70ba597171c908de9ab8cbe5120c819f21ba70992c80f6fa351c2fbb012d39` | 221 + 1 356 = 1 577 vB |
| alice pays the operator 200 shielded, change 400 (anchor 328974) | 328977 | `fda760866a23594e0c5dfa38d3979f8f91b519436d1894da89df74e640d595e3` + `a8a3921fcfc9a62208bca38d674bb33323321c30eb8d3c6c906c6de0c05103cc` | 258 + 1 356 = 1 614 vB |

3 accepted events, 0 rejections; alice 400, bob 400, operator 200
shielded, each wallet scanning its notes from the chain. The reveal of a
transfer carries 5 087 witness bytes (the envelope in ten pushes, the
signature, the script, the control block) for 1 356 vB, against 1 350
computed in `VARIANT-A.md` §4.3. The commits weighed 221 and 258 vB
instead of the 153 vB of a single-input commit because alice's fee
wallet spent two and then three coins (the second commit had no change
output: the remainder was below the dust limit and went to the fee, 335
sat for 258 vB). With a single-input commit the pair is 1 509 vB, 3.4
times the paper profile's 447 vB on the same carrier (825 vB on its
OP_RETURN carrier). The first transfer was in a block 9 minutes after
its broadcast, the second in the next block, 2 minutes after. The anchor policy was exercised as
designed: a `send` attempted right after the mint's block was refused
("no input is confirmed under the selected anchor") with no input left
locked, and succeeded three blocks later.

## Private signet, 10–11 November 2026: the accumulated replay proof's chain over ten blocks, decided from one step

The first run of `REPLAY-PROOF-A.md` §3.8 outside its tests: a family-A
deployment on the private signet of `scripts/localsignet.sh`
(`replay-drill`, profile a-0.3, witness carrier, activation 251), its
history proven as one chain of steps by `sb a replay-prove`, and the
chain accepted by a client holding only the keys and the genesis digest
(`sb a replay-decide --latest`). The drill is `scripts/replay-chain-drill.sh`
in three phases; its log stays with the deployment's data.

**Events** (the host, beside the node, 3 minutes): the operator's
funding script as the development vault; alice funded with 0.01 sBTC in
block 251; a mint of 5 000 in block 252; alice pays bob 2 000 (block
255) and the operator 1 000 (block 258), each a commit-and-reveal pair
of 1 509 vB; three blocks mined after each so the anchor is deep
enough; 3 accepted events, 0 rejections; blocks 251–260 to prove — ten
steps, seven of them for blocks with no event (a step is a step: the
relation appends a root per block).

**Prove.** Started on the host with the static binary, niced on four
cores: keys 996 s, step 1 (block 251, no slot) 1 038 s, step 2 (the
mint) 948 s — then stopped: the prover held 21 GB and the box's swap
was full, which is not a load the server's other projects should carry;
the chain's state (92 546 bytes) and the two steps stayed on disk.
Resumed inside the container `sb-s1` (4 cores, a 24 GB limit; the node
reached across the docker bridge through a host firewall rule for that
one port): keys **877 s, the same key-set id** as the host's — the keys
are a function of the circuits' structure, so two bootstraps on two
machines agree — the state taken up at step 2 ("2 steps, next block
253"), steps 3–10 in 453, 428, 335, 325, 309, 322, 314, 327 s, each
**70 292 bytes** on the wire (four slots), each decided by the prover's
own sequential check in 2–7 s, then "block 261 is not on the chain
yet"; the container's memory peaked at 17.3 GB; the phase 3 738 s wall
with the keys.

**Decide.** `replay-decide --latest`: keys 959 s (the same id), then
**step 10 alone, from the genesis: block 260 accepted in 2.36 s**, the
digest after it the one the prover reported. That is the light client of
`REPLAY-PROOF-A.md` §3.5: one step of 70 292 bytes and two seconds for a
history of any length, given the keys and the deployment's genesis
digest. The sequential `replay-decide` that followed found the client's
state already at step 10 and decided nothing more — the sequential path
was exercised by the prover's self-check of every step, not by this
command; a separate client directory would show it.

What the run says beyond the study's test: the chain runs block by block
from a live node through the CLI, survives a stop and a change of
machine on its saved state, and its keys need no file to agree across
runs; the cost of key generation at every start (15–17 minutes) and the
step per empty block (five minutes of proving for nothing) are the two
figures to bring down next.

**The same blocks again, with steps over block ranges** (`REPLAY-PROOF-A.md`
§3.9, built the same day; the container, 11 November). Keys with room
for eight empty blocks a step: 956 s (a new key-set id — the relation
changed). The ten blocks became **four steps**: 251–252 (one empty
block, then the mint), 253–255 (two, then the first transfer), 256–258
(two, then the second), 259–260 (one, then the last block, empty, at
the tip), proved in 359, 351, 347 and 342 s, **70 296 bytes** each (the
step's first block on the wire); the digest after each range equals the
first run's after the same block, and the final digest is the same to
the bit — the state transition does not depend on where the steps are
cut. The prove phase took 2 391 s wall with the keys, against 3 738 s
for eight of the ten blocks before. `replay-decide --latest`: keys
977 s, then **step 4 alone, from the genesis: block 260 accepted in
2.27 s**. A quiet day of a test network (144 blocks) is now 16 steps,
not 144; with the measured headroom the relation can take twelve empty
blocks a step at four slots.

## Public signet, 11–17 November 2026: the replay chain following the network live (deployment `signet-a-2`, activation 330433)

The chain of `REPLAY-PROOF-A.md` §3.8–3.9 run as a follower of public
signet, in the server container, by `sb a replay-prove --follow`
(blocks from mempool.space's Esplora): a family-A deployment
`signet-a-2` (profile a-0.3, witness carrier, the development vault the
operator's funding script), its wallets made on the laptop, no shielded
event yet — the funding of the first wallet awaited — so what is proven
is the state standing still, block after block: the relation's root
appends and the digests, which is what a light client would check for
a quiet period too.

**The first night** (started 20:05 UTC, keys generated in 1 286 s and
written, 1.1 GB): one step per block at the tip, as the runner cut a
step whenever it reached the tip — 59 steps for blocks 330433–330500 by
09:30 UTC, each 70 296 bytes, proved in 370–540 s on a host still loaded
after its reboot, the prover one or two blocks behind the tip
throughout, no error. **The restart** (10:27 UTC, with `--settle 1800`):
the keys read from disk instead of generated — 660 s, of which the four
key files 122 s and the rest `Params::new` twice, hence the parameters'
files now written next to the keys — and the chain taken up at step 60,
block 330502; from there one step per half hour covering the blocks that
arrived meanwhile.

**The weekend** (12–14 November): 72 steps (61–132) for blocks
330502–330796, a step every half hour or every eight quiet blocks,
whichever came first (that binary's "proved in" still counted the
settle wait, hence its 2 100–2 300 s against the 350–400 s of proving;
step 62, cut at once by an event, 346 s). The event was the
deployment's first: **alice's mint of 3 000 at block 330511**, in step
62, the wallets' funding having arrived from the owner. **The stop**
(14 November, 10:23 UTC): for a moment Esplora answered height 330796
with another hash; the indexer rolled back to 330795 in memory and the
runner refused to go on below the proven chain. The chain kept the
proven block (its hash stands at that height on the 17th), and the
rollback never reached the disk, so nothing was lost; the account is
in `REPLAY-PROOF-A.md` §3.8. **The restart** (17 November, 09:18 UTC,
the binary of 71204ae with `--confirm 3 --settle 1800`): the keys read
in 632 s (the parameters made and written this time, 16 MB each; the
process at 22.0 GB during the read, 12.6 GB proving), the chain taken
up at step 133 — blocks 330797–330805, nine blocks a step now that
nothing waits at the tip, proved in 456 s — and the follower catching
up some 460 blocks at about nine blocks every eight minutes.

**The wallet side.** Replaying the deployment's 800 blocks on the
laptop in one go met the public Esploras' rate limit (`429`) at
mempool.space and at blockstream.info alike, every retry starting over
because the JSON store wrote only at the end of a sync. The HTTP
client now paces its requests to a remote host (250 ms apart,
`SB_HTTP_PACE_MS`; loopback never paced) and waits a `429` out as the
server's `Retry-After` asks, and a replay saves its progress every 32
blocks.

**The transfers, 17 November.** The first attempt paid for a lesson.
An envelope built at 10:44 UTC against anchor 330974 was published at
12:01 UTC, 295 blocks later, and the chain rejected it in block 331269
(tx 183): `anchor 330974 outside the window for block 331269`, `W =
100`. The carrier had been paid — 1 509 vB for an envelope no indexer
accepts — and the note's lock was released with `sb unlock`. Since the same hour
`publish` in both families refuses an outbox entry whose anchor is
outside the window at the tip before any carrier is paid for
(`PUBLICATION.md` §2.3). The fresh send at 13:22 UTC (alice to bob
1 200, anchor 331274) had its commit `d175f8421c00d06c3de54bf5d09d3aea98f1022004bdc9df42f02020e5d282f8` reach the mempool and
its reveal refused as `bad-txns-inputs-missingorspent`, most likely
because the Esplora instance asked to broadcast the reveal had not yet
seen the commit (`WITNESS-CARRIER.md` §7). The reveal is now retried five times three
seconds apart, and `publish --reveal`, added to the A family's
`publish` for it, spends a commit the network has seen: at 13:41 UTC it
broadcast the reveal `4fedea5d5cfe5b228c11646450de06994b5b0b41b3ca114050b14a81b074f001` (1 356 vB) over the commit's output;
the commit confirmed in block 331277, the carrier in 331283 (tx 134),
where the deployment's indexer accepted the transfer with its leaves at
position 1 — note tree of three leaves, two nullifiers, two accepted
events and the one rejected envelope. The operator's 800 (anchor
331284) at 14:42 UTC went through the retry on the real network: the
commit `168cf9e87d256df618db5ab8f5d053da47b90f3e301f4ea8cb6c043266259139` (153 vB), the first reveal refused for the same
reason, the second accepted — the reveal `eb427c98fdb0ceac5dade66b83c70c030067c62302ce832492f7e34d75866e8e` (1 356 vB), 1 509
vB for the pair; commit and reveal confirmed together in block 331287
(the carrier tx 496), where the indexer accepted the transfer with its
leaves at position 3. After the two transfers (`sb scan` at block
331288): the note tree holds five leaves and four nullifiers, three
accepted events and the one rejected envelope; alice has 1 000 sat in
one note (position 3, the change of the second transfer; her 3 000
mint and 1 800 change spent), bob 1 200 (position 1). The carriers'
fees came from the funding wallet, not from the notes. The follower
stood at step 183 (blocks to 331255) while the transfers confirmed and
reached them an hour later: step 187 is block 331283 alone (a range
closes at a block with events), one slot, 70 296 bytes, proved in
374 s; step 188 is blocks 331284–331287, three without events and the
operator's transfer in the fourth, one slot, the same 70 296 bytes,
proved in 400 s after a 240 s wait for the third confirmation.

**The light client, for real** (17 November, 15:45 UTC). A fresh
directory holding the key set (1.1 GB on disk, linked from the
follower's) and the one file `step-000188-331287.bin` of 70 296 bytes
— no indexer state, no earlier step, no chain source consulted. `sb
replay-decide --latest` under the family-A profile read the keys in
185 s (the parameter and key files 128 s, the transfer key and padding
48 s, the shapes 7 s, the dummy step 2.5 s; host load about 12) and
accepted step 188 alone from the deployment's genesis digest in
**2.46 s**: block 331287, and with it the deployment's whole history —
855 blocks since activation, three shielded events — attested by
one step. 3 min 22 s of wall clock and 11.5 GB resident in all, the key
set's cosets being the memory. The follower was stopped for those four
minutes and restarted from its state on disk (the 24 GB container
holds one key set comfortably, not two while a step is proven).

## Public signet, 17–24 November 2026: the follower's second week, the light client with the decider's own keys (deployment `signet-a-2`)

**The week.** The follower ran on from step 188 (17 November, 15:45
UTC) to step 427 (24 November, 10:31 UTC: blocks 332270–332274, five
blocks without events, 0 slots, 70 296 bytes, proved in 596.9 s after
the 1 800 s settle wait, decided in 7.92 s) — 239 steps, 33 to 37 a day,
one every 40 minutes or so: the settle wait and then ten minutes of
proving, each step four or five signet blocks. At step 427 the chain
stands at block 332274, 1 842 blocks since activation, attested by the
newest step alone. Its log for 19–24 November (steps 257–427) was lost
at the stop of 24 November, by a mistake of the operator's and worth
recording: the runner script of 19 November was still alive, blocked in
its last line (the follower run in the foreground, its output to
`follow.log`), when the 24 November runner was uploaded over the same
file name; a shell reads a script by offset, so when the new runner
killed the follower the old shell resumed reading the new file mid-line
— `follow --poll … > follow.log` — and the redirect truncated the log
before "follow: not found" was written into it. The step files are all
there (427, their dates the cadence above); the last line survives in
the chain test's log; the figures lost are the week's per-step timings,
which the earlier weeks recorded. Runner scripts get new names from now
on.

**The light client with the decider's own keys** (24 November). The 17
November run above read the key set the prover reads — the two proving
keys and their cosets, 1.1 GB on disk, 11.5 GB resident, 185 s — which
a client needs none of. `ChainKeys::read_for_decider`
(`REPLAY-PROOF-A.md` §3.8, v0.13) reads the decider's part: the two
circuits' parameters (16 MB each), their verifying keys (0.95 and
1.28 MB) and the transfer circuit's parameters and verifying key
(1.1 MB), 35 MB in all, and rebuilds the shapes; `sb replay-decide`
uses it and never generates keys. Run on the laptop as the client of 17
November: a fresh directory with the server's five key files (copied,
checksums compared) and the one file `step-000427-332274.bin` of
70 296 bytes — no proving key, no indexer state, no earlier step, no
chain source consulted — the laptop under another project's load (load
average 13). The keys read in **21.5 s** (the parameters and verifying
keys 10.9 s; the transfer key 7.2 s, made and written, as the server's
set predates the `t.params`/`t.vk` files; the shapes 3.3 s) and step 427
accepted from the deployment's genesis digest in **1.04 s** — block
332274 and the 1 842 blocks before it — 30.4 s of wall clock and
**243 MB resident**. A second run, the transfer key now from its files:
the keys in 12.5 s (8.5 + 0.4 + 3.5), the step in 1.16 s, 22.0 s in all,
the same 243 MB. The digest accepted,
`b74f45ad8a0a9e9792a35459951995cb12e773bc8dc873ed035a8ae4a2245c18`, is
the one the follower holds as its state after step 427 (its restart
line of 11:25 UTC: 427 steps, next block 332275, the same digest).

**The same on the server, beside the live follower** (24 November,
11:36 and 11:41 UTC, the follower idle between steps at 10–11 GB, host
load 10–16). A fresh client directory with the follower's key set linked
and the one step file, no stop of the follower. A first attempt copied
the follower's own binary and so measured the prover's read beside the
follower — the comparison figure: the keys in 282 s and 227 s (the
parameter and key files 217 s and 165 s, the transfer key and padding
52 s and 49 s, the shapes 9.7 s and 9.2 s, step 0 3.3 s), step 427
decided from the genesis in 2.91 s and 3.43 s, 5 min 3 s and 4 min 8 s
of wall clock, the same digest. **The decider's own read**, with the
binary of the day (11:56 and 11:57 UTC; the follower had meanwhile
proven step 428 — blocks 332275–332283, eight without events, 572.8 s
after a 900 s wait — and stood idle at 10.3 GB; host load 10–13; the
build of the binary was aborted once by the guard when the follower
began proving, and made in the next idle window): the keys read in
**29.9 s** (the parameters and verifying keys 8.1 s; the transfer key
13.7 s, made and written into the follower's key directory, 1 048 644
and 60 608 bytes; the shapes 8.1 s) and step 428 accepted from the
genesis in **3.18 s**, 44.1 s of wall clock, **242.5 MB resident**; the
second run, the transfer key from its files, 17.9 s (9.7 + 0.6 + 7.6)
and 2.86 s, 34.4 s in all, the same 242.5 MB. The digest accepted is the
follower's for step 428. Against the prover's read in the same place
minutes earlier — 227–282 s, 2.91–3.43 s to decide, and 11.5 GB on 17
November — the decider's read is eight to fifteen times shorter and a
forty-seventh of the memory, while the deciding itself is the same work
on either read path: the laptop's 1.0–1.2 s against the server's
2.9–3.4 s is the machine and its load, not the keys.

**The chain test with nine negatives** (24 November, the server
container, host load 12–15). The real-key chain test of
`REPLAY-PROOF-A.md` §3.8, run with the follower stopped between steps
(the stop above), now carries beside the mislabelled step the four
misshapen steps of 21 November (an instance column too short, too long,
a slot too many, a position past the end) and the five proof-tampered
steps of the same day (a byte flipped in either proof, either proof
zeroed, both emptied) — the inputs the three guards of §3.4 answer for.
It passed: keys generated in 1 087.2 s; step 1 (two mints, the base)
426.4 s and 69 784 bytes; the keys written, 1 111 762 397 bytes, in
2.3 s and read back in 214.8 s (the parameters and key files 149.2 s,
the transfer key and padding 52.1 s, the shapes 9.7 s, step 0 3.8 s);
step 2 (two transfers, a mint) 366.4 s; the rogue base step at block
1001 308.8 s to prove and refused by both deciders; step 3 (one
transfer, padded) 382.8 s; decided in sequence in 2.47 s, alone in
2.42 s; every misshapen and tampered step refused with an error, none
with a panic (the test asserts them without printing; the pass is the
record); step 3 again after a reorganisation (a mint) 324.2 s. 53 min
59 s of wall clock, 22.77 GB resident at the peak. The run was at the
fuzzing commit of 21 November, before the decider's own key read.

The same test ran again that afternoon at the day's last commit, with
that read's assertions beside the nine negatives — both sets read from
one directory: the same id, shapes and genesis digest; the decider's set
deciding step 3 as the full one does and reading its state; refusing to
prove — the follower stopped after step 431 (the test binary built
beside it while it idled: the memory guard of the morning's measurement
aborted the build twice as a step began, the third attempt took 262 s).
It passed: keys generated in 1 225.4 s; step 1 315.9 s; the keys written
in 2.2 s and read back by the prover's read in 164.1 s (the parameters
and key files 121.9 s, the transfer key and padding 30.5 s, the shapes
9.1 s, step 0 2.6 s) and by the decider's read, from the same directory
in the same process, in **18.0 s** (the parameters and verifying keys
10.2 s, the transfer key 0.6 s, the shapes 7.2 s); step 2 368.0 s; the
rogue base step 345.6 s; step 3 312.6 s, decided in 2.91 s and alone in
2.98 s; step 3 after the reorganisation 347.6 s. 53 min 58 s of wall
clock, 22.75 GB resident at the peak — the same hour and the same peak
as the morning's run, the decider's read costing the test nothing it
could measure. The follower was restarted at 15:01 UTC, read its keys in
190 s and went on from step 431 (its log of the afternoon kept as
`follow-run8.log`, 58 lines).

## Public signet, 24 November 2026: the circuits carry the keys — the chain test under them, the chain restarted from the genesis (deployment `signet-a-2`)

**What changed** (`REPLAY-PROOF-A.md` v0.14, the commit of the
evening). Each chain circuit hashes the key points it verifies the
other circuit's proof under and ends its instance with that hash and
the other circuit's, copied from the verified proof's instance; the
hashes are constrained equal from step to step from the dummy step 0
on, and the decider checks them beside the key points of the step it
holds (`key_tail`, §3.8). The batch relation shows a slot's inverse
both ways and hands its active bits to the slot binding, which no
longer witnesses its own. A circuit change is a new key set, so the
chain restarts from the genesis (activation 330433) in a fresh data
directory with the same profile and arguments; the old follower's
directory, log and binary are left as they are.

**The chain test under the new circuits** (the server container, host
load 18–20 at the start). The test binary and the CLI were built beside
the live follower under the memory guard of the morning (a build only
while the follower is between steps, aborted the moment it begins
proving): the guard aborted the build twice, after 755 s and 269 s, as
steps began; the third attempt took 318 s. The follower was stopped at
17:51 UTC after step 435 (blocks 332319–332324, five without events,
no slots, 1 059.5 s to prove beside the build after a 1 800 s wait,
decided in 7.29 s) — 435 steps over blocks 330433–332324 under the key
set of 11 November; its log of the afternoon, steps 432–435, kept as
`follow-run9.log`. The test passed: keys generated in **1 239.0 s**;
**`T_p` 225 836 rows at k = 18**, 2 477 more than before the tail (of
262 144); step 1 (two mints, the base) 367.8 s and **70 040 bytes** on
the wire, 256 more than before — the four tail values of each instance;
the base step over a dummy step 0 carrying another hash of `T_q`'s key
(the test's new negative) 355.3 s to prove and refused by both
deciders; the saved chain state 92 802 bytes (92 546 before); the keys
written, 1 112 871 649 bytes — the same count as before, the files
sized by `k` and the columns, not the rows — in 2.5 s and read back by
the prover's read in 179.5 s (the parameters and key files 133.9 s, the
transfer key and padding 35.6 s, the shapes 7.5 s, step 0 2.5 s) and by
the decider's read in **17.0 s** (9.1 + 0.5 + 7.4), the same id, shapes
and genesis digest; step 2 (two transfers, a mint) 323.1 s; the rogue
base step at block 1001 310.8 s, refused; step 3 (one transfer, padded)
315.4 s, decided in sequence in **2.59 s** and alone in **2.32 s**; the
nine negatives of the morning refused without a panic; step 3 again
after a reorganisation (a mint) 343.0 s. 1 h 0 min 58 s of wall clock,
**22.85 GB** resident at the peak (22.75–22.77 GB in the morning's and
the afternoon's runs).

**The chain restarted from the genesis** (18:52 UTC, the server
container: the binary of the evening's commit in a fresh data
directory, the same profile, chain source and arguments). The new
follower generated its key set in **1 069 s** (id
`476461074b30810a4de3bf3a8603af6bbf2bc1eefb1b5d47f9a1ba812614f6ad`,
written in 2 s: the proving keys 647 and 429 MB, the parameters 16 MB
each, the verifying keys 1.28 and 0.95 MB, the transfer key's files
1.1 MB) and started at block 330433 from the deployment's genesis digest
`87f0f4604b52d600a2c6e37ab21ecb86863aefbf045c046e4d9f69f5f20fb212`; its
step 1, blocks 330433–330441 (eight without events, no slots), proved
in **359.5 s** with no wait, **70 552 bytes** on the wire (70 296 under
the key set of 11 November: the four tail values of each instance),
decided in 3.25 s; at 19:18 UTC it was proving step 2 at 17.9 GB
resident. It has the 1 892 blocks to 332324 to redo, nine a step where
none has events — about 210 steps, a day at six minutes a step — before
it is at the network's head again and follows block by block. The
first chain's step files do not decide under the new keys (another key
set is another id) and stay in the old directory with its log and
binary.

## Public signet, 25 November 2026: the catch-up from the genesis, the newest step decided on the laptop under the new key set (deployment `signet-a-2`)

**The catch-up overnight** (the server container, host load 7–19). The
follower restarted from the genesis at 18:52 UTC on the 24th wrote its
step 1 (blocks 330433–330441) at 19:16:25 UTC and its step 145 (blocks
331720–331728) at 09:57:23 UTC on the 25th: 145 steps over 1 296 blocks
in 15 h 5 min from the restart, the key generation included — 141 steps
of nine blocks, two of seven, one of four; a step file every **366 s**
(quartiles 344 and 382 s, extremes 322 and 437 s over the 144
intervals), which is the whole step at the catch-up pace — the nine
blocks fetched from the explorer, replayed, proved and written, with no
settle wait while the tip is far ahead; **87.7 blocks an hour** after
step 1, 85.9 from the restart; every step **70 552 bytes**. At six
signet blocks an hour the follower gains some 80 blocks an hour on the
tip, so the two weeks of blocks since the activation are redone in
about a day of proving, as estimated the evening before. The follower's
log carries no timestamps; the step files' modification times are the
record. **Paused at 09:59 UTC** after step 145, between steps, for the
chain test below; it restarts itself from its state on disk when the
test ends.

**The newest step decided on the laptop under the new key set** (the
laptop under another project's load — load average 2.6–6.7 on 20
threads, about 10.6 GB available; 10:42–10:43 UTC; the release build of
`554d7b9`, which prints the decision's split when `SB_DECIDE_TIMING` is
set). The decider's part of the new key set (the two circuits'
parameters and verifying keys, the transfer key's files, `meta`: 36 MB
on disk) and step 145 were copied over; `replay-decide --latest` from a
cold client state, three runs in a row:

| Run | Keys read (s): parameters and verifying keys / transfer key / shapes / total | `T_q` verified (s) | `T_p` verified (s) | Step decided (s) | Wall clock (s) | Peak resident (MB) |
|---|---|---|---|---|---|---|
| 1 | 6.4 / 0.3 / 1.7 / 8.3 | 0.261 | 0.246 | 0.51 | 12.75 | 243 |
| 2 | 6.3 / 0.3 / 1.7 / 8.3 | 0.256 | 0.266 | 0.52 | 12.67 | 243 |
| 3 | 6.3 / 0.3 / 1.6 / 8.2 | 0.263 | 0.238 | 0.50 | 12.62 | 243 |

The shape, keys and claims are read in under a millisecond before the
first verification; the two verifications share the half second about
equally; the wall clock beyond the key read and the decision is the
process start, the profile, the step file and the client state written.
Against the 24th on the same laptop under the old key set (keys
12.5–21.5 s, the step 1.04–1.16 s, two runs): about half, at a lighter
load. Not a quiet-machine figure: the load average never fell under
2.6.

**The second-key-set test** (the server container, the release build of
`3fdc1ff`, host load 12–19; 09:59–11:19 UTC, the follower paused for it;
`a_step_under_another_key_set`, ignored, run alone). A second key set of
the same structure — seven blocks without events a step instead of
eight, so the same columns and instance layout, the same `T_q` key and
another `T_p` key — generated in **1 121.2 s**; a chain started under it
(step 1, **495.2 s**); a mixed step whose `T_q` is the second set's
(**303.6 s**) and whose `T_p` is the first set's (**393.9 s**), two
valid proofs; the first set generated in **1 731.3 s** once the second
was dropped (one set resident at a time; the host's load was about 19
through that hour, against 1 069–1 239 s on the 24th); a step under the
first set over the mixed one, **472.4 s**. The first set's deciders
refuse the second set's base step and the mixed step by the exposed key,
and the step after by its `T_q` proof — the key tail leaves that circuit
unsatisfiable while every other check of the step passes. Passed:
**1 h 16 min 31 s** of wall clock, **22.78 GB** at the peak
(`/usr/bin/time -v`), the build before it 214 s. The follower restarted
itself from its state on disk (step 145) at **11:19:17 UTC**, read its
keys in 389 s (267 s the parameters and key files, 90 s the transfer key
and padding, 23 s the shapes, 8 s step 0; 164–190 s on the 24th — the
host's load was about 19) and wrote **step 146** (blocks 331729–331737)
at 11:37:24 UTC: proved in 584.2 s, decided in 8.53 s, 70 552 bytes —
the same pace as the overnight median of 362 s and 2.8 s, under three
times the load; the chain continues from the state the pause left.

**The newest step's bytes** (step 145, 70 552 bytes, read on the
laptop on 25 November against the wire layout of `wire.rs`; step 144
splits identically):

| Part | Bytes | Share |
|---|---|---|
| `T_q`'s instance, 1 032 values | 33 028 | 46.8 % |
| `T_p`'s instance, 665 values | 21 284 | 30.2 % |
| `T_p`'s proof | 8 260 | 11.7 % |
| `T_q`'s proof | 5 796 | 8.2 % |
| four slots of sixteen field elements | 2 048 | 2.9 % |
| the opening after the step | 120 | 0.2 % |
| version, first and last height, slot count | 16 | — |

`x_q` = 221 + 221 (the two transfer group sides) + 586 (the group side
of `T_p(i−1)`) + 4 (the key tail: two two-limb hashes); `x_p` = 657
(the group side of `T_q(i)`) + 4 (the tail) + 3 (`s_prev`, `s_next`,
`D`) + 1 (`g`). The chain test's three-slot shape prints the same 586
and 657, so the instances have the same length in both shapes and the
512 bytes between 70 040 and 70 552 are one slot's sixteen elements.
Three quarters of a step are the two instance vectors; the two proofs
are a fifth.

## Public signet, 25 November – 1 December 2026: the catch-up's end, five days at the tip, the binary switched between steps, the prover's memory over 36 hours (deployment `signet-a-2`)

**The catch-up's end.** The follower restarted from the genesis at
18:52:07 UTC on 24 November (above) wrote **step 229** (blocks
332476–332484) at 20:49:43 UTC on the 25th and from step 230 on waited
the 1 800 s settle before every step: it had reached the tip. **229
steps, 2 052 blocks (330433–332484) in 25 h 58 min** from the restart,
24 h 37 min net of the 1 h 20 min pause for the second-key-set test —
**83.3 blocks an hour** with the key generation included, the blocks
the network added meanwhile counted. The second half of the catch-up
(steps 146–227, after the resume, host load mostly 9–19) proved its
eight-empty-block steps in 381.8 s median (quartiles 332 and 428,
extremes 304.5 and 832.0; N = 82) against 362.0 s in the first half;
the interval between step files was the same (382 s median, N = 81).
No step carried a slot: the deployment saw no transfer in the period.

**The binary switched between steps** (20:35 UTC on the 25th). The
follower was stopped three seconds after it wrote step 227 (blocks
332458–332466, 20:35:27 UTC) and started again from the state on disk
with a binary built from `0042f28`, the week's hardening commits (its
loaded state is now re-derived from the envelopes it keeps before use;
the live state passed). Before the switch the new binary decided the
newest step alone against the live data directory (keys read in 22.1 s,
step 226 accepted in 4.13 s). Started at 20:35:35 UTC under host load
≈ 12, it read its keys in **171 s** (129.9 s the parameters and key
files, 30.7 the transfer key and padding, 7.9 the shapes, 2.9 step 0),
resumed from the chain state (227 steps, next block 332467, digest
`df6410c6…`) and wrote **step 228** at 20:44:30 UTC, 543 s after step
227 (proved in 332.6 s, decided in 2.15 s, 70 552 bytes). The chain
continues from the state the old binary left; no step was redone.

**Five days at the tip** (steps 230–433, 20:49 UTC on 25 November to
11:32 UTC on 1 December, 134.1 h). Every step waits the settle and
takes the blocks that arrived: **1–8 blocks a step** (one step of one,
47 of two, 54 of three, 40 of four, 32 of five, 19 of six, 8 of seven,
3 of eight), all without events; **765 blocks in 134.1 h = 5.70 blocks
an hour**, the network's rate. Proved in **271.8 s median** (quartiles
264.4 and 279.3, extremes 255.1 and 448.6; N = 204), decided in 2.1 s
(1.6–5.2); a step file every **2 196 s median** (quartiles 2 075 and
2 505, extremes 2 057 and 3 635; N = 203): the settle wait, the fetch
and the prove. Every step 70 552 bytes; no reorganisation (nothing in
`orphaned/`, no rollback in the log). The whole chain stands at **433
steps, 2 823 blocks (330433–333255), 160.7 h after the genesis
restart**.

**The step's proving time does not depend on the blocks it holds**, it
depends on the host's load. At the tip, by blocks a step: two 268.9 s
(N = 47), three 271.0 (54), four 269.7 (40), five 274.6 (32), six
281.0 (19), seven 278.6 (8), eight 283.7 (3) — medians within 15 s of
one another, the circuit being of one fixed shape (eight block slots,
the unused ones padded); the catch-up's eight-block steps took 362 and
382 s median only because the host's load was 7–19 then and 2.8–8.6
now (the host's one-minute load with the follower idle: 4.2 median;
while it proves: 7.6 median — the prover's own four threads).

**The prover's memory over 36 hours** (`sample-follower.sh`: one line
a minute with the follower's `VmRSS` and `VmHWM`, the host's load and
the container's `memory.current`; 2 160 samples, 10:52 UTC on 25
November to 22:54 UTC on the 26th; 27 minutes with no follower during
the pause for the second-key-set test; `/proc` values in MiB):

| Phase | Resident, between steps | Resident, proving | Share of minutes ≥ 15 GiB |
|---|---|---|---|
| Catching up (steps 146–227, 554 min) | 11.2–12.7 GiB trough | up to 21 775 MiB | 57 % |
| At the tip (steps 230–~290, 1 554 min from 21:00 UTC on the 25th) | **11 042–11 047 MiB** (plateau; 10 766–11 935 over all idle minutes) | up to 21 751 MiB; 60 episodes of 1–5 minutes (median 2) above 12 GiB | 7.0 % (9.4 % ≥ 12 GiB, 4.1 % ≥ 20 GiB) |

The high-water mark of both binaries is **21 775 MiB** (22.8 GB), the
chain tests' peaks of 22.78–22.85 GB (`/usr/bin/time`) being the same
figure with the test's own keys; the idle plateau is the key set
resident (the prover's 1.11 GB of key files expand to about 11 GiB in
memory, §6 of `REPLAY-PROOF-A.md`). The container's `memory.current`
followed the process: 11 098 MiB median at the tip, 22 646 MiB at most.
Below 12 GiB the follower is waiting; it proves for about 4.5 of every
36.6 minutes.

**The decider on the server with the follower idle** (1 December, 12:07–12:09
UTC; `e4-run.sh`: the script waited for the follower to write step 434 —
blocks 333256–333257, 12:06:59 UTC — and, the follower now in its 1 800 s
settle wait at its 11 GiB plateau, ran the latest-step decider three times
in the same container under `/usr/bin/time -v`; the binary of `0042f28`,
the deployment's own key set, host load 5.1–6.0 from other projects):

| Run | Keys read (s) | Step 434 decided (s) | Wall clock (s) | Peak resident (MB) |
|---|---|---|---|---|
| 1 | 15.1 | 2.03 | 29.3 | 243.0 |
| 2 | 15.3 | 2.21 | 28.3 | 243.0 |
| 3 | 14.7 | 1.82 | 27.0 | 242.9 |

Beside the *proving* follower on 24 November the same server read the
old set's decider part in 29.9 s (17.9 s with the transfer key's files
present) and decided a step in 3.18 and 2.86 s; with the follower idle
and the new set (its decider part 36 MB) the read is 15 s and the
decision 2 s — the two effects, the prover's load gone and the smaller
set, are not separated. The laptop of 25 November (20 threads, load
2.6–6.7) read the same set in 8.2–8.3 s and decided in 0.50–0.52 s.
The resident size is the same 243 MB on both machines. This is the
quietest figure the shared host gives; no quiet-machine figure exists.

## Public signet, 1 December 2026: a third shape for the step — two proofs over six slots, the keys, one step from the genesis and its decision (deployment `signet-a-2`)

**Why.** The two shapes run so far — two proofs over three slots (the
chain test) and over four (the deployment) — both fit 2^18 rows and
differ on the wire by one slot's sixteen field elements; the open
question was what a wider step costs. A six-slot shape was run on the
server with the follower stopped for it (12:42–15:14 UTC; its state
file copied into a fresh data directory; the binary of `0042f28`; host
load 5–8 from other projects).

**The keys.** Two proofs over six slots, eight empty blocks a step,
k = 18/18: generated in **739 s** (1 069 s for the four-slot set on
24 November under load 7–19; 1 239 s for the three-slot chain test the
same day) and written in 1 s; the files the same sizes as the four-slot
set's — proving keys 647 and 429 MB, parameters 16 MB each, verifying
keys 1.28 and 0.95 MB — because the circuits are the same 2^18 rows
and only the relation's filled rows grow. The relation printed
**8 987 small rows** at six slots against 6 461 at four and 5 198 at
three: **1 263 rows a slot**, as before; the key-generation count 7 747
against 5 221, the same 1 263 a slot. The verifier parts did not move:
the field sides printed 3 268, 3 192, 3 192 and 4 199 rows and the group
sides 221, 221, 586 and 657 public inputs, as at four slots, so the
instances keep their 1 032 and 665 values.

**The step.** Step 1 from the genesis, blocks 330433–330441 (eight
without events, no slot used): proved in **276.7 s** with no wait,
**71 576 bytes** on the wire — 70 552 plus two slots of sixteen field
elements (2 × 512) — decided by the prover in 2.03 s. The same nine
blocks took 359.5 s at four slots on 24 November (load 7–19), and the
four-slot steps at the tip have median 271.8 s (above): the slot count
does not show in the proving time within the host's spread. The
prover's peak resident **21 864 MiB** (22.9 GB; 21 775 MiB at the
four-slot peak of the 36-hour sample above). One step, one run.

**The decider.** `replay-decide --latest` under the six-slot keys, host
load 7.8: keys read in **14.4 s** (parameters and verifying keys 8.1,
the transfer key 0.4, the shapes 5.9), step 1 **accepted in 1.71 s**,
27.6 s wall, 242.5 MB resident — the four-slot decider's figures of the
morning (14.7–15.3 s, 1.82–2.21 s, 243.0 MB) within their spread.

**What the run also found.** The prover process ran 2 h 31 min 50 s for
739 s of key generation and 277 s of proving: about **2 h 14 min** went
to rolling the copied state (2 831 blocks, 330433–333263) back to the
genesis, single-threaded and without I/O — `rollback_to` rebuilt the
note tree and the root tree from their leaves once for every block it
popped, quadratic in the depth. Fixed in `48b846c` (the trees are
truncated once, for the oldest block popped); the fix is not yet
measured on the server. The follower was restarted at 15:14:49 UTC on
its own four-slot keys and state, step 435 the last written before the
stop; it wrote step 436 (blocks 333264–333272, nine blocks, no wait —
the tip had moved on during the two and a half hours) in 272.1 s,
decided in 1.87 s, 70 552 bytes.

## Public signet, 2 December 2026: the audit's circuit fixes under the chain test, the chain restarted from the genesis (deployment `signet-a-2`)

**What changed.** The audit of 2 December (issues #1–#10 of the public
tracker) touched the chain circuits in two places: the transcript's
challenge split is the canonical decomposition — the circuit shows
`s0 = c + 2^128 h` with `h < 2^126`, or `h = 2^126` and `c` below the
modulus's low half, so that no two splits of one challenge verify (#3)
— and the step circuits assert one link list per field-side cell before
zipping (#10 L-12). A circuit change is a new key set, so the chain
restarts from the genesis (activation 330433) in a fresh data directory
with the same profile and arguments, as on 24 November. The split's
first version read a cell at a rotation the recursive verifier does not
know (`fieldside_body::rot_of` knows 0, 1, −1 and −(blinding + 1)): its
gates were right and the gate-level tests green, and the chain test of
the afternoon stopped at `Structure::build` with that panic after eight
minutes — the integration level is the only one that builds the
recursion, which is why it runs on the server before any restart. The
region was relaid with the selector on its middle row (c857a78: the same
six constraints and three range checks, the queries at rotations −1, 0
and 1) and the test run again.

**The chain test under the relaid transcript** (c857a78; the server
container, host load ≈ 8). The test binary was built beside the live
follower, which was stopped at 19:33 UTC right after step 477 (blocks
333447–333452, five without events, no slots, 276.4 s after a 1 800 s
wait, decided in 1.92 s) — 477 steps over blocks 330433–333452 under the
key set of 24 November. The test passed in **50 min 58 s** of wall clock
at **22.77 GB** resident at the peak (22.85 on 24 November): keys
generated in **763.6 s** (1 239.0 s under load 18–20 on 24 November);
`T_p` **225 836 rows** at k = 18, unchanged — the split's rows are in
the field sides, **3 376** and **4 331** where 1 December measured
3 268 and 4 199 (the two sides that carry a transcript with the split),
3 192 twice as before; the relation 5 198 small rows at three slots, as
before; step 1 (two mints, the base) 249.3 s and **70 136 bytes** on the
wire, 96 more than on 24 November — three field elements an instance;
the base step over a dummy step 0 carrying another hash of `T_q`'s key
253.6 s, refused by both deciders; the saved chain state 92 837 bytes
(92 802); the keys written, **1 104 482 969 bytes** (8 388 680 fewer
than the 1 112 871 649 of 24 November: one column of 2^18 field
elements and 72 bytes) in 1.6 s and read back by the prover's read in
134.5 s (the parameters and key files 102.0 s, the transfer key and
padding 24.5 s, the shapes 5.8 s, step 0 2.3 s) and by the decider's
read in **15.5 s** (8.6 + 0.5 + 6.5); step 2 (two transfers, a mint)
258.3 s; the rogue base step at block 1001 251.5 s, refused; step 3 (one
transfer, padded) 253.6 s, decided in sequence in **2.11 s** and alone
in **2.07 s**; the nine negatives refused without a panic; step 3 again
after a reorganisation (a mint) 261.2 s; block 1003 as two fragments
502.9 s.

**The second restart from the genesis.** The new circuits mean a new key
set, so the follower of c857a78 was started at 20:28:59 UTC in a second
fresh data directory with the same profile and arguments (`--proofs 2
--slots 4 --empty 8 --k-q 18 --k-p 18`, `--settle 1800 --confirm 3`), the
old follower stopped between steps a moment before; the old directory
with its 477 steps and the key set `476461074b30810a4de3bf3a8603af6bbf2bc1eefb1b5d47f9a1ba812614f6ad` stays as the record of the
second chain. A smoke run of the new binary against the old directory
was refused first — "t_q.vk: a key of another circuit" — which is the
decider's check of §6 doing its job across the change. Keys generated in
**759 s** at a host load of about 7 (1 069 s on 24 November at load
≈ 10), id `5c6df876…`; on disk **1 104 482 969 bytes**: against the set
of 24 November `t_q.pk` is 8 388 648 bytes smaller and `t_q.vk` 32 —
one fixed column of `T_q` gone with the old range check — and every other
file the same size; the decider's part is 36 896 236 bytes. Step 1
(blocks 330433–330441, nine blocks, eight without events, no slots)
proved in **271.8 s** — the second chain's median at the tip to the
tenth — decided in 1.94 s, **70 648 bytes** on the wire: 96 more than
the 70 552 of the second chain, as the chain test's 70 136 against
70 040. The catch-up of the third chain was under way as this was
written; its figures follow in this log as they come.

## Public signet, 3 December 2026: the burn statement and the backing rule under the chain test, a third deployment from the genesis (deployment `signet-a-3`, activation 333570)

**What changed** (issue #9 of the public tracker, commits 8f573b9,
3b683ba and 3b5ca17; `BOUNDARY.md` "Supply"). The transfer statement
carries the value leaving the pool as its eighteenth public input,
`v_burn`: the circuits of both families enforce `v_in = v_out + v_burn`
with a 64-bit range check on it, a swap forces it to zero, and a burn
is a transfer envelope of a new kind (`0x04`) naming the value and the
destination script under its proof — a redeem is a proven burn, not a
memo. Replay keeps a ledger of the development vault — every output on
its script and every spend of one, scanned from full blocks — and
enforces the backing rule: the vault's unspent value covers the pool
(`U ≥ S`), the operator's payouts are the only spends it accounts for,
each bound to a proven burn by `h_body` and due within 144 blocks, and
any other spend is a breach that halts payouts and mints until the
deployment is remade. The operator's `payouts` reserves what it has
broadcast but not yet seen confirmed, records before it broadcasts and
holds a lock across runs; and no fee payment of any wallet touches the
vault's coins — the plain payment, the witness carrier's commit, the
relayer's carrier and the fee vault's pricing all list the fee wallet's
coins without them (the review's one finding on the commit, F-9-1,
fixed in 3b683ba; the one Low, a test of the proof client's refusal of
a transfer slot with a public value, in 3b5ca17). A new transfer
statement is a new transfer key — profile a-0.5, identifier
`48f00aedb62e2590488f2a47c8153e7707826e2542d08d770b9af33c5bc8df2f` —
and a deployment profile pins its transfer key, so the chain of
`signet-a-2` (profile a-0.3, `a187598868b153c740ca763395e1cda274dd9c9718c9c1472408296f478ab028`) cannot carry the new circuits:
a third deployment, `signet-a-3`, starts from its own genesis with a
fresh vault. The third chain of `signet-a-2` stopped at step 188
(blocks 332107–332115) and stays in its directory with its two
predecessors as the record.

**The chain test under the new statement** (3b5ca17; the server
container, the repo brought to `main`, the binary and the test built
beside the live follower, which was stopped at 11:17 UTC right after
step 187 — blocks 332098–332106, eight without events, no slots,
439.3 s beside the build — and started again as it was when the test
had passed, 50 minutes later). The test passed in **50 min 0 s** of
wall clock at **22.71 GB** resident at the peak (22.77 on 2 December):
keys generated in **733.5 s** (763.6 s on 2 December, both at a host
load of about 8); `T_p` **226 138 rows** at k = 18 — 302 more than the
225 836 of 2 December, the eighteenth input of each slot's statement
through the relation and the slot binding (of 262 144); the field
sides **3 376**, **3 194** twice and **4 331** (3 192 twice before: two
rows for the input); the relation **5 210** small rows at three slots
(5 198: four a slot); step 1 (two mints, the base) 249.6 s and
**70 296 bytes** on the wire — 160 more than 2 December's 70 136, the
new input in each slot's exposed statement and the burn value on the
wire; the base step over a dummy step 0 carrying another hash of
`T_q`'s key 252.5 s, refused by both deciders; the saved chain state
92 901 bytes (92 837); the keys written, **1 104 482 969 bytes** — the
same count as 2 December, the files sized by `k` and the columns — in
1.6 s and read back by the prover's read in 132.5 s (the parameters and
key files 102.1 s, the transfer key and padding 22.2 s, the shapes
6.2 s, step 0 2.1 s) and by the decider's read in **15.4 s** (8.5 + 0.5
+ 6.4); step 2 (two transfers, a mint) 243.9 s; the rogue base step at
block 1001 249.3 s, refused; step 3 (one transfer, padded) 250.9 s; the
nine negatives refused without a panic; step 3 again after a
reorganisation (a mint) 254.2 s; block 1003 as two fragments 507.2 s.

**The third deployment** (`deployments/signet-a-3.json`, made on the
laptop by `profile-new --family a-halo2` of 3b5ca17 at 11:08 UTC, the
tip at 333556): profile a-0.5, activation **333570**, `const_salt`
derived from the name (`005d540b898ce3c4c8fd704ff7562e9b4de66d6245309862680c7e8e9920747a`), window 100, `k_min` 1, anchor depth
3, the witness carrier, and the development vault the funding script of
a fresh operator wallet (`00143d7b569f7cfaf9d7066714b93fc1f94a05e36282`; three wallets made under the
profile, operator, alice and bob). Its funding came from the second
deployment's wallets — not from their notes, which stay where they are,
but from alice's transparent fee coins (42 403 sat): 25 000 to the new
alice, 5 000 to the new bob and 10 000 to the new vault, three plain
payments confirmed in block 333563 (`29b26f9d9daa1c264f092c950f7f0a9da6eb32e23b5e0b603644d9c8327c7af1`, `e5af72afc63a07a75406aaddb05515a30fc891dff0de10ba3e89b461622024bd`,
`805c454f9e0969ee6a67ca76a394b99e4af4a2445742000a09de2becca838024`; a second payment broadcast six seconds after the first
spent the same coin, the wallet not yet seeing the first in the
explorer's mempool, and the network refused it as an underpaid
replacement — the retry a minute later went through). The old vault's
one coin, alice's 3 000 of block 330511, is left where it is: the
second deployment's history under the new rule reads *backed*, `U = S
= 3 000`, no unaccounted spend — the operator's own carrier of 17
November was paid by a larger coin of the same wallet, which is the
luck F-9-1 removes. One thing the ledger will never see: the vault's
10 000 of block 333563 lies *before* the activation, and the ledger
scans from the activation — the coin is the operator wallet's, outside
the accounted reserve, and `U` does not count it (the safe direction:
what the ledger cannot see it cannot spend against the pool). The
scan's floor is the activation by construction — the indexer enumerates
blocks from it and a rollback goes to a proven height — so the coin
cannot be scanned into `U` later; the accounted reserve is what
arrives at the vault from the activation on — the mint's own backing
payment and the top-up below. The laptop's explorer for the day was
blockstream.info's: mempool.space answered the old deployment's 2 300
blocks of catch-up with `429`s and then refused the laptop's
connections for the afternoon, while the server, which uses it, was
never refused.

**The restart from the genesis** (12:15:49 UTC, the server container:
`/work/sb-v6`, built from 3b5ca17 in the container, sha256
`90fe9b35…`; the profile above; the same chain source and arguments as
the second deployment's follower, `--proofs 2 --slots 4 --empty 8 --k-q
18 --k-p 18 --poll 60 --settle 1800 --confirm 3`; the old follower
stopped between steps a moment before, after step 188). The follower
loaded the profile (`status`: *vault: 0 sat in 0 unspent output(s)
against the pool's 0 sat: backed*), generated its key set in **1 184 s**
at a host load of about 25 (the test's 733.5 s at about 8 an hour
earlier; 759 s on 2 December at about 7) — id
`18c39daaf4f30019d9dce7fcfe444ce4de7ee3b53b877927fc9897793c7aa4a2`,
written in 3 s, **1 104 482 969 bytes** in the same nine files and
sizes as 2 December's (`t_p.pk` 647 203 928, `t_q.pk` 420 382 752, the
parameters 16 777 284 each, `t_p.vk` 1 280 480, `t_q.vk` 951 936, the
transfer key's 1 048 644 and 60 608, `meta` 53) — and waited for the
activation from the genesis digest `2663293c8a6551d23100e43553eb5580e8
ead1f5f3f1b4727a3fef4fda5b0f21`, 11.6 GB resident while it waited.
Block 333570 came at 13:02 UTC and alice's mint of 3 000 (the pair
`a27d5a62d06769f8cb46fa5ed658ffefa47799ee2079862bca6e23680d7af2c8`/`7fb5361127edd5515090be6a7d023fab60650d79f59dfcef4c883d58811ede56`, 153 + 171 = 324 vB, an 89-byte envelope) was
published against it within twenty seconds; it confirmed in 333571,
where the follower accepted it (`height 333571 tx 75: accepted Mint,
leaves at 0`). **Step 1** is blocks 333570–333571 — one without events,
the mint's one slot — **70 840 bytes** on the wire, proved in
**496.1 s** after the 600 s of the three confirmations, decided in
2.42 s, the saved chain state 92 901 bytes: 192 bytes more than the
second deployment's 70 648 for the same shape — the burn value in each
of the four slots' statements on the wire (17 elements a slot now, 16
before: 2 176 bytes of slots, 128 more), four more values in `T_q`'s
instance (1 036, 33 156 bytes: the transfer statements' eighteenth
input, one a slot) and two fewer in `T_p`'s (663, 21 220 bytes); the
proofs 5 828 and 8 324 bytes as before — and the first step of a chain
that carries a burn statement and the backing rule from its genesis.
**Step 2** (blocks 333572–333574, no slots; the ledger's top-up in
333572 counts as the block's event) proved in **276.7 s** after the
1 800 s settle, decided in 1.95 s; **step 3** (block 333575 alone, the
transfer's slot) **273.8 s**, decided in 2.05 s — the second chain's
median at the tip, 271.8 s, to within five seconds at a host load of
7–10, which puts step 1's 496.1 s down to the load of its hour, as the
catch-up's eight-block steps at loads 7–19 were 362–382 s; every step
70 840 bytes.

**The light client, on the laptop, under the new keys** (13:33 UTC;
load 3–6). A fresh directory with the decider's part of the key set
copied from the server — seven files, **36 896 289 bytes** with the
53-byte `meta` — and the one step file of 70 840 bytes. `sb
replay-decide --latest` three times from a cold start: the keys read in
**8.3, 8.3 and 8.6 s**, step 1 accepted alone from the genesis digest in
**0.51, 0.52 and 0.70 s**, 12.8–13.4 s of wall clock and **242 MB**
resident each time — the figures of 25 November (8.2–8.3 s, 0.50–0.52 s,
243 MB) under the third key set and a step 288 bytes larger.

**The first events, and the first burn paid** (the laptop's wallets
against blockstream.info, each event once its predecessor was confirmed
and the anchor depth reached; UTC). The mint's reveal paid the vault its
3 000 in block 333571, and alice's plain payment of **11 000** to the vault
(`6049c54bf64c34bdeb595960540c33ea8c91fe62960ca25e1e441453c405daa2`, 141 vB) confirmed in 333572 — so the ledger's `U` reads
**14 000 in two outputs**, the mint's backing and the top-up, and never
the 10 000 of block 333563. At 13:20, with the mint three deep, alice
sent bob **1 200**: a 4 924-byte envelope, the pair `d984937c1fc65d699e4e93a02882e1eaaa0c6bbaecec74b5ed37070c4974d9fd`
(153 vB) / `ec5ca851d83508186ff3882dbc35677a7ffa4a66a4c36e4f8bf86dfa0e968e09` (1 356 vB), 1 509 vB, confirmed in 333575 (tx 151,
leaves 1..3). At 14:08, with the transfer three deep, bob asked to
withdraw 500 and the client refused before proving — *withdraw amount
500 is below the dust limit (546 sat); the operator could not pay it* —
the guard of #9 that keeps a burn from naming a payout no transaction
can carry. Bob's **withdraw of 600** then: *proving burn of 600 sat to
tb1q5kdddffw99048xnp6yqyjprs5u6xd9g3td9887 (anchor 333576)* — a **4 967-byte** envelope of kind
`0x04`, 43 more than the transfer's: the 8-byte value, a length byte and
the destination script zero-padded to 34, all under the proof — the
pair `38c95edb9a20d5553ff9da96502cf8930865e0bb4ef2cf82db5abdec9d42190f` (153 vB) / `d8bcbc16574f9de5339fd3d4bbd3c02ffe0a94e923dd437b583f7c46c4b1e6a3` (1 367 vB), 1 520 vB, confirmed
in **333579**, where replay accepted it
as a *Burn* (tx 190, leaves 3..5): *supply: minted 3 000, burned 600, in
the pool 2 400; vault: 14 000 in 2 unspent outputs against the pool's
2 400: backed*. Bob's scan shows the burn's two outputs as his — the
600 of change and a zero note — and his 1 200 spent; alice holds her
1 800 of change. One block later, at 14:37, the operator's `payouts`
read *vault 14 000 sat (0 in flight), pool 2 400 sat, 0 breach(es), 0
overdue; 1 pending payout: 600 sat to tb1q5kdddffw99048xnp6yqyjprs5u6xd9g3td9887 (burn in
`d8bcbc16574f9de5339fd3d4bbd3c02ffe0a94e923dd437b583f7c46c4b1e6a3`)* and paid it in **`69e273cf195744d41787d6904b6c8cad7a0c85a0f03240c89c3296448948019a`** (140.5 vB, fee 141): the
input is the 11 000 top-up of block 333572 — the ledger's largest coin,
which is why the top-up was sized above the invisible 10 000 — and the
outputs 600 to bob's address and 10 259 of change back to the vault's
script, *741 sat from the vault with the fee*. The payout was recorded
before it was broadcast, and confirmed in block **333581**; the ledger
after it (14:41, replayed to 333581): *vault: 13 259 sat in 2 unspent
outputs against the pool's 2 400 sat: backed* — the mint's 3 000 and the
10 259 of change — *0 sat in flight, 0 breach(es), 0 overdue, 0 pending
payout(s)*. Every spend the vault has seen is a payout the ledger
accounts for; the 10 000 of block 333563 stays where it is, outside the
ledger and outside the reserve. The follower closed the burn's block in
**step 4** (blocks 333576–333579, three without events, the burn's slot:
*height 333579 tx 190: accepted Burn, leaves at 3*), proved in
**268.7 s** after 1 020 s of waiting for the depth, decided in 1.86 s,
70 840 bytes, at a host load of about 6 — the first step of any chain
whose slot carries a burn statement, and the same size and time as the
steps before it.

## Bitcoin Quantum regtest, 4 December 2026: the whole cycle on a chain with post-quantum signatures, a withdrawal to a P2MR output

The drill of `POST-QUANTUM.md` §7 item 4, on a local network: Bitcoin
Quantum's node (`/BTQ:0.6.0/`, the testnet release, started with
`-regtest`), whose wallet signs with Dilithium 5 (ML-DSA-87) and pays
to P2MR outputs (witness version 2). Variant A (`--family a-halo2`),
witness carrier, activation 108, anchor depth 3; the dev boundary with
the operator's funding address as the vault. A local chain needs no
coins from anyone; the same steps on the public testnet followed on
7 December (below).

What the chain is, measured before the drill: the node's wallet holds
`pkh`, `sh`, `wpkh` and `tr` descriptors beside its Dilithium keys, and
P2WPKH and P2TR outputs funded from a P2MR coin were **spent back
through the mempool and mined** (101 and 99 vB by the node's count).
Bitcoin's scripts are alive on this chain; what changes is the address
prefix (`qcrt1…` for `bcrt1…`) and the policy.

Two things had to give before the first envelope was accepted:

* **The OP_RETURN carrier is not standard there.** A mint (89-byte
  envelope) funded by the node's wallet was refused by
  `testmempoolaccept` with `scriptpubkey`: the node's
  `-datacarriersize` default is 83 bytes, Bitcoin Core's of before
  version 30. Every envelope of either family is larger. The witness
  carrier is the one that relays.
* **`scantxoutset "addr(…)"` refuses our addresses** (`Address is not
  valid`): the wallet's funding addresses carry Bitcoin's prefix. The
  coin lookup over RPC now asks by script, `raw(<scriptPubKey>)`, which
  Bitcoin Core answers the same way (`sb-common`, `RpcPublisher`); the
  fake node of the tests answers both forms. Nothing else in the code
  changed, and nothing in the shielded layer.

The run, with the fixed binary:

| Step | Height | Carrier | Size (ours) |
|---|---|---|---|
| alice mints 30 000, the pair paid from her own P2WPKH coins (funded from the node's P2MR coins) | 111 | commit `3b574b88327bb3a3a59bdb31b1a941c8f7f41b4e392b9d5b5f853f1a7635feae`, reveal `adf528d614628161385f4563994899c4132b6df934d5446ce9c04edbb3064518` | 153 + 171 vB |
| alice pays bob 7 000, self-funded | 115 | commit `3b11eab031d4cd9cb41d15873d350b91d2ce73b17f8d642df9c707ed0a41f13f`, reveal `05e077edd644324017997ab34c06fdbe4c3b13dbe9b1f3958213a3b88094e9ed` | 153 + 1 356 vB (envelope 4 924 B) |
| bob pays alice 3 000, built with `--no-broadcast`; **the commit output paid by the node's wallet from a P2MR coin under a Dilithium signature**, the reveal by `sb publish --reveal` | 119, 120 | commit `e256e8de7ff209124d2c437efe933b0d76994dad078fa731118d844b9a581447` (7 372 bytes: one post-quantum input), reveal `3220a847bf657ba2f9c21ede43913b6ff098ff338734133a6b19bf5807184c2c` | reveal 1 356 vB |
| alice withdraws 5 000 **to a P2MR address** of the node's wallet (the address re-encoded under Bitcoin's prefix for our parser, the script unchanged) | 124 | commit `825ec7b5756d57417a1b5611ddadbcf48e5d284d5435b6c93c1b2376794be972`, reveal `e63b370a140e0eafb4c789793475b5e0cba902f26e598d7c4c35947c4200706d` | 153 + 1 367 vB (envelope 4 967 B) |
| the operator's `payouts` pays the 5 000 from the vault | 128 | `4cfcf0dc04e14c1569a506b0543633451c706e6fc41851c82f0e80a9a648e663` | 235 bytes |

End state at 128: *accepted 4, rejected 0; minted 30 000, burned 5 000,
in the pool 25 000; vault backed; 0 pending payouts*; alice 21 000, bob
4 000; the node's wallet reports 5 000 sat received at the P2MR address
`qcrt1z4rtl0qhsg2pyth95wj0srlrynaej4wwzsml06dwp3ss6achjdx0qqgzavd`. The
first `payouts` deferred the payment, as it must: the vault held exactly
the pool's 30 000 and the fee would have left it short; after a 2 000
top-up of the vault script it paid.

What the run shows and what it does not:

* The shielded layer ran unchanged on a chain whose own coins are held
  under a post-quantum signature, entered from such coins and left to
  such an output. The carrier's taproot script-path spend relays and
  mines there.
* The carriers' own keys are still secp256k1 (P2WPKH inputs, a taproot
  commit): the chain accepts them, so the drill did not need the
  node-funded mode for every step, and a chain that retired those
  scripts would. The third row is that mode: the only signature on the
  funding side is Dilithium's; the reveal still signs with a Schnorr
  key inside the tapscript.
* Two gaps found in our CLI. Under the witness carrier variant A's
  `--no-broadcast` did not write the commit output into the outbox
  entry (taken in the third row from `publish --reveal`'s message). It
  now writes the unfunded template `<label>.tx` as the paper family
  does and prints the output's script beside its address, and the run
  was repeated with it: bob's transfer of 1 000 to alice, the template
  funded by `fundrawtransaction` with P2MR change and signed by the
  node's wallet (commit
  `d7dc046bcb8026dbe8983c43917c39a6bf020b1b04125fa72612b818f6b1803d`,
  block 132), the reveal
  `f419123e8ad8a0502c607d0de2424f573a3bf0a53d57fc67075bfbad4509e1e9`
  accepted at 133 (*accepted 5, rejected 0*; alice 22 000, bob 3 000).
  The template carries a script, so it needs no address of either
  prefix. The other gap was the destination: `--to` took an address
  of Bitcoin's prefix alone, so the P2MR address of the fourth row was
  re-encoded by hand. `withdraw` and `fund-send` of both families now
  also take `script:<hex>`, the output script itself, and the
  withdrawal was repeated: the node's address
  `qcrt1zzze6nh0st5wxajntxhqh8c6fh77nt8kjuy872xcpzq89r3fuppxsfy6sg7`
  is refused as before (*unknown hrp: qcrt*), its script
  `522010b3a9ddf05d1c6eca6b35c173e349bfbd359ed2e10fe51b01100e51c53c084d`
  from the node's `validateaddress` is taken: alice's burn of 4 000
  accepted at 137 (reveal
  `77c4285d9eaf16583ae40dee185d710e542ecf8f8a3349df53af42d553c45c81`),
  paid by the operator in
  `1a8af8001046320f3fe8d8e2727ca7d833723e2fe751196611177cb2e9ca9829`,
  and the node's wallet reports 4 000 sat received at that address
  (*accepted 6, rejected 0; in the pool 21 000; vault backed*).
* The node counts sizes its own way (its `vsize` for the 5 177-byte
  reveal is 401, ours 1 356); fees here were set by our count and were
  accepted. Fee comparisons with Bitcoin do not carry over.
* A local network of one node says nothing about the public testnet's
  relay between nodes or its miners.

## Public signet, 3–6 December 2026: the third deployment's first 119 steps at the tip, the light client beside the proving follower under the third key set (deployment `signet-a-3`)

The follower started on 3 December has not stopped. Its state on
6 December 2026 at 20:33 UTC, from its own log (binary and key set
unchanged since the start; the log has no error line and no rejected
event):

* **118 steps**, blocks 333570–334053: 484 blocks, each step's first
  block the one after the step before it, in 79 h 5 min — 6.1 blocks an
  hour, the network's rate; the network's tip was 334059 when the log
  was read, and step 119 (blocks 334054–334058) followed at 21:09.
  Steps hold one to nine blocks, three to five in 76 of the 118.
* **Every step 70 840 bytes.**
* **Proving:** median **284.8 s**, quartiles 274.3 and 413.2, extremes
  259.7 and 842.8 (N = 118). 44 steps took over 300 s; eleven of the
  twelve steps 77–88 took 601–843 s. The host's load is not recorded per
  step and the server is shared, so those hours are reported, not
  explained. By blocks in the step the medians are 282.0, 278.4, 286.8
  and 284.1 s for two to five blocks (N = 19, 32, 23, 21).
* **Deciding on the server**, inside the follower: median 2.16 s,
  extremes 1.56 and 8.28.
* **A step file every** 2 375 s median (quartiles 2 140 and 2 681,
  longest 3 551): the 1 800 s settle and the proof.
* **Events:** the mint, the transfer and the burn of 3 December (steps
  1, 3 and 4), none since.

**The light client on the server, beside the follower** (6 December,
20:47–21:09 UTC). A fresh directory with the decider's part of the key
set, seven files, 36 896 289 bytes, and the newest step file, step 118;
`sb replay-decide --latest` from a cold process each time, at `nice 5`,
each run labelled by the follower's processor share measured over the
five seconds before it:

| Follower | Host load (1 min) | Keys read | Step 118 accepted alone from the genesis | Wall clock | Resident |
|---|---|---|---|---|---|
| waiting (0 %) | 13.5 | 29.2 s | 4.16 s | 57.3 s | 243 MB |
| waiting (0 %) | 15.2 | 26.5 s | 5.06 s | 52.9 s | 243 MB |
| waiting (0 %) | 14.1 | 23.5 s | 3.31 s | 52.2 s | 243 MB |
| waiting (0 %) | 12.4 | 15.7 s | 1.89 s | 28.0 s | 243 MB |
| proving (268 %) | 4.0 | 31.8 s | 6.12 s | 57.3 s | 243 MB |
| proving (366 %) | 8.0 | 21.5 s | 4.41 s | 47.7 s | 243 MB |
| proving (168 %) | 7.9 | 27.8 s | 5.04 s | 52.6 s | 243 MB |
| proving (378 %) | 8.6 | 23.4 s | 6.28 s | 52.7 s | 243 MB |

Beside the proving follower the client reads its keys in **21.5–31.8 s**
and accepts the step in **4.4–6.3 s**; with the follower waiting and the
host under another project's load of 12–15, 15.7–29.2 s and 1.9–5.1 s.
The host's load decides as much as the follower does: the two groups
overlap, and no run here is on a quiet machine (the laptop's figures of
3 December, 8.3–8.6 s and 0.51–0.70 s, are the quiet ones). The wall
clock holds about twenty seconds beyond the two parts that the client
does not itemise. One process a run, four runs a group: ranges, not
distributions.

## Bitcoin Quantum public testnet, 7 December 2026: the cycle of the regtest drill, relayed and mined by others

The steps of the regtest drill of 4 December, on the public test
network of the same node (`/BTQ:0.6.0/`, chain `test`, genesis
`000000e99ba14ab7b5feb7f2f290931e22472a69714c7081a2c6fe82b0d48ee2`).
The network has no faucet; the coins (10 BTQ to a P2MR address of the
node's wallet, transaction
`b29ed9fa1631b67cd84da8ccd27276c5fc476beccf834ec2e0be4c9b740e72b6`,
block 15587) were sent by a member of that project's community at the
co-author's request. Variant A (`--family a-halo2`), witness carrier,
activation 15600, anchor depth 3, the dev boundary with the operator's
funding script as the vault; our node with six outbound peers and none
inbound, so every transaction below left through the peer-to-peer
network and came back in a block of the network's pool (coinbase tag
`Miningcore`). 14:19–14:34 UTC, blocks a little under a minute apart.

| Step | Height | Carrier | Size |
|---|---|---|---|
| the node's wallet funds the three wallets' P2WPKH scripts from its P2MR coin | 15597 | `bc7446cfd3702bb8e2c710b338cad3849d230fa1eb39d9561b4de318e7299e69` | 7 422 bytes |
| alice mints 30 000, the pair paid from her own coins | 15601 | commit `4e7024cfe4b081cf7d74ae30716c7cd6531e667e3afea186f7aa5c4586694523`, reveal `e43b0b6a02e23b312ee3f905a0102b5a9becc1d27bfa51d1496cdc2ef43e499c` | 235 + 344 bytes (153 + 171 vB) |
| alice pays bob 7 000, self-funded | 15607 | commit `b99dde1ab42458386e51d7eca788e01f20a8b05931235afc6c34a8d2de2de407`, reveal `4346f7318a65c3621826a8ba67529f661324d9a2542ebe8221aa5e8ab6abc165` | 235 + 5 177 bytes (153 + 1 356 vB; envelope 4 924 B) |
| bob pays alice 3 000, built with `--no-broadcast`; **the commit template funded and signed by the node's wallet from a P2MR coin under a Dilithium signature**, the reveal by `sb publish --reveal` | 15611, 15612 | commit `6ea9eaf53dab2735db88a657100b65eddd490c91b081f4e28d30a96afdd2389f`, reveal `56d3b3084056b5ee6ad1680e52d2b610b606cfb85f3b8bd4b5d6ad8d45b75807` | 7 372 + 5 177 bytes |
| alice withdraws 5 000 **to a P2MR address** of the node's wallet, given as `script:<hex>` | 15614 | commit `d6b9a5c9aad68abc6958780ad0d1f91a413775c0861b55ca944299b73b3b5b8a`, reveal `b5f2a03fe8fbd530b9c4bf8435679060d1648aa0ad0fe0a44ae246725d067a94` | 235 + 5 221 bytes (153 + 1 367 vB; envelope 4 967 B) |
| the operator's `payouts` pays the 5 000 from the vault | 15619 | `7dd5071685f88c4f6ec162987e0ce4bd60a8914080421bedfa8cdbf3d3aaf5de` | 235 bytes |

End state at 15620: *accepted 4, rejected 0; minted 30 000, burned
5 000, in the pool 25 000; vault backed; 0 pending payouts*; alice
21 000, bob 4 000; the node's wallet reports 5 000 sat received at
`tbtq1zv2cvvtl796zxfwfgqqkuwq60935q0tae454jmqngkqkyygwnp9dqcu69g2`
(script
`522062b0c62ffe2e8464b928002dc7034f2c6807afb9ad2b2d8268b02c4221d3095a`).
As on regtest the first `payouts` deferred the payment (the fee would
have left the vault 153 sat under the pool) and paid after a 2 000 sat
top-up of the vault script
(`f7928eb2a0861bfe9f46d371dc6efdf5a98c0ebfba7add9277d3a82ae7f77db9`,
block 15617).

What this adds to the regtest record, and what it leaves:

* **The witness carrier relays between the network's nodes and its
  pool mines it.** Each pair was in the first or second block after its
  broadcast, at our fee rate of 2 sat/vB by our count — the node's
  count of the same reveal is 401 vB for 5 177 bytes, so its own floor
  of 1 sat per its vB was cleared several times over. This is the
  question the local network could not answer. It is one pool and
  about twenty minutes of an idle network (blocks of a few
  transactions): nothing here says how the carrier fares when blocks
  are full.
* **The OP_RETURN carrier is refused here as on regtest.** A mint's
  89-byte envelope in an OP_RETURN output, funded and signed by the
  node's wallet, was put to `testmempoolaccept` and not broadcast:
  *scriptpubkey*, the same default (`-datacarriersize` 83).
* **The node's own fee estimate is far above its floor.** Its wallet
  paid 0.0547 BTQ for the 7 422-byte funding transaction at its default
  estimate (0.085 BTQ/kvB by `estimatesmartfee`, against a relay floor
  of 0.00001); with `fee_rate` 10 set by hand the 7 372-byte commit
  cost 5 900 sat and was mined in the next block. A post-quantum input
  is about 7.2 KB whatever the fee; at the estimate's rate that one
  transaction cost what some 1 800 of our transfer pairs paid here.
* **One gap in our CLI.** `profile-new --network testnet` of variant A
  refused the operator's shielded address (*operator address is for
  Signet, profile is Testnet*): testnet and signet share the address
  prefix, the decoder names signet, and this one check compared the
  networks exactly where every other compares the prefix. The run used
  `--network signet` (the funding addresses are `tb1…` either way and
  were paid by their scripts); the check now compares the prefix, with
  a unit test.
* **The payout spent a coin the vault ledger does not hold.** The
  operator's funding script, which is the vault, had been paid 300 000
  sat at 15597, before the activation height; replay's ledger starts at
  the activation and never saw that coin (hence *vault 30 000* above
  and the deferral, with 330 000 on the script). `payouts` then chose
  it as the input. The destination was paid and the change returned to
  the vault script, where the ledger counts it as a funding (*vault
  326 847 sat in 3 unspent outputs*), but a transaction that spends no
  output of the ledger is not a spend to it, so it shows **no release
  for the burn**: this deployment's `status` will report the burn
  overdue after a day of blocks though it was paid, and an operator
  restored without the wallet file would pay it again. The same
  happened unnoticed with the first payout of the regtest run (its
  second spent the first's change, which the ledger held, and shows as
  a release). `payouts` of both families now spends
  only coins the ledger holds and defers otherwise, saying why
  (`docs/BOUNDARY.md`, "Supply"); the end-to-end test of variant A
  carries a larger coin from before the activation and checks it stays
  unspent.
* The address prefixes differ as before (`tbtq1…` for `tb1…`): the
  wallets' funding addresses were re-encoded for the node's
  `sendmany`, the withdrawal took the script. Two changes so that
  neither needs a hand: `address` now prints the funding script
  beside the address, and `payouts` names a destination Bitcoin has no
  address for as `script:<hex>` (it printed the P2MR output above as
  `tb1z…`, an address no node of that chain takes). The carriers' own
  keys are still secp256k1, as noted for the regtest run.

## Bitcoin Quantum public testnet, 8 December 2026: a P2MR output spent by a signature made outside the node

What a wallet of ours would have to do to hold and spend this chain's
post-quantum coins itself, instead of asking the node's wallet
(`POST-QUANTUM.md` §5.2, "Funding the carriers"). Read from the node's
source at the tag `v0.6.0-testnet` and then checked on the network;
no code of this repository changed and none was added.

What the source says (`src/script/interpreter.cpp`,
`src/crypto/dilithium/`):

* The signature is **ML-DSA-87 of FIPS 204** under the older name
  Dilithium5: the reference implementation of pq-crystals with the
  standard's context string; the node signs deterministically and
  verifies hedged signatures as well.
* A P2MR output is witness version 2 over a 32-byte Merkle root of a
  script tree, with **no key path**: the witness is the stack, the leaf
  script and a control block of one byte plus the path (`c1` for a
  single leaf; no internal key). The default leaf is
  `<2 592-byte key> OP_CHECKSIGDILITHIUM` (opcode `0xbb`), 2 596 bytes.
* The message signed is **the signature hash of BIP 341 for a script
  path, unchanged** (leaf hash, key version 0), with one difference:
  the hash-type byte is mandatory, so a signature on the stack is
  4 627 + 1 bytes and "all" is written `0x01`. ML-DSA signs those 32
  bytes with an **empty context**.
* The network's rule that Dilithium spends must be P2MR is not
  scheduled on this testnet; P2MR itself is always on.

What was checked:

| Check | Result |
|---|---|
| The node-signed commit of 7 December (`6ea9eaf53dab2735db88a657100b65eddd490c91b081f4e28d30a96afdd2389f`): leaf hash, signature hash and signature recomputed outside the node (rust-bitcoin's `taproot_script_spend_signature_hash`; crate `fips204` 0.5.0) | leaf hash equals the witness program; signature hash `0526615b24078c77e2c9d3791d64d4117ad7e19d8c69d383f313c308769a02bb`; the signature verifies with the empty context, and neither with another message nor with a non-empty context |
| A P2MR address computed outside the node from a fresh ML-DSA-87 key, then put to the node's `verifymessagewithdilithium` with the key | *true*: the node rebuilds the same address from the key |
| 0.05 BTQ sent to that address, then **spent by a transaction built and signed outside the node** (crate `ml-dsa` 0.1.2, deterministic, empty context; one input, one output back to the node's wallet, fee 6 000 sat) | `testmempoolaccept` *allowed* (7 329 bytes, 547 vB by the node's count); mined in block 17276 as `8481ef3d813f3417c8be571243c38adaca64d874514587b4e4f87f1aa77b6a7a` (funded by `252a061893e53890afe2ecf7ecc732f0a798ad998544e8a2e06a441f1ec0bef6`) |
| Signatures of two independent Rust crates over a message, by the node's message rule (context `BTQ-DILITHIUM-MSG-V1`), and a transaction-style signature under that rule | the two accepted, the third refused |
| The node's PSBT calls on a P2MR coin (regtest): `walletcreatefundedpsbt`, `walletprocesspsbt`, `finalizepsbt` | the P2MR fields are filled (leaf script, control block, Merkle root; types `0x19`–`0x1b`), signing twice gives the same bytes, the final transaction is accepted |

What it shows: a P2MR coin of this chain can be held and spent with
rust-bitcoin's own signature-hash code and a FIPS 204 crate, nothing
of the node's. For this project that is the size of the step from the
node-funded mode to a funding wallet with post-quantum keys: a key
type, a leaf and a control block, one extra byte on the signature; no
new hash. It is not built here. What it does not show: the carrier
itself in a P2MR leaf. The node runs P2MR leaves as tapscript, so the
envelope's script should fit beside `OP_CHECKSIGDILITHIUM` as it fits
beside `OP_CHECKSIG` today, at about 7.2 KB more per reveal; that is a
reading of the code, not a run.

## Public signet, 15 December 2026: the README's demo with the published binary (deployment `signet-dev-3`, activation 335320)

The command line as a newcomer gets it: `sb 0.1.0-pre.1` installed with
`cargo install shbtc --version 0.1.0-pre.1 --locked` on the laptop, the profile
`deployments/signet-dev-3.json` downloaded from `main` (48d675f), the default
chain source (mempool.space's Esplora) and the default fee rate of 2 sat/vB. Two fresh wallets, alice and
bob; alice's funding address received 67 180 sat in two payments
(`102e61dcece9b79a05d382b9aff2ed39de3fb61000ed09d2857b745b7832fe68`, 66 180, and
`11bfb52870009f76575b1dba69c21fdb758e398e886a00a7936539289b33d975`, 1 000). A `sync`
from the activation height took a few seconds.

| Step | Height | Carrier | Size | Fee |
|---|---|---|---|---|
| alice mints 20 000 (89-byte envelope; 20 000 to the vault) | 335321 | `49a5db36592b97dc17737a2ca8ee94ab8781413eb23a6558ee2840236b9cd725` | 242 vB | 484 |
| alice pays bob 5 000 shielded, change 15 000 (700-byte envelope, anchor 335321) | 335323 | `c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff` | 825 vB | 1 646 |

Both envelopes were accepted (2 events, 0 rejections). Bob's scan found one note
of 5 000; alice's showed the minted note spent and her change of 15 000. Replay's
supply line: minted 20 000, burned 0, in the pool 20 000; the vault holds 20 000
in one output against the pool's 20 000, backed.

`sb mint` took 5.3 s; `sb send` took 9.9 s, loading the proving parameters and
proving included.

What the transfer shows on the chain: one input, alice's fee coin (the mint's
change, `tb1q30elege28wxz83ekxyvlw3u54avgctjn6yjxpj`, 45 696), a 704-byte
`OP_RETURN` (the 700-byte envelope and its push) and the fee coin's change
(`tb1q6dg2fm88wdalm0qwxgj4x83lfwlktkchfytack`, 44 050). Neither bob, nor the 5 000,
nor which note was spent. The fee coin links the transfer's carrier to the mint's
at the Bitcoin layer, as self-funding does (`BOUNDARY.md`, "Fee funding"); the
mint itself is public by design: 20 000 to the vault from alice's funding address.
