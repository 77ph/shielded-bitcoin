# Roadmap

What this implementation has done, what it does next, and in what order.
The next directions are taken from the paper's own "Future Work" (§22):
each one below names the section it comes from.

## Purpose and scope

This is an independent implementation of *Shielded Bitcoin: Private
Transfers on the Bitcoin L1* (alloc-init, September 2026), written to be
read and run: code, tests, and runs on test networks. It is not a product
and no mainnet deployment is planned. Organisational steps that a real
deployment would need (an independent audit, a parameter ceremony with
independent participants) are recorded as conditions in the documents
and rehearsed as scripted drills, not performed. Everything else, from
the transfer relation to the deployment layer the paper leaves open, is
built, tested, and run on signet.

## Done

| Area | Paper | State |
|---|---|---|
| Transfer layer: notes, keys, encryption, leaves, nullifiers, envelope, `h_body`, note tree | §5, §6, §9, §12, §13, §A | profile v0.2 (`PROFILE.md`), test vectors regression-locked |
| Transfer circuit, Groth16 over BLS12-381 | §14, §B | 84 427 constraints, 18 public inputs (`v_burn` since 3 December 2026), prove ≈ 1.5 s |
| Deterministic replay: carrier rule, acceptance order, anchor window, checkpoints, reorgs | §8, §11, §15, §A.4–A.7 | Bitcoin Core RPC, Esplora, Electrum (pinned TLS) sources; JSON or PostgreSQL state |
| Wallet: scanning, recovery, selection, anchor policy, locks | §10, §16, §C | encrypted wallet files, CLI |
| Development boundary: custodial mint and redeem by a proven burn (since 3 December 2026; payout memos before) | outside §22.3 | dev-only, documented in `BOUNDARY.md` |
| Fee funding: fresh addresses, external funding of unfunded carriers, sponsored relayer | §20.5, §22.3 | three models, each with who pays, what it sees, what happens when it is down |
| Verified sync from an indexer: carriers with BIP 37 proofs, root claims checked | §22.2 (the "verify an indexer's response" option) | `sb serve`, `--chain light:`; the succinct replay proof followed on 29 October (below) |
| Parameter ceremony: BGM17 phase 1, key derivation checked against arkworks, phase 2, beacon, import of public powers-of-tau transcripts | §A.1 | `sb ceremony`, drills with real beacons, `CEREMONY.md`, `REVIEW-CEREMONY.md` |
| Static build, CI with coverage gate | — | runs on the server's older glibc |

Runs: private signet, public signet, verified sync, ceremony drills, all
in `RUNS.md`.

## Done since (29 October 2026)

| Direction | Paper | State |
|---|---|---|
| Atomic swap between a shielded note and transparent Bitcoin through `h_aux` and a P2WSH HTLC | §22.5 | `SWAP.md`, extension circuit (SHA-256 in circuit), kind `0x03`, `sb swap` / `sb htlc`, both endings run on the private signet under Bitcoin Core, reviewed (`REVIEW-SWAP.md`) |
| Witness-carried envelopes, a separate deployment profile | §22.1, §A.4 | `WITNESS-CARRIER.md`, commit-and-reveal publisher through all three fee models, indexer rule, measured on the private signet, reviewed (`REVIEW-WITNESS-CARRIER.md`) |
| Fee-unlock vault as a development scaffold | §20.5, §22.3 | `FEE-VAULT.md`, `sb fee-vault`, deterministic release rule and ledger, backing guard, reclaim, run on the private signet with both endings and every refusal, reviewed (`REVIEW-FEE-VAULT-IMPL.md`) |
| Publication privacy and wallet policy | §22.3, §20.6 | `PUBLICATION.md`: a SOCKS5 proxy for every outbound connection, a separate publication route, delayed broadcast within the window, a shared anchor depth per deployment, random change placement, the residual surfaces named; tested against an in-process proxy, run on signet through an SSH forward, reviewed (`REVIEW-PUBLICATION-IMPL.md`) |
| Succinct replay proofs | §22.2 | `REPLAY-PROOF.md`: the completeness result (enumeration cannot be proven short of every raw transaction), the batch circuit over an indexed nullifier tree and a root tree (≈ 217 000 constraints per slot, measured), batched verification, the recursion frontier measured on a two-chain (155 000 constraints per native level); `sb prove-batches` and the `proof:` light client, run on signet (245 blocks, 110 KB against 35 MB); reorganisations on the client's side end to end on the fake chain; reviewed (`REVIEW-REPLAY-PROOF-IMPL.md`) |
| Fuzzing of the code that reads untrusted bytes, both families: envelopes, the carrier rules over scripts and transactions, the replay proof's wire and the prover's files, the codecs, the deployment and state files, the HTTP request line, the two indexers over generated chains with reorganisations, and the two wallets scanning events an adversary shaped (`fuzz/`, libFuzzer, in CI from committed seeds); property tests of the trees, the envelopes, the carrier rules and the wire (`proptest`, in `cargo test`) | robustness | `fuzz/README.md`: fourteen targets with their invariants; found and fixed on 21 November 2026 an allocation sized by a count on the wire (the light client's step reader and the prover's state reader aborted on 8–14 bytes), the decider's unchecked column lengths, an all-uppercase address refused, a tapscript chunk over the 520-byte push limit accepted by the witness carrier rule |
| Variant A, the paper's protocol without a trusted setup (Halo 2 over Pasta), a separate family beside the paper implementation | beyond §22 | `VARIANT-A.md`, `PROFILE-A.md` (a-0.5), `TEST_VECTORS-A.md`, the `sba-*` crates reached through `sb`, run on public signet on the witness carrier (1 November); the accumulated replay proof `REPLAY-PROOF-A.md` as the crate `sba-replay` with `replay-prove` / `replay-decide`, reviewed (S7, 10 November, recorded in the study), run over ten blocks on the private signet and following public signet live since 11 November (`signet-a-2`; `signet-a-3`, from its own genesis, since the burn statement of 3 December); the deployment's transfers carried in steps and the newest step decided from the genesis by a client holding the keys alone, 17 November, and with the decider's own 35 MB of keys — no proving key — in tens of seconds and a quarter of a gigabyte, 24 November (`RUNS.md`) |

## Next

The aim now is to exhaust the paper's §22: every item ends either as an
implementation run on a test network, or as a demonstration, with
numbers, that it cannot be implemented at present (or that nobody knows
how). `REMAINING.md` §4 records where each item ends. The owner's
post-quantum thread comes after that.

Variant A, the paper's protocol without a trusted setup (Halo 2 over
Pasta), as a separate profile beside the paper implementation: decided
30 October 2026, study and measurement first (`VARIANT-A.md`, slices S1–
S6 with gates; S1 done the same day: k = 14, 4 416-byte proof, 2 s
proving, the gate met; S2 `PROFILE-A.md` and S3 `sb-common` 30 October;
S4, the variant's crates and the `sb` dispatch, and S5, the run on
public signet on the witness carrier, 1 November; S6, the review, in
the 3 November batch; the accumulated replay proof studied the same
day, `REPLAY-PROOF-A.md`, and on 4 November one transfer proof verified
entirely in two circuits over the Pasta cycle, the step `T` designed;
on 5 November the recursion loop closed and the batch relation built;
on 10 November the recursion became the crate `sba-replay` with a
prover and a decider, and one key set carried a chain of three blocks
on the server — `REPLAY-PROOF-A.md` §3.8; the S7 review of all of it
was made on 10 November and is recorded in the study, §3.6 and §3.8),
code second; the rules for post-paper variants in one repository are
`VARIANT-A.md` §6. Since then: the chain prover and decider in the CLI
(`replay-prove`, `replay-decide`), the chain's state and its keys on
disk between runs, the chain run over ten blocks on the private signet
and following public signet live since 11 November, a reorganisation
survived, steps over block ranges (`RUNS.md`, `REPLAY-PROOF-A.md` §3.8–
3.9); on 17 November the deployment's transfers on `signet-a-2`
carried in steps and the newest step decided from the genesis by a
client holding only the keys (`RUNS.md`); the split transcript not
adopted as profile a-0.4 (the owner, 11 November; `REPLAY-PROOF-A.md`
§3.6, §4); on 3 December the burn statement (profile a-0.5) and a
third deployment, `signet-a-3`, from its own genesis, its first burn
paid under the backing rule (`RUNS.md`). What remains there is the S7
review document on its audit branch; then the owner's post-quantum
thread (ruling of 10 November: it
waits until every earlier item here is finished). §22 itself is
exhausted as of 29 October 2026: the three items that could not be
implemented end in `REMAINING.md` as demonstrations with numbers
(smaller proof systems, certified-recipient lineage, the PIPE-based
boundary), with the conditions under which each reopens; `REMAINING.md`
§4 maps every item of §22 to where it ends.

## Completed directions, as planned

### 5. Succinct replay proofs (§22.2)

`REPLAY-PROOF.md`: replay written as a relation; the three questions
inside the paper's one (correctness of the state transition,
completeness of the envelope list against the Bitcoin block,
succinctness over history); the completeness result (Bitcoin commits to
nothing a proof could be made against short of every raw transaction,
so an indexer's enumeration stays trusted or full blocks are needed);
a batch circuit over an indexed nullifier tree and a root tree with
batched verification of the transfer proofs, measured; the recursion
frontier (one native level on a two-chain, measured; none beyond
without a cycle or folding); the indexer's proven blocks and the light
client that syncs from them, run on signet.

### 4. Publication privacy and wallet policy (§22.3)

The two surfaces the paper leaves to a deployment: what the network sees
of a carrier before it is in a block, and what a wallet's choices
(arity, change placement, anchor selection, timing, retries, fees) say
about it. Built as `PUBLICATION.md`: one proxy for everything outbound,
a separate publication route, a delay bounded by the window, the anchor
depth as a deployment policy, random change placement; and an explicit
list of what no option hides, the proxy as a vantage point among them.

### 3. Fee-unlock vault (§20.5, §22.3)

The paper's intended fee model: the user proves authorization to a fee
vault whose Bitcoin liquidity is reserved for that user's publication
costs, the vault releases the Bitcoin that funds the carrier, and
fee-paying capability is derived from metaprotocol state instead of the
user's transparent wallet cluster. The paper makes the vault PIPE-based
and asks for its own leakage analysis.

What gets built (`FEE-VAULT.md`): a development scaffold of that vault in
the same sense as the development boundary of `BOUNDARY.md`: the release
rule is enforced by the operator's code where a PIPE covenant would
enforce it. A reservation is a shielded note to the vault whose `rseed`
commits to an authorization key; a draw is a signed request naming the
envelope to publish and the most it may cost; the vault's rule is
deterministic (accepted deposit, valid signature, valid envelope, fee
within credit) and the ledger it keeps never releases more than was
deposited; a reclaim path returns unspent credit by the same rule. The
document states what the operator can and cannot do, what the covenant
would replace, and the leakage of the model next to the three existing
ones. Acceptance: the document reviewed, tests at every layer, a signet
run with a funded draw, a refused one and a reclaim in `RUNS.md`.

### 1. Atomic swap between a shielded note and transparent Bitcoin (§22.5)

The paper reserves a commitment slot `h_aux` in every note leaf, fixed to
`aux_null` in the base profile, as the binding point for extensions, and
names one motivating example: an atomic swap between a shielded note and
transparent Bitcoin, mediated by a liquidity provider and a standard
Bitcoin HTLC, where a hash-lock committed in `h_aux` and the HTLC share
one secret. HTLCs are the primitive Lightning is built on, so this is the
natural bridge story towards that audience.

What gets built:

* **An extension profile** (`SWAP.md`, normative for the extension, the
  base profile unchanged): a *locked note* whose `h_aux` commits to a
  hash-lock, a refund key and a refund height; an extension envelope kind
  carrying the per-output `h_aux` values the replay needs to derive the
  leaves (the base rules say the slot is not serialised, so the extension
  publishes it in its own format, as §22.5 prescribes); the extended
  transfer relation, which opens `h_aux` for every locked input and
  authorises the spend either by the owner with the preimage or by the
  refund key once the anchor height has passed the refund height.
* **The binding between the two hash contexts.** The circuit works in
  Poseidon over `Fr`; the HTLC works in SHA-256 (or HASH160) over bytes.
  The paper speaks of an *off-chain binding proof* that ties both to one
  preimage. The plan is a separate proof, exchanged between the parties
  and never published, that `h_aux` and the HTLC's hash-lock open to the
  same secret; the alternative, SHA-256 inside the transfer circuit, is
  measured and rejected or adopted on numbers (constraint count, proving
  time, key size), not by assumption (adopted: the extension circuit
  computes SHA-256 in circuit, `SWAP.md` §13).
* **The protocol run**: a liquidity-provider role (`sb lp`; built as the
  two sides of `sb swap` and `sb htlc`) and the two
  client flows, swap out (shielded → transparent) and swap in
  (transparent → shielded), with an HTLC on signet, timeouts on both
  sides, and the four endings exercised: both claim, both refund, and the
  two mixed cases that must be impossible.
* **Honest limits**: a locked note is visible as such (the extension kind
  and the published `h_aux` are public), so swaps form their own
  anonymity set; the liquidity provider learns what any swap counterparty
  learns; the extension needs its own trusted setup, rehearsed with the
  existing ceremony tooling.

Acceptance: the extension profile, tests at every layer (circuit blocks,
envelope codec, replay of both kinds in one deployment, wallet flows), a
signet run with a real HTLC in `RUNS.md`, and the auditor's pass.

### 2. Witness-carried envelopes (§22.1)

The base profile publishes the 700-byte envelope in one OP_RETURN output,
which costs full weight and depends on relay policy for large data
carriers. The paper names the alternative: envelope bytes in witness data
at about a quarter of the weight, through a two-transaction
prepay-and-reveal flow with its own standardness assumptions. Per the
paper this is a separate, non-interoperable profile, not an option.

What gets built: a second carrier rule in the indexer (the reveal
transaction's witness), the two-transaction publisher in the wallet with
the fee-funding models reused, a deployment on signet alongside the
OP_RETURN one, and measurements of weight, fees and confirmation
behaviour side by side, recorded in `RUNS.md`.

### Closed without implementation, with numbers (`REMAINING.md`, reviewed: `REVIEW-REMAINING.md`)

* Peg-in and peg-out through PIPEs v2 (§20.4, §22.3; ePrint 2026/186):
  the only WE instantiation its authors consider implementable needs
  ≈ 338 TiB per key release, has no implementation, rests on a
  heuristic security claim, and releases a key once (`REMAINING.md` §3).
* Proof systems with smaller proofs (Polymath, Pari; §22.1): 16–32
  bytes per envelope, ≤ 3.9 % of the carrier, against a new
  circuit-specific setup without a published ceremony, a different
  security model and, for Pari, no zero knowledge as published
  (`REMAINING.md` §1). The standard arity with padding is implemented
  (the profile's fixed 2-in-2-out).
* Opt-in certified-recipient lineage (§22.4, §D): needs unbounded
  recursion, which BLS12-381 does not have natively (no cycle; its
  2-chain partner BW6-767 has no FFT-friendly prover, measured), costs
  0.7–7.8 M constraints per step on the alternatives, multiplies every
  envelope's weight by 1.5–22, and presupposes the boundary above
  (`REMAINING.md` §2) — on the paper's curve; variant A, on the Pasta
  cycle, reopens the question (`VARIANT-A.md` §7), as a study first.

### A thread of the owner's own

A post-quantum variant of the transfer relation: what the profile would
have to change to prove the same statement with a hash-based proof system
(no pairing, no trusted setup), and what it would cost in proof size on
Bitcoin. A study first, code second. The study is `POST-QUANTUM.md`
(30 October 2026): the six quantum-exposed surfaces of the profile, the
proof-system landscape with carrier arithmetic, and the taxonomy of
post-quantum Bitcoin efforts; its recommendation is a measured
hash-based variant (B) together with the post-quantum encryption
analysis (C), no Halo 2 detour, and a drill on a post-quantum testnet
as the venue question's only testable form.

### Ideas noted, not scheduled

* **OP_CAT (BIP-347) and the boundary.** A covenant opcode is the
  reopen condition `REMAINING.md` §3.5 names for the PIPE-free
  boundary: with OP_CAT the fee vault's release rule and a
  rate-limited custody vault become script covenants (vault and
  recursive-covenant examples exist), hash-based one-time signatures
  become expressible (`POST-QUANTUM.md` §5.1), and a Circle STARK
  verifier in script exists as building blocks
  (`Bitcoin-Wildlife-Sanctuary/bitcoin-circle-stark`), which would make
  a variant-B STARK proof verifiable on chain for a trust-minimised
  peg-out. Test venues: the signet with OP_CAT (Bitcoin Inquisition),
  CatNet, Fractal. Not part of variant A; a boundary direction for
  after it (owner's pointer: `sCrypt-Inc/awesome-op-cat`, 30 October
  2026).

## Not planned

An independent audit, a ceremony with independent participants, a
mainnet deployment. They stay in the documents as the conditions any
value deployment would have to meet.
