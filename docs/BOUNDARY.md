# Development boundary (non-normative)

The paper leaves peg-in and peg-out to a separate PIPE-based treatment
(§20.4, §22.3). Until that exists, test deployments of this implementation
use a **custodial development boundary** so that value can enter the shielded
layer at all. Nothing here is part of the transfer protocol; a deployment
profile without a `boundary` section rejects every mint.

**Never hold real value with this boundary.** The vault is a single key held
by the deployment operator.

## Mint (kind `0x02`)

A mint is a carrier transaction that

1. pays exactly `v` satoshis to the deployment's vault `scriptPubKey`, in
   exactly one output, and
2. carries a mint envelope in its single OP_RETURN (that is the base
   profile's OP_RETURN carrier; a witness deployment, `WITNESS-CARRIER.md`,
   carries the same bytes in the reveal's tapscript, and its unfunded
   template is the commit output):

```
"btc" 0x01 0x02 0x00 ‖ v (u64 LE) ‖ d (11) ‖ rseed (32) ‖ pk_d (32)      = 89 bytes
```

Replay (after the ordinary carrier and parse checks):

* `h_body = H_body(const_salt ‖ mint_bytes)`;
* `v` must equal the vault output amount;
* `(pk_eph, ct_note) = Encrypt((v, d, rseed), pk_d)` is recomputed
  (invalid `d` → reject);
* `leaf = PH(T_LEAF, const_salt, h_body, 0, pk_eph.x, pk_eph.y, c_0, c_1, tag, 0)`
  is appended; no nullifier is published.

The minted note is an ordinary note: its creation fields are the mint's
`h_body` and output index 0, and the standard transfer circuit spends it.
The plaintext is public, which is acceptable for a boundary event (§20.4);
every later transfer of that value is private. In the replay proof
(`REPLAY-PROOF.md` §4.2) the mint's slot carries `v` as its public value,
so a proof client sees what entered the pool as the full replayer does.

## Redeem (kind `0x04`)

A redeem is a **burn**: an envelope of kind `0x04` whose body is the
transfer body of `PROFILE.md` §7.1 (under kind `0x04`) followed by the value
that leaves the pool and the script that is to receive it:

```
transfer body (kind 0x04) ‖ v_burn (u64 LE) ‖ len (1 byte, 1..=34) ‖ scriptPubKey ‖ zero padding to 34 bytes
```

The body is 43 bytes longer than a transfer's and the parse is strict: a
length outside `1..=34` or a non-zero padding byte rejects the envelope, and
a parsed body re-serialises to its bytes. `h_body` is over the whole burn
body, so the kind, the value and the script are under the proof's binding,
and `v_burn` is the last public input of the transfer statement
(`PROFILE.md` §8.1): the circuit enforces `v_in = v_out + v_burn` with
`v_burn` range-checked to 64 bits (§8.3 blocks 6–7). Replay runs the
transfer's acceptance order (`PROFILE.md` §11) over the base body and
verifies the proof under the statement it derives from the published
envelope — `v_burn = 0` for a transfer or a swap, the body's `v_burn` for a
burn — so a kind cannot be relabelled after proving, and a burn of nothing
is rejected (`burn: nothing leaves the pool`). The accepted event records
the value and the script; the outputs (the withdrawer's change, normally)
are ordinary notes. Variant A carries the same 43 bytes after its own body
(`PROFILE-A.md` §7).

The operator wallet (`sb payouts`) reads the accepted burns from the replay
state, pays `v_burn` to the script from the vault key once the carrier is
`K_min` blocks deep, and records the payout under the carrier's txid and the
burn's `h_body`, so that it is never made twice — not even for the same
envelope re-published under another carrier after a reorganisation. A burn
below the dust limit is recorded as refused and never paid; `sb withdraw`
refuses to build one, and refuses a destination script longer than 34 bytes
(every standard address fits).

**What is bound, and what is not.** The destination and the amount are
inside the proven envelope: a publisher that rewrites either (a relayer
redirecting the payout to its own script, say) publishes an envelope whose
proof no longer verifies, and replay rejects it. What a publisher can still
do is withhold the envelope, which it could do anyway. What the proof does
**not** do is make the operator pay: the vault is a single key, and the
release is the operator's code honouring the ledger (`REMAINING.md` §3; a
covenant or a PIPE-based lock would replace exactly this step and nothing
else). Until 3 December 2026 a withdraw was a transfer to the operator's
shielded address with a payout memo in a second OP_RETURN, bound to the
operator's output note through its `rseed`. That bound the destination to
the note but left the value in the pool as the operator's note, so the
supply never shrank and the memo stayed outside the statement; the burn
replaces it. The indexer still records a carrier's `"sbx"` OP_RETURN memo
next to the event as opaque carrier data, never part of replay, and
nothing pays on it.

## Supply

Let `M(h)` be the sum of the accepted mints' values up to block `h` and
`B(h)` the sum of the accepted burns' `v_burn`. By the circuit's value
conservation the pool's unspent notes sum to exactly `S(h) = M(h) − B(h)`
(`sb status` prints the three numbers). A deployment is **backed** at `h`
when the vault's unspent value `U(h)` is at least `S(h)`: every mint added
its value to both sides and every honoured burn removes `v_burn` from
both, so only a payout that replay did not call for — one for a burn it
never accepted, or a second one for the same burn — can break the rule.
The payout dedup above is the operator's half of it; replay checks the
rule rather than trusting it.

A full replay (one that reads whole blocks; a light source marks the
ledger **partial**, and a partial ledger backs nothing) keeps a **vault
ledger** beside the note tree. Every output on the vault script is a
funding, whatever carried it. Every transaction spending one is a
**spend**, classified output by output against the burns owed — the
accepted burns the chain shows no release for, in acceptance order: an
output whose script and value are exactly a pending burn's is that burn's
**release** (once each; a second output of the same shape is not), an
output back to the vault script is change, never a release, and anything
else is **unaccounted**. A spend with an unaccounted output is a
**breach**. The ledger rolls back with the blocks it was read from, the
Postgres store keeps it, and `U(h)` is its unspent value.

"The vault script" is a **chain of scripts**. The profile names the
first; a spend of vault coins that carries exactly one **succession
mark** — a zero-value `OP_RETURN` output whose data is the tag
`sb/vault/next` followed by a scriptPubKey not yet in the chain — and
pays exactly one output to that script adds the script to the chain, as
its current member, from that spend on. That output is change; anything
else about the spend classifies as above. (Change is decided before
a release: a burn whose payout script is a script of the chain would
never show as released, so `sb withdraw` refuses every script of the
chain as a destination, as it refused the vault's before.) A mark that spends nothing of
the vault, two marks, a mark for a script already in the chain or one no
output pays name nothing, and the outputs classify as without it (so a
payment to an unknown script stays unaccounted). Every script of the
chain funds the vault and is spent from it: a deposit to a retired one
still counts, and a mint may pay any of them, though `sb mint` pays the
current one. The chain shrinks with a rollback of the spend that grew
it. The mark is read in a transaction that is not a carrier; the
indexer's API serves a block's successions beside its carriers, with
the same proof of position, so that a proof client (a light replay,
whose ledger is partial and backs nothing) follows the chain of scripts
and accepts the same mints as a full one. `sb payouts --succeed` makes the succession to a fresh receive
address of the operator wallet, in the first payout's change or, with
nothing pending, by moving every coin; `sb status` prints the chain once
it has two scripts. This is the rule a key with a bounded number of
signatures needs: the next key's script enters the chain in a spend the
current key signs, before the current key runs out
([`POST-QUANTUM.md`](POST-QUANTUM.md) §5.1h, §5.1k). The vault is still
one operator: a succession is the operator's own act, and the chain
makes it visible rather than preventing a dishonest one (a successor the
operator does not control shows as a breach at its first spend).

**The vault's scheme.** By default the chain's scripts are P2WPKH
addresses of the operator wallet's fee wallet, signed as today. A profile
whose boundary says `"vault_scheme": "shrincs"` keys the vault instead
with the operator wallet's SHRINCS keys under the drafted rules
([`POST-QUANTUM.md`](POST-QUANTUM.md) §5.1h, §5.1k; `crates/sb-shrincs`):
the `n`-th key is `sb/v1/vault/shrincs/<n>` from the wallet's seed, a
tree of 16 leaves, and its script is the single-leaf P2MR output of
`<48-byte key> OP_CHECKSHRINCS`, which only a node of those rules accepts
(`sb vault-key` prints the first for `profile-new --vault-script`). A
payout spends the current key's coins with one leaf each, **reserved in
the key's state file before the signature is made** and never moved
back, so that a crash between the two loses a leaf and never reuses one.
The state (`<name>.vault-pq.json` beside the wallet file: the current
key's index, the leaves reserved, a signed succession not yet in a
block) is a file of its own, written only by `sb payouts` under its lock
(taken before anything is read) and never lower than it holds, so that
no other command's save of the wallet can hand a reserved leaf back.
The state file is part of the wallet for a backup or a move: once it
exists, the wallet file's own field from before the file is written as
the key exhausted, so a wallet file restored or moved without its state
file signs nothing with a leaf and recovers through the stateless half
(`sb payouts --succeed --recover`; #69).
Every check that can refuse or defer a payment — the coins against the
amount and the fee, the succession's change, the backing rule — comes
before the reservation, so a payment that never goes out uses no leaf.
`sb payouts --succeed` hands the vault to the next key's script and
moves **every** coin there (one leaf each while the key has leaves
left, the leaves to the largest coins and the rest through the
stateless half; a payout may ride on it), after which the counter
starts at zero for the new key; the signed succession is kept with its
bytes, sent again at each run (not by a recovery, which is the
operator's word that it will never confirm, and which puts a payout
that rode it back among the pending, to be paid from the new key) and,
until the chain shows it, a run is told to wait rather than to recover. Two refusals keep the
state honest: a payment that would need more leaves than the key has
left (`--succeed` always fits, the recovery signs with none), and a
wallet whose counter is below what the chain's
stateful signatures under the current key show (the ledger reads the
leaf each spend used off its witness, its depth and its index, so the
bound is exact to the leaf and an honest wallet at its last leaf is not
refused) — a restored or copied wallet, whose counter cannot be trusted.
The files are written to a temporary name, flushed to the device and
renamed, the directory flushed after them, so that a reserved leaf
survives any crash that follows its signature. Both refusals point to
`sb payouts --succeed --recover`: every coin moves to the key after the
one the chain shows as current (not the one the wallet's state names, so
a copy from before a succession recovers too) through the key's
stateless half, once, and nothing pending is paid until the next key
does. Coins on a retired key's script (a late deposit) are spent through
its stateless half as well, since the wallet keeps no counter for it. A
reorganisation that drops a succession's block after the state has
moved to the new key leaves the chain at the old key and the state at
the new: the next run refuses to sign statefully (the mismatch above)
and the recovery sweeps the old key through its stateless half to the
new key once more; the old key's leaves the dropped succession used are
never used again, since only the stateless half can spend a key the
state has moved past, and whichever of the two successions confirms
leaves the state consistent with the chain; a state that had already
moved past the dropped succession's key keeps that key and its counter,
and the coins move to it. The counter bound the signer reads off the
chain counts the mempool's spends of its key as well as the blocks',
is read only with the ledger's last block the chain source's by hash
and height, asks the publisher's node about every unspent output of
the key's script and counts every spend that node knows in its
mempool or its blocks, and treats an answer the node cannot give
completely as a refusal, so a copy of the wallet from
before a payout (a backup restored, a standby started), whether that
payout waits in the mempool or sits in a block the copy has not read,
is refused rather than signing the same leaf again; a copy whose node
has not seen the spend is the operator's network to answer for, and
since the mempool half of that bound is one node's view, a run whose
publisher (`--publish-via`) is not the chain source's node is refused
unless `payouts --accept-publisher-view` says, for that run, that the
operator accepts that view; the flag writes nothing down and makes
nothing safer. The ledger's rules above are the
same whatever the scheme; the scheme decides only who signs and how.

The rule gates the two places value moves:

* `sb payouts` pays a pending burn `v` only while nothing halts — no
  breach, no partial ledger, `U ≥ S` — and `U − F − v − fee ≥ S`, where
  `F` is what this wallet has signed and the chain does not show yet (the
  **in-flight** reserve: a payout is recorded with its outflow and its
  signed bytes before it is broadcast, and re-broadcast until the chain
  confirms it). The payment spends the vault's coins alone — those the
  ledger holds: a coin on the vault script from before the activation
  height, or change not replayed yet, is outside `U`, and a payment from
  it would show no release, so with no other coin the payout is deferred
  — and returns the change to the vault script, so the ledger sees
  exactly one release and `U` falls by `v` and the fee; the fee wallet's other payments never
  spend the vault's coins. One run at a time per operator wallet (a lock
  file in the data directory). A burn the ledger already shows released is
  not paid again whatever the operator's file says; one below `S + fee` of
  cover is deferred, so the operator funds the vault beyond the pool's
  value by what the fees will cost.
* `sb mint` refuses while anything halts: no value enters a vault that
  does not hold the pool's, or whose operator released what no burn
  called for. A proof client cannot read the ledger and does not mint.

A breach is sticky: it halts both until the block that carries it is
gone. `sb status` prints `U`, the number of unspent vault outputs, `S`,
backed or halted with the reason, every breach, and the burns without a
release after `PAYOUT_WITHIN` (144) blocks — overdue, which halts nothing
(an operator that stops paying leaves the pool backed) and which a user
watches for.

## Fee funding

Every carrier transaction needs Bitcoin inputs to pay its miner fee, and
those inputs are what links carriers at the Bitcoin layer (paper §20.5):
the transfer proof says nothing about them. The paper requires any fee
model to state who pays, what each party sees, and what happens when a
service is unavailable. `sb` implements four, all outside the profile
(`PROFILE.md` §14): the three below, and a development scaffold of the
PIPE-based fee vault the paper intends, specified in `docs/FEE-VAULT.md`.

### 1. Self-funding from the wallet's fee wallet (default)

Each shielded wallet has a transparent **fee wallet** derived from its seed:
secp256k1 keys on two chains, receive (`"sb/v1/funding"` for index 0, the
pre-HD key, then `"sb/v1/funding/<i>"`) and change
(`"sb/v1/funding/change/<i>"`), all P2WPKH. `sb address` shows the first
unused receive address; `--new` hands out the next one. Change always goes
to a fresh change address, and the wallet looks for coins up to five
indices past the last known one on each chain.

* Who pays: the wallet itself, from coins sent to its receive addresses.
* What is visible: the carrier's inputs and change output. No address is
  used twice, so a casual address lookup no longer lists every carrier, but
  the **change chain still links them**: whoever follows the change output of
  one carrier into the next sees the same cluster as before, with its count
  and timing of mints, transfers and withdraws, and the mint ↔ transfer ↔
  withdraw connection (the vault payment and the withdraw carrier are paid
  from the same wallet). Note values, recipients, the spent note and the
  sender ↔ recipient link stay hidden, and a recipient that never publishes
  is invisible. This is still the maximal form of the leak the paper names.
* Unavailable: never; it needs only the chain source.

### 2. External funding (any other wallet pays)

`--no-broadcast` writes the carrier to the outbox as three files:
`<label>.json` (envelope, memo, required extra outputs), `<label>.hex`
(the envelope alone) and `<label>.tx`, the **unfunded transaction**: the
carrier's outputs with no inputs (under the witness carrier, the commit
output alone, `WITNESS-CARRIER.md` §5), framed as Bitcoin Core's
`createrawtransaction` frames it. Any wallet can add inputs and a change
output and broadcast it; with Bitcoin Core:

```sh
bitcoin-cli fundrawtransaction $(cat outbox/<label>.tx) | jq -r .hex \
  | xargs bitcoin-cli signrawtransactionwithwallet | jq -r .hex \
  | xargs bitcoin-cli sendrawtransaction
```

`sb publish <label> --name <wallet>` does the same from another `sb` wallet's
fee coins (a friend's, or a wallet kept only for fees). The sender's notes
stay locked until the transfer is seen accepted (`sb unlock` releases them
if it never is).

* Who pays: the owner of the funding wallet.
* What is visible: that wallet's inputs and change. If it is unconnected
  to the shielded wallet's other carriers, the carrier joins that wallet's
  cluster instead; the paper's "dedicated fee wallet" model.
* Unavailable: the carrier waits in the outbox; any of the other models
  publishes it later.

### 3. Sponsored relayer

`sb relay-serve --name <wallet>` runs an HTTP service that publishes other
people's **transfer** envelopes from its own fee wallet: `POST /relay
{"envelope": "<hex>", "memo": "<hex>"?}` answers with the carrier txid,
`GET /info` with deployment, network, replayed tip and fee rate. Before
paying, the relayer replays to the chain tip and checks the envelope
exactly as the indexer will at the next block (parse, anchor window and
root, unspent nullifiers, proof); it refuses mints (they pay the vault),
envelopes it already paid for that still wait for a block, memos without
the `"sbx"` magic or beyond a standard OP_RETURN, and more than
`--max-per-hour` carriers; what it paid
for and when is kept beside its wallet file (`<wallet>.relay.json`),
written before the carrier is broadcast, so a restart forgets neither and
a crash between the two at worst leaves a transfer marked as paid for (the
operator removes the entry once sure the carrier never went out); a ledger
file that cannot be read stops the relayer instead of starting it empty.
Clients use
`sb send --relay http://host:port`, `sb withdraw --relay …` or `sb publish
<label> --relay …`.

* Who pays: the relayer's operator. There is no fee channel back to it in
  this design (a fee note would take the transfer's second output), so it
  is **sponsored publication**: a development service, or one that is paid
  out of band.
* What is visible: the relayer sees the envelope and memo (public on chain
  anyway), the client's network address and the submission time; it cannot
  read notes or alter the body, and a transfer it relays is bound to its
  nullifiers, not to the relayer. On chain the carrier joins the relayer's
  cluster, which says nothing about which wallet built it beyond "a client
  of this relayer". Network metadata is the client's problem (Tor or a
  trusted relayer).
* Unavailable: the client gets an error and the carrier stays in the
  outbox; publish it with model 1 or 2 or another relayer. A relayer can
  censor but not forge, replay or redirect a transfer.
* The check and the inclusion are two moments: the relayer (or the fee
  vault) checks against the tip it replayed, then the carrier waits for a
  block. A conflicting transfer (one of the same nullifiers, published by
  anyone) can be included first; replay then rejects the relayed one and
  the fee was spent for nothing. That is inherent to publishing through
  anyone, oneself included, and it is bounded: the exposure is one
  carrier's fee per such race, within the hourly budget, and the client's
  envelope is still in its outbox.
* The operator's exposure: anyone can make the relayer run a check
  (replay to the tip, one proof verification), so the service is a
  target for availability attacks: checks run one at a time. It limits
  submissions per client address per minute (`--max-checks-per-minute`),
  replays at most once per `--sync-interval`, answers `/info` from memory,
  caps request bodies, lines and headers, reads each request on its own
  thread under a deadline and writes each answer under a timeout (a slow
  or silent client holds its connection, not the service), and closes
  connections beyond a cap unanswered; none of that is authentication,
  and a public relayer needs a front proxy or an allow-list. Funds are never at risk beyond the
  hourly budget: only valid, unspent, never-seen transfers are paid for.

### 4. Fee vault (paid in shielded credit)

`sb fee-vault serve` runs the paper's fee-unlock vault (§20.5) with the
operator's code in place of the PIPE covenant: a client deposits a
shielded note to the vault whose `rseed` commits to an authorization key,
then has carriers published from the vault's pool by signed draws against
that credit, and reclaims what is left by the same key. The rule, the
ledger invariants (no over-release, backing, write-before-broadcast), the
leakage and what the covenant would replace are in `docs/FEE-VAULT.md`.

* Who pays: the client, from its credit; the vault's pool fronts the
  miner fee and is paid in shielded value.
* What is visible: on chain, an ordinary transfer (the deposit) and
  carriers in the vault's cluster, as for a relayer; to the vault, the
  client's publication pattern under one deposit.
* Unavailable: the carrier waits in the outbox for any other model;
  credit waits for the vault (the one exposure of the model: unspent
  credit, bounded by deposit size).

What none of the four does: hide the **fact** of publication, the carrier
size (700-byte envelopes in ~830–890 vB transactions), the anchor age or
the fee rate; those fingerprints are the paper's §22.1.
