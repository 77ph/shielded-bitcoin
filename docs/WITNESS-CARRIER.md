# Witness carrier profile (draft v0.5)

The alternative publication carrier the paper names in §22.1 and sizes in
§A.4: the envelope bytes travel in transaction **witness** data, at one
weight unit per byte instead of the four of an OP_RETURN output, through a
two-transaction commit-and-reveal flow. Per the paper (§A), a different
carrier is a **separate, non-interoperable deployment**: a deployment
picks `"carrier": "witness"` in its profile and every replaying
implementation of that deployment applies the rule below; an OP_RETURN
deployment (`PROFILE.md` §10, the default) is untouched.

Nothing but the carrier changes. The envelope bytes, their canonical
parsing, `h_body`, the statement, the proof, the acceptance order and the
replay rules are those of `PROFILE.md` (and `SWAP.md` for kind `0x03`).
This document only says where the bytes are and how they get there.

Status: draft, implemented (`profile-new --carrier witness`, the
publisher, the relayer, the indexer rule); §6 carries measured numbers.
§9 is the same carrier under the drafted post-quantum rules
(`--carrier witness-shrincs`), which only a node of those rules accepts.
Reviewed firsthand by the project's security reviewer: findings and their
status are in `docs/REVIEW-WITNESS-CARRIER.md`.

## 1. Transactions

| Transaction | Role |
|---|---|
| **commit** | pays one P2TR output whose only script path is the envelope tapscript (§2); any inputs, any other outputs (its change) |
| **reveal** | spends that output through the script path; its witness therefore contains the tapscript and so the envelope; its outputs carry whatever the envelope kind needs beside the bytes (a mint's vault payment, an optional `sbx` memo in an OP_RETURN output, change) |

The **reveal transaction is the carrier**. The commit transaction carries
nothing an indexer reads: it only commits to the envelope (§4). Replay
processes reveal transactions in block order like any carrier; the commit
may sit in the same block or an earlier one.

## 2. The envelope tapscript

```
<x-only key, 32 bytes> OP_CHECKSIG OP_FALSE OP_IF <chunk 0> … <chunk k> OP_ENDIF
```

* The chunks are the envelope bytes in order, every chunk but the last
  exactly 520 bytes (the largest push Bitcoin script allows), the last the
  remainder, none empty, none over 520. A 700-byte base envelope is
  `520 ‖ 180`; a 764-byte swap envelope `520 ‖ 244`; an 89-byte mint one
  push. (Bitcoin refuses a longer push in an unexecuted branch as well:
  the interpreter checks a push's size before it asks whether the
  branch runs. The indexer accepted a 521-byte chunk until 21
  November 2026, when the fuzz target `carrier_script` found it against
  the canonical-form invariant; `fuzz/README.md`.)
* `OP_FALSE OP_IF … OP_ENDIF` never executes: the branch is inert data.
  The script's only live instruction is `OP_CHECKSIG` against the key,
  which the reveal satisfies with a 64-byte Schnorr signature
  (`SIGHASH_DEFAULT`, no annex). The key belongs to whoever publishes
  (the wallet's or the relayer's fee wallet, receive key 0); it plays no
  protocol role beyond making the reveal theirs to sign.
* Leaf version `0xc0` (tapscript). Pushes are minimal, as the parser
  requires.

## 3. Commit output

The P2TR output key is the BIP 341 tweak of the **unspendable internal
key** `H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)`
(BIP 341's "nothing up my sleeve" point, the hash of the secp256k1
generator's uncompressed encoding; nobody knows its discrete logarithm) by
the Merkle root of the single leaf above. Consequences:

* **The key path is provably unspendable.** A key-path spend needs a
  signature under `H` tweaked, which nobody can make. The only way to
  spend the commit output is the script path, which reveals the
  tapscript, which contains the envelope. Nobody, publisher included, can
  spend the output without publishing exactly the committed envelope.
* **The envelope is fixed when the commit confirms.** The output key
  commits to the leaf hash, the leaf hash to the script bytes, the script
  to the envelope. The control block of the reveal (33 bytes: leaf
  version, parity, `H`) lets Bitcoin consensus check that the revealed
  script is the committed leaf; a reveal with a different script is
  invalid. So there is no carrier-level malleability: the bytes an indexer
  reads are the bytes committed, and `h_body` over them is what the proof
  was made for, exactly as with OP_RETURN.

The commit output must hold the reveal's fee plus the value of the
reveal's outputs (the mint's vault payment, dust for the change output).
The publisher computes it from the reveal's size at the chosen fee rate.

## 4. The carrier rule (witness mode)

For a transaction `tx`, in block order:

1. For each input, take the script of its script-path witness: the
   second-to-last item (`…signatures…, script, control block`), or the
   third-to-last when the last item is a BIP 341 annex (it starts with
   `0x50`: `…, script, control block, annex`); a witness too short for
   that reveals nothing. If the script has the shape of §2 and its
   concatenated chunks start with the magic `"btc" 0x01`, the input
   **reveals an envelope**. (The publisher never adds an annex; the rule
   reads one so that a valid reveal is never a spent commit the indexer
   ignores, and so that every implementation agrees on the same inputs.)
2. If exactly one input reveals an envelope, `tx` is a candidate with
   those bytes. If more than one does, `tx` is **rejected and logged**
   (never "the first one"). If a script has the magic inside but breaks
   the shape (an empty chunk, a non-full chunk followed by another, extra
   opcodes), `tx` is a probe: rejected and logged.
3. OP_RETURN outputs of `tx` are never envelopes under this rule; an
   OP_RETURN output whose payload starts with `"sbx"` is a carrier memo,
   recorded next to the event and never part of replay, as in OP_RETURN
   mode.
4. A commit transaction is never a candidate: its outputs are plain P2TR
   and its inputs reveal nothing.

The candidate bytes go to the same strict parser and the same acceptance
order as an OP_RETURN candidate (`PROFILE.md` §7, §11). Two implementations
of a witness deployment that agree on this rule derive the same state; an
OP_RETURN implementation reading the same chain sees none of these
carriers, and a witness implementation sees none of the OP_RETURN ones.

## 5. Publication

`sb` publishes a witness-mode envelope from the fee wallet as a pair: the
commit from the wallet's coins to the commit address, the reveal from the
commit output to the kind's extra outputs, the memo and a fresh change
address; both are broadcast, the reveal spending the unconfirmed commit.
A public broadcast endpoint can stand in front of several nodes, and the
reveal may reach one that has not seen the commit yet (Core answers
`bad-txns-inputs-missingorspent`): the reveal is tried five times, three
seconds apart, and if it is still refused the error names the commit,
which is on the network by then, and `sb publish <label> --reveal` spends
it once a node shows the commit output (both families; the case of 17
November on public signet is in `RUNS.md`). An outbox entry that waited past its anchor's window
`W` is refused before anything is paid for it (`PUBLICATION.md` §2.3),
except a funded entry under the drafted rules of §9: its key signs the
reveal and nothing else, so `sb publish <label> --reveal` goes on past
the window with a warning, the chain rejects the envelope, the coin at
the commit address comes back as the change, less the fee, and `sb
unlock` releases the inputs for a fresh build (#69). The template names
the deadline: the funding's block at `h_anchor + W − anchor_depth` at
the latest, the reveal at a tip of `h_anchor + W − 1` at the latest.
The fee-funding models of `docs/BOUNDARY.md` carry over:

* **self-funding**: as above;
* **external funding**: `--no-broadcast` writes the commit output's
  address and required value (and a `fundrawtransaction` template with
  that one output); any wallet funds it; `sb publish <label> --reveal`
  then signs and broadcasts the reveal from the wallet that wrote the
  entry, since the tapscript's key is its;
* **relayer**: a relayer whose deployment is in witness mode publishes
  the pair from its own coins; the client's request is unchanged.

The wallet's own copy of its notes, locks and swap state is unaffected:
only the carrier differs.

## 6. Footprint and standardness (measured)

Measured on the private signet (`RUNS.md`, Bitcoin Core 30.2, one
P2WPKH input to the commit, P2WPKH change outputs):

| Envelope | OP_RETURN carrier | Witness carrier: commit + reveal | Saving |
|---|---|---|---|
| mint, 89 B | 242 vB | 153 + 171 = **324 vB** | none (the pair's overhead exceeds a small envelope) |
| transfer, 700 B | 825–892 vB | 153 + 294 = **447 vB** | ≈ 46–50 % |
| withdraw, 700 B + 46-byte memo output | 839–870 vB | 153 + 339 = **492 vB** | ≈ 41–43 % |

The commit transaction is a fixed 153 vB (one input, the P2TR output and
change); the reveal is where the envelope's weight is paid at a quarter
of the OP_RETURN rate. The paper's §A.4 template (P2TR key-path inputs
and P2TR outputs) gives 154 + 284 = 438 vB for a 610-byte envelope; this
implementation's 447 vB for 700 bytes is the same construction with
P2WPKH outputs.

Standardness: a reveal of this shape is the same construction as an
inscription (`OP_FALSE OP_IF` data in a tapscript), relayed and mined
under Bitcoin Core's **default** policy on every version since Taproot,
and it does not depend on the `datacarriersize` setting that an OP_RETURN
envelope above 83 bytes does. That is a statement about the default: node
operators and miners can and some do run policies that filter such
witness data, so relay is a property of the network a deployment
publishes to, to be measured there, not a guarantee. The limits that apply are script's 520
bytes per push (hence the chunks), the standard transaction weight
(400 000 WU, far above a reveal), and whatever policy a future node
version may add for witness data; like any standardness property it is a
deployment assumption, not a consensus guarantee.

## 7. What this does not change

* The privacy model: a witness envelope is as visible as an OP_RETURN one
  (the bytes are public), and the two transactions, their keys and the
  fee pattern are the same fee-wallet linkage as `docs/BOUNDARY.md`
  describes. A commit output waiting for its reveal is a visible signal
  that an envelope is about to appear.
* The trust model of chain sources (`README.md`): a verified-sync client
  of a witness deployment gets the reveal transactions as carrier
  candidates in its block views, witness included, and applies this rule
  itself.

## 8. Changelog

* **v0.5** (1 January 2027) — §10: the carrier under the Waystone
  drafts of 30 December 2026, `"carrier": "witness-wayscript"`: the
  same inert branch behind a 49-byte key (type byte `0x40` and the
  48-byte SHRINCS key) and `OP_CHECKSIG` in a Wayscript leaf
  (version `0xc2`) of a single-leaf P2MR commit; Wayscript's message,
  the `bitcoin0` context and the hash-type byte; a key derived per set
  of rules, so that the same pair's fields under the two rules give
  two keys. Why §9's leaf is not a valid spend under those drafts.
  §9, publication: the chain's own reading of the one-time leaf before
  the externally funded reveal's first signature (a restored or second
  copy of the record no longer arms a second signature; the auditor's
  finding of 1 January 2027, on the branch's path before this version).
* **v0.4** (26 December 2026) — §9: the carrier under the drafted
  post-quantum rules, `"carrier": "witness-shrincs"`: the same inert
  branch behind a 48-byte SHRINCS key and `OP_CHECKSHRINCS` in a
  single-leaf P2MR commit, the reveal signed once with a key derived
  for the pair; the rule, the derivation, the record and its refusals,
  the three fee models. The publisher of family B and its relayer;
  family A reads it and does not publish it.
* **v0.3** (11 December 2026) — §2: the note on a longer push in the
  inert branch corrected. Bitcoin refuses it whether or not the branch
  runs (`src/script/interpreter.cpp`, the size check precedes the
  execution test), so 520 bytes is a consensus limit on a chunk and
  not only this rule's canonical form. No change to the rule or the
  code.
* **v0.2** (21 November 2026) — a chunk over 520 bytes refused (the rule
  stated it, the code did not check it; found by fuzzing), §2.
* **v0.1** — initial draft: tapscript shape, NUMS internal key, exactly-one
  revealing input rule, two-transaction publication through the three fee
  models, measurements on the private signet.

## 9. Under the drafted post-quantum rules (`witness-shrincs`)

`docs/POST-QUANTUM.md` §5.1d–§5.1f ask how this carrier survives the
loss of secp256k1 and answer with the drafted rules of the Hashcover
branch (BIP 360's P2MR output and `OP_CHECKSHRINCS` in ordinary
tapscript; a node built from them mined the reveal in §5.1f). A
deployment selects `"carrier": "witness-shrincs"` (`profile-new
--carrier witness-shrincs`); like the other two carriers it is a
separate, non-interoperable deployment, and it is accepted by a node
of those rules only. Everything in §1–§5 holds with these differences.

**The tapscript (for §2).**

```
<SHRINCS key, 48 bytes> OP_CHECKSHRINCS OP_FALSE OP_IF <chunk 0> … <chunk k> OP_ENDIF
```

The chunks are §2's. The live instruction is `OP_CHECKSHRINCS` against
the key, which the reveal satisfies with one stateful SHRINCS
signature of the key's first leaf, 548 bytes, over BIP 341's
script-path message with the branch's `key_version` `0x03` and no
hash-type byte (`crates/sb-shrincs/src/sighash.rs`). The key is
derived by the publisher's fee wallet for this one pair (below).

**The commit output (for §3).** A P2MR output (`OP_2 <32 bytes>`,
bech32m with witness version 2) whose program is the tapleaf hash of
the single leaf above under leaf version `0xc0`. There is no internal
key and so no key path to make unspendable: the output *is* the leaf's
root, and the only spend is the script path that reveals the leaf. The
control block is the one byte `0xc1` (the leaf version with the bit
the rules require set; §5.1k's node refuses `0xc0`); a reveal with
another script does not match the root and is invalid. The two
consequences of §3 hold unchanged: nobody spends the output without
publishing the committed envelope, and the bytes an indexer reads are
the bytes committed.

**The rule (for §4).** Step 1 reads the script of each input's
script-path witness as before and asks for this section's shape (a
48-byte push, `OP_CHECKSHRINCS`, `OP_FALSE OP_IF`, the chunks,
`OP_ENDIF`, nothing after). Steps 2–4 are unchanged. The rule of §4
and this one are disjoint: a deployment under either sees none of the
other's reveals, as an OP_RETURN deployment sees neither
(`crates/sb-common/src/carrier.rs`, `CarrierMode::WitnessShrincs`).

**The key: one key, one message, no counter (§5.1e of the study).**
The specification asks a stateful signer for a counter in storage
that cannot be rolled back. The reveal key keeps none: it is derived
for the pair from everything that fixes the reveal's signature message
apart from the key itself, so that the key can meet only one message.
The salt is a tagged hash (`sb/carrier/shrincs`) over the envelope,
the reveal's extra outputs and memo, its change address and fee rate,
and what stands for the commit: the commit's txid as built with a zero
key in the leaf (its inputs, change and value, which the key does not
move) when the publisher funds the pair itself, or a fresh 32-byte
random value when any wallet may fund the commit. The key is
`HKDF(fee-wallet seed, "sb/v1/carrier/shrincs/<salt>")` of the
smallest tree the signer makes (two leaves), and the reveal is signed
with leaf 0. The commit's txid follows from the salt's inputs and the
key, so the reveal's message does too; another fee rate, another
change, another funding or another envelope is another key, and the
first key never meets a second message. Signing again from a restored
copy of the wallet gives the same bytes. What the rule costs: a reveal
is never re-signed at a higher fee; a fee is raised by a child
transaction spending the change, or by a new pair under a new key.

**The record.** The outbox entry of a pair under these rules carries
what the key was derived for and what it did (`carrier_pq`: the
commit identifier, the salt, the change address, the fee rate; then
the message once chosen, the commit output it spends, the signed
reveal's bytes, and the reveal's txid once broadcast). `sb publish
<label> --reveal` rebuilds the reveal from the record, not from the
command line (a fee rate given there is reported and ignored), checks
that the record's fields still hash to its salt (a changed field is
refused: "a reveal is never re-signed at other fields"), spends the
recorded coin and no other at the address (the first time, the
largest coin that is in a block and buried by the deployment's anchor
depth, as the swap's funding must be before its key signs: a funding
still in the mempool or in a shallower block is refused until then,
since a replacement or a reorganisation could move the payment to an
outpoint the key can no longer sign for. The depth is read in one
chain view, the deployment's full chain source: the node that lists
the coin names its block, and that block of the chain source must
hold the coin; a coin listed without a block, a block the chain source
has not reached, or a block of the chain source without the coin is
refused, not taken as buried, since a chain source behind the
publisher or on another fork would otherwise let the one message name
a coin at one block. The block is read at any depth: until #69 the
chain source was walked back from the tip through the deployment's
window, and a mint's commit funded more than a window ago, which no
anchor rule refuses, was refused for good with its coin at the commit
address. A `light:` chain source without a full source after `|` is
refused up front for this first reveal, since a light block holds the
deployment's own transactions and not a plain payment to a commit
address; with one, the full source is read; a pair the wallet built
itself records its message for its own unconfirmed commit, which only
the wallet could replace), and signs once. A reveal already signed is
never signed again: its bytes are kept in the record before the
broadcast, the commit's bytes with them when the wallet built the
pair, and `--reveal` on such an entry sends the reveal again when the
commit output is still unspent (the mempool dropped the reveal),
sends the kept commit and then the kept reveal when the node knows
neither (a commit the node refused, or a run that died before it
left), or reports that the commit is spent and there is nothing to
send; a recorded funding the node neither holds nor saw spent, with
no commit bytes to send, is refused, and a node that cannot say (Bitcoin
Core forgets a spent output once its spender is in a block) is taken
at its word only for a reveal that was broadcast. The kept commit
spends ordinary coins of the wallet, which the wallet does not hold
back after a refusal: a later payment can spend them, and the kept
pair can then never be sent; nothing reached the commit address, so
no coin is at stake, but the entry stays refused for a plain publish
(a new pair would need a new key over the record). A second coin sent to a commit address
is therefore not spent by the wallet's stateful path; the key's
stateless half (5 777 bytes) could move it and is not wired up. The
record is the entry's only copy of the random value an externally
funded key is derived from, so it is never written over: a publish of
the entry in any mode while it records a key and no reveal is refused
and pointed to `--reveal`, and every write of the entry goes through
a temporary file, a sync and a rename, so a crash or a full disk
leaves the old record or the new one and never an empty file (the
review of #54 found both the overwrite and the truncating write).

**Fail-closed signing.** The signer (`CommitmentPq::sign`) computes
the message from the transaction it is about to sign and signs only
when that message equals one the caller has written down: `--reveal`
builds the reveal, writes its message and the coin into the record,
reads the record back, and only then signs against what it read; a
message that is not on record is refused before any signature exists,
so the one-time leaf never signs off the record, and the entry is held
by a lock file (`<entry>.json.lock`) while a pair or a reveal is being
made, with the record re-read under it. Two premises are the
deployment's, not the code's: the opcode is `OP_SUCCESS210` until the
drafted rules are active, so a reveal is anyone-can-spend on a network
without them (this carrier is for a network of the rules; `sb` has no
activation gate), and a machine restored from a snapshot that replays
both the random value of an externally funded entry and the wallet's
change counter re-derives the same key, the same hazard the vault's
durability note describes.

**What the record costs.** An externally funded entry's key comes from
a random value that exists in the entry's file and nowhere else: the
file must survive until the reveal is broadcast (`sb` says so when it
writes the template), or the funded commit cannot be spent by anyone,
the wallet included. That is a stuck coin, not a stolen one. The
self-funded entry's identifier is recomputable from the commit as
mined; `--reveal` still reads it from the record, and recomputing it
from the chain (the commit's txid given, its P2MR output zeroed) is
the obvious next step, as is the stateless half as the backstop for
the external case.

**Publication (for §5).** The three fee models carry over:
self-funding builds the commit twice over the same coins (first with a
zero key, whose txid enters the salt; then with the derived key, which
changes only the 32-byte root) and checks the second build against the
first; external funding records the key's salt with a random commit
identifier and the reveal's change and fee rate when the template is
written, and `--reveal` signs from the record, after asking the chain
as well: before the first signature, every spend from the commit
address the node knows (its mempool and the address's whole history)
and every block of the chain source from the tip to the deployment's
activation are read for the entry's leaf, annex-aware as the consensus
reads it, and a leaf seen spending refuses the signature whatever the
record says (a record restored from a copy made before the reveal, or
a second copy of the wallet, holds no message, and the record alone
would have let the one-time leaf sign a second coin at the public
address: the auditor's finding of 1 January 2027, closed in v0.5). The
answer "never signed" is a negative proven from what was read, so a
view that cannot be complete refuses instead of signing: a backend
that cannot list an address's history (Core's `scantxoutset` RPC
without a wallet; Esplora and Electrum can), a light chain source
without a full source after `|` (with one, the full source is read;
a light block holds the deployment's transactions only), a block the
source lacks, a chain source
whose tip is below the deployment's activation, or an Esplora list
shorter than the count the server reports for the address (Esplora
caps its mempool page; the counts are read first and each list is
checked against them). The tip is read before and after by height and
hash. The mempool half is the publisher's node's view, so a
`--publish-via` node other than the chain source is a second view of
the chain, and the first signature is refused before anything is read
unless `--accept-publisher-view` is given for the run, as for the
vault's key (`sb payouts`). What a read cannot show is a second copy
of the wallet whose reveal sits in a third node's mempool only; the
rule that one copy publishes an entry stands, as for the vault's key
(§5.1k); a relayer under this
carrier publishes pairs the same way and, keeping no outbox, keeps the
signed reveal's bytes in its ledger (`<wallet>.relay.json`, `kept`)
from before the broadcast and sends them again while the commit output
is unspent, until a spend of that output is in a block `k_min` deep
(the blocks since the pair are read for it, once each; the pair's age
alone ends nothing while the commit output is on the chain, since a
reveal still in the mempool can still be dropped and the bytes are the
only way to spend the commit and return its change, stale envelope or
not), so a refused or dropped reveal is not a stuck coin and the key
signs nothing twice. The commit's bytes are kept with the reveal's
(#69), and each refresh reads the blocks from the last one found deep
and empty to the tip for two spends: one of the commit output, which
ends the pair once it is `k_min` deep, and one of a commit input by
another transaction, `k_min` deep, after which the commit can never
confirm, nothing of the pair is at stake, its entry is dropped and the
transfer's nullifiers are free for another relay; a kept pair whose
commit spends an output of such a dead pair's commit or reveal (a
relayer short of confirmed coins chains its commits) spends an output
that will never exist, which no block can show, and it is dropped in
the same pass, down the chain (a light chain source hands over the
deployment's transactions alone, so the blocks are read from the full
source after `|` of a `light:` spec, at its tip; under a light source
alone the conflict end never comes, the relayer says so on its error
output at start, and the entry waits, and so do the fee vault's charge
and a reclaim's locked notes behind it; a light block read is not
marked read, so a full source given to a later pass reads it). While
the tip is the one at which a pass read every block it needed, the
blocks are not read again, and the node alone is asked. Short of either end, the reveal is sent again
while the node lists the commit output unspent, and when the node
lists neither the output nor a spend of it the commit is sent first;
Core's RPC cannot tell an output spent in a block from one that never
existed and says so, and then the blocks read to the tip decide. A
commit the node refuses at the broadcast ends the pair at once, its
entry with it, since the relayer takes the transfer back and the next
attempt derives another key; a refusal is the node's own verdict on
the transaction — Esplora's 4xx, Core's `sendrawtransaction` codes
-22, -25 and -26, an Electrum server's error object for the request —
and no answer, a reply that did not parse, a gateway's error in front
of a hosted node or Core warming up is none: the pair stays kept, the
reveal is tried once at that moment (taken, the commit was in the
node's mempool and the pair is complete; refused, the next refresh
sends both), the transfer stands, and the relayer's client is given
the reveal's txid; a refused reveal is no refusal of the pair either.
A reveal refused for the missing commit right after the commit was
taken is tried again a second apart, four more times at most, where a
wallet waits three seconds between its tries: the wait is the client's,
inside its request, and the kept pair covers what the tries do not.
A pair's age ends nothing, not past the deployment's window either
(the chain rejects the envelope then, and the reveal still returns the
commit's coin); an entry from an older ledger, without the commit's
bytes, is kept until the spend of its commit output is deep, or
removed by hand, and the fee vault treats it as its own. The fee vault
leaves a kept pair with its commit's bytes to the relayer: its own
re-broadcast and revert of a pending draw or reclaim skip it, so that
a revert and a later resend cannot pay a reclaim twice. An entry whose
own step fails is kept for the next pass with the progress it made
before the error, and no error empties the list. The relayer says all
this on its error output, one line per pair and pass, and once every
144 blocks that a kept pair still waits, at whatever refresh comes
first after them. What a pass cannot see: a spend of a commit input
at or below the height the pair was built at, which a publisher behind
the chain source can let through; such a pair waits, its resend
refused, until its coin is spent again or the entry is removed by
hand. Family A (`docs/VARIANT-A.md`) reads this carrier
through the shared rule and does not publish it: its command line
refuses the mode, and its relayer refuses to start on such a
deployment. `profile-new --carrier witness-shrincs` warns on any
network but regtest that the opcode is `OP_SUCCESS210` without the
rules.

**Sizes.** A 548-byte signature and a 50-byte head (`<48-byte key>
OP_CHECKSHRINCS`) against 64 and 34 (`<32-byte key> OP_CHECKSIG`), with
the control block going from 33 bytes to one; like for like the head
costs 16 bytes more and the control block 32 less, the signature the
rest:
§5.1f's node mined the reveal of a 700-byte envelope at 412 vB and its
commit at 165 vB, where §6 measures today's pair for the same envelope
at 294 + 153 vB (OP_RETURN: 825–892 vB).
`crates/sb-cli/tests/carrier_pq_e2e.rs` runs the publisher's three
models over the fake node, which validates no script;
`experiments/shrincs-reveal/regtest_sb.py` offers the publisher's own
commit and reveal to a regtest node of the rules, with the refusals
(a signature over another message, the control bit cleared, another
pair's reveal on this pair's commit).

## 10. Under the Waystone drafts (`witness-wayscript`)

On 30 December 2026 the authors of the design of 7 December published
three draft BIPs (the Waystone output type, which "Replaces: 360";
Wayscript, the leaf that runs in it; Schnorr over secp521r1) and a
discussion topic (`docs/POST-QUANTUM.md` §5.1m). They keep BIP 360's
output (`OP_2 <32 bytes>`, witness version 2, a control block of
1 + 32·m bytes) and change the leaf: a Wayscript leaf has version
`0xc2`, its public keys carry a key-type byte (`0x01` secp256k1,
`0x02` secp521r1, `0x40` SHRINCS), and the ordinary `OP_CHECKSIG`
family dispatches on that byte. **Every other leaf version, `0xc0`
and `0xc1` included, is undefined under the drafts and a spend with it
succeeds without running the script.** §9's leaf is therefore not a
carrier on a node of the drafts: once the leaf and its path are
known, anyone spends the commit, and the reveal's signature is not
checked. §9 stays as the carrier of the Hashcover branch, which
SHRINCSnet and the branch's regtest enforce (§5.1f, §5.1i); this
section is the same carrier under the drafts. A deployment selects
`"carrier": "witness-wayscript"` (`profile-new --carrier
witness-wayscript`); it is a separate, non-interoperable deployment,
accepted by a node of the drafts only, and a deployment under any of
the other three carriers sees none of its reveals. Everything in §1–§5
holds with these differences from §9.

**The tapscript (for §2).**

```
<0x40 ‖ SHRINCS key, 49 bytes> OP_CHECKSIG OP_FALSE OP_IF <chunk 0> … <chunk k> OP_ENDIF
```

The live instruction is `OP_CHECKSIG` (`0xac`) against a 49-byte
public key whose first byte names the SHRINCS type; a 49-byte push
with another type byte is not this carrier's head (the rule checks the
byte). The reveal satisfies it with one stateful signature of the
key's first leaf followed by the hash-type byte, 548 + 1 bytes:
the drafts require an explicit hash type (`0x01` here; `0x00` is not
allowed) where the branch forbids one. The signature is over
Wayscript's message, which differs from the branch's in its epoch
(`0x01`), in a hash of the inputs' annexes after the sequences, in the
leaf being bound through `hash_TapLeafPath(tapleaf_hash ‖ path)`
rather than the bare tapleaf hash, and in the whole 49-byte public
key entering the message; the SHRINCS context is `bitcoin0` in place
of the branch's `bitcoin/tapscript`
(`crates/sb-shrincs/src/wayscript.rs`). A signature made under one
set of rules fails under the other even over the same bytes: the
crate's tests check both directions, and the module's message and
verification are checked against the SHRINCS-only spends of a
third-party node's test vectors
(`crates/sb-shrincs/tests/wayscript_vectors.rs`).

**The commit output (for §3).** As in §9 a P2MR output whose program
is the tapleaf hash of the single leaf, now under leaf version `0xc2`;
the control block is the one byte `0xc2` (the leaf version whole; the
drafts keep no parity bit, there being no internal key). The two
consequences of §3 hold: nobody spends the output without revealing
the leaf, and the revealed bytes are the committed bytes.

**The rule (for §4).** Step 1 asks for this section's shape (a
49-byte push beginning `0x40`, `OP_CHECKSIG`, `OP_FALSE OP_IF`, the
chunks, `OP_ENDIF`, nothing after). Steps 2–4 are unchanged. The rule
reads the revealed script and not the control block's leaf version:
the envelope is transport, its authenticity is the proof, the
nullifiers and the anchor inside it, and the rule binds no key; so a
deployment under one set of rules sees none of the other's reveals
because the heads differ, not because a leaf version is checked. The
three witness rules are pairwise disjoint by their heads
(`crates/sb-common/src/carrier.rs`, `CarrierMode::WitnessWayscript`,
`Head::Wayscript`); the fuzz target and the property test check that
no script is located by two of them.

**The key (for §9's derivation).** The same derivation with one
change: the info string is `sb/v1/carrier/wayscript/<salt>` in place of
`sb/v1/carrier/shrincs/<salt>` (`PqRules::key_info`). The salt is
computed over the same fields, so a pair's fields under the two sets of
rules give two keys, and a key derived for one set of rules never
meets the other's message: the one-key-one-message property of §9
holds across the rules, not only within each. The record, the
fail-closed signer (it signs only the recorded message, which it now
computes under the commit's rules) and the three fee models carry over
unchanged; the relayer keeps the signed reveal as in §9. Family A
refuses this mode as it refuses §9's. `profile-new --carrier
witness-wayscript` warns on any network but regtest that a witness
version 2 output is anyone-can-spend where the drafts do not run.

**Sizes.** One byte more in the head (49-byte key against 48) and one
more in the signature (the hash-type byte) than §9; the control block
is one byte in both. The fake node's pair for the 89-byte mint is
§9's plus two bytes of witness, under 500 vB for the pair
(`crates/sb-cli/tests/carrier_pq_e2e.rs`,
`carrier_under_the_waystone_drafts_end_to_end`). No node of the drafts
has accepted the pair yet: the drafts name their reference
implementation and vectors as to come, and a third party's node branch
exists (§5.1m) but has not been built here. Until then the crate's
agreement with that node's published vectors on the message and the
signature check is what stands in for the node.
