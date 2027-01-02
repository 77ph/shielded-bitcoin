# The next release (notes collected while `main` moves)

Lines owed to the next release's notes, written when the change lands so the release does not have to
remember them. The release's own file replaces this one when it is tagged.

- **The mint rule changed since `0.1.0-pre.2`** (#45; `crates/sb-indexer/src/replay.rs`, "any script of
  the vault's chain"). `0.1.0-pre.2` accepts a mint only when it pays the profile's vault script; this
  release accepts a mint that pays any script the vault has been handed to (`sb payouts --succeed`). The
  two rules agree until a deployment's first succession; after it, the first mint to the new script is
  accepted by this release and rejected by `0.1.0-pre.2` (`MintVault`), and the two replay different
  note trees with no error on either side. **A succession on a deployment needs its readers on this
  version first.** `signet-dev-3` has had no succession and stays on its one vault script until the
  README's install line names a release with this rule (#55).
- **A vault under the drafted rules** (`docs/POST-QUANTUM.md` §5.1k; #51, #57, #60, #62): the vault key's
  signer, its counter bound read from one coherent chain, and the refusal of a publisher that is not the
  chain source's node unless `sb payouts --accept-publisher-view` is given. None of this touches a
  deployment whose vault is a BIP 340 key.
- **The swap's HTLC keys and the reveal key under the drafted rules** (#52, #54, #58): the published
  crates carry the code; a deployment under BIP 340 is unaffected.
- **The witness carrier under the Waystone drafts of 30 December 2026** (`docs/POST-QUANTUM.md` §5.1m,
  `docs/WITNESS-CARRIER.md` §10; #74): a profile with `--carrier witness-wayscript` (regtest only, the
  drafts' rules run on no public network yet). Deployments under `witness-shrincs` and under BIP 340 are
  unaffected.
- **The externally funded reveal's one-time leaf is checked against the chain** (#74): before the first
  signature, every spend from the commit address the publisher knows and every block of the chain source
  from the tip down to the activation height are read for the entry's leaf, complete or refused, and a
  publisher other than the chain source's node is refused unless `sb publish --reveal
  --accept-publisher-view` is given. The vault key's node-side leaf bound and the ledger's leaf record read
  an annexed spend too (#75). A record restored from a copy taken before the reveal no longer lets the
  leaf sign a second coin.
- **A first `--reveal` finds its funding at any depth** (#69, point 1): the funding's block is the one
  the publisher names, confirmed in the chain source's block at that height, instead of a walk back
  through the deployment's window that refused an older funding for good. A `light:` chain source is
  refused for this first reveal unless a full source follows `|`, which is then read. A funded
  transfer whose anchor has left the window is revealed all the same, with a warning: the chain
  rejects the envelope and the coin comes back to the wallet as the change; the template prints the
  deadline for the funding's block and the reveal.
- **The relayer's kept pairs** (#69, point 1): the ledger keeps the commit's bytes with the reveal's and
  sends a commit the node lost again before the reveal, under Core's RPC too (whose `gettxout` cannot tell
  a lost output from a spent one: the blocks to the tip decide); a commit refused at the broadcast ends
  the pair at once, while no answer from the node, or a refused reveal, leaves the pair kept and the
  transfer standing; a pair whose commit can never confirm (a commit input spent by another transaction,
  `k_min` deep) is dropped and its nullifiers freed, and nothing else drops one, the window included, since
  the reveal still returns the coin; the fee vault leaves a kept pair to the relayer; an error while one
  entry is handled no longer empties the list; the line about a waiting pair is written once per 144
  blocks at whatever refresh comes first, and its height is kept. Older ledgers load as they are (no
  commit bytes for their entries: kept until their spend is deep, or removed by hand).
- **The anchor window's tip is the full source's** where `--chain` names one after `|`: the same chain that
  a first reveal's funding and burial are read from, so a light indexer behind the node no longer decides
  whether a transfer is inside the window. A `light:` source alone is read as before.
- **The relayer's kept pairs, continued** (the review of #77): a pair whose commit spends an output of a
  dead pair's commit or reveal is dropped with it in the same pass; a commit that got no answer has its
  reveal tried at once; a refusal is the node's own verdict alone (Esplora's 4xx, Core's codes -22, -25
  and -26, an Electrum server's error object), not a reply that failed to parse or a gateway's error; the
  blocks are not read again while the tip is unchanged; an older ledger's entry without commit bytes is
  the fee vault's to resend again; one log line per pair and pass.
- **The relayer's depth rule counts as the rest does**: a block is `k_min` deep when its height plus `k_min`
  is at most the tip, as the pending rule, the vault and the wallet count; the kept-pair pass counted the
  tip itself as one deep and so ended a pair, and freed its nullifiers, one block before the pending rule
  released them.
- **Fee vault, two pending-entry corrections** (#87): a reclaim whose transfer is accepted in a carrier not
  the vault's is settled (the vault's notes moved to the client all the same), where it was reverted and the
  credit given back for a payment made; a draw or reclaim whose carrier the network reports in a block while
  replay has not accepted its transfer (the anchor left the window before the carrier was mined) is reverted
  `K_min` blocks after the first such answer, where it stayed charged and pending for ever. The ledger entry
  gains an optional `carrier_in_chain_at`; older ledgers load unchanged.
- **The relayer under a light chain source reads the kept pairs' blocks from the full source after `|`**
  (item 7 of the review of #77): a light block holds the deployment's transactions alone and never shows a
  conflicting spend of the relayer's coin, so under `light:<url>` alone a pair whose commit can never
  confirm waited for ever, with its transfer's nullifiers, the fee vault's charge and a reclaim's locked
  notes; the relayer now says so on its error output at start, and with `light:<url>|<full source>` the
  pass reads the full source's blocks. A light block read is not marked read, so a relayer moved from
  `light:<url>` to `light:<url>|<full source>` reads the blocks it passed under the light source again
  and finds the conflict there.
- **The relayer's client waits a second, not three, between the tries of a reveal refused for a commit the
  node has not seen** (item 9): at most four seconds inside the request where it was twelve; the kept pair
  covers what the tries do not.
