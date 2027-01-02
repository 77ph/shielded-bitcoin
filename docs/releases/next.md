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
- **The swap's HTLC key path carries a random value from the swap record** (#69, point 2): a wallet
  without the record derives another key for another agreement under the same hash, never the same
  one. Swaps recorded before keep their key path. An agreement whose `v_btc` cannot pay either fixed
  spend at the agreed rate is refused at `offer` and `accept`; `--stateless` is refused under a P2WSH
  HTLC, where it was accepted and ignored.
- **The vault key's state** (#69, point 3): the wallet file's field marks the key exhausted once the state
  file exists, so a wallet file restored without it recovers through the stateless half instead of
  signing from an old counter; the chain's current key is found past the gap; the backing rule counts a
  change below the dust limit as outflow; a listing run takes the lock; a run whose first payout hands
  the vault on stops there and says the rest waits for the succession's block.
- **The swap's HTLC keys** (#69, point 2, second part): the leaf's record is written to a file of its own
  beside the wallet (`<name>.htlc-pq.json`), which no other command's save of the wallet can write over; the
  outputs to the HTLC found in buried blocks are kept in the swap record instead of read again at every
  spend; `htlc fund` warns when the timeout leaves the leaf's claim no room to wait for the anchor depth,
  and such a claim is refused by name, with `--stateless` as the way.
- **The vault's succession** (#69, point 3, second part): with more coins on the current key than leaves
  left, the leaves go to the largest coins and the rest move through the stateless half instead of a
  refusal; a recovery no longer sends the succession it gives up, and a payout that rode that succession
  is pending again instead of counted as paid by a transaction that never confirms; every chosen coin
  goes into the built spend, so a reserved leaf is never left unused; the vault's e2e runs a payout
  through an Electrum publisher.
