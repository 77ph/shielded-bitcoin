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
  sends a commit the node lost again before the reveal; a commit refused at the broadcast no longer leaves
  a reveal kept for good; a pair past the window with no commit on the chain is dropped. Older ledgers
  load as they are (no commit bytes for their entries).
