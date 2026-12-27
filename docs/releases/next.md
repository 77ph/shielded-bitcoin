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
