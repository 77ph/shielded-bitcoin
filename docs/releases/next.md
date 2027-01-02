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
- **Deployment files are read strictly** (#21, #28, #29; both families). `const_salt` must be the salt
  derived from the deployment's name (`SaltMismatch` otherwise; it was a convention the loader never
  checked), and a field the reader does not know is an error (a misspelt field used to be ignored). Every
  command that follows a deployment prints one line on stderr: the name, an identifier over the whole file
  as it is written back, whether the setup is the insecure one, the vault script (and for Variant A whether
  the replay keys are pinned); `--expect-deployment <id>` (or `SB_EXPECT_DEPLOYMENT`) refuses a file with
  another identifier. The shipped files under `deployments/` load unchanged, with the identifiers pinned
  by tests. A hand-edited file that `0.1.0-pre.2` accepted can be refused by this release if it carries a
  salt not derived from its name or a field the reader does not know.
- **Variant A: a deployment pins the replay chain's key set** (#22, `replay_pin`, optional; a client's
  check, not a rule of replay, so no saved state changes). `replay-decide` refuses key files whose pin
  differs and refuses to decide under a deployment that pins nothing unless `--unpinned-keys` is given
  (with a warning); `replay-prove` prints the pin and refuses a differing one. `signet-a-3` carries its
  pin. `deployments/signet-a-2.json` is removed (#24): superseded by `signet-a-3`, of a profile the code
  already refused to load; the run records that name it stay.
- **A new published crate, `shbtc-shrincs`** (#59; `crates/sb-shrincs`, library `sb_shrincs`): the
  common, indexer and command-line crates depend on it, so the release publishes it too. Its first upload
  is by hand from the release's tag, before the workflow's run (`docs/RELEASES.md`, the steps for a crate
  that joins in a later release).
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
