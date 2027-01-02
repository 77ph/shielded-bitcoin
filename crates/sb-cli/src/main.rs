//! `sb`: Shielded Bitcoin wallet and indexer.
//!
//! ```text
//! sb --profile deployments/signet-dev-3.json --data-dir ./sb-data --chain esplora:https://mempool.space/signet/api <command>
//! ```

mod ceremony;
mod feeauth;
mod prove;
mod relay;
mod serve;
mod swap;
mod vault;

use sb_common::{funding, htlc, http, witness};

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use funding::FundingState;

use sb_circuit::vk_sha256;
use sb_core::address::{Network as SbNetwork, PaymentAddress};
use sb_core::envelope::MintEnvelope;
use sb_core::note::NotePlaintext;
use sb_indexer::chain::esplora::Esplora;
use sb_indexer::chain::light::LightSource;
use sb_indexer::chain::rpc::BitcoinCoreRpc;
use sb_indexer::deployment::DevBoundary;
use sb_indexer::{ChainSource, Deployment, Indexer, Setup};
use sb_wallet::{Wallet, anchor_for};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "sb",
    version,
    about = "Shielded Bitcoin wallet and indexer (pre-alpha, insecure setup)"
)]
struct Cli {
    /// Deployment profile JSON.
    #[arg(long, global = true, default_value = "deployments/signet-dev-3.json")]
    profile: PathBuf,
    /// Refuse to run unless the deployment file has this identifier (every command prints it on stderr;
    /// take the expected one from the deployment's publisher, not from the file's sender).
    #[arg(long, global = true, env = "SB_EXPECT_DEPLOYMENT")]
    expect_deployment: Option<String>,
    /// Directory for indexer state and wallets.
    #[arg(long, global = true, default_value = "sb-data")]
    data_dir: PathBuf,
    /// PostgreSQL connection string for the indexer state (default: a JSON file in the data dir),
    /// e.g. `host=/var/run/postgresql dbname=shielded_bitcoin` or `postgresql://user:pass@host/db`.
    #[arg(long, global = true)]
    db: Option<String>,
    /// File holding the wallet passphrase (else `SB_WALLET_PASSPHRASE`, else a prompt).
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    /// Block source: `esplora:<url>`, `electrum:ssl://host:port` (or `ssl-pin://host:port/<sha256>`, `tcp://`),
    /// `rpc:<url>:<user>:<pass>`, `rpc-cookie:<url>:<cookie-path>`, or the two light modes over an
    /// `sb serve` indexer: `light:<url>` (verified sync; `light:<url>|<full source>` also checks
    /// block hashes there) and `proof:<url>` (its proven blocks, docs/REPLAY-PROOF.md §4.5).
    #[arg(
        long,
        global = true,
        default_value = "esplora:https://mempool.space/signet/api"
    )]
    chain: String,
    /// SOCKS5 proxy for every outbound connection, `socks5://host:port` (docs/PUBLICATION.md §2.1).
    #[arg(long, global = true, env = "SB_PROXY")]
    proxy: Option<String>,
    /// Broadcast carriers through this chain spec instead of `--chain` (§2.2).
    #[arg(long, global = true)]
    publish_via: Option<String>,
    /// Hold a carrier for a random number of seconds in `lo-hi` before broadcasting it (§2.3).
    #[arg(long, global = true, value_parser = parse_delay)]
    delay: Option<(u64, u64)>,
    #[command(subcommand)]
    cmd: Cmd,
}

/// `lo-hi` (seconds), or a single number.
fn parse_delay(s: &str) -> Result<(u64, u64), String> {
    let (lo, hi) = match s.split_once('-') {
        Some((a, b)) => (a, b),
        None => (s, s),
    };
    let lo: u64 = lo
        .trim()
        .parse()
        .map_err(|_| format!("bad delay {s:?}: lo-hi seconds"))?;
    let hi: u64 = hi
        .trim()
        .parse()
        .map_err(|_| format!("bad delay {s:?}: lo-hi seconds"))?;
    if hi < lo {
        return Err(format!("bad delay {s:?}: hi below lo"));
    }
    Ok((lo, hi))
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a new deployment profile (runs the insecure setup to pin the vk hash).
    ProfileNew {
        #[arg(long)]
        name: String,
        /// Implementation family: `paper` (default, this profile) or a variant's name (`a-halo2`), which routes to that variant.
        #[arg(long)]
        family: Option<String>,
        #[arg(long, default_value = "signet")]
        network: String,
        #[arg(long)]
        activation: u32,
        /// Hex scriptPubKey of the dev vault; enables mints.
        #[arg(long)]
        vault_script: Option<String>,
        /// Operator's shielded address; enables withdrawals.
        #[arg(long)]
        operator_address: Option<String>,
        /// How the vault is keyed: `shrincs` for the single-leaf P2MR outputs of the operator
        /// wallet's SHRINCS keys under the drafted rules (`sb vault-key` prints the first; only
        /// a node of those rules accepts them); absent for a P2WPKH address of its fee wallet.
        #[arg(long, requires = "vault_script")]
        vault_scheme: Option<String>,
        /// How the swap's Bitcoin HTLC is keyed: `shrincs` for two leaves of a P2MR output under
        /// the drafted rules, one SHRINCS key per swap and party (docs/SWAP.md §9); absent for
        /// today's P2WSH with secp256k1 keys. Needs the swap extension.
        #[arg(long)]
        htlc_scheme: Option<String>,
        /// Setup seed (hex, 32 bytes); defaults to all zeros.
        #[arg(long, conflicts_with = "ceremony_vk")]
        setup_seed: Option<String>,
        /// Verifying key from `sb ceremony export` (path relative to the profile); replaces the insecure setup.
        #[arg(long)]
        ceremony_vk: Option<String>,
        /// Proving key from `sb ceremony export` (wallets need it; indexers do not).
        #[arg(long, requires = "ceremony_vk")]
        ceremony_pk: Option<String>,
        /// Enable the swap extension with an insecure setup from the same seed (docs/SWAP.md).
        #[arg(long, conflicts_with = "swap_vk")]
        swap_insecure: bool,
        /// Enable the swap extension with a ceremony's verifying key (path relative to the profile).
        #[arg(long)]
        swap_vk: Option<String>,
        #[arg(long, requires = "swap_vk")]
        swap_pk: Option<String>,
        /// Where envelopes are published: `op-return` (profile §10) or `witness` (docs/WITNESS-CARRIER.md).
        #[arg(long, value_enum, default_value = "op-return")]
        carrier: CarrierArg,
        #[arg(long, default_value = "100")]
        window: u32,
        /// Anchor depth every wallet of the deployment uses (docs/PUBLICATION.md §3.3).
        #[arg(long, default_value = "3")]
        anchor_depth: u32,
        /// Enable replay proofs with an insecure batch-circuit setup of this many slots (docs/REPLAY-PROOF.md).
        #[arg(long)]
        batch_insecure: Option<usize>,
    },
    /// Multi-party setup of the Groth16 parameters (docs/CEREMONY.md).
    Ceremony {
        #[command(subcommand)]
        cmd: ceremony::CeremonyCmd,
    },
    /// Atomic swaps between shielded notes and transparent Bitcoin (docs/SWAP.md).
    Swap {
        #[command(subcommand)]
        cmd: swap::SwapCmd,
    },
    /// The Bitcoin HTLC side of a swap (docs/SWAP.md §9).
    Htlc {
        #[command(subcommand)]
        cmd: swap::HtlcCmd,
    },
    /// The fee vault: publication paid in shielded credit (docs/FEE-VAULT.md).
    FeeVault {
        #[command(subcommand)]
        cmd: vault::FeeVaultCmd,
    },
    /// Indexer: prove the replayed blocks for light clients (docs/REPLAY-PROOF.md §4.5).
    ProveBatches {
        /// First height to (re)prove; default: the first unproven one.
        #[arg(long)]
        from: Option<u32>,
        /// Build the fragments and write the files with zero proofs (timing the builder only).
        #[arg(long)]
        dry_run: bool,
    },
    /// Create a wallet (encrypted unless --no-encrypt).
    WalletNew {
        #[arg(long, default_value = "default")]
        name: String,
        /// Store the seed in plaintext (development only).
        #[arg(long)]
        no_encrypt: bool,
    },
    /// Encrypt an existing plaintext wallet file (or change the passphrase).
    WalletEncrypt {
        #[arg(long, default_value = "default")]
        name: String,
    },
    /// Show the wallet's shielded address and the transparent funding address to pay fees from.
    Address {
        #[arg(long, default_value = "default")]
        name: String,
        /// Derive a fresh shielded receive path and a fresh funding address.
        #[arg(long)]
        new: bool,
    },
    /// Replay the chain into the local state.
    Sync,
    /// Indexer status.
    Status,
    /// Scan accepted history for the wallet's notes and print the balance.
    Scan {
        #[arg(long, default_value = "default")]
        name: String,
        /// Forget the scan and read the accepted history from the start.
        #[arg(long)]
        rescan: bool,
    },
    /// Mint `amount` sat into the wallet (dev boundary; pays the vault).
    Mint {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        /// Only write the carrier to the outbox (fund it elsewhere, or `sb publish` it later).
        #[arg(long)]
        no_broadcast: bool,
    },
    /// Build and publish a private payment.
    Send {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        /// Only write the carrier to the outbox (fund it elsewhere, or `sb publish` it later).
        #[arg(long)]
        no_broadcast: bool,
        /// Hand the envelope to a sponsored relayer (`http://host:port`) instead of paying the carrier.
        #[arg(long, conflicts_with = "no_broadcast")]
        relay: Option<String>,
        /// Draw the carrier's fee from credit at a fee vault (`http://host:port`, docs/FEE-VAULT.md).
        #[arg(long, conflicts_with_all = ["no_broadcast", "relay"])]
        fee_vault: Option<String>,
        /// The most the fee vault may charge (default: twice its estimate).
        #[arg(long, requires = "fee_vault")]
        max_fee: Option<u64>,
        /// Operator of a fee vault: spend below the outstanding client credit (asks for confirmation).
        #[arg(long)]
        force: bool,
    },
    /// Withdraw `amount` sat to a Bitcoin address through the dev operator.
    Withdraw {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        amount: u64,
        /// Destination: a Bitcoin address on the deployment's network, or
        /// `script:<hex>`, the output script itself.
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        /// Only write the carrier to the outbox (fund it elsewhere, or `sb publish` it later).
        #[arg(long)]
        no_broadcast: bool,
        /// Hand the envelope to a sponsored relayer (`http://host:port`) instead of paying the carrier.
        #[arg(long, conflicts_with = "no_broadcast")]
        relay: Option<String>,
        /// Draw the carrier's fee from credit at a fee vault (`http://host:port`, docs/FEE-VAULT.md).
        #[arg(long, conflicts_with_all = ["no_broadcast", "relay"])]
        fee_vault: Option<String>,
        /// The most the fee vault may charge (default: twice its estimate).
        #[arg(long, requires = "fee_vault")]
        max_fee: Option<u64>,
        /// Operator of a fee vault: spend below the outstanding client credit (asks for confirmation).
        #[arg(long)]
        force: bool,
    },
    /// Publish a carrier from the outbox: pay it from a wallet's fee coins, or hand it to a relayer.
    Publish {
        /// Outbox label (`transfer-…`, `mint-…`, `withdraw-…`) or a path to its `.json`.
        label: String,
        /// Wallet whose fee coins pay the carrier (any wallet, not only the sender's).
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        /// Hand the envelope to a sponsored relayer (`http://host:port`) instead of paying the carrier.
        #[arg(long, conflicts_with = "reveal")]
        relay: Option<String>,
        /// Witness carrier: reveal an entry whose commit output was funded elsewhere.
        #[arg(long)]
        reveal: bool,
        /// Sign a first reveal under the drafted post-quantum rules although `--publish-via` names a node
        /// other than the chain source (a second view of the chain; the flag makes nothing safer).
        #[arg(long, requires = "reveal")]
        accept_publisher_view: bool,
        /// Draw the carrier's fee from credit at a fee vault (`http://host:port`, docs/FEE-VAULT.md).
        #[arg(long, conflicts_with_all = ["relay", "reveal"])]
        fee_vault: Option<String>,
        /// The most the fee vault may charge (default: twice its estimate).
        #[arg(long, requires = "fee_vault")]
        max_fee: Option<u64>,
    },
    /// Serve the indexer API for verified-sync clients (`--chain light:<url>`).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: String,
        /// Exit after this many requests (tests).
        #[arg(long)]
        max_requests: Option<u32>,
    },
    /// Run a sponsored relayer: publish other people's transfers from this wallet's fee coins.
    RelayServe {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        /// Carriers paid per hour at most.
        #[arg(long, default_value = "20")]
        max_per_hour: u32,
        /// Submissions checked per client address per minute at most.
        #[arg(long, default_value = "6")]
        max_checks_per_minute: u32,
        /// Seconds between replays to the chain tip.
        #[arg(long, default_value = "5")]
        sync_interval: u64,
        /// Exit after this many requests (tests).
        #[arg(long)]
        max_requests: Option<u32>,
    },
    /// Operator: pay pending withdraw requests from the vault.
    Payouts {
        #[arg(long, default_value = "operator")]
        name: String,
        #[arg(long, default_value = "2")]
        fee_rate: u64,
        #[arg(long)]
        no_broadcast: bool,
        /// Hand the vault on to a fresh receive address of this wallet: the
        /// first payout's change (every coin, with nothing pending) goes to
        /// it under the succession mark, and replay's ledger makes it the
        /// vault's current script (docs/BOUNDARY.md, "Supply").
        #[arg(long)]
        succeed: bool,
        /// A vault under the drafted rules whose key's state is lost or used up: move every
        /// coin to the next key's script through the key's stateless half, once; nothing
        /// pending is paid (docs/POST-QUANTUM.md §5.1k, the recovery path).
        #[arg(long, requires = "succeed")]
        recover: bool,
        /// Sign a vault under the drafted rules although `--publish-via` names a node
        /// other than the chain source: the mempool half of the key's leaf-reuse bound
        /// is then that one node's view, and a spend it has not seen lets a copy of this
        /// wallet sign a one-time leaf again. The flag only says, for this run, that you
        /// accept this; nothing is written down, and it makes nothing safer
        /// (docs/POST-QUANTUM.md §5.1k, what remains).
        #[arg(long)]
        accept_publisher_view: bool,
    },
    /// Operator of a vault under the drafted rules: the single-leaf P2MR script of this
    /// wallet's SHRINCS vault key (the first for `profile-new --vault-script`, the next for a
    /// look at where a succession will go), with its 48-byte public key.
    VaultKey {
        #[arg(long, default_value = "operator")]
        name: String,
        /// Which key: defaults to the wallet's current one (0 before any succession).
        #[arg(long)]
        index: Option<u32>,
    },
    /// Pay transparent coins from the wallet's funding address (e.g. to fund another wallet's fees).
    FundSend {
        #[arg(long, default_value = "default")]
        name: String,
        /// Destination: a Bitcoin address on the deployment's network, or
        /// `script:<hex>`, the output script itself.
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value = "1")]
        fee_rate: u64,
    },
    /// Show the TLS certificate fingerprint of an Electrum server for `ssl-pin://` (trust on first use).
    ElectrumFingerprint {
        /// `host:port`
        server: String,
    },
    /// Release input locks left by unpublished transfers.
    Unlock {
        #[arg(long, default_value = "default")]
        name: String,
    },
}

/// The vault's SHRINCS keys by index, as derived for the chain's reading.
pub(crate) type VaultKeys = Vec<(u32, sb_shrincs::Key)>;

pub(crate) struct Ctx {
    db: Option<String>,
    passphrase_file: Option<PathBuf>,
    profile_path: PathBuf,
    pub(crate) deployment: Deployment,
    data_dir: PathBuf,
    chain: String,
    /// Broadcast through this spec instead of `chain` (docs/PUBLICATION.md §2.2).
    publish_via: Option<String>,
    /// Hold carriers for a random `lo..=hi` seconds before broadcasting (§2.3).
    delay: Option<(u64, u64)>,
}

impl Ctx {
    fn state_path(&self) -> PathBuf {
        self.data_dir
            .join(format!("state-{}.json", self.deployment.name))
    }

    pub(crate) fn wallet_path(&self, name: &str) -> PathBuf {
        self.data_dir.join("wallets").join(format!("{name}.json"))
    }

    /// The fee-vault ledger of wallet `name` (docs/FEE-VAULT.md §6).
    pub(crate) fn ledger_path(&self, name: &str) -> PathBuf {
        self.data_dir.join(format!("fee-vault-{name}.json"))
    }

    /// Proven blocks of this deployment (docs/REPLAY-PROOF.md §4.5).
    pub(crate) fn batches_dir(&self) -> PathBuf {
        self.data_dir.join("batches").join(&self.deployment.name)
    }

    /// `proof:<url>`: the indexer a light client syncs proven blocks from.
    pub(crate) fn proof_url(&self) -> Option<&str> {
        self.chain.strip_prefix("proof:")
    }

    /// The batch circuit's proving parameters, cached in the data
    /// directory for an insecure setup like [`Self::params`].
    pub(crate) fn batch_params(&self) -> Result<sb_circuit::BatchParams> {
        let b = self
            .deployment
            .batch
            .as_ref()
            .ok_or_else(|| anyhow!("this deployment has no batch circuit"))?;
        let shape = self.deployment.batch_shape().expect("batch is set");
        if !matches!(b.setup, Setup::InsecureSeed { .. }) {
            return self
                .deployment
                .batch_params(&self.base_dir())?
                .ok_or_else(|| anyhow!("no batch parameters"));
        }
        let cache = self
            .data_dir
            .join("params")
            .join(format!("batch-{}.pk", hex::encode(b.vk_sha256)));
        if let Ok(bytes) = std::fs::read(&cache) {
            if let Ok(params) = sb_circuit::BatchParams::from_pk_bytes(shape, &bytes)
                && vk_sha256(params.vk()) == b.vk_sha256
            {
                return Ok(params);
            }
            eprintln!(
                "warning: ignoring a corrupt batch proving-key cache {}",
                cache.display()
            );
        }
        eprintln!("running the insecure batch setup ({} slots)…", b.n);
        let params = self
            .deployment
            .batch_params(&self.base_dir())?
            .ok_or_else(|| anyhow!("no batch parameters"))?;
        if let Some(dir) = cache.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&cache, params.pk_to_bytes()?)?;
        Ok(params)
    }

    fn base_dir(&self) -> PathBuf {
        self.profile_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub(crate) fn chain_source(&self) -> Result<Box<dyn ChainSource>> {
        match self.light_source()? {
            Some(l) => Ok(Box::new(l)),
            None => Self::full_source(&self.chain),
        }
    }

    /// `light:<url>[|<full source>]`: verified sync from an `sb serve`
    /// indexer, with block hashes cross-checked against the full source.
    fn light_source(&self) -> Result<Option<Rc<LightSource>>> {
        let Some(rest) = self.chain.strip_prefix("light:") else {
            return Ok(None);
        };
        let (url, headers) = match rest.split_once('|') {
            Some((u, h)) => (u, Some(Self::full_source(h)?)),
            None => (rest, None),
        };
        Ok(Some(Rc::new(LightSource::new(
            url,
            headers,
            self.deployment.carrier,
        ))))
    }

    fn full_source(spec: &str) -> Result<Box<dyn ChainSource>> {
        if let Some(url) = spec.strip_prefix("esplora:") {
            return Ok(Box::new(Esplora::new(url)));
        }
        if let Some(url) = spec.strip_prefix("electrum:") {
            return Ok(Box::new(sb_indexer::chain::electrum::Electrum::new(url)?));
        }
        if let Some(rest) = spec.strip_prefix("rpc-cookie:") {
            let (url, cookie) = rest
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("rpc-cookie:<url>:<cookie-path>"))?;
            return Ok(Box::new(BitcoinCoreRpc::with_cookie(
                url,
                Path::new(cookie),
            )?));
        }
        if let Some(rest) = spec.strip_prefix("rpc:") {
            let parts: Vec<&str> = rest.rsplitn(3, ':').collect();
            if parts.len() != 3 {
                bail!("rpc:<url>:<user>:<pass>");
            }
            return Ok(Box::new(BitcoinCoreRpc::new(parts[2], parts[1], parts[0])));
        }
        bail!("unknown chain spec {spec:?}")
    }

    /// Whether the publisher is the chain source's own node: no `--publish-via`,
    /// or one naming the full source `--chain` reads (for `light:<url>|<full>`,
    /// that full source). The vault key's counter bound asks the publisher's
    /// node about the mempool, so a second node is a second view of the chain.
    /// The full chain source behind `--chain` (`full_spec`); none for a
    /// `light:` spec without one. A first reveal of an externally funded
    /// entry reads it: a light block holds the deployment's own
    /// transactions, not a plain payment to a commit address.
    pub(crate) fn full_chain_source(&self) -> Result<Option<Box<dyn ChainSource>>> {
        full_spec(&self.chain).map(Self::full_source).transpose()
    }

    /// The chain a first reveal reads (`full_chain_source`), or the refusal
    /// that names the cause.
    fn first_reveal_chain(&self) -> Result<Box<dyn ChainSource>> {
        self.full_chain_source()?
            .ok_or_else(|| self.light_source_refusal())
    }

    /// A first reveal under a light chain source with no full source after
    /// `|`: refused before the light source is asked anything (the anchor
    /// window's tip included), since a light block holds the deployment's
    /// own transactions and not the plain payment to the commit address.
    /// A re-send of a signed reveal reads no chain and is not refused.
    fn check_first_reveal_source(&self, entry: &OutboxEntry) -> Result<()> {
        let first = entry
            .carrier_pq
            .as_ref()
            .is_some_and(|r| r.reveal_hex.is_none() && r.revealed.is_none());
        if first && full_spec(&self.chain).is_none() {
            return Err(self.light_source_refusal());
        }
        Ok(())
    }

    fn light_source_refusal(&self) -> anyhow::Error {
        anyhow!(
            "the chain source `{}` is a light one with no full source after `|`: a light block holds the deployment's own transactions, not a plain payment to the commit address, so the first reveal cannot see its funding or its leaf in the chain; give `light:<url>|<full source>`, or the full source alone, for this run",
            self.chain
        )
    }

    pub(crate) fn publisher_is_chain_node(&self) -> bool {
        let full = full_spec(&self.chain);
        match (self.publish_via.as_deref(), full) {
            (None, _) => true,
            (Some(via), Some(f)) => via == f,
            (Some(_), None) => false,
        }
    }

    /// UTXO lookup and broadcast through the same backend as `--chain` (for
    /// `light:`, through its full source; a relayer needs none).
    pub(crate) fn publisher(&self) -> Result<Box<dyn funding::Publisher>> {
        if self.publish_via.is_none() && self.proof_url().is_some() {
            bail!(
                "proof:<url> has no publisher: add --publish-via <full source>, or publish through --relay or --fee-vault"
            );
        }
        let spec = match self.publish_via.as_deref() {
            Some(s) => s,
            None => match self.chain.strip_prefix("light:") {
                Some(rest) => match rest.split_once('|') {
                    Some((_, full)) => full,
                    None => bail!(
                        "light:<url> has no publisher: add |<full source>, --publish-via, or publish through --relay"
                    ),
                },
                None => self.chain.as_str(),
            },
        };
        if let Some(url) = spec.strip_prefix("esplora:") {
            return Ok(Box::new(funding::EsploraPublisher::new(url)));
        }
        if let Some(url) = spec.strip_prefix("electrum:") {
            let electrum = sb_indexer::chain::electrum::Electrum::new(url)?;
            return Ok(Box::new(funding::ElectrumPublisher { electrum }));
        }
        if let Some(rest) = spec.strip_prefix("rpc-cookie:") {
            let (url, cookie) = rest
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("rpc-cookie:<url>:<cookie-path>"))?;
            let rpc = BitcoinCoreRpc::with_cookie(url, Path::new(cookie))?;
            return Ok(Box::new(funding::RpcPublisher { rpc }));
        }
        if let Some(rest) = spec.strip_prefix("rpc:") {
            let parts: Vec<&str> = rest.rsplitn(3, ':').collect();
            if parts.len() != 3 {
                bail!("rpc:<url>:<user>:<pass>");
            }
            let rpc = BitcoinCoreRpc::new(parts[2], parts[1], parts[0]);
            return Ok(Box::new(funding::RpcPublisher { rpc }));
        }
        bail!("unknown chain spec {spec:?}")
    }

    fn store(&self) -> Result<Box<dyn sb_indexer::StateStore>> {
        Ok(match &self.db {
            Some(conn) => Box::new(sb_indexer::PgStore::connect(
                conn,
                &self.deployment.state_id(),
            )?),
            None => Box::new(sb_indexer::JsonStore::new(self.state_path())),
        })
    }

    pub(crate) fn indexer(&self) -> Result<(Indexer, Box<dyn sb_indexer::StateStore>)> {
        let verifier = self.deployment.verifier(&self.base_dir())?;
        let mut store = self.store()?;
        let state = store.load()?;
        let mut idx = Indexer::new(self.deployment.clone(), verifier, state);
        idx.bind_state(self.chain.starts_with("proof:"))?;
        if let Some(sv) = self.deployment.swap_verifier(&self.base_dir())? {
            idx = idx.with_swap_verifier(sv);
        }
        Ok((idx, store))
    }

    /// Passphrase from --passphrase-file, then SB_WALLET_PASSPHRASE, then a prompt.
    fn passphrase(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>> {
        let p = if let Some(p) = &self.passphrase_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(p)?.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    eprintln!(
                        "warning: {} is readable by others (mode {mode:03o}); chmod 600 it",
                        p.display()
                    );
                }
            }
            Zeroizing::new(
                std::fs::read_to_string(p)?
                    .trim_end_matches(['\n', '\r'])
                    .to_string(),
            )
        } else if let Ok(p) = std::env::var("SB_WALLET_PASSPHRASE") {
            Zeroizing::new(p)
        } else {
            let p = Zeroizing::new(rpassword::prompt_password(prompt)?);
            if confirm && *Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?) != *p
            {
                bail!("passphrases differ");
            }
            p
        };
        if confirm && p.is_empty() {
            bail!("an empty passphrase protects nothing");
        }
        Ok(p)
    }

    pub(crate) fn wallet(&self, name: &str) -> Result<Wallet> {
        let path = self.wallet_path(name);
        let w = match Wallet::load(&path, None) {
            Ok(w) => {
                eprintln!(
                    "warning: wallet {name} is stored in plaintext; run `sb wallet-encrypt --name {name}`"
                );
                w
            }
            Err(sb_wallet::WalletError::PassphraseRequired) => {
                let pass = self.passphrase(&format!("Passphrase for wallet {name}: "), false)?;
                Wallet::load(&path, Some(pass.as_str()))
                    .with_context(|| format!("wallet {name}"))?
            }
            Err(e) => {
                return Err(e).with_context(|| format!("wallet {name} (run `sb wallet-new`)"));
            }
        };
        // a wallet file is bound to the deployment that made it: its notes,
        // anchors and addresses mean nothing under another
        if !w.network.shares_hrp(self.deployment.network) || w.deployment != self.deployment.name {
            bail!(
                "wallet {name} was made for deployment {} on {:?}; this profile is {} on {:?}",
                w.deployment,
                w.network,
                self.deployment.name,
                self.deployment.network
            );
        }
        Ok(w)
    }

    pub(crate) fn btc_network(&self) -> bitcoin::Network {
        match self.deployment.network {
            SbNetwork::Mainnet => bitcoin::Network::Bitcoin,
            SbNetwork::Testnet => bitcoin::Network::Testnet,
            SbNetwork::Signet => bitcoin::Network::Signet,
            SbNetwork::Regtest => bitcoin::Network::Regtest,
        }
    }

    /// Proving parameters; an insecure-seed setup is generated once and
    /// kept under the data directory, keyed by the verifying-key hash.
    pub(crate) fn params(&self) -> Result<sb_circuit::TransferParams> {
        if !matches!(self.deployment.setup, Setup::InsecureSeed { .. }) {
            return Ok(self.deployment.params(&self.base_dir())?);
        }
        let cache = self.data_dir.join("params").join(format!(
            "{}.pk",
            hex::encode(self.deployment.transfer_vk_sha256)
        ));
        if let Ok(bytes) = std::fs::read(&cache) {
            if let Ok(params) = sb_circuit::TransferParams::from_pk_bytes(&bytes)
                && vk_sha256(params.vk()) == self.deployment.transfer_vk_sha256
            {
                return Ok(params);
            }
            eprintln!(
                "warning: ignoring a corrupt proving-key cache {}",
                cache.display()
            );
        }
        let params = self.deployment.params(&self.base_dir())?;
        if let Some(dir) = cache.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&cache, params.pk_to_bytes()?) {
            eprintln!("warning: could not cache the proving key: {e}");
        }
        Ok(params)
    }

    /// The swap extension's proving parameters, cached like [`Self::params`].
    pub(crate) fn swap_params(&self) -> Result<sb_circuit::SwapParams> {
        let sw = self
            .deployment
            .swap
            .as_ref()
            .ok_or_else(|| anyhow!("this deployment has no swap extension"))?;
        if !matches!(sw.setup, Setup::InsecureSeed { .. }) {
            return Ok(self
                .deployment
                .swap_params(&self.base_dir())?
                .expect("swap section present"));
        }
        let cache = self
            .data_dir
            .join("params")
            .join(format!("{}.pk", hex::encode(sw.vk_sha256)));
        if let Ok(bytes) = std::fs::read(&cache) {
            if let Ok(params) = sb_circuit::SwapParams::from_pk_bytes(&bytes)
                && vk_sha256(params.vk()) == sw.vk_sha256
            {
                return Ok(params);
            }
            eprintln!(
                "warning: ignoring a corrupt proving-key cache {}",
                cache.display()
            );
        }
        let params = self
            .deployment
            .swap_params(&self.base_dir())?
            .expect("swap section present");
        if let Some(dir) = cache.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&cache, params.pk_to_bytes()?) {
            eprintln!("warning: could not cache the proving key: {e}");
        }
        Ok(params)
    }

    pub(crate) fn funding(&self, wallet: &Wallet) -> Result<funding::FundingWallet> {
        let seed = zeroize::Zeroizing::new(hex::decode(&*wallet.seed_hex())?);
        let seed = <[u8; 32]>::try_from(&seed[..]).map_err(|_| anyhow!("seed length"))?;
        Ok(funding::FundingWallet::new(seed, self.btc_network()))
    }

    fn funding_state(wallet: &Wallet) -> FundingState {
        FundingState {
            receive: wallet.funding_receive,
            change: wallet.funding_change,
        }
    }

    /// Is this deployment's vault keyed by SHRINCS keys under the drafted
    /// rules (`docs/BOUNDARY.md` "Supply", the vault's scheme)?
    fn vault_is_shrincs(&self) -> bool {
        self.deployment
            .boundary
            .as_ref()
            .is_some_and(|b| b.vault_is_shrincs())
    }

    /// The wallet's `index`-th SHRINCS vault key, `sb/v1/vault/shrincs/<index>`
    /// from its seed, of the vault's shape (16 leaves).
    pub(crate) fn vault_pq_key(&self, wallet: &Wallet, index: u32) -> Result<sb_shrincs::Key> {
        self.shrincs_key(
            wallet,
            &format!("sb/v1/vault/shrincs/{index}"),
            sb_shrincs::Structure::vault(),
        )
    }

    /// The vault key's state: its own file beside the wallet
    /// (`sb_wallet::vault_pq_path`), else the wallet's field from before
    /// that file, else the first key with nothing reserved.
    pub(crate) fn vault_pq_state(
        &self,
        wallet: &Wallet,
        name: &str,
    ) -> Result<sb_wallet::VaultPqState> {
        Ok(sb_wallet::load_vault_pq(&self.wallet_path(name))?
            .or_else(|| wallet.vault_pq.clone())
            .unwrap_or_default())
    }

    /// Write the vault key's state to its file; never lower than the file
    /// holds (`sb_wallet::save_vault_pq`).
    pub(crate) fn save_vault_pq_state(
        &self,
        name: &str,
        state: &sb_wallet::VaultPqState,
    ) -> Result<()> {
        Ok(sb_wallet::save_vault_pq(&self.wallet_path(name), state)?)
    }

    /// Which of this wallet's SHRINCS vault keys the chain's current vault
    /// script is, among the first `key_index + GAP` of them: the chain's
    /// word on which key is current, against which the state is checked
    /// and from which the next key is counted.
    pub(crate) fn current_vault_key(
        &self,
        wallet: &Wallet,
        state: &sb_wallet::VaultPqState,
        current: &bitcoin::ScriptBuf,
    ) -> Result<Option<(u32, VaultKeys)>> {
        let upto = state.key_index + funding::GAP;
        let found = find_vault_key(
            &|i| self.vault_pq_key(wallet, i),
            current,
            upto,
            VAULT_KEY_SEARCH,
        )?;
        if let Some((i, _)) = &found
            && *i > upto
        {
            eprintln!(
                "the vault's current script is this wallet's SHRINCS vault key {i}, beyond the state's key {} and the gap of {}: the state is behind the chain (a state file lost, or successions this copy has not seen)",
                state.key_index,
                funding::GAP
            );
        }
        Ok(found)
    }

    /// A SHRINCS key of the wallet: `info` from its seed, of `structure`.
    pub(crate) fn shrincs_key(
        &self,
        wallet: &Wallet,
        info: &str,
        structure: sb_shrincs::Structure,
    ) -> Result<sb_shrincs::Key> {
        let seed = zeroize::Zeroizing::new(hex::decode(&*wallet.seed_hex())?);
        let seed = <[u8; 32]>::try_from(&seed[..]).map_err(|_| anyhow!("seed length"))?;
        Ok(sb_shrincs::Key::derive(&seed, info, structure)?)
    }

    /// The funding address to show: the first receive index not used yet.
    fn funding_address(&self, wallet: &Wallet) -> Result<bitcoin::Address> {
        self.funding(wallet)?
            .receive_address(Self::funding_state(wallet))
    }

    /// The dev boundary's first vault script, if the profile has one.
    fn vault_script(&self) -> Result<Option<bitcoin::ScriptBuf>> {
        Ok(match &self.deployment.boundary {
            Some(b) => Some(bitcoin::ScriptBuf::from_bytes(hex::decode(
                &b.vault_script_hex,
            )?)),
            None => None,
        })
    }

    /// The vault's chain of scripts as the replayed state shows it
    /// (`docs/BOUNDARY.md`, "Supply"): the profile's first and every
    /// successor a marked spend added; empty without a boundary.
    fn vault_scripts(&self) -> Result<Vec<bitcoin::ScriptBuf>> {
        let Some(first) = self.vault_script()? else {
            return Ok(Vec::new());
        };
        let state = self.store()?.load()?;
        Ok(state.vault.chain(&first))
    }

    /// The vault script a deposit pays today: the chain's last.
    fn vault_current(&self) -> Result<Option<bitcoin::ScriptBuf>> {
        Ok(self.vault_scripts()?.pop())
    }

    /// Pay `outputs` from the wallet's fee coins, broadcast, and persist the
    /// address counters the payment advanced.
    pub(crate) fn pay(
        &self,
        wallet: &mut Wallet,
        name: &str,
        outputs: Vec<bitcoin::TxOut>,
        fee_rate: u64,
    ) -> Result<bitcoin::Transaction> {
        let publisher = self.publisher()?;
        let funding = self.funding(wallet)?;
        // the vault's coins are `payouts`' alone (docs/BOUNDARY.md, "Supply")
        let (coins, st) = funding.coins_except(
            publisher.as_ref(),
            Self::funding_state(wallet),
            &self.vault_scripts()?,
        )?;
        let (tx, next) = funding.build_tx(&coins, st, outputs, fee_rate)?;
        // counters first: a crash after the broadcast must not reuse the
        // change address (an unused index is the harmless outcome)
        wallet.funding_receive = next.receive;
        wallet.funding_change = next.change;
        wallet.save(&self.wallet_path(name))?;
        publisher.broadcast(&tx)?;
        Ok(tx)
    }

    /// A payment from the vault alone (`docs/BOUNDARY.md`, "Supply"): the
    /// inputs are this wallet's coins on the vault's scripts and the change
    /// returns to the current one, so that replay's ledger sees a release
    /// and the vault's value stays what the chain holds. With `next`, the
    /// change goes to that script under the succession mark instead, and
    /// the ledger adds it to the chain. Signed, not broadcast; also returns
    /// what leaves the vault, the outputs and the fee. Signed, or deferred
    /// for a reason the caller prints, with nothing reserved for it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn vault_payment(
        &self,
        wallet: &Wallet,
        name: &str,
        first: &bitcoin::ScriptBuf,
        ledger: &sb_indexer::vault::VaultLedger,
        ledger_tip: sb_common::chain::BlockId,
        mut outputs: Vec<bitcoin::TxOut>,
        fee_rate: u64,
        next: Option<bitcoin::ScriptBuf>,
        recover: bool,
        may_spend: &dyn Fn(u64) -> Option<String>,
    ) -> Result<VaultPayment> {
        let publisher = self.publisher()?;
        let funding = self.funding(wallet)?;
        let st = Self::funding_state(wallet);
        let chain = ledger.chain(first);
        let pq = self.vault_is_shrincs();
        if recover && !pq {
            bail!("--recover is for a vault under the drafted rules (the profile's vault scheme)");
        }
        let current = chain.last().expect("the chain has its first").clone();
        // the coins on the chain's scripts, each with what spends it; under
        // the drafted rules the chain's current script is found among this
        // wallet's keys first, since the state is checked against it
        let mut state = if pq {
            self.vault_pq_state(wallet, name)?
        } else {
            Default::default()
        };
        let (current_index, pq_keys) = if pq {
            let Some((i, keys)) = self.current_vault_key(wallet, &state, &current)? else {
                bail!(
                    "the vault's current script is none of this wallet's first {} SHRINCS vault keys",
                    state.key_index + funding::GAP + 1
                );
            };
            (i, keys)
        } else {
            (0, Vec::new())
        };
        // a succession this wallet signed: shown by the chain now, or still
        // waiting for its block, in which case the coins it spends are in
        // flight and nothing else is signed until it confirms or the
        // operator gives it up
        if pq && let Some(p) = state.pending_succession.clone() {
            if current_index == state.key_index {
                state.pending_succession = None;
                self.save_vault_pq_state(name, &state)?;
            } else if recover {
                // the operator's word that it will never confirm
                state.pending_succession = None;
            } else {
                bail!(
                    "the succession in {} (key {} to key {}) is not in a block yet: it was sent again; wait for its block, or `payouts --succeed --recover` if it will never confirm",
                    p.txid,
                    p.from_index,
                    state.key_index
                );
            }
        }
        let mut coins: Vec<funding::Spendable> = Vec::new();
        if pq {
            let leaves = sb_shrincs::Structure::vault().leaves();
            for (_, k) in &pq_keys {
                let spk = sb_shrincs::script::single_leaf_output(k.public());
                if !chain.contains(&spk) {
                    continue;
                }
                let root = sb_shrincs::script::p2mr_root(&spk).expect("a P2MR output");
                let addr = sb_shrincs::script::p2mr_address(&root, self.btc_network());
                // the current key signs with a leaf (planned at the largest
                // size, so the plan errs towards a higher fee); a retired
                // key, whose state this wallet no longer keeps, and a key in
                // recovery sign with the stateless half
                let counter = (spk == current && !recover).then_some(leaves - 1);
                for utxo in publisher.utxos(&addr)? {
                    coins.push(funding::Spendable {
                        utxo,
                        spender: funding::Spender::Shrincs { key: k, counter },
                    });
                }
            }
        } else {
            let (all, _) = funding.coins(publisher.as_ref(), st)?;
            for c in all {
                if funding
                    .key(c.chain, c.index)
                    .is_ok_and(|k| chain.contains(&k.address.script_pubkey()))
                {
                    coins.push(funding::Spendable {
                        utxo: c.utxo,
                        spender: funding::Spender::Funding {
                            chain: c.chain,
                            index: c.index,
                        },
                    });
                }
            }
        }
        if coins.is_empty() {
            bail!(
                "this wallet holds no coins on the vault's scripts; the vault must be one of the operator wallet's funding addresses (or, under the drafted rules, one of its SHRINCS vault keys)"
            );
        }
        // a succession moves every coin to the next script, whether or not
        // a payout rides on it: none stays on the retired key, whose leaves
        // the wallet keeps no state for afterwards
        let sweep = next.is_some();
        let change = match &next {
            Some(n) => {
                if chain.contains(n) {
                    bail!("the vault's next script is already in its chain");
                }
                outputs.push(bitcoin::TxOut {
                    value: bitcoin::Amount::ZERO,
                    script_pubkey: sb_indexer::succession_mark(n),
                });
                n.clone()
            }
            None => chain.last().expect("the chain has its first").clone(),
        };
        // the ledger's coins alone: one the replay does not hold (paid before
        // the activation height, or change not replayed yet) is outside `U`,
        // and a payment from it would not show as this burn's release
        let mut coins: Vec<funding::Spendable> = coins
            .into_iter()
            .filter(|c| ledger.holds(&c.utxo.outpoint))
            .collect();
        // a succession with more coins on the current key than leaves left
        // (#69): the leaves go to the largest coins and the rest move
        // through the stateless half, each input planned at its own size,
        // instead of a refusal that left the whole sweep to the recovery
        if pq && sweep && !recover && current_index == state.key_index {
            let leaves = sb_shrincs::Structure::vault().leaves();
            let left = leaves.saturating_sub(state.counter);
            let mut stateful: Vec<usize> = coins
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    matches!(
                        c.spender,
                        funding::Spender::Shrincs {
                            counter: Some(_),
                            ..
                        }
                    )
                })
                .map(|(i, _)| i)
                .collect();
            if stateful.len() as u64 > left {
                stateful.sort_by(|&a, &b| coins[b].utxo.value.cmp(&coins[a].utxo.value));
                for &i in stateful.iter().skip(left as usize) {
                    if let funding::Spender::Shrincs { counter, .. } = &mut coins[i].spender {
                        *counter = None;
                    }
                }
                println!(
                    "the succession moves {} coin(s) of the current key with {left} leaf(s) left: {} through the stateless half (5 777 bytes each)",
                    stateful.len(),
                    stateful.len() as u64 - left
                );
            }
        }
        if coins.is_empty() {
            return Ok(VaultPayment::Deferred(
                "this wallet's coins on the vault script are not in the replayed vault ledger (paid before the activation height, or change not replayed yet); sync, or fund the vault after the activation".into(),
            ));
        }
        // plan first; every check that can still refuse or defer comes
        // before a leaf is reserved, so that a payment that never goes out
        // uses none (the plan gives the total, the fee and the outflow)
        let plan = funding::plan_inputs(&coins, &outputs, fee_rate, &change, sweep)?;
        let target: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
        if plan.total < target.saturating_add(plan.fee) {
            bail!(
                "the vault's coins the ledger holds come to {} sat; this payment needs {target} sat and a fee of {} sat",
                plan.total,
                plan.fee
            );
        }
        if next.is_some() && plan.total - target - plan.fee < funding::DUST_LIMIT {
            bail!(
                "the succession needs the change output, and the vault's coins leave none above the dust limit"
            );
        }
        // what leaves the vault: the outputs paid (the succession's mark is
        // worth nothing) and the fee; a change below the dust limit is not
        // returned but left to the fee (the builder drops it), and the whole
        // total leaves then (#69: the rule saw the plan's fee alone, and up
        // to 545 sat more could leave)
        let change_value = plan.total - target - plan.fee;
        let outflow = if change_value < funding::DUST_LIMIT {
            plan.total
        } else {
            target + plan.fee
        };
        if let Some(why) = may_spend(outflow) {
            return Ok(VaultPayment::Deferred(why));
        }
        // then reserve exactly the leaves the payment uses, in the key's
        // state file before anything is signed (docs/POST-QUANTUM.md §5.1k:
        // a reserved leaf is never reused, signed or not)
        let mut chosen: Vec<funding::Spendable> = Vec::new();
        if pq {
            let leaves = sb_shrincs::Structure::vault().leaves();
            // the chain's reading of the key's leaves: the ledger's blocks,
            // and everything the publisher's node knows — its mempool, and
            // its blocks where they are not the ledger's — since another
            // copy of this wallet may have signed moments ago (the review's
            // second pass: a hot standby or a restored copy at the same
            // counter would reuse the leaf a spend not yet in the ledger used)
            let confirmed = ledger.stateful_bound(&current, sb_shrincs::Structure::vault());
            let seen = {
                let cur_key = pq_keys
                    .iter()
                    .find(|(i, _)| *i == current_index)
                    .map(|(_, k)| k)
                    .expect("the current key is among the keys");
                // every unspent output of the key's script the ledger
                // shows (the ledger is at the node's tip: the payout path
                // checks that first), not the coins this run would spend:
                // the spend another copy signed may take any of them
                let spent: Vec<bitcoin::OutPoint> = ledger.unspent_of(&current);
                let addr = sb_shrincs::script::p2mr_address(
                    &sb_shrincs::script::p2mr_root(&current).expect("a P2MR output"),
                    self.btc_network(),
                );
                let bound = seen_leaf_bound(publisher.as_ref(), cur_key, &addr, &spent)?;
                // the chain source's tip again, after the publisher was
                // read, by height and hash: a block that arrived meanwhile
                // may hold the spend the mempool no longer does, and the
                // ledger has not read it; then the two halves together are
                // not the whole, and the run refuses
                let node = self.chain_source()?.tip()?;
                if node.height != ledger_tip.height || node.hash != ledger_tip.hash {
                    bail!(
                        "the chain moved while the vault key's counter was being checked (the ledger's last block is {} at height {}, the node's {} at {}): run `sb sync` and run again",
                        ledger_tip.hash,
                        ledger_tip.height,
                        node.hash,
                        node.height
                    );
                }
                bound
            };
            let shown = confirmed.max(seen);
            let stateful = plan
                .inputs
                .iter()
                .filter(|&&i| {
                    matches!(
                        coins[i].spender,
                        funding::Spender::Shrincs {
                            counter: Some(_),
                            ..
                        }
                    )
                })
                .count() as u64;
            if stateful > 0 {
                if current_index != state.key_index {
                    bail!(
                        "the chain's current vault script is this wallet's key {current_index}, its state names key {}: the counter cannot be trusted; `payouts --succeed --recover` moves the coins on through the stateless half",
                        state.key_index
                    );
                }
                if state.counter < shown {
                    bail!(
                        "the stateful signatures under the vault's current key, in blocks or in the mempool, put its next counter at {shown} at least and this wallet's counter is {}: the state is behind the chain (another copy of this wallet signed?); `payouts --succeed --recover` moves the coins on through the stateless half",
                        state.counter
                    );
                }
                if state.counter.saturating_add(stateful) > leaves {
                    bail!(
                        "the vault's key has {} of its {leaves} leaves left and this payment needs {stateful}; `payouts --succeed` hands the vault to the next key with one leaf a coin, or `--succeed --recover` through the stateless half with none",
                        leaves.saturating_sub(state.counter)
                    );
                }
            }
            let first_counter = state.counter;
            if stateful > 0 {
                state.counter += stateful;
                self.save_vault_pq_state(name, &state)?;
            }
            let mut next_counter = first_counter;
            for &i in &plan.inputs {
                let c = &coins[i];
                let spender = match &c.spender {
                    funding::Spender::Shrincs {
                        key,
                        counter: Some(_),
                    } => {
                        let counter = next_counter;
                        next_counter += 1;
                        funding::Spender::Shrincs {
                            key,
                            counter: Some(counter),
                        }
                    }
                    funding::Spender::Shrincs { key, counter: None } => {
                        funding::Spender::Shrincs { key, counter: None }
                    }
                    funding::Spender::Funding { chain, index } => funding::Spender::Funding {
                        chain: *chain,
                        index: *index,
                    },
                };
                chosen.push(funding::Spendable {
                    utxo: c.utxo.clone(),
                    spender,
                });
            }
        } else {
            for &i in &plan.inputs {
                let c = &coins[i];
                let funding::Spender::Funding { chain, index } = &c.spender else {
                    unreachable!("today's vault spends with funding keys")
                };
                chosen.push(funding::Spendable {
                    utxo: c.utxo.clone(),
                    spender: funding::Spender::Funding {
                        chain: *chain,
                        index: *index,
                    },
                });
            }
        }
        // every chosen coin goes in: under the drafted rules each has a leaf
        // reserved for it, and a build that stopped one coin short would
        // leave that leaf unused (#69)
        let (tx, _) = funding.build_tx_spending(
            &chosen,
            st,
            outputs,
            fee_rate,
            change.clone(),
            sweep || pq,
        )?;
        if next.is_some()
            && tx
                .output
                .iter()
                .filter(|o| o.script_pubkey == change)
                .count()
                != 1
        {
            // checked from the plan above; the built transaction agrees
            bail!("the succession's change output is missing from the built transaction");
        }
        let spent: u64 = tx
            .input
            .iter()
            .filter_map(|i| coins.iter().find(|c| c.utxo.outpoint == i.previous_output))
            .map(|c| c.utxo.value)
            .sum();
        let returned: u64 = tx
            .output
            .iter()
            .filter(|o| chain.contains(&o.script_pubkey) || o.script_pubkey == change)
            .map(|o| o.value.to_sat())
            .sum();
        Ok(VaultPayment::Signed {
            tx,
            outflow: spent.saturating_sub(returned),
        })
    }

    /// Write a carrier to the outbox and publish it as `mode` says; `payer`
    /// is the wallet (and its name) whose fee coins pay when self-funding.
    pub(crate) fn publish(
        &self,
        mut payer: Option<(&mut Wallet, &str)>,
        label: &str,
        entry: &OutboxEntry,
        fee_rate: u64,
        mode: PublishMode,
    ) -> Result<Option<bitcoin::Txid>> {
        let outbox = self.data_dir.join("outbox");
        std::fs::create_dir_all(&outbox)?;
        let envelope = hex::decode(&entry.envelope)?;
        let outputs = entry.outputs()?;
        let carrier = self.deployment.carrier;
        let witness_mode = carrier.is_witness();
        let pq_rules = carrier.pq_rules();
        let pq = pq_rules.is_some();
        let json_path = outbox.join(format!("{label}.json"));
        let tx_path = outbox.join(format!("{label}.tx"));
        // the unfunded template: the carrier outputs, or the commit output
        // (address and value); under the drafted rules the commit's key is
        // derived for this entry, and what it was derived for is recorded
        // in the entry before anything else happens
        let mut entry = entry.clone();
        // an entry that already records a reveal key and no reveal is
        // never given a second key: the random value the first was
        // derived from is in this record alone, and a coin at its commit
        // address would be lost with it
        if pq
            && let Some(r) = &entry.carrier_pq
            && r.revealed.is_none()
        {
            let at = match &payer {
                Some((w, _)) => self
                    .pq_commitment(w, &entry, r)
                    .map(|(c, _)| format!(" ({})", c.address))
                    .unwrap_or_default(),
                None => String::new(),
            };
            if r.reveal_hex.is_some() {
                bail!(
                    "the entry {label} already records a reveal key and no reveal: a new pair would derive another key, and the coin at the recorded commit address{at} could never be spent. The pair is signed and kept; `sb publish {label} --name <the wallet that wrote it> --reveal` sends it (again)"
                );
            }
            bail!(
                "the entry {label} already records a reveal key and no reveal: a new pair would derive another key, and a coin at the recorded commit address{at} could never be spent. Fund that address once, then `sb publish {label} --name <the wallet that wrote it> --reveal`"
            );
        }
        let commit = match (witness_mode, &mut payer) {
            (true, Some((w, name))) if pq && matches!(mode, PublishMode::Outbox) => {
                let fw = self.funding(w)?;
                let st = Self::funding_state(w);
                let change = fw.key(funding::Chain::Change, st.change)?.address;
                let nonce: [u8; 32] = rand::random();
                let extra = entry.extra_outputs()?;
                let memo = entry.memo_bytes()?;
                let fields = witness::CarrierKeyFields {
                    envelope: &envelope,
                    extra: &extra,
                    memo: memo.as_deref(),
                    change: &change,
                    fee_rate,
                    commit_id: &nonce,
                };
                let salt = witness::carrier_salt(&fields);
                let rules = pq_rules.expect("a carrier of the post-quantum rules");
                let key = fw.carrier_pq_key(&salt, rules)?;
                let c =
                    witness::CommitmentPq::new(&envelope, key.public(), self.btc_network(), rules);
                let value = c.required_value(&extra, memo.as_deref(), fee_rate);
                entry.carrier_pq = Some(witness::CarrierPqRecord::new(&fields, &salt, rules));
                w.funding_change = st.change + 1;
                w.save(&self.wallet_path(name))?;
                Some((c.address.clone(), c.script_pubkey(), value))
            }
            (true, Some((w, _))) if !pq => {
                let key = self.funding(w)?.key(funding::Chain::Receive, 0)?;
                let c = witness::Commitment::new(
                    &envelope,
                    &key.keypair().x_only_public_key().0,
                    self.btc_network(),
                )?;
                let value = c.required_value(
                    &entry.extra_outputs()?,
                    entry.memo_bytes()?.as_deref(),
                    fee_rate,
                );
                Some((c.address.clone(), c.script_pubkey(), value))
            }
            _ => None,
        };
        write_entry(&json_path, &entry)?;
        std::fs::write(outbox.join(format!("{label}.hex")), hex::encode(&envelope))?;
        match &commit {
            Some((_, spk, value)) => std::fs::write(
                &tx_path,
                funding::unfunded_hex(&[bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(*value),
                    script_pubkey: spk.clone(),
                }]),
            )?,
            // an unfunded OP_RETURN carrier is a template only for an
            // OP_RETURN deployment; under a witness carrier a self-funded,
            // relayed or fee-vault publish leaves no template, and a stale
            // one from an earlier run is removed
            None if witness_mode => {
                let _ = std::fs::remove_file(&tx_path);
            }
            None => std::fs::write(&tx_path, funding::unfunded_hex(&outputs))?,
        }
        let entry = &entry;
        println!(
            "envelope ({} bytes) written to {}",
            envelope.len(),
            json_path.display()
        );
        if !matches!(mode, PublishMode::Outbox) {
            self.hold_before_publishing(&envelope)?;
        }
        let txid = match mode {
            PublishMode::Outbox if commit.is_some() => {
                let (address, _, value) = commit.as_ref().expect("checked");
                println!(
                    "witness carrier: commit output {} sat to {} (template in {})",
                    value,
                    address,
                    tx_path.display()
                );
                if pq {
                    println!(
                        "the reveal's key is derived for this entry alone (change {}, fee rate {fee_rate}): fund the address once; a second coin there is not spent by this wallet",
                        entry
                            .carrier_pq
                            .as_ref()
                            .map(|r| r.change.as_str())
                            .unwrap_or("?")
                    );
                    println!(
                        "KEEP {} until the reveal is broadcast: the key is derived from a random value recorded there and nowhere else; without the file the funded commit cannot be spent",
                        json_path.display()
                    );
                }
                println!(
                    "fund that address with at least {value} sat from any wallet, then reveal from this one:"
                );
                println!("  sb publish {label} --name <this wallet> --reveal");
                if let Some(h_anchor) = envelope_anchor(&envelope) {
                    // the reveal must be broadcast while the anchor is inside
                    // the window (a tip of h_anchor + W - 1 at the latest) with
                    // the funding anchor_depth deep: its block at
                    // h_anchor + W - anchor_depth at the latest (#69)
                    let w = self.deployment.window_w;
                    let depth = self.deployment.anchor_depth;
                    println!(
                        "  with the funding in a block at height {} at the latest and the reveal at a tip of {} at the latest: the anchor {h_anchor} leaves the window W={w} after that, the chain rejects the envelope, and the reveal then only brings the coin back to this wallet",
                        (h_anchor + w).saturating_sub(depth),
                        (h_anchor + w).saturating_sub(1)
                    );
                }
                None
            }
            PublishMode::Outbox => {
                println!("unfunded carrier (no inputs) in {}", tx_path.display());
                println!("publish it from any wallet, e.g. Bitcoin Core:");
                println!(
                    "  bitcoin-cli fundrawtransaction $(cat {0}) | jq -r .hex | xargs bitcoin-cli signrawtransactionwithwallet | jq -r .hex | xargs bitcoin-cli sendrawtransaction",
                    tx_path.display()
                );
                println!(
                    "or from an sb wallet holding fee coins:  sb publish {label} --name <wallet>"
                );
                if entry.extra.is_empty() {
                    println!(
                        "or through a sponsored relayer:         sb publish {label} --relay http://host:port"
                    );
                }
                None
            }
            PublishMode::Relay(url) => {
                if !entry.extra.is_empty() {
                    bail!("a mint pays the vault; a relayer only publishes transfers");
                }
                let memo = entry.memo.as_deref().map(hex::decode).transpose()?;
                let txid = relay::submit(&url, &envelope, memo.as_deref())?;
                println!("relayed by {url}: {txid}");
                Some(txid)
            }
            PublishMode::FeeVault { url, max_fee } => {
                if !entry.extra.is_empty() {
                    bail!("a mint pays the vault; the fee vault only publishes transfers");
                }
                let (wallet, _) = payer.ok_or_else(|| {
                    anyhow!("the fee vault needs the wallet that holds the deposit (--name)")
                })?;
                let memo = entry.memo.as_deref().map(hex::decode).transpose()?;
                Some(vault::draw_from_wallet(
                    &self.deployment,
                    wallet,
                    &url,
                    &envelope,
                    memo.as_deref(),
                    max_fee,
                )?)
            }
            PublishMode::SelfFund if witness_mode => {
                let (wallet, name) = payer.ok_or_else(|| anyhow!("no wallet to pay from"))?;
                let reveal = if pq {
                    self.publish_witness_pq(wallet, name, &envelope, entry, &json_path, fee_rate)?
                } else {
                    self.publish_witness(wallet, name, &envelope, entry, fee_rate)?
                };
                Some(reveal)
            }
            PublishMode::SelfFund => {
                let (wallet, name) = payer.ok_or_else(|| anyhow!("no wallet to pay from"))?;
                let tx = self.pay(wallet, name, outputs, fee_rate)?;
                println!("broadcast {} ({} vB)", tx.compute_txid(), tx.vsize());
                Some(tx.compute_txid())
            }
        };
        Ok(txid)
    }

    /// `--delay lo-hi` (docs/PUBLICATION.md §2.3): hold the carrier for a
    /// random time, then make sure its anchor is still inside the window
    /// at the earliest block it can enter.
    fn hold_before_publishing(&self, envelope: &[u8]) -> Result<()> {
        let Some((lo, hi)) = self.delay else {
            return Ok(());
        };
        let secs = if hi > lo {
            lo + rand::random::<u64>() % (hi - lo + 1)
        } else {
            lo
        };
        println!("holding the carrier for {secs} s before publishing (--delay {lo}-{hi})");
        std::thread::sleep(std::time::Duration::from_secs(secs));
        self.check_anchor_window(envelope)
    }

    /// A transfer's anchor has to be inside the window (`docs/PROFILE.md`
    /// §11 step 3) at the earliest block its carrier can enter, or the chain
    /// rejects the transfer and the carrier was paid for nothing: an outbox
    /// entry that waited too long is refused here, to be built afresh.
    fn check_anchor_window(&self, envelope: &[u8]) -> Result<()> {
        if let Some((h_anchor, w, tip)) = self.anchor_window_left(envelope)? {
            bail!(
                "anchor {h_anchor} is outside the window W={w} at tip {tip}: the chain would reject this transfer; release its inputs with `sb unlock --name <wallet>` and build it afresh"
            );
        }
        Ok(())
    }

    /// Has the envelope's anchor left the window at the chain source's tip?
    /// `(h_anchor, W, tip)` when it has; none for an envelope without an
    /// anchor (a mint) or one still inside.
    fn anchor_window_left(&self, envelope: &[u8]) -> Result<Option<(u32, u32, u32)>> {
        let Some(h_anchor) = envelope_anchor(envelope) else {
            return Ok(None);
        };
        let tip = self.chain_source()?.tip()?.height;
        let w = self.deployment.window_w;
        Ok(((h_anchor as u64 + w as u64) < tip as u64 + 1).then_some((h_anchor, w, tip)))
    }

    /// Commit and reveal from the wallet's fee coins (`docs/WITNESS-CARRIER.md` §3).
    fn publish_witness(
        &self,
        wallet: &mut Wallet,
        name: &str,
        envelope: &[u8],
        entry: &OutboxEntry,
        fee_rate: u64,
    ) -> Result<bitcoin::Txid> {
        let publisher = self.publisher()?;
        let fw = self.funding(wallet)?;
        let key = fw.key(funding::Chain::Receive, 0)?;
        // the commit's inputs: the fee wallet's coins but the vault's, which
        // are `payouts`' alone (docs/BOUNDARY.md, "Supply")
        let (coins, st) = fw.coins_except(
            publisher.as_ref(),
            Self::funding_state(wallet),
            &self.vault_scripts()?,
        )?;
        let memo = entry.memo_bytes()?;
        let p = witness::build_pair(
            &fw,
            &key,
            &coins,
            st,
            envelope,
            entry.extra_outputs()?,
            memo.as_deref(),
            fee_rate,
            self.btc_network(),
        )?;
        wallet.funding_receive = p.next.receive;
        wallet.funding_change = p.next.change;
        wallet.save(&self.wallet_path(name))?;
        let (c, r) = witness::broadcast(publisher.as_ref(), &p)?;
        println!(
            "commit {c} ({} vB), reveal {r} ({} vB): {} vB for the pair",
            p.commit.vsize(),
            p.reveal.vsize(),
            p.commit.vsize() + p.reveal.vsize()
        );
        Ok(r)
    }

    /// [`Self::publish_witness`] under the drafted rules
    /// (`docs/WITNESS-CARRIER.md` §9): the commit to a P2MR output of a
    /// key derived for this pair, the reveal signed with that key's first
    /// leaf. What the key was derived for, and the message it signed, are
    /// written into the outbox entry before the broadcast, so that a
    /// reveal the network refused can be rebuilt (`--reveal`) and only
    /// rebuilt.
    fn publish_witness_pq(
        &self,
        wallet: &mut Wallet,
        name: &str,
        envelope: &[u8],
        entry: &OutboxEntry,
        json_path: &Path,
        fee_rate: u64,
    ) -> Result<bitcoin::Txid> {
        // one publisher of this entry at a time: two runs over the same
        // entry would each derive a key and write over the other's record
        let _lock = EntryLock::take(json_path)?;
        let rules = self
            .deployment
            .carrier
            .pq_rules()
            .ok_or_else(|| anyhow!("not a witness carrier of the post-quantum rules"))?;
        let publisher = self.publisher()?;
        let fw = self.funding(wallet)?;
        let (coins, st) = fw.coins_except(
            publisher.as_ref(),
            Self::funding_state(wallet),
            &self.vault_scripts()?,
        )?;
        let memo = entry.memo_bytes()?;
        let p = witness::build_pair_pq(
            &fw,
            &coins,
            st,
            envelope,
            entry.extra_outputs()?,
            memo.as_deref(),
            fee_rate,
            self.btc_network(),
            rules,
        )?;
        wallet.funding_receive = p.next.receive;
        wallet.funding_change = p.next.change;
        wallet.save(&self.wallet_path(name))?;
        // the record (the key's derivation, its one message, the coin it
        // spends and the signed bytes) is on disk before anything is
        // broadcast: a run that dies after the broadcast leaves a record
        // from which the reveal is sent again, never signed again
        let mut recorded = entry.clone();
        recorded.carrier_pq = Some(p.record.clone());
        write_entry(json_path, &recorded)?;
        let pair = witness::Published {
            commit: p.commit,
            reveal: p.reveal,
            next: p.next,
        };
        let (c, r) = witness::broadcast(publisher.as_ref(), &pair)?;
        let mut record = p.record;
        record.revealed = Some(r.to_string());
        recorded.carrier_pq = Some(record);
        write_entry(json_path, &recorded)?;
        println!(
            "commit {c} ({} vB), reveal {r} ({} vB): {} vB for the pair",
            pair.commit.vsize(),
            pair.reveal.vsize(),
            pair.commit.vsize() + pair.reveal.vsize()
        );
        Ok(r)
    }

    /// [`Self::reveal_funded`] under the drafted rules: the key is derived
    /// again from the entry's record, the reveal rebuilt from the fields
    /// the key was derived for (its change and fee rate are the record's,
    /// not the command line's), and signed once: a record that shows a
    /// reveal already broadcast, or a message already signed that is not
    /// this one, refuses.
    fn reveal_funded_pq(
        &self,
        wallet: &Wallet,
        label: &str,
        entry: &OutboxEntry,
        json_path: &Path,
        fee_rate: u64,
        accept_publisher_view: bool,
    ) -> Result<bitcoin::Txid> {
        let record = entry.carrier_pq.as_ref().ok_or_else(|| {
            anyhow!(
                "the entry {label} records no reveal key: under the drafted rules the pair is built by `sb publish` from the wallet that wrote the entry"
            )
        })?;
        // a first signature is at stake only while the record holds no
        // signed reveal; then the guard below asks the publisher's node
        // for the mempool half of the chain and the chain source for the
        // blocks, and a `--publish-via` node other than the chain source
        // is a second view: a reveal another copy of this wallet put in
        // the chain source's mempool is not in the publisher's, and the
        // coin is chosen from the publisher's view. As for the vault key
        // (`sb payouts`), the run refuses before it reads anything,
        // unless the operator says the split view is theirs to accept
        // (a re-send of kept bytes signs nothing and is not refused)
        if record.reveal_hex.is_none()
            && record.revealed.is_none()
            && !self.publisher_is_chain_node()
        {
            let note = "the one-time reveal key's leaf-reuse check reads the mempool at the publisher's node and the blocks at the chain source, and `--publish-via` makes the publisher a node other than the chain source: a second view of the chain, where a reveal another copy of this wallet signed may be missing while the coin is chosen from it";
            if !accept_publisher_view {
                bail!(
                    "{note}; drop `--publish-via`, point it at the chain source, or pass `--accept-publisher-view`, which only says that you accept this for the run and makes nothing safer"
                );
            }
            eprintln!(
                "WARNING: {note}; `--accept-publisher-view` given: the run signs on that node's view, and the flag makes nothing safer"
            );
        }
        if fee_rate != record.fee_rate {
            println!(
                "the reveal is signed at the recorded fee rate {} sat/vB, not {fee_rate}: a reveal is never re-signed at another rate",
                record.fee_rate
            );
        }
        let fee_rate = record.fee_rate;
        let extra = entry.extra_outputs()?;
        let memo = entry.memo_bytes()?;
        let change = record.change(self.btc_network())?;
        let (c, key) = self.pq_commitment(wallet, entry, record)?;
        let publisher = self.publisher()?;
        let coins = publisher.utxos(&c.address)?;
        // a reveal already signed: its bytes are sent again, or nothing
        // is; the key signs nothing a second time
        if let Some(kept) = record.kept_reveal()? {
            let funding = kept.input[0].previous_output;
            let txid = kept.compute_txid();
            let mark_revealed = || -> Result<()> {
                if record.revealed.is_none() {
                    let _lock = EntryLock::take(json_path)?;
                    let mut recorded: OutboxEntry =
                        serde_json::from_str(&std::fs::read_to_string(json_path)?)?;
                    if let Some(r) = recorded.carrier_pq.as_mut() {
                        r.revealed = Some(txid.to_string());
                    }
                    write_entry(json_path, &recorded)?;
                }
                Ok(())
            };
            if coins.iter().any(|u| u.outpoint == funding) {
                publisher
                    .broadcast(&kept)
                    .with_context(|| format!("sending the kept reveal {txid} again"))?;
                mark_revealed()?;
                println!(
                    "reveal {txid} ({} vB) sent again: the kept bytes, no second signature",
                    kept.vsize()
                );
                return Ok(txid);
            }
            // the commit is not an unspent coin at the address: spent by
            // the reveal, or never seen (a commit the node refused, or
            // a run that died before it). The node's spenders tell them apart
            let spent = publisher
                .spenders_seen(&c.address, &[funding])
                .map(|v| !v.is_empty());
            match (spent, record.kept_commit()?) {
                (Ok(true), _) => println!(
                    "the reveal {txid} has spent the commit {funding}: nothing to send (a second coin at the address, if any, is not this key's to spend)"
                ),
                // the node could not say (a Core node forgets a spent output
                // once its spender is in a block): a reveal that was
                // broadcast is taken as in a block; one that was not is
                // not guessed at
                (Err(e), _) => match &record.revealed {
                    Some(r) => println!(
                        "the reveal {r} was broadcast and the node no longer holds the commit output {funding}: nothing to send (the node could not name its spender: {e:#}; a Core node forgets a spent output once its spender is in a block)"
                    ),
                    None => bail!(
                        "the node holds no coin {funding} at {} and could not say whether it was spent ({e:#}): if the reveal {txid} is in a block there is nothing to send; otherwise run again when the node answers",
                        c.address
                    ),
                },
                (Ok(false), Some(commit)) => {
                    // the pair's commit from the kept bytes, then the kept
                    // reveal: the same pair, nothing signed again
                    let pair = witness::Published {
                        commit,
                        reveal: kept.clone(),
                        next: FundingState::default(),
                    };
                    let (c_id, r) = witness::broadcast(publisher.as_ref(), &pair)
                        .context("the kept commit was not seen by the node: sending the pair from its kept bytes")?;
                    debug_assert_eq!(r, txid);
                    mark_revealed()?;
                    println!(
                        "commit {c_id} was not known to the node: sent from the kept bytes, and the kept reveal {txid} after it (no second signature)"
                    );
                }
                (Ok(false), None) => bail!(
                    "the recorded funding {funding} is neither at the commit address {} nor spent by a transaction the node knows (replaced or reorganised?): the key's one message names it and the key signs nothing else",
                    c.address
                ),
            }
            return Ok(txid);
        }
        if let Some(r) = &record.revealed {
            bail!(
                "the entry's reveal {r} has been broadcast and its bytes were not kept (a record from before they were); its key signs nothing else (one key, one message)"
            );
        }
        // the coin: the recorded one, or, for the first time, the largest
        // confirmed coin at the address. The message is recorded only for a
        // coin in a block: a funding replaced or reorganised after the key
        // signed would leave the payment at an outpoint the key cannot
        // sign for
        let coin = match record.funding_outpoint()? {
            Some(op) => coins.iter().find(|u| u.outpoint == op).ok_or_else(|| {
                anyhow!(
                    "the recorded funding {op} is not at the commit address {} (spent, replaced or reorganised?): the key's one message names it and the key signs nothing else",
                    c.address
                )
            })?,
            None => {
                if coins.is_empty() {
                    bail!(
                        "nothing at the commit address {} yet (label {label})",
                        c.address
                    );
                }
                let coin = coins
                    .iter()
                    .filter(|u| u.confirmed)
                    .max_by_key(|u| u.value)
                    .ok_or_else(|| {
                        anyhow!(
                            "the coin at the commit address {} ({}) is not in a block yet: the key's one message is recorded only for a confirmed funding; run again after its block",
                            c.address,
                            coins[0].outpoint
                        )
                    })?;
                // and buried by the anchor depth, as the swap's funding is
                // (#58): a shallower block can still be reorganised away,
                // and the key's one message would then name a coin that
                // is not there. The depth is read in one chain view, the
                // deployment's full chain source: the publisher names the
                // coin's block, and that block of the chain source must
                // hold the coin, else the coin is not taken as buried but
                // refused (the auditor's read of #66: a chain source behind
                // the publisher, or on another fork, would otherwise arm
                // the one-time reveal at one block). At any depth: a walk
                // back from the tip through the deployment's window, as
                // before #69, refused a funding older than the window for
                // good, and the coin stayed at the commit address
                let chain = self.first_reveal_chain()?;
                let tip = chain.tip()?.height;
                let need = self.deployment.anchor_depth;
                let h = funding_height(chain.as_ref(), coin, tip)?;
                let depth = tip.saturating_sub(h) + 1;
                if depth < need {
                    bail!(
                        "the funding {} is {depth} block(s) deep; the key's one message waits for the anchor depth, {need} (a shallower funding can still be replaced, and the replacement would be a second message); run again then",
                        coin.outpoint
                    );
                }
                coin
            }
        };
        // one publisher of this entry at a time, and the record re-read
        // under the lock: two reveals racing on a public commit address
        // could otherwise both find no message on record
        let _lock = EntryLock::take(json_path)?;
        let entry: OutboxEntry = serde_json::from_str(&std::fs::read_to_string(json_path)?)?;
        let record = entry
            .carrier_pq
            .as_ref()
            .ok_or_else(|| anyhow!("the entry {label} lost its reveal key's record"))?;
        if record.reveal_hex.is_some() || record.revealed.is_some() {
            bail!(
                "another run of this entry signed its reveal meanwhile; run again to send the same bytes"
            );
        }
        // the chain's own reading, beside the record's: a record restored
        // from a copy taken before the reveal, or a second copy of this
        // wallet, holds no message, and the record alone would let the
        // one-time leaf sign a second coin at the public commit address
        // (the auditor's finding of 1 January 2027, the vault's hazard of
        // §5.1k on the carrier). So before the first signature the leaf
        // is looked for in every spend from the commit address the node
        // knows (its mempool and blocks, by backend) and in the chain
        // source's blocks through the deployment's window, and a leaf
        // seen spending refuses the signature whatever the record says.
        // The chain source's tip is read before and after, by height and
        // hash: a block arriving between the two readings could hold the
        // spend neither saw
        let chain = self.first_reveal_chain()?;
        let before = chain.tip()?;
        let unspent: Vec<bitcoin::OutPoint> = coins.iter().map(|u| u.outpoint).collect();
        if let Some(seen) = leaf_spend_seen(
            publisher.as_ref(),
            chain.as_ref(),
            &c,
            &unspent,
            before.height,
            self.deployment.activation_height,
        )? {
            bail!(
                "the reveal key's leaf has already signed: {seen} spends the commit address {} with this entry's leaf, and the record does not say so (restored from a copy made before the reveal, or another copy of this wallet signed); the one-time leaf signs nothing else, and a further coin at the address is not this key's to spend",
                c.address
            );
        }
        let after = chain.tip()?;
        if after.height != before.height || after.hash != before.hash {
            bail!(
                "the chain moved while the reveal key's leaf was being looked for (tip {} at {} before, {} at {} after): run again",
                before.hash,
                before.height,
                after.hash,
                after.height
            );
        }
        let (mut reveal, msg) = c.reveal_message(
            coin.outpoint,
            coin.value,
            extra,
            memo.as_deref(),
            &change,
            fee_rate,
        )?;
        if let Some(m) = &record.message
            && *m != hex::encode(msg)
        {
            bail!(
                "the key's recorded message is another than this reveal's (the recorded commit is not the coin found at the address); it signs nothing else"
            );
        }
        // the message and the coin go on record before the signature
        // exists, and the signer signs only what is read back from the
        // record
        let mut recorded = entry.clone();
        let mut record = record.clone();
        record.message = Some(hex::encode(msg));
        record.funding = Some(coin.outpoint.to_string());
        recorded.carrier_pq = Some(record.clone());
        write_entry(json_path, &recorded)?;
        let on_disk: OutboxEntry = serde_json::from_str(&std::fs::read_to_string(json_path)?)?;
        let on_record = on_disk
            .carrier_pq
            .as_ref()
            .and_then(|r| r.recorded_message().transpose())
            .transpose()?
            .ok_or_else(|| anyhow!("the record did not take the message; nothing is signed"))?;
        c.sign(&key, &mut reveal, coin.value, &on_record)?;
        // the signed bytes are kept before the broadcast: a run that dies
        // between the two sends them again next time, and signs nothing
        record.reveal_hex = Some(hex::encode(bitcoin::consensus::serialize(&reveal)));
        recorded.carrier_pq = Some(record.clone());
        write_entry(json_path, &recorded)?;
        let txid = publisher.broadcast(&reveal)?;
        record.revealed = Some(txid.to_string());
        recorded.carrier_pq = Some(record);
        write_entry(json_path, &recorded)?;
        println!(
            "reveal {txid} ({} vB) spends {}",
            reveal.vsize(),
            coin.outpoint
        );
        Ok(txid)
    }

    /// The commitment and key an entry's record names, after the check
    /// that the record's fields still hash to its salt.
    fn pq_commitment(
        &self,
        wallet: &Wallet,
        entry: &OutboxEntry,
        record: &witness::CarrierPqRecord,
    ) -> Result<(witness::CommitmentPq, sb_shrincs::Key)> {
        let envelope = hex::decode(&entry.envelope)?;
        let extra = entry.extra_outputs()?;
        let memo = entry.memo_bytes()?;
        let change = record.change(self.btc_network())?;
        let commit_id = record.commit_id()?;
        let fields = witness::CarrierKeyFields {
            envelope: &envelope,
            extra: &extra,
            memo: memo.as_deref(),
            change: &change,
            fee_rate: record.fee_rate,
            commit_id: &commit_id,
        };
        let rules = self
            .deployment
            .carrier
            .pq_rules()
            .ok_or_else(|| anyhow!("not a witness carrier of the post-quantum rules"))?;
        let salt = record.check(&fields, rules)?;
        let fw = self.funding(wallet)?;
        let key = fw.carrier_pq_key(&salt, rules)?;
        let c = witness::CommitmentPq::new(&envelope, key.public(), self.btc_network(), rules);
        Ok((c, key))
    }

    /// Reveal an outbox entry whose commit output someone else funded.
    fn reveal_funded(
        &self,
        wallet: &mut Wallet,
        name: &str,
        label: &str,
        entry: &OutboxEntry,
        fee_rate: u64,
    ) -> Result<bitcoin::Txid> {
        let envelope = hex::decode(&entry.envelope)?;
        let publisher = self.publisher()?;
        let fw = self.funding(wallet)?;
        let key = fw.key(funding::Chain::Receive, 0)?;
        let c = witness::Commitment::new(
            &envelope,
            &key.keypair().x_only_public_key().0,
            self.btc_network(),
        )?;
        let coins = publisher.utxos(&c.address)?;
        let coin = coins.iter().max_by_key(|u| u.value).ok_or_else(|| {
            anyhow!(
                "nothing at the commit address {} yet (label {label})",
                c.address
            )
        })?;
        let st = Self::funding_state(wallet);
        let change = fw.key(funding::Chain::Change, st.change)?.address;
        wallet.funding_change = st.change + 1;
        wallet.save(&self.wallet_path(name))?;
        let memo = entry.memo_bytes()?;
        let reveal = c.reveal(
            &key,
            coin.outpoint,
            coin.value,
            entry.extra_outputs()?,
            memo.as_deref(),
            &change,
            fee_rate,
        )?;
        let txid = publisher.broadcast(&reveal)?;
        println!(
            "reveal {txid} ({} vB) spends {}",
            reveal.vsize(),
            coin.outpoint
        );
        Ok(txid)
    }
}

/// `--carrier` of `profile-new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CarrierArg {
    OpReturn,
    Witness,
    /// The witness carrier under the drafted post-quantum rules
    /// (`docs/WITNESS-CARRIER.md` §9); only a node of those rules accepts it.
    WitnessShrincs,
    /// The witness carrier under the Waystone drafts of 30 December 2026
    /// (`docs/WITNESS-CARRIER.md` §10); only a node of those drafts accepts it.
    WitnessWayscript,
}

/// The anchor height a carrier's envelope names (`None` for a mint).
/// How many keys past the state's index and the gap the chain's current
/// vault script is looked for (#69: a lost state, or a copy six or more
/// successions behind, found none within the gap and stopped there).
const VAULT_KEY_SEARCH: u32 = 256;

/// The wallet's vault key whose single-leaf script is `current`: keys
/// `0..=upto` are derived whatever happens (the callers read coins on every
/// one of them), then one more at a time until the hit or `upto + further`.
/// The index found, and every key derived.
fn find_vault_key(
    derive: &dyn Fn(u32) -> Result<sb_shrincs::Key>,
    current: &bitcoin::ScriptBuf,
    upto: u32,
    further: u32,
) -> Result<Option<(u32, VaultKeys)>> {
    let mut keys: VaultKeys = Vec::new();
    let mut found = None;
    let mut i = 0u32;
    loop {
        let k = derive(i)?;
        if found.is_none() && sb_shrincs::script::single_leaf_output(k.public()) == *current {
            found = Some(i);
        }
        keys.push((i, k));
        if (i >= upto && found.is_some()) || i >= upto.saturating_add(further) {
            break;
        }
        i += 1;
    }
    Ok(found.map(|i| (i, keys)))
}

fn envelope_anchor(envelope: &[u8]) -> Option<u32> {
    match sb_core::envelope::parse_envelope(envelope).ok()? {
        sb_core::envelope::Envelope::Transfer(e) => Some(e.body.h_anchor),
        sb_core::envelope::Envelope::Swap(e) => Some(e.body.base.h_anchor),
        sb_core::envelope::Envelope::Burn(e) => Some(e.body.base.h_anchor),
        sb_core::envelope::Envelope::Mint(_) => None,
    }
}

/// How a built carrier leaves the wallet.
pub(crate) enum PublishMode {
    /// Only the outbox: fund it elsewhere or `sb publish` it later.
    Outbox,
    /// Pay from this wallet's fee coins.
    SelfFund,
    /// Hand the envelope to a sponsored relayer at this URL.
    Relay(String),
    /// Draw the fee from credit at the fee vault at this URL.
    FeeVault { url: String, max_fee: Option<u64> },
}

impl PublishMode {
    #[cfg(test)]
    fn name(&self) -> &'static str {
        match self {
            PublishMode::Outbox => "outbox",
            PublishMode::SelfFund => "self-fund",
            PublishMode::Relay(_) => "relay",
            PublishMode::FeeVault { .. } => "fee-vault",
        }
    }

    pub(crate) fn pick(
        no_broadcast: bool,
        relay: Option<String>,
        fee_vault: Option<String>,
        max_fee: Option<u64>,
    ) -> Self {
        match (no_broadcast, relay, fee_vault) {
            (true, _, _) => PublishMode::Outbox,
            (false, Some(url), _) => PublishMode::Relay(url),
            (false, None, Some(url)) => PublishMode::FeeVault { url, max_fee },
            (false, None, None) => PublishMode::SelfFund,
        }
    }
}

/// One `sb payouts` at a time per operator wallet (`docs/BOUNDARY.md`,
/// "Supply"): the backing rule is checked against what the run signs, and
/// a second run beside it would check the same coins twice.
/// What [`Ctx::vault_payment`] came to.
pub(crate) enum VaultPayment {
    /// Signed, with what it takes from the vault (the amount and the fee).
    Signed {
        tx: bitcoin::Transaction,
        outflow: u64,
    },
    /// Not signed and nothing reserved: the reason, for the operator.
    Deferred(String),
}

/// The counter after the highest leaf of `key` that a transaction the
/// publisher's node knows — in a block or in its mempool — shows used (0
/// if none): the publisher's reading beside the ledger's, so that a spend
/// confirmed or waiting at a node the ledger is not synced from counts. A
/// leaf whose counter the signature does not name counts as the highest
/// of its depth, as in the ledger.
fn seen_leaf_bound(
    publisher: &dyn funding::Publisher,
    key: &sb_shrincs::Key,
    address: &bitcoin::Address,
    outpoints: &[bitcoin::OutPoint],
) -> Result<u64> {
    let leaf = sb_shrincs::script::leaf(key.public());
    let structure = key.structure();
    let mut bound = 0u64;
    for tx in publisher.spenders_seen(address, outpoints)? {
        for input in &tx.input {
            // the leaf as the consensus reads it, annex-aware (the script
            // before the control block, or before the control block and
            // an annex); a spend of the leaf behind an annex is a spend
            // of the leaf, and its signature is the first witness item
            if sb_indexer::carrier::tapscript_of(&input.witness).as_ref() != Some(&leaf) {
                continue;
            }
            let Some(sig) = input.witness.nth(0).map(|s| s.to_vec()) else {
                continue;
            };
            let Some(depth) = sb_shrincs::leaf_depth(&sig) else {
                continue;
            };
            let next = match sb_shrincs::counter_of_signature(structure, &sig) {
                Some(c) => c + 1,
                None => match sb_shrincs::counters_of_depth(structure, depth) {
                    Some((_, hi)) => hi + 1,
                    None => continue,
                },
            };
            bound = bound.max(next);
        }
    }
    Ok(bound)
}

/// One `payouts` run at a time for a wallet: an OS lock on a file beside
/// the wallet, released when the process ends however it ends, so that
/// a run that crashed leaves nothing to remove and two runs can never
/// both read the key's counter before either writes it.
struct PayoutsLock {
    _file: std::fs::File,
}

impl PayoutsLock {
    fn acquire(data_dir: &Path, name: &str) -> Result<Self> {
        let path = data_dir.join(format!("{name}.payouts.lock"));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on a descriptor this process holds open
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    bail!(
                        "another `sb payouts` run holds the lock on {} (it is released when that run ends)",
                        path.display()
                    );
                }
                return Err(e).with_context(|| format!("lock {}", path.display()));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &file;
            bail!("`sb payouts` needs an OS file lock, which this platform does not provide here");
        }
        Ok(PayoutsLock { _file: file })
    }
}

/// A carrier waiting in the outbox: the envelope, the optional carrier memo
/// and the extra outputs the carrier must have (a mint's vault payment).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OutboxEntry {
    envelope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memo: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra: Vec<ExtraOutput>,
    /// Under drafted post-quantum rules (`carrier: witness-shrincs` or
    /// `witness-wayscript`): what the reveal's key was derived for, under
    /// which rules, and what it signed (`docs/WITNESS-CARRIER.md` §9, §10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    carrier_pq: Option<witness::CarrierPqRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExtraOutput {
    value: u64,
    script_hex: String,
}

/// Write an outbox entry durably: a temporary file beside it, synced,
/// renamed over the entry, the directory synced. The entry holds the
/// random value a reveal key is derived from, and for an externally
/// funded commit it is the only copy: a crash or a full disk must leave
/// the old entry or the new one, never an empty file.
/// A transaction that spends from the commitment's address with its
/// leaf, if the publisher's node or the chain source shows one; `None`
/// only when both views are complete and show none. The reveal key's
/// leaf is one-time, and "it never signed" is a negative proven from
/// what is read, so a view that cannot be complete is an error, not an
/// empty answer: a publisher whose backend cannot list the address's
/// whole history (`Publisher::address_history_complete`), a chain source
/// that serves blocks in part, or a block between the tip and the
/// deployment's activation that the source does not have. The leaf is
/// read as the consensus reads it, annex-aware
/// (`carrier::tapscript_of`: the script before the control block, or
/// before the control block and an annex), under either set of rules;
/// a spend with the leaf behind an annex is a spend of the leaf.
fn leaf_spend_seen(
    publisher: &dyn funding::Publisher,
    chain: &dyn ChainSource,
    c: &witness::CommitmentPq,
    unspent: &[bitcoin::OutPoint],
    tip: u32,
    activation_height: u32,
) -> Result<Option<bitcoin::Txid>> {
    if !publisher.address_history_complete() {
        bail!(
            "the chain backend cannot list the history of the commit address {}, so it cannot show that this entry's one-time leaf has not signed already; an externally funded reveal is signed only over a complete view: give this deployment an Esplora or Electrum chain for the reveal",
            c.address
        );
    }
    if chain.partial_blocks() {
        bail!(
            "the chain source serves blocks in part (a light source), so it cannot show that this entry's one-time leaf has not signed already; an externally funded reveal is signed only over full blocks"
        );
    }
    if tip < activation_height {
        bail!(
            "the chain source's tip ({tip}) is below the deployment's activation ({activation_height}): it cannot show that this entry's one-time leaf has not signed already; run again when it has the chain to the tip"
        );
    }
    let spends_with_leaf = |t: &bitcoin::Transaction| {
        t.input
            .iter()
            .any(|i| sb_indexer::carrier::tapscript_of(&i.witness).as_ref() == Some(&c.script))
    };
    for t in publisher
        .spenders_seen(&c.address, unspent)
        .context("looking for an earlier reveal at the node")?
    {
        if spends_with_leaf(&t) {
            return Ok(Some(t.compute_txid()));
        }
    }
    // every block from the tip to the deployment's activation: no pair of
    // this deployment is older, and a block the source does not have is
    // a gap in the proof, not a block without the spend
    let floor = activation_height;
    let mut h = tip;
    loop {
        let Some(hash) = chain.block_hash(h)? else {
            bail!(
                "the chain source has no block at height {h} (tip {tip}): it cannot show that this entry's one-time leaf has not signed already; run again when it has the chain from the deployment's activation ({activation_height}) to the tip"
            );
        };
        let block = chain.block(&hash)?;
        if let Some(t) = block.txdata.iter().find(|t| spends_with_leaf(t)) {
            return Ok(Some(t.compute_txid()));
        }
        if h <= floor {
            return Ok(None);
        }
        h -= 1;
    }
}

/// The height of the block that holds `outpoint`'s transaction, read from
/// the chain source alone, from `tip` back through `back` blocks; `None`
/// when that view does not show it.
/// The full chain source a `--chain` spec names: the spec itself, or the
/// full source after `|` of a `light:` spec; none for a `light:` spec alone.
fn full_spec(chain: &str) -> Option<&str> {
    match chain.strip_prefix("light:") {
        Some(rest) => rest.split_once('|').map(|(_, f)| f),
        None => Some(chain),
    }
}

/// The height of a funding's block, in one chain view and at any depth: the
/// publisher that lists the coin names its block (`Utxo::height`), and the
/// chain source's block at that height must hold the coin. A coin listed
/// without a height, a height the chain source has not reached, or a block
/// of the chain source without the coin is refused, not taken as buried.
fn funding_height(chain: &dyn ChainSource, coin: &funding::Utxo, tip: u32) -> Result<u32> {
    let Some(h) = coin.height else {
        bail!(
            "the node that lists the funding {} does not name its block: the key's one message is recorded only for a coin whose block is named and shown by the chain source; run again after the block (a coin in the mempool has none)",
            coin.outpoint
        );
    };
    if h > tip {
        bail!(
            "the node that lists the funding {} puts it at height {h}, above the chain source's tip {tip}: the chain source is behind that node; the key's one message is recorded only for a coin the chain source shows buried, so run again when it has the block",
            coin.outpoint
        );
    }
    let Some(hash) = chain.block_hash(h)? else {
        bail!(
            "the chain source has no block at height {h} (tip {tip}), where the node that lists the funding {} puts it; run again when it has the block",
            coin.outpoint
        );
    };
    let block = chain.block(&hash)?;
    let held = block.txdata.iter().any(|t| {
        t.compute_txid() == coin.outpoint.txid && (coin.outpoint.vout as usize) < t.output.len()
    });
    if !held {
        bail!(
            "the chain source's block at height {h} ({hash}) does not hold the funding {}, where the node that lists the coin puts it: the two are on different chains, or the listing is stale; the key's one message is recorded only for a coin the chain source shows, so run again when they agree",
            coin.outpoint
        );
    }
    Ok(h)
}

fn write_entry(path: &Path, entry: &OutboxEntry) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(serde_json::to_string_pretty(entry)?.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    if let Some(dir) = path.parent() {
        let d = std::fs::File::open(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        d.sync_all()?;
    }
    Ok(())
}

/// An exclusive hold on an outbox entry (`<entry>.json.lock`, created
/// atomically), released when dropped. A reveal under the drafted rules
/// takes it so that no second publisher signs the entry's key meanwhile.
struct EntryLock(PathBuf);

impl EntryLock {
    fn take(entry: &Path) -> Result<Self> {
        let path = entry.with_extension("json.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => Ok(EntryLock(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "another publish of this entry holds {} (remove it if that run is gone)",
                path.display()
            ),
            Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
        }
    }
}

impl Drop for EntryLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl OutboxEntry {
    pub(crate) fn new(envelope: &[u8], memo: Option<Vec<u8>>, extra: Vec<bitcoin::TxOut>) -> Self {
        OutboxEntry {
            envelope: hex::encode(envelope),
            memo: memo.map(hex::encode),
            extra: extra
                .into_iter()
                .map(|o| ExtraOutput {
                    value: o.value.to_sat(),
                    script_hex: hex::encode(o.script_pubkey.as_bytes()),
                })
                .collect(),
            carrier_pq: None,
        }
    }

    /// The extra outputs alone (a mint's vault payment).
    fn extra_outputs(&self) -> Result<Vec<bitcoin::TxOut>> {
        self.extra
            .iter()
            .map(|e| {
                Ok(bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(e.value),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(&e.script_hex)?),
                })
            })
            .collect()
    }

    fn memo_bytes(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.memo.as_deref().map(hex::decode).transpose()?)
    }

    /// Carrier outputs: the extra ones, the envelope, then the memo.
    fn outputs(&self) -> Result<Vec<bitcoin::TxOut>> {
        let mut out = Vec::new();
        for e in &self.extra {
            out.push(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(e.value),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(&e.script_hex)?),
            });
        }
        out.push(sb_indexer::carrier::carrier_output(&hex::decode(
            &self.envelope,
        )?));
        if let Some(m) = &self.memo {
            out.push(sb_indexer::carrier::memo_output(&hex::decode(m)?));
        }
        Ok(out)
    }
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    // family dispatch (docs/VARIANT-A.md §6.5): a deployment of another
    // family is served by that family's implementation, same binary
    let args: Vec<String> = std::env::args().collect();
    if sba_cli::is_family_a(&args) {
        return sba_cli::run(args);
    }
    let cli = Cli::parse();
    // before any connection: with a proxy set, nothing goes out directly
    sb_indexer::net::set_proxy(cli.proxy.as_deref())?;

    if let Cmd::Ceremony { cmd } = cli.cmd {
        return ceremony::run(cmd);
    }
    if let Cmd::ProfileNew {
        name,
        family,
        network,
        activation,
        vault_script,
        operator_address,
        vault_scheme,
        htlc_scheme,
        setup_seed,
        ceremony_vk,
        ceremony_pk,
        swap_insecure,
        swap_vk,
        swap_pk,
        carrier,
        window,
        anchor_depth,
        batch_insecure,
    } = &cli.cmd
    {
        if let Some(s) = vault_scheme
            && s != DevBoundary::SCHEME_SHRINCS
        {
            bail!(
                "unknown vault scheme {s}; this build has: {} (or none, a P2WPKH address)",
                DevBoundary::SCHEME_SHRINCS
            );
        }
        if let Some(s) = htlc_scheme {
            if s != sb_indexer::deployment::SwapDeployment::HTLC_SCHEME_SHRINCS {
                bail!(
                    "unknown HTLC scheme {s}; this build has: {} (or none, P2WSH)",
                    sb_indexer::deployment::SwapDeployment::HTLC_SCHEME_SHRINCS
                );
            }
            if !*swap_insecure && swap_vk.is_none() {
                bail!("--htlc-scheme needs the swap extension (--swap-insecure or --swap-vk)");
            }
        }
        if let Some(f) = family
            && f != "paper"
        {
            bail!(
                "unknown family {f}; this build has: paper (default) and a-halo2 (docs/VARIANT-A.md)"
            );
        }
        let base = cli
            .profile
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let network = match (network.as_str(), ceremony_vk.is_some()) {
            ("mainnet", false) => {
                bail!("refusing to create a mainnet profile with an insecure setup")
            }
            ("mainnet", true) => SbNetwork::Mainnet,
            ("signet", _) => SbNetwork::Signet,
            ("testnet", _) => SbNetwork::Testnet,
            ("regtest", _) => SbNetwork::Regtest,
            (other, _) => bail!("unknown network {other}"),
        };
        let (setup, vk_hash) = match ceremony_vk {
            Some(vk_path) => {
                let bytes = std::fs::read(base.join(vk_path))
                    .with_context(|| format!("verifying key {vk_path}"))?;
                let verifier = sb_circuit::TransferVerifier::from_vk_bytes(&bytes)?;
                if let Some(pk_path) = ceremony_pk {
                    let pk = std::fs::read(base.join(pk_path))
                        .with_context(|| format!("proving key {pk_path}"))?;
                    let params = sb_circuit::TransferParams::from_pk_bytes(&pk)?;
                    if vk_sha256(params.vk()) != vk_sha256(&verifier.vk) {
                        bail!("the proving key's verifying key differs from {vk_path}");
                    }
                }
                eprintln!("pinning the ceremony's verifying key");
                (
                    Setup::Ceremony {
                        vk_path: vk_path.clone(),
                        pk_path: ceremony_pk.clone(),
                    },
                    vk_sha256(&verifier.vk),
                )
            }
            None => {
                let seed: [u8; 32] = match setup_seed {
                    Some(h) => hex::decode(h)?
                        .try_into()
                        .map_err(|_| anyhow!("seed must be 32 bytes"))?,
                    None => [0u8; 32],
                };
                eprintln!("running the insecure setup to pin the verifying key…");
                let params = sb_circuit::TransferParams::insecure_setup(&seed)?;
                (Setup::InsecureSeed { seed }, vk_sha256(params.vk()))
            }
        };
        let swap = match (swap_insecure, swap_vk) {
            (true, _) => {
                let seed: [u8; 32] = match setup_seed {
                    Some(h) => hex::decode(h)?
                        .try_into()
                        .map_err(|_| anyhow!("seed must be 32 bytes"))?,
                    None => [0u8; 32],
                };
                eprintln!("running the insecure swap setup to pin its verifying key…");
                let params = sb_circuit::SwapParams::insecure_setup(&seed)?;
                Some(sb_indexer::deployment::SwapDeployment {
                    vk_sha256: vk_sha256(params.vk()),
                    setup: Setup::InsecureSeed { seed },
                    htlc_scheme: htlc_scheme.clone(),
                })
            }
            (false, Some(vk_path)) => {
                let bytes = std::fs::read(base.join(vk_path))
                    .with_context(|| format!("swap verifying key {vk_path}"))?;
                let verifier = sb_circuit::SwapVerifier::from_vk_bytes(&bytes)?;
                if let Some(pk_path) = swap_pk {
                    let pk = std::fs::read(base.join(pk_path))
                        .with_context(|| format!("swap proving key {pk_path}"))?;
                    let params = sb_circuit::SwapParams::from_pk_bytes(&pk)?;
                    if vk_sha256(params.vk()) != vk_sha256(&verifier.vk) {
                        bail!("the swap proving key's verifying key differs from {vk_path}");
                    }
                }
                Some(sb_indexer::deployment::SwapDeployment {
                    vk_sha256: vk_sha256(&verifier.vk),
                    setup: Setup::Ceremony {
                        vk_path: vk_path.clone(),
                        pk_path: swap_pk.clone(),
                    },
                    htlc_scheme: htlc_scheme.clone(),
                })
            }
            (false, None) => None,
        };
        let d = Deployment {
            profile: sb_core::PROFILE_VERSION.into(),
            name: name.clone(),
            network,
            activation_height: *activation,
            const_salt: Deployment::derive_const_salt(name),
            transfer_vk_sha256: vk_hash,
            setup,
            window_w: *window,
            k_min: 1,
            anchor_depth: *anchor_depth,
            batch: None,
            boundary: vault_script.as_ref().map(|v| DevBoundary {
                vault_script_hex: v.clone(),
                operator_address: operator_address.clone(),
                vault_scheme: vault_scheme.clone(),
            }),
            swap,
            carrier: match carrier {
                CarrierArg::OpReturn => sb_indexer::carrier::CarrierMode::OpReturn,
                CarrierArg::Witness => sb_indexer::carrier::CarrierMode::Witness,
                CarrierArg::WitnessShrincs => sb_indexer::carrier::CarrierMode::WitnessShrincs,
                CarrierArg::WitnessWayscript => sb_indexer::carrier::CarrierMode::WitnessWayscript,
            },
        };
        if matches!(carrier, CarrierArg::WitnessShrincs) && !matches!(network, SbNetwork::Regtest) {
            println!(
                "WARNING: `witness-shrincs` is the carrier of the drafted post-quantum rules (docs/WITNESS-CARRIER.md §9); on a network without them OP_CHECKSHRINCS is OP_SUCCESS210 and every reveal is anyone-can-spend: this profile is for a node of the rules (regtest with them, or a test network that runs them), not for {network:?} as it is"
            );
        }
        if matches!(carrier, CarrierArg::WitnessWayscript) && !matches!(network, SbNetwork::Regtest)
        {
            println!(
                "WARNING: `witness-wayscript` is the carrier of the Waystone drafts of 30 December 2026 (docs/WITNESS-CARRIER.md §10); on a network without them a witness version 2 output is anyone-can-spend: this profile is for a node of the drafts (regtest with them), not for {network:?} as it is"
            );
        }
        let d = match batch_insecure {
            Some(n) => {
                let seed: [u8; 32] = match setup_seed {
                    Some(h) => hex::decode(h)?
                        .try_into()
                        .map_err(|_| anyhow!("seed must be 32 bytes"))?,
                    None => [0u8; 32],
                };
                let shape = sb_circuit::groth16::BatchShape {
                    n: *n,
                    activation: d.activation_height,
                    window_w: d.window_w,
                    k_min: d.k_min,
                    const_salt: d.const_salt_fr(),
                };
                eprintln!("running the insecure batch setup for {n} slots…");
                let params = sb_circuit::BatchParams::insecure_setup(shape, &seed)?;
                Deployment {
                    batch: Some(sb_indexer::deployment::BatchDeployment {
                        n: *n,
                        vk_sha256: vk_sha256(params.vk()),
                        setup: Setup::InsecureSeed { seed },
                    }),
                    ..d
                }
            }
            None => d,
        };
        if let Some(p) = cli.profile.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&cli.profile, d.to_json())?;
        println!("wrote {}", cli.profile.display());
        println!("{}", d.to_json());
        return Ok(());
    }

    let deployment = Deployment::load(&cli.profile)
        .with_context(|| format!("profile {}", cli.profile.display()))?;
    if let Some(want) = &cli.expect_deployment {
        deployment
            .expect_id(want)
            .with_context(|| format!("profile {}", cli.profile.display()))?;
    }
    eprintln!("{}", deployment.describe());
    std::fs::create_dir_all(cli.data_dir.join("wallets"))?;
    let ctx = Ctx {
        db: cli.db.clone(),
        passphrase_file: cli.passphrase_file.clone(),
        profile_path: cli.profile.clone(),
        deployment,
        data_dir: cli.data_dir.clone(),
        chain: cli.chain.clone(),
        publish_via: cli.publish_via.clone(),
        delay: cli.delay,
    };

    match cli.cmd {
        Cmd::ProfileNew { .. } | Cmd::Ceremony { .. } => unreachable!(),
        Cmd::Swap { cmd } => swap::run_swap(&ctx, cmd)?,
        Cmd::Htlc { cmd } => swap::run_htlc(&ctx, cmd)?,
        Cmd::FeeVault { cmd } => vault::run(&ctx, cmd)?,
        Cmd::ProveBatches { from, dry_run } => {
            prove::run(&ctx, from, dry_run)?;
        }
        Cmd::WalletEncrypt { name } => {
            let mut w = ctx.wallet(&name)?;
            let pass = ctx.passphrase("New passphrase: ", true)?;
            w.set_passphrase(&pass, &mut rand::thread_rng())?;
            w.save(&ctx.wallet_path(&name))?;
            println!("wallet {name} encrypted (Argon2id + ChaCha20-Poly1305)");
        }
        Cmd::WalletNew { name, no_encrypt } => {
            let path = ctx.wallet_path(&name);
            if path.exists() {
                bail!("{} exists", path.display());
            }
            let mut w = Wallet::create(
                &mut rand::thread_rng(),
                ctx.deployment.network,
                &ctx.deployment.name,
            );
            if !no_encrypt {
                let pass = ctx.passphrase("Passphrase for the new wallet: ", true)?;
                w.set_passphrase(&pass, &mut rand::thread_rng())?;
            }
            w.save(&path)?;
            println!(
                "wallet {} written ({})",
                path.display(),
                if w.is_encrypted() {
                    "encrypted"
                } else {
                    "seed stored in plaintext"
                }
            );
            println!(
                "shielded address: {}",
                w.default_address().encode(ctx.deployment.network)
            );
            let funding = ctx.funding_address(&w)?;
            println!("funding address:  {funding}");
            // a chain with another address prefix pays the script itself
            println!(
                "funding script:   {}",
                hex::encode(funding.script_pubkey().as_bytes())
            );
        }
        Cmd::Address { name, new } => {
            let mut w = ctx.wallet(&name)?;
            let addr = if new {
                let (i, a) = w.new_address();
                w.funding_receive += 1;
                w.save(&ctx.wallet_path(&name))?;
                println!("receive path {i}, funding index {}", w.funding_receive);
                a
            } else {
                w.default_address()
            };
            println!("shielded address: {}", addr.encode(ctx.deployment.network));
            let funding = ctx.funding_address(&w)?;
            println!("funding address:  {funding}");
            // a chain with another address prefix pays the script itself
            println!(
                "funding script:   {}",
                hex::encode(funding.script_pubkey().as_bytes())
            );
            if swap::htlc_is_shrincs(&ctx) {
                println!("swap keys:        SHRINCS, one per swap and party (docs/SWAP.md §9)");
            } else {
                println!(
                    "swap pubkey:      {}",
                    hex::encode(
                        ctx.funding(&w)?
                            .key(funding::Chain::Receive, 0)?
                            .pubkey()
                            .to_bytes()
                    )
                );
            }
        }
        Cmd::Sync => {
            if let Some(url) = ctx.proof_url() {
                let (mut idx, mut store) = ctx.indexer()?;
                let base = ctx.base_dir();
                let batch_v = ctx.deployment.batch_verifier(&base)?.ok_or_else(|| {
                    anyhow!("this deployment has no batch circuit; a proof client needs one")
                })?;
                let transfer_v = ctx.deployment.verifier(&base)?;
                let swap_v = ctx.deployment.swap_verifier(&base)?;
                let v = sb_indexer::proof::ProofVerifiers {
                    batch: &batch_v,
                    transfer: &transfer_v.vk,
                    swap: swap_v.as_ref().map(|s| &s.vk),
                };
                let client = sb_indexer::proof::ProofClient::new(url);
                let r = sb_indexer::proof::sync(
                    &mut idx.state,
                    &client,
                    &ctx.deployment,
                    &v,
                    Some(store.as_mut()),
                    &mut rand::thread_rng(),
                )?;
                println!("{r:?}");
                if let Some(s) = prove::light_summary(&idx.state) {
                    println!("{s}");
                }
                print_status(&idx);
                return Ok(());
            }
            let (mut idx, mut store) = ctx.indexer()?;
            let light = ctx.light_source()?;
            let chain: Box<dyn ChainSource> = match &light {
                Some(l) => Box::new(l.clone()),
                None => ctx.chain_source()?,
            };
            if let Some(rest) = ctx.chain.strip_prefix("light:") {
                match rest.split_once('|') {
                    Some((url, full)) => {
                        println!("light sync from {url}: block hashes cross-checked against {full}")
                    }
                    None => println!(
                        "bare light sync from {rest}: the chain itself (tip and headers) is trusted from that indexer, proof of work is not validated; add |<full source> to cross-check block hashes"
                    ),
                }
            }
            let r = idx.sync_with(chain.as_ref(), Some(store.as_mut()))?;
            println!("{r:?}");
            if let Some(l) = light {
                let n = l.verify_claims(|h| {
                    idx.root_at(h)
                        .map(|r| hex::encode(sb_primitives::encoding::fr_to_bytes(&r)))
                })?;
                println!("the indexer's claimed roots agree with local replay for {n} block(s)");
            }
            print_status(&idx);
        }
        Cmd::Status => print_status(&ctx.indexer()?.0),
        Cmd::Scan { name, rescan } => {
            let (idx, _store) = ctx.indexer()?;
            let mut w = ctx.wallet(&name)?;
            if rescan {
                w.reset_scan();
            }
            let n = w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            w.save(&ctx.wallet_path(&name))?;
            println!("new notes: {n}");
            print_wallet(&w);
        }
        Cmd::FundSend {
            name,
            to,
            amount,
            fee_rate,
        } => {
            let mut w = ctx.wallet(&name)?;
            let dest = &to;
            let out = bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(amount),
                script_pubkey: funding::destination_script(&to, ctx.btc_network())?,
            };
            let tx = ctx.pay(&mut w, &name, vec![out], fee_rate)?;
            println!(
                "paid {amount} sat to {dest} in {} ({} vB)",
                tx.compute_txid(),
                tx.vsize()
            );
        }
        Cmd::VaultKey { name, index } => {
            let w = ctx.wallet(&name)?;
            let state = ctx.vault_pq_state(&w, &name)?;
            let index = index.unwrap_or(state.key_index);
            let key = ctx.vault_pq_key(&w, index)?;
            let spk = sb_shrincs::script::single_leaf_output(key.public());
            println!(
                "vault key {index} (sb/v1/vault/shrincs/{index}): a SHRINCS key of {} leaves",
                key.structure().leaves()
            );
            println!("public key:  {}", hex::encode(key.public()));
            println!("script:      {}", hex::encode(spk.as_bytes()));
            println!(
                "address:     {}",
                sb_shrincs::script::p2mr_address(
                    &sb_shrincs::script::p2mr_root(&spk).expect("a P2MR output"),
                    ctx.btc_network()
                )
            );
            if sb_wallet::load_vault_pq(&ctx.wallet_path(&name))?.is_some() || w.vault_pq.is_some()
            {
                println!(
                    "state:       key {} is current, {} of its leaves reserved",
                    state.key_index, state.counter
                );
                if let Some(p) = &state.pending_succession {
                    println!(
                        "             succession pending in {} (from key {}): not yet seen in a block by a payouts run",
                        p.txid, p.from_index
                    );
                }
            }
        }
        Cmd::ElectrumFingerprint { server } => {
            let (host, port) = server
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("expected host:port"))?;
            let fp = sb_indexer::chain::electrum::Electrum::fingerprint(host, port.parse()?)?;
            println!("{}", hex::encode(fp));
            println!(
                "use: --chain electrum:ssl-pin://{host}:{port}/{}",
                hex::encode(fp)
            );
            println!("verify this fingerprint out of band before trusting it");
        }
        Cmd::Unlock { name } => {
            let mut w = ctx.wallet(&name)?;
            w.unlock_all();
            w.save(&ctx.wallet_path(&name))?;
            print_wallet(&w);
        }
        Cmd::Mint {
            name,
            amount,
            fee_rate,
            no_broadcast,
        } => {
            if ctx.deployment.boundary.is_none() {
                bail!("profile has no dev boundary");
            }
            // the backing rule (docs/BOUNDARY.md, "Supply"): no value enters a
            // vault that does not hold the pool's, or whose operator released
            // what no burn called for
            {
                let (idx, _store) = ctx.indexer()?;
                if idx.state.light.is_some() {
                    bail!(
                        "mint refused: a proof client cannot check the vault's backing; mint from a full replay"
                    );
                }
                let tip = idx
                    .state
                    .last_height()
                    .unwrap_or(ctx.deployment.activation_height);
                if let Some(why) = idx.state.backing(tip).halt() {
                    bail!("mint refused: {why}");
                }
            }
            let mut w = ctx.wallet(&name)?;
            let addr = w.default_address();
            let note = NotePlaintext {
                value: amount,
                d: addr.d,
                rseed: <sb_primitives::Fr as ark_ff::UniformRand>::rand(&mut rand::thread_rng()),
            };
            let env = MintEnvelope {
                note,
                pk_d: addr.pk_d,
            };
            // the chain's current script (docs/BOUNDARY.md, "Supply")
            let vault = ctx
                .vault_current()?
                .ok_or_else(|| anyhow!("profile has no dev boundary"))?;
            let extra = vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(amount),
                script_pubkey: vault,
            }];
            let label = format!(
                "mint-{}",
                hex::encode(
                    &sb_primitives::encoding::fr_to_bytes(&env.h_body(&ctx.deployment.const_salt))
                        [..8]
                )
            );
            let entry = OutboxEntry::new(&env.to_bytes(), None, extra);
            let mode = if no_broadcast {
                PublishMode::Outbox
            } else {
                PublishMode::SelfFund
            };
            ctx.publish(Some((&mut w, &name)), &label, &entry, fee_rate, mode)?;
        }
        Cmd::Send {
            name,
            to,
            amount,
            fee_rate,
            no_broadcast,
            relay,
            fee_vault,
            max_fee,
            force,
        } => {
            let (net, to_addr) = PaymentAddress::decode(&to)?;
            if !net.shares_hrp(ctx.deployment.network) {
                bail!(
                    "address is for {:?}, profile is {:?}",
                    net,
                    ctx.deployment.network
                );
            }
            let (idx, _store) = ctx.indexer()?;
            let tip = idx
                .state
                .last_height()
                .ok_or_else(|| anyhow!("run `sb sync` first"))?;
            let h_anchor = anchor_for(tip, ctx.deployment.anchor_depth);
            let size = idx
                .state
                .size_at(h_anchor)
                .ok_or_else(|| anyhow!("anchor {h_anchor} not replayed"))?;
            let mut w = ctx.wallet(&name)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            vault::backing_guard(&ctx, &w, &name, amount, force)?;
            eprintln!("loading proving parameters…");
            let params = ctx.params()?;
            eprintln!("proving (anchor {h_anchor}, tree size {size})…");
            let built = w.build_send(
                &params,
                &ctx.deployment.const_salt,
                &idx.state.tree,
                h_anchor,
                size,
                to_addr,
                amount,
                &mut rand::thread_rng(),
            )?;
            w.save(&ctx.wallet_path(&name))?;
            let label = format!(
                "transfer-{}",
                hex::encode(&sb_primitives::encoding::fr_to_bytes(&built.statement.h_body)[..8])
            );
            let entry = OutboxEntry::new(&built.envelope.to_bytes(), None, vec![]);
            ctx.publish(
                Some((&mut w, &name)),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(no_broadcast, relay, fee_vault, max_fee),
            )?;
            println!("inputs locked until the transfer is accepted (`sb unlock` to release)");
        }
        Cmd::Withdraw {
            name,
            amount,
            to,
            fee_rate,
            no_broadcast,
            relay,
            fee_vault,
            max_fee,
            force,
        } => {
            if ctx.deployment.boundary.is_none() {
                bail!("profile has no dev boundary: nothing redeems the pool's notes");
            }
            if amount < funding::DUST_LIMIT {
                bail!(
                    "withdraw amount {amount} is below the dust limit ({} sat); the operator could not pay it",
                    funding::DUST_LIMIT
                );
            }
            let script = funding::destination_script(&to, ctx.btc_network())?;
            let dest = &to;
            if ctx.vault_scripts()?.contains(&script) {
                bail!(
                    "the destination is the vault itself: a payment to it is change, never a release"
                );
            }
            if script.len() > sb_core::envelope::BURN_SCRIPT_MAX {
                bail!(
                    "destination script of {} bytes; a burn carries at most {} (every standard address fits)",
                    script.len(),
                    sb_core::envelope::BURN_SCRIPT_MAX
                );
            }
            let (idx, _store) = ctx.indexer()?;
            let tip = idx
                .state
                .last_height()
                .ok_or_else(|| anyhow!("run `sb sync` first"))?;
            let h_anchor = anchor_for(tip, ctx.deployment.anchor_depth);
            let size = idx
                .state
                .size_at(h_anchor)
                .ok_or_else(|| anyhow!("anchor {h_anchor} not replayed"))?;
            let mut w = ctx.wallet(&name)?;
            w.scan(
                &ctx.deployment.const_salt_fr(),
                &idx.state.events,
                &idx.state.nullifiers,
            )?;
            vault::backing_guard(&ctx, &w, &name, amount, force)?;
            eprintln!("loading proving parameters…");
            let params = ctx.params()?;
            // the burn names the value and the script under its proof
            // (docs/BOUNDARY.md, "Redeem"): rewritten in transit, the
            // envelope no longer verifies; the operator pays what replay
            // accepted
            eprintln!("proving burn of {amount} sat to {dest}…");
            let built = w.build_withdraw(
                &params,
                &ctx.deployment.const_salt,
                &idx.state.tree,
                h_anchor,
                size,
                amount,
                script.as_bytes(),
                &mut rand::thread_rng(),
            )?;
            w.save(&ctx.wallet_path(&name))?;
            let label = format!(
                "withdraw-{}",
                hex::encode(&sb_primitives::encoding::fr_to_bytes(&built.statement.h_body)[..8])
            );
            let entry = OutboxEntry::new(&built.envelope.to_bytes(), None, vec![]);
            ctx.publish(
                Some((&mut w, &name)),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(no_broadcast, relay, fee_vault, max_fee),
            )?;
            println!(
                "the operator pays {dest} once the burn is accepted and {} block(s) deep",
                ctx.deployment.k_min
            );
        }
        Cmd::Publish {
            label,
            name,
            fee_rate,
            relay,
            reveal,
            accept_publisher_view,
            fee_vault,
            max_fee,
        } => {
            let path = if label.contains('/') || label.ends_with(".json") {
                PathBuf::from(&label)
            } else {
                ctx.data_dir.join("outbox").join(format!("{label}.json"))
            };
            let text = std::fs::read_to_string(&path).with_context(|| {
                format!(
                    "{} (`sb <mint|send|withdraw> --no-broadcast` writes it)",
                    path.display()
                )
            })?;
            let entry: OutboxEntry = serde_json::from_str(&text)?;
            let label = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("carrier")
                .to_string();
            if reveal {
                if !ctx.deployment.carrier.is_witness() {
                    bail!("--reveal is for witness-carrier deployments");
                }
                if ctx.deployment.carrier.pq_rules().is_some() {
                    ctx.check_first_reveal_source(&entry)?;
                }
            }
            // an entry that waited past its anchor's window is refused
            // before anything is paid for it. Under the drafted rules an
            // entry with a reveal key is the exception (#69, point 1): its
            // key signs the reveal and nothing else, so the reveal is the
            // one way a coin at the commit address comes back to the wallet;
            // `--reveal` goes on past the window with a warning, the chain
            // rejects the envelope, the coin returns as the change, less
            // the fee, and the inputs are released by hand
            let keyed = ctx.deployment.carrier.pq_rules().is_some()
                && entry
                    .carrier_pq
                    .as_ref()
                    .is_some_and(|r| r.revealed.is_none());
            let envelope = hex::decode(&entry.envelope)?;
            match ctx.anchor_window_left(&envelope)? {
                None => {}
                Some((h_anchor, w, tip)) if reveal && keyed => {
                    let extra = entry.extra_outputs()?;
                    if !extra.is_empty() {
                        bail!(
                            "anchor {h_anchor} is outside the window W={w} at tip {tip}: the chain would reject this envelope, and its reveal would pay {} extra output(s) for it; release its inputs with `sb unlock --name {name}` and build it afresh",
                            extra.len()
                        );
                    }
                    eprintln!(
                        "WARNING: anchor {h_anchor} is outside the window W={w} at tip {tip}: the chain will reject this envelope; the reveal spends the coin at the commit address back to this wallet's change address, less the fee, and pays nothing else; then release the inputs with `sb unlock --name {name}` and build the transfer afresh"
                    );
                }
                Some((h_anchor, w, tip)) => bail!(
                    "anchor {h_anchor} is outside the window W={w} at tip {tip}: the chain would reject this transfer; release its inputs with `sb unlock --name {name}` and build it afresh{}",
                    if keyed {
                        "; a coin at its commit address comes back to this wallet through `sb publish <label> --reveal`"
                    } else {
                        ""
                    }
                ),
            }
            if reveal {
                let mut w = ctx.wallet(&name)?;
                if ctx.deployment.carrier.pq_rules().is_some() {
                    ctx.reveal_funded_pq(
                        &w,
                        &label,
                        &entry,
                        &path,
                        fee_rate,
                        accept_publisher_view,
                    )?;
                } else {
                    ctx.reveal_funded(&mut w, &name, &label, &entry, fee_rate)?;
                }
                return Ok(());
            }
            // a relayer pays: no wallet of ours is involved (a fee vault
            // needs the depositor's wallet to sign the draw)
            let mut payer = if relay.is_some() {
                None
            } else {
                Some(ctx.wallet(&name)?)
            };
            ctx.publish(
                payer.as_mut().map(|w| (w, name.as_str())),
                &label,
                &entry,
                fee_rate,
                PublishMode::pick(false, relay, fee_vault, max_fee),
            )?;
        }
        Cmd::Serve {
            listen,
            max_requests,
        } => {
            let (indexer, store) = ctx.indexer()?;
            let chain = ctx.chain_source()?;
            let listener = std::net::TcpListener::bind(&listen)
                .with_context(|| format!("listen on {listen}"))?;
            println!(
                "indexer API on http://{} (deployment {}): GET /tip, /block/<height|hash>",
                listener.local_addr()?,
                ctx.deployment.name
            );
            std::io::stdout().flush()?;
            serve::Server {
                indexer,
                store,
                chain,
                batches: Some(ctx.batches_dir()),
            }
            .serve(listener, max_requests)?;
        }
        Cmd::RelayServe {
            name,
            listen,
            fee_rate,
            max_per_hour,
            max_checks_per_minute,
            sync_interval,
            max_requests,
        } => {
            let (idx, store) = ctx.indexer()?;
            let chain = ctx.chain_source()?;
            let publisher = ctx.publisher()?;
            let w = ctx.wallet(&name)?;
            let fw = ctx.funding(&w)?;
            let listener = std::net::TcpListener::bind(&listen)
                .with_context(|| format!("listen on {listen}"))?;
            println!(
                "relayer listening on http://{} (deployment {}, wallet {name}, {fee_rate} sat/vB, {max_per_hour} carriers/hour, {max_checks_per_minute} checks/minute/address)",
                listener.local_addr()?,
                ctx.deployment.name
            );
            std::io::stdout().flush()?;
            let mut r = relay::Relayer::new(
                idx,
                store,
                chain,
                publisher,
                fw,
                w,
                ctx.wallet_path(&name),
                ctx.btc_network(),
                fee_rate,
                max_per_hour,
            )?;
            r.max_checks_per_minute = max_checks_per_minute;
            r.sync_interval = std::time::Duration::from_secs(sync_interval);
            r.serve(listener, max_requests)?;
        }
        Cmd::Payouts {
            name,
            fee_rate,
            no_broadcast,
            succeed,
            recover,
            accept_publisher_view,
        } => {
            let boundary = ctx
                .deployment
                .boundary
                .clone()
                .ok_or_else(|| anyhow!("profile has no dev boundary: nothing to pay out"))?;
            let vault = bitcoin::ScriptBuf::from_bytes(hex::decode(&boundary.vault_script_hex)?);
            // one run at a time, taken before the wallet and the key's state
            // are read: the rule is checked against what this run signs, and
            // a second run beside it would check the same coins and read the
            // same counter. A listing (`--no-broadcast`) takes it too: it
            // writes as well (a pending succession the chain shows is ended,
            // a dust refusal recorded, the wallet's field marked; #69)
            let _lock = PayoutsLock::acquire(&ctx.data_dir, &name)?;
            let (idx, _store) = ctx.indexer()?;
            let mut w = ctx.wallet(&name)?;
            let pq = ctx.vault_is_shrincs();
            let mut pq_state = if pq {
                ctx.vault_pq_state(&w, &name)?
            } else {
                Default::default()
            };
            // the wallet's own field is from before the state file. Once the
            // file exists, the field marks the key exhausted, so that a
            // wallet file restored or moved without its state file signs
            // nothing with a leaf and recovers through the stateless half
            // (#69: it signed from the counter the field held when the file
            // was first written)
            if pq && sb_wallet::load_vault_pq(&ctx.wallet_path(&name))?.is_some() {
                let exhausted = sb_wallet::VaultPqState {
                    key_index: pq_state.key_index,
                    counter: sb_shrincs::Structure::vault().leaves(),
                    pending_succession: None,
                };
                if w.vault_pq.as_ref() != Some(&exhausted) {
                    w.vault_pq = Some(exhausted);
                    w.save(&ctx.wallet_path(&name))?;
                }
            }
            let tip = idx
                .state
                .last_height()
                .ok_or_else(|| anyhow!("run `sb sync` first"))?;
            // the ledger's last block, by height and hash: a key with
            // one-time leaves signs only against a ledger at the node's
            // tip, on the node's chain — a block the ledger has not
            // replayed, or a fork of the same height, may hold a spend
            // another copy of this wallet signed, and the counter bound
            // reads the blocks from the ledger
            let ledger_tip = {
                let cp = idx.state.blocks.last().expect("a last height has a block");
                sb_common::chain::BlockId {
                    height: cp.height,
                    hash: cp.hash,
                }
            };
            if pq {
                let chain = ctx.chain_source()?;
                let node = chain.tip()?;
                if tip < node.height {
                    bail!(
                        "the ledger is at height {tip} and the node at {}: run `sb sync` first (the vault key's counter is checked against the blocks the ledger has read)",
                        node.height
                    );
                }
                if chain.block_hash(tip)? != Some(ledger_tip.hash) {
                    bail!(
                        "the ledger's last block {} at height {tip} is not the node's: run `sb sync` first (the vault key's counter is checked against the blocks the ledger has read)",
                        ledger_tip.hash
                    );
                }
            }
            // the counter bound's mempool half is the publisher's node's view:
            // a second node (`--publish-via`) is a second view of the chain,
            // and a spend it has not seen is a leaf a copy may sign again.
            // Only the stateful half is at stake: a recovery signs with the
            // stateless half, a listing signs nothing
            if pq && !recover && !no_broadcast && !ctx.publisher_is_chain_node() {
                let note = "the mempool half of the vault key's leaf-reuse bound is only as complete as the publisher's node's view, and `--publish-via` makes that a node other than the chain source: a partition, or a spend that never reached it, lets a restored or standby copy of this wallet sign a one-time leaf again";
                if !accept_publisher_view {
                    bail!(
                        "{note}; drop `--publish-via`, point it at the chain source, or pass `--accept-publisher-view`, which only says that you accept this for the run and makes nothing safer"
                    );
                }
                eprintln!(
                    "WARNING: {note}; `--accept-publisher-view` given: the run signs on that node's view, and the flag makes nothing safer"
                );
            }
            // the backing rule (docs/BOUNDARY.md, "Supply"): what the vault
            // holds on the chain, less what this wallet signed and the chain
            // does not show yet, against what the pool's notes sum to
            let backing = idx.state.backing(tip);
            let confirmed = idx.state.vault.confirmed_spends();
            // a recovery gives the pending succession up: a payout that rode
            // it is pending again (#69), else its record would name a
            // payment that never confirms, hold its outflow against the
            // vault and send the dead transaction at every run
            if pq
                && recover
                && let Some(p) = &pq_state.pending_succession
            {
                let before = w.payouts.len();
                w.payouts
                    .retain(|r| r.paid_txid.as_deref() != Some(p.txid.as_str()));
                if w.payouts.len() != before {
                    println!(
                        "{} payout(s) rode the given-up succession {}: pending again, paid from the next key",
                        before - w.payouts.len(),
                        p.txid
                    );
                    w.save(&ctx.wallet_path(&name))?;
                }
            }
            let in_flight = w.in_flight(&confirmed);
            println!(
                "vault {} sat ({} sat in flight), pool {} sat, {} breach(es), {} overdue",
                backing.vault, in_flight, backing.supply, backing.breaches, backing.overdue
            );
            let released = idx.state.vault.released();
            let pending =
                w.pending_payouts(&idx.state.events, &released, tip, ctx.deployment.k_min);
            println!("{} pending payout(s)", pending.len());
            let publisher = ctx.publisher()?;
            if !no_broadcast {
                // the ledger is written before a broadcast: whatever it holds
                // that the chain does not show is sent again, the signed
                // succession the key's state waits on among it
                for r in w.unconfirmed_payouts(&confirmed) {
                    if let Some(hex) = &r.tx_hex {
                        let tx: bitcoin::Transaction =
                            bitcoin::consensus::deserialize(&hex::decode(hex)?)?;
                        if let Err(e) = publisher.broadcast(&tx) {
                            eprintln!("re-broadcast of {}: {e}", tx.compute_txid());
                        }
                    }
                }
                // a recovery is the operator's word that the pending
                // succession will never confirm: it is not sent again (#69)
                if let Some(p) = &pq_state.pending_succession
                    && !confirmed.contains(&p.txid)
                    && !recover
                {
                    let tx: bitcoin::Transaction =
                        bitcoin::consensus::deserialize(&hex::decode(&p.tx_hex)?)?;
                    if let Err(e) = publisher.broadcast(&tx) {
                        eprintln!("re-broadcast of the succession {}: {e}", p.txid);
                    }
                }
            }
            // a succession this wallet signed and the chain does not show yet
            // spends every coin of the vault: until its block nothing else
            // is paid, and the run says so (the recovery is the operator's
            // word that it will never confirm)
            if pq
                && !recover
                && let Some(p) = &pq_state.pending_succession
            {
                let current = idx
                    .state
                    .vault
                    .chain(&vault)
                    .last()
                    .expect("the chain has its first")
                    .clone();
                let shown = ctx
                    .current_vault_key(&w, &pq_state, &current)?
                    .map(|(i, _)| i);
                if shown != Some(pq_state.key_index) {
                    bail!(
                        "the succession in {} (key {} to key {}) is not in a block yet: {}; wait for its block, or `payouts --succeed --recover` if it will never confirm",
                        p.txid,
                        p.from_index,
                        pq_state.key_index,
                        if no_broadcast {
                            "a listing run does not send it"
                        } else {
                            "it was sent again"
                        }
                    );
                }
                // the chain shows the new key: the wait is over
                pq_state.pending_succession = None;
                ctx.save_vault_pq_state(&name, &pq_state)?;
            }
            let mut available = backing.vault.saturating_sub(in_flight);
            // the succession: the chain's next script is this wallet's next
            // receive address (or, under the drafted rules, the SHRINCS vault
            // key after the one the chain shows as current), taken by the
            // first payment that confirms it
            let mut pq_next: Option<u32> = None;
            // the key the chain shows as current when the succession is
            // signed: what the pending record names as its origin
            let mut pq_from: Option<u32> = None;
            let mut next = if succeed && pq {
                let current = idx
                    .state
                    .vault
                    .chain(&vault)
                    .last()
                    .expect("the chain has its first")
                    .clone();
                let Some((cur, _)) = ctx.current_vault_key(&w, &pq_state, &current)? else {
                    bail!(
                        "the vault's current script is none of this wallet's first {} SHRINCS vault keys",
                        pq_state.key_index + funding::GAP + 1
                    );
                };
                // from the chain's current key, not the state's: a wallet
                // copy from before a succession still recovers to the key
                // after the chain's; a state ahead of the chain (a
                // reorganisation dropped a succession's block) keeps its
                // key, whose leaves may be used, and the coins move to it
                let i = if recover {
                    (cur + 1).max(pq_state.key_index)
                } else {
                    cur + 1
                };
                if i > cur + 1 {
                    println!(
                        "the state names key {i} and the chain shows key {cur}: a succession's block was dropped; the coins move to key {i} through the stateless half, and the key's counter stands"
                    );
                }
                let k = ctx.vault_pq_key(&w, i)?;
                let spk = sb_shrincs::script::single_leaf_output(k.public());
                println!(
                    "succession: the vault's next script is {} (this wallet's SHRINCS vault key {i}){}",
                    funding::destination_label(&spk, ctx.btc_network()),
                    if recover {
                        "; recovery: every coin through the stateless half, nothing pending paid"
                    } else {
                        ""
                    }
                );
                pq_next = Some(i);
                pq_from = Some(cur);
                Some(spk)
            } else if succeed {
                let fw = ctx.funding(&w)?;
                // the first receive index without coins, as the scan finds it
                let (_, st) = fw.coins(publisher.as_ref(), Ctx::funding_state(&w))?;
                w.funding_receive = st.receive;
                w.funding_change = st.change;
                let k = fw.key(funding::Chain::Receive, st.receive)?;
                println!(
                    "succession: the vault's next script is {} (this wallet's receive address {})",
                    k.address, st.receive
                );
                Some(k.address.script_pubkey())
            } else {
                None
            };
            // a recovery pays nothing: the coins move, the burns wait for the next key
            let pending = if recover { Vec::new() } else { pending };
            // under the drafted rules the payment after a succession in this
            // run would wait on its block: the rest stays pending for the
            // next run, and the run says so (#69: it ended in an error)
            let mut handed_on: Option<bitcoin::Txid> = None;
            for p in pending {
                if pq && let Some(txid) = handed_on {
                    println!(
                        "  the remaining payout(s) wait for the succession in {txid} to be in a block"
                    );
                    break;
                }
                let spk = bitcoin::ScriptBuf::from_bytes(p.script_pubkey.clone());
                let dest = funding::destination_label(&spk, ctx.btc_network());
                println!("  {} sat to {} (burn in {})", p.amount, dest, p.txid);
                if p.amount < funding::DUST_LIMIT {
                    println!(
                        "  refused: below the dust limit ({} sat); recorded as unpaid",
                        funding::DUST_LIMIT
                    );
                    w.record_payout(&p, None);
                    w.save(&ctx.wallet_path(&name))?;
                    continue;
                }
                if no_broadcast {
                    continue;
                }
                if let Some(why) = backing.halt() {
                    bail!("payouts halted: {why}");
                }
                let out = bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(p.amount),
                    script_pubkey: spk,
                };
                // the backing rule, checked before any leaf is reserved
                let avail = available;
                let may_spend = |outflow: u64| {
                    (!backing.covers(outflow, backing.vault - avail)).then(|| {
                        format!(
                            "{outflow} sat (with the fee) would leave the vault at {} sat against a pool of {} sat",
                            avail.saturating_sub(outflow),
                            backing.supply
                        )
                    })
                };
                let (tx, outflow) = match ctx.vault_payment(
                    &w,
                    &name,
                    &vault,
                    &idx.state.vault,
                    ledger_tip,
                    vec![out],
                    fee_rate,
                    next.clone(),
                    recover,
                    &may_spend,
                )? {
                    VaultPayment::Signed { tx, outflow } => (tx, outflow),
                    VaultPayment::Deferred(why) => {
                        println!("  deferred: {why}");
                        continue;
                    }
                };
                let txid = tx.compute_txid();
                if next.take().is_some() {
                    // the address is used: its counter first, as in `pay`;
                    // under the drafted rules the next key becomes current
                    // with no leaf used yet, and the signed succession is
                    // kept until the chain shows it
                    match pq_next {
                        Some(i) => {
                            pq_state = sb_wallet::VaultPqState {
                                key_index: i,
                                counter: if i == pq_state.key_index {
                                    pq_state.counter
                                } else {
                                    0
                                },
                                pending_succession: Some(sb_wallet::PendingSuccession {
                                    txid: txid.to_string(),
                                    tx_hex: hex::encode(bitcoin::consensus::serialize(&tx)),
                                    from_index: pq_from.unwrap_or(i - 1),
                                }),
                            };
                            ctx.save_vault_pq_state(&name, &pq_state)?;
                        }
                        None => w.funding_receive += 1,
                    }
                    println!("  the change hands the vault on in {txid}");
                    handed_on = Some(txid);
                }
                // the ledger first, then the broadcast
                w.record_payout(
                    &p,
                    Some(sb_wallet::PaidPayout {
                        txid: txid.to_string(),
                        outflow,
                        tx_hex: hex::encode(bitcoin::consensus::serialize(&tx)),
                    }),
                );
                w.save(&ctx.wallet_path(&name))?;
                publisher.broadcast(&tx)?;
                available -= outflow;
                println!("  paid in {txid} ({outflow} sat from the vault with the fee)");
            }
            // nothing pending took the succession: every coin moves to the
            // next script, and only the fee leaves the vault
            if let Some(n) = next
                && !no_broadcast
            {
                if let Some(why) = backing.halt() {
                    bail!("payouts halted: {why}");
                }
                let avail = available;
                let may_spend = |outflow: u64| {
                    (!backing.covers(outflow, backing.vault - avail)).then(|| {
                        format!("its fee of {outflow} sat would leave the vault below the pool")
                    })
                };
                let (tx, outflow) = match ctx.vault_payment(
                    &w,
                    &name,
                    &vault,
                    &idx.state.vault,
                    ledger_tip,
                    vec![],
                    fee_rate,
                    Some(n),
                    recover,
                    &may_spend,
                )? {
                    VaultPayment::Signed { tx, outflow } => (tx, outflow),
                    VaultPayment::Deferred(why) => bail!("succession deferred: {why}"),
                };
                let txid = tx.compute_txid();
                // the state first, with the signed bytes, then the broadcast:
                // a broadcast that fails is sent again at the next run, and
                // the wallet is not told to recover meanwhile
                match pq_next {
                    Some(i) => {
                        pq_state = sb_wallet::VaultPqState {
                            key_index: i,
                            // a key the state already names keeps its
                            // counter: its leaves may be on the chain
                            counter: if i == pq_state.key_index {
                                pq_state.counter
                            } else {
                                0
                            },
                            pending_succession: Some(sb_wallet::PendingSuccession {
                                txid: txid.to_string(),
                                tx_hex: hex::encode(bitcoin::consensus::serialize(&tx)),
                                from_index: pq_from.unwrap_or(i - 1),
                            }),
                        };
                        ctx.save_vault_pq_state(&name, &pq_state)?;
                    }
                    None => w.funding_receive += 1,
                }
                w.save(&ctx.wallet_path(&name))?;
                if let Err(e) = publisher.broadcast(&tx) {
                    if pq {
                        eprintln!(
                            "broadcast of the succession {txid} failed ({e}); it is kept and sent again at the next `payouts`"
                        );
                    } else {
                        return Err(e);
                    }
                }
                println!("handed on in {txid} ({outflow} sat to the miner)");
            }
        }
    }
    Ok(())
}

fn print_status(idx: &Indexer) {
    let s = &idx.state;
    println!(
        "deployment {} ({:?}), activation {}",
        idx.deployment.name, idx.deployment.network, idx.deployment.activation_height
    );
    let supply = s.supply();
    println!(
        "supply: minted {} sat, burned {} sat, in the pool {} sat",
        supply.minted,
        supply.burned,
        supply.net()
    );
    if idx.deployment.boundary.is_some() {
        let backing = s.backing(s.last_height().unwrap_or(idx.deployment.activation_height));
        println!(
            "vault: {} sat in {} unspent output(s) against the pool's {} sat: {}",
            backing.vault,
            s.vault.unspent_count(),
            backing.supply,
            match backing.halt() {
                None => "backed".to_string(),
                Some(why) => format!("HALTED, {why}"),
            }
        );
        if backing.overdue > 0 {
            println!(
                "  {} burn(s) without a release after {} blocks",
                backing.overdue,
                sb_indexer::PAYOUT_WITHIN
            );
        }
        if let Some(b) = &idx.deployment.boundary
            && let Ok(first) = hex::decode(&b.vault_script_hex)
        {
            let chain = s.vault.chain(&bitcoin::ScriptBuf::from_bytes(first));
            if chain.len() > 1 {
                println!(
                    "  vault scripts: {} in the chain, the current one {}",
                    chain.len(),
                    hex::encode(chain.last().expect("non-empty").as_bytes())
                );
                for sp in s.vault.spends.iter().filter(|sp| sp.next_script.is_some()) {
                    println!(
                        "  succession at {}: {}",
                        sp.height,
                        sb_core::event::txid_hex(&sp.txid)
                    );
                }
            }
        }
        for b in s.vault.breaches() {
            println!(
                "  breach at {}: {} paid {} sat no burn called for",
                b.height,
                sb_core::event::txid_hex(&b.txid),
                b.unaccounted
            );
        }
    }
    println!(
        "replayed to {:?}, note tree size {}, nullifiers {}, accepted {}, rejected {}",
        s.last_height(),
        s.tree.size(),
        s.nullifiers.len(),
        s.events.len(),
        s.rejections.len()
    );
    for e in s.events.iter().rev().take(10) {
        println!(
            "  {:?} at {} tx {} leaves {}..{}",
            e.kind,
            e.height,
            e.tx_index,
            e.first_position,
            e.first_position + e.leaves.len() as u64
        );
    }
    for r in s.rejections.iter().rev().take(5) {
        println!("  rejected at {} tx {}: {}", r.height, r.tx_index, r.reason);
    }
}

fn print_wallet(w: &Wallet) {
    println!(
        "balance {} sat ({} notes, {} spent, {} locked)",
        w.balance(),
        w.notes.len(),
        w.notes.iter().filter(|n| n.spent_at.is_some()).count(),
        w.notes.iter().filter(|n| n.locked_by.is_some()).count()
    );
    if w.locked_balance() > 0 {
        println!(
            "hash-locked {} sat in {} swap note(s), claimable with their preimages",
            w.locked_balance(),
            w.notes
                .iter()
                .filter(|n| n.is_unspent() && !n.is_plain())
                .count()
        );
    }
    for n in &w.notes {
        println!(
            "  pos {} value {} height {} {}{}{}",
            n.pos,
            n.value,
            n.height,
            if n.spent_at.is_some() {
                "spent"
            } else {
                "unspent"
            },
            if n.locked_by.is_some() {
                " (locked)"
            } else {
                ""
            },
            if n.is_plain() { "" } else { " (hash-locked)" }
        );
    }
    for s in &w.sent {
        println!(
            "  sent {} at {} {}",
            s.value,
            s.height,
            if s.is_change { "(change)" } else { "" }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chain's current vault script is found among the wallet's keys
    /// past the state's index and the gap too, every key derived on the
    /// way (#69: a lost state, or a copy many successions behind).
    #[test]
    fn the_current_vault_key_is_found_beyond_the_gap() {
        let derive = |i: u32| -> Result<sb_shrincs::Key> {
            Ok(sb_shrincs::Key::derive(
                &[7u8; 32],
                &format!("sb/v1/vault/shrincs/{i}"),
                sb_shrincs::Structure::vault(),
            )?)
        };
        let script = |i: u32| sb_shrincs::script::single_leaf_output(derive(i).unwrap().public());
        let (i, keys) = find_vault_key(&derive, &script(2), 5, 20).unwrap().unwrap();
        assert_eq!((i, keys.len()), (2, 6), "within the gap: the usual keys");
        let (i, keys) = find_vault_key(&derive, &script(9), 5, 20).unwrap().unwrap();
        assert_eq!(
            (i, keys.len()),
            (9, 10),
            "past the gap: derived up to the hit"
        );
        assert!(
            find_vault_key(&derive, &bitcoin::ScriptBuf::new(), 5, 20)
                .unwrap()
                .is_none()
        );
    }

    /// The unfunded template decodes as Bitcoin Core's own framing: a
    /// 2-byte prefix of version + empty inputs, then the outputs, then the
    /// lock time, with no segwit marker.
    #[test]
    fn unfunded_template_uses_legacy_framing() {
        let out = sb_indexer::carrier::carrier_output(&[0xab; 10]);
        let hex = funding::unfunded_hex(std::slice::from_ref(&out));
        let mut expect = String::from("02000000") + "00" + "01";
        expect += &hex::encode(bitcoin::consensus::encode::serialize(&out));
        expect += "00000000";
        assert_eq!(hex, expect);
        let entry = OutboxEntry::new(&[0xab; 10], Some(b"sbx\x01".to_vec()), vec![out]);
        assert_eq!(entry.outputs().unwrap().len(), 3);
        assert_eq!(
            PublishMode::pick(true, Some("x".into()), None, None).name(),
            "outbox"
        );
        assert_eq!(
            PublishMode::pick(false, Some("x".into()), None, None).name(),
            "relay"
        );
        assert_eq!(
            PublishMode::pick(false, None, None, None).name(),
            "self-fund"
        );
        assert_eq!(
            PublishMode::pick(false, None, Some("v".into()), Some(9)).name(),
            "fee-vault"
        );
    }

    /// A publisher whose node shows the transactions given, nothing else.
    struct Shows(Vec<bitcoin::Transaction>);
    impl funding::Publisher for Shows {
        fn utxos(&self, _address: &bitcoin::Address) -> Result<Vec<funding::Utxo>> {
            Ok(vec![])
        }
        fn spenders_seen(
            &self,
            _address: &bitcoin::Address,
            _outpoints: &[bitcoin::OutPoint],
        ) -> Result<Vec<bitcoin::Transaction>> {
            Ok(self.0.clone())
        }
        fn broadcast(&self, tx: &bitcoin::Transaction) -> Result<bitcoin::Txid> {
            Ok(tx.compute_txid())
        }
    }

    /// The node-side bound on the vault key's counter reads a spend of the
    /// leaf behind a BIP 341 annex as it reads one without: the leaf is
    /// located as the consensus locates it, and the signature is the first
    /// witness item. A reader that wants the control block last misses the
    /// annexed spend, and a copy of the wallet would sign the leaf again.
    #[test]
    fn the_leaf_bound_sees_an_annexed_spend() {
        let key = sb_shrincs::Key::derive(
            &[7u8; 32],
            "sb/v1/vault/shrincs/0",
            sb_shrincs::Structure::vault(),
        )
        .unwrap();
        let leaf = sb_shrincs::script::leaf(key.public());
        let control = sb_shrincs::script::control_block(&[]);
        let address = sb_shrincs::script::p2mr_address(
            &sb_shrincs::script::tapleaf_hash(&leaf),
            bitcoin::Network::Regtest,
        );
        let spend = |counter: u64, annex: bool, leaf: &bitcoin::ScriptBuf| {
            let mut w = bitcoin::Witness::new();
            w.push(key.sign_stateful(b"m", counter).unwrap());
            w.push(leaf.as_bytes());
            w.push(&control);
            if annex {
                w.push([0x50u8, 9, 9]);
            }
            bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: bitcoin::Sequence::MAX,
                    witness: w,
                }],
                output: vec![],
            }
        };
        let annexed = spend(5, true, &leaf);
        assert!(
            sb_shrincs::script::leaf_of_witness(&annexed.input[0].witness).is_none(),
            "the lenient reader does not see the leaf behind the annex"
        );
        let bound = seen_leaf_bound(&Shows(vec![annexed]), &key, &address, &[]).unwrap();
        assert_eq!(bound, 6, "counter 5 used: the next is 6");
        let plain = spend(2, false, &leaf);
        assert_eq!(
            seen_leaf_bound(&Shows(vec![plain]), &key, &address, &[]).unwrap(),
            3
        );
        // another key's leaf, annexed or not, is not this key's use
        let other = sb_shrincs::Key::derive(
            &[8u8; 32],
            "sb/v1/vault/shrincs/0",
            sb_shrincs::Structure::vault(),
        )
        .unwrap();
        let other_leaf = sb_shrincs::script::leaf(other.public());
        let foreign = spend(9, true, &other_leaf);
        assert_eq!(
            seen_leaf_bound(&Shows(vec![foreign]), &key, &address, &[]).unwrap(),
            0
        );
    }

    /// `--chain` names a full source itself, or after `|` of a `light:`
    /// spec; a `light:` spec alone names none.
    #[test]
    fn the_full_source_of_a_chain_spec() {
        assert_eq!(full_spec("esplora:http://n/x"), Some("esplora:http://n/x"));
        assert_eq!(
            full_spec("rpc:http://n:8332:u:p"),
            Some("rpc:http://n:8332:u:p")
        );
        assert_eq!(
            full_spec("light:http://l/|electrum:tcp://e:50001"),
            Some("electrum:tcp://e:50001")
        );
        assert_eq!(full_spec("light:http://l/"), None);
    }

    /// The funding's block is read where the publisher puts it, at any
    /// depth, and the chain source's block there must hold the coin.
    #[test]
    fn the_funding_height_is_read_in_one_view_at_any_depth() {
        use sb_indexer::chain::mock::MockChain;
        let funding = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(7_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let txid = funding.compute_txid();
        let mut chain = MockChain::new(500);
        chain.push_block(vec![]);
        let at = chain.push_block(vec![funding]).height;
        // 130 more blocks: deeper than any deployment's window
        for _ in 0..130 {
            chain.push_block(vec![]);
        }
        let tip = chain.height().unwrap();
        assert!(tip - at > 100);
        let coin = |vout: u32, height: Option<u32>| funding::Utxo {
            outpoint: bitcoin::OutPoint { txid, vout },
            value: 7_000,
            confirmed: height.is_some(),
            height,
        };
        assert_eq!(funding_height(&chain, &coin(0, Some(at)), tip).unwrap(), at);
        // no block named (the mempool), a block the chain source has not
        // reached, a block of the chain source without the coin, an output
        // the funding transaction does not have: refused, each by name
        let e = funding_height(&chain, &coin(0, None), tip).unwrap_err();
        assert!(e.to_string().contains("does not name its block"), "{e}");
        let e = funding_height(&chain, &coin(0, Some(tip + 1)), tip).unwrap_err();
        assert!(
            e.to_string().contains("above the chain source's tip"),
            "{e}"
        );
        let e = funding_height(&chain, &coin(0, Some(at + 1)), tip).unwrap_err();
        assert!(e.to_string().contains("does not hold the funding"), "{e}");
        let e = funding_height(&chain, &coin(1, Some(at)), tip).unwrap_err();
        assert!(e.to_string().contains("does not hold the funding"), "{e}");
        // a block above the mock's tip is not there at all
        let e = funding_height(&chain, &coin(0, Some(tip + 5)), tip + 9).unwrap_err();
        assert!(e.to_string().contains("no block at height"), "{e}");
    }
}
