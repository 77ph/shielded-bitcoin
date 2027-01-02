//! Wallet: scanning, recovery, note selection, anchor policy and transfer
//! construction (paper §10, §16, §C).

pub mod builder;
pub mod payout;
pub mod scan;
pub mod wallet;

pub use builder::{
    BuildError, BuiltBurn, BuiltSwap, BuiltTransfer, Recipient, SpendableNote, SwapInput,
    SwapOutput, build_burn, build_swap_transfer, build_transfer,
};
pub use payout::{PaidPayout, PendingPayout};
pub use scan::{ReceivedNote, SentNote, scan_incoming, scan_outgoing};
pub use wallet::{
    HtlcLeafUse, HtlcScan, K_WALLET, NoteRecord, PayoutRecord, PendingSuccession, SentRecord,
    SwapRecord, VaultPqState, Wallet, WalletError, anchor_for, htlc_leaf_path, load_htlc_leaves,
    load_vault_pq, record_htlc_leaf, save_vault_pq, vault_pq_path,
};
