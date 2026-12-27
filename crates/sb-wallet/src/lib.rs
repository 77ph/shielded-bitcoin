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
    HtlcLeafUse, K_WALLET, NoteRecord, PayoutRecord, SentRecord, SwapRecord, VaultPqState, Wallet,
    WalletError, anchor_for,
};
