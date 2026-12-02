//! Small Devnet pool protocol with certificate-pinned transport.
//!
//! This is deliberately not Stratum. The server sends an immutable
//! [`BlockChallenge`] and a separate, easier share target. A worker submits
//! only the server-issued job identifier and a nonce; the server recomputes
//! the exact ForgeMatrix evaluation before crediting anything.

#[cfg(all(test, feature = "compact-mainnet", target_os = "linux"))]
#[path = "compact_fork_rehearsal.rs"]
mod compact_fork_rehearsal;

#[cfg(test)]
#[path = "pool_client_fork_tests.rs"]
mod pool_client_fork_tests;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cmfd_consensus::forgematrix::target_with_leading_zero_bits;
use cmfd_consensus::{
    BlockChallenge, BlockProof, COINBASE_MATURITY, ConsensusPowVerifier,
    ForgeMatrixV2AcceleratorBatch, ForgeMatrixV2AcceleratorModel, ForgeMatrixV2Error, OutputLock,
    PowError, Transaction, block_work, v2_reference_for_network,
};
use fs2::FileExt;
use k256::schnorr::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use primitive_types::U512;
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::honest_work::PoolReplayResult;
use crate::{
    COMPILED_NETWORK_PROFILE, MAX_MINING_SEARCH_ATTEMPTS, MiningJob, NetworkProfile, Node,
    NodeError, ProofProfile, TransactionLocation, TransactionLookup, submit_shared_tip_block,
    unix_time_seconds,
};

pub const POOL_PROTOCOL_VERSION: u16 = 2;
pub const DEFAULT_POOL_ADDRESS: SocketAddr = COMPILED_NETWORK_PROFILE.pool_address();
pub const DEFAULT_POOL_SOCKET_ADDRESS: SocketAddr = DEFAULT_POOL_ADDRESS;
pub const DEFAULT_SHARE_LEADING_ZERO_BITS: u16 = 7;
pub const DEFAULT_TEST_CREDIT_ATOMS_PER_SHARE: u64 = 1;
pub const POOL_MAX_FRAME_BYTES: usize = 16 * 1024;
pub const POOL_MAX_WORKER_BYTES: usize = 32;
pub const POOL_MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_POOL_CONNECTIONS: usize = 256;
pub const POOL_MAX_CONNECTIONS_PER_SOURCE: usize = 256;
pub const DEFAULT_POOL_CONNECTIONS_PER_SOURCE: usize = 64;
pub const POOL_MAX_CONCURRENT_SHARE_VERIFICATIONS: usize = 8;
pub const DEFAULT_POOL_CONCURRENT_SHARE_VERIFICATIONS: usize = 1;
pub const POOL_MAX_QUEUED_SHARE_VERIFICATIONS: usize = 64;
/// Default cap on one serialized pool ledger snapshot. A pool with thousands
/// of sessions and cards outgrows it; operators raise it with
/// `--pool-ledger-max-bytes` on `pool-serve` and the offline payout tools.
pub const DEFAULT_POOL_LEDGER_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Smallest accepted `--pool-ledger-max-bytes`.
pub const POOL_MIN_LEDGER_MAX_BYTES: usize = 1024 * 1024;
/// Largest accepted `--pool-ledger-max-bytes`: a snapshot is held in memory
/// both as the ledger and as its serialized bytes while it persists.
pub const POOL_MAX_LEDGER_MAX_BYTES: usize = 1024 * 1024 * 1024;
pub const DEFAULT_POOL_QUEUED_SHARE_VERIFICATIONS: usize = 8;
/// Shares checked per replay-worker call (`--pool-share-batch-size`). One keeps
/// the original path: each share is replayed on its own, with no batch queue.
pub const DEFAULT_POOL_SHARE_BATCH_SIZE: usize = 1;
/// Largest batch the persistent replay worker accepts (`RUNBATCH`).
pub const POOL_MAX_SHARE_BATCH_SIZE: usize = 64;
/// Longest a queued share waits for others to join its batch.
pub const DEFAULT_POOL_SHARE_BATCH_WAIT_MS: u64 = 100;
pub const POOL_MAX_SHARE_BATCH_WAIT_MS: u64 = 1_000;
pub const POOL_MAX_MESSAGES_PER_SESSION: u64 = 1_000_000;
pub const POOL_MAX_SHARES_PER_JOB: usize = 65_536;
pub const POOL_MAX_LEDGER_SESSIONS: usize = 1_024;
pub const POOL_MAX_LEDGER_PAYOUTS: usize = 1_024;
pub const POOL_MAX_LEDGER_BLOCKS: usize = 65_536;
pub const POOL_MAX_LEDGER_PAYOUT_TRANSACTIONS: usize = 65_536;
pub const POOL_MAX_EARNING_EVENTS: usize = 65_536;
pub const DEFAULT_POOL_MINIMUM_PAYOUT_ATOMS: u64 = 100;
pub const DEFAULT_POOL_PAYOUT_FEE_ATOMS: u64 = cmfd_consensus::economics::MIN_TRANSACTION_FEE_ATOMS;
pub const DEFAULT_POOL_OPERATOR_FEE_BPS: u16 = 300;
/// Bonus credited on top of each miner's net PPLNS allocation, in basis
/// points; zero disables the bonus reserve.
pub const DEFAULT_POOL_BONUS_RATE_BPS: u16 = 0;
pub const MAX_POOL_BONUS_RATE_BPS: u16 = 10_000;
/// Confirmations a sponsor transfer needs before it funds the bonus reserve.
pub const POOL_BONUS_FUNDING_CONFIRMATIONS: u64 = 6;
/// Registered sponsor transfers the ledger keeps.
pub const POOL_MAX_BONUS_FUNDING_RECORDS: usize = 4096;
/// Chain heights one funding scan reads; the scan mark continues next tick.
pub const POOL_BONUS_SCAN_BLOCKS_PER_PASS: u64 = 64;
pub const DEFAULT_PPLNS_WINDOW_SHARES: usize = 0;
pub const POOL_MAX_PPLNS_WINDOW_SHARES: usize = 65_536;
/// Smallest and largest `--pool-vardiff-share-seconds`; zero keeps one share
/// difficulty for every connection.
pub const POOL_MIN_VARDIFF_SHARE_SECONDS: u64 = 5;
pub const POOL_MAX_VARDIFF_SHARE_SECONDS: u64 = 300;
pub const POOL_ACCOUNTING_SEMANTICS: &str = "durable PPLNS accounting; each mature pool block is distributed over its discovery-time rolling share window after the disclosed operator fee";

const POOL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const POOL_READ_TIMEOUT: Duration = Duration::from_millis(200);
const POOL_WORK_RATE_FRESHNESS: Duration = Duration::from_secs(120);
const POOL_EARNING_HISTORY_SECONDS: u64 = 7 * 24 * 60 * 60;
const POOL_EARNING_WINDOW_SECONDS: u64 = 24 * 60 * 60;
const POOL_MIN_PACE_SAMPLE_SECONDS: u64 = 15 * 60;
const POOL_SHARE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
const POOL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const POOL_ACCEPT_POLL: Duration = Duration::from_millis(25);
const POOL_SHARE_VERIFICATION_WAIT: Duration = Duration::from_secs(5);
/// How often batch waits re-check the stop flag.
const POOL_SHARE_BATCH_POLL: Duration = Duration::from_millis(200);
/// A batch whose replay worker failed this quickly (a crash, not a hang) is
/// handed to another worker once before its shares are failed.
const POOL_SHARE_BATCH_RETRY_WINDOW: Duration = Duration::from_secs(60);
const POOL_SHARE_RATE_BURST: u32 = 8;
const POOL_SHARE_RATE_INTERVAL: Duration = Duration::from_millis(250);
/// A session is closed when this many of its share results in a row are
/// rejections that count toward the run.
const POOL_MAX_CONSECUTIVE_REJECTED_SHARES: u32 = 16;
/// Accepted shares a measuring window needs before its share rate is used.
const POOL_VARDIFF_MIN_WINDOW_SHARES: u32 = 8;
/// Target share intervals after which a window with fewer shares is used.
const POOL_VARDIFF_SPARSE_WINDOW_INTERVALS: u32 = 16;
/// Target share intervals after which a window that changed nothing restarts.
const POOL_VARDIFF_MAX_WINDOW_INTERVALS: u32 = 30;
/// Most levels one decision raises or lowers a session's share difficulty.
const POOL_VARDIFF_MAX_STEP: u32 = 2;
/// Accepted shares in a row inside the session's own nonce range before its
/// share difficulty may rise.
const POOL_VARDIFF_ELIGIBLE_RUN: u32 = 16;
/// A session's share work stays at or below the block's work divided by this.
const POOL_VARDIFF_MIN_SHARES_PER_BLOCK: u32 = 32;
/// Sessions whose share difficulty is measured at one time.
const POOL_MAX_VARDIFF_SESSIONS: usize = 4_096;
/// Nonces in a session's own range, counted from its nonce origin for a job.
const POOL_SESSION_NONCE_RANGE: u64 = 1 << 32;
const POOL_SOURCE_FAILURE_LIMIT: u32 = 4;
const POOL_SOURCE_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const POOL_SOURCE_BAN_DURATION: Duration = Duration::from_secs(60);
const POOL_MAX_SOURCE_RECORDS: usize = 1_024;
const POOL_JOB_DOMAIN: &str = "CMFD/DEVNET-POOL/JOB/V1";
const POOL_NONCE_ORIGIN_DOMAIN: &str = "CMFD/DEVNET-POOL/NONCE-ORIGIN/V1";
const POOL_PAYOUT_AUTH_DOMAIN: &str = "CMFD/POOL/PAYOUT-AUTH/V1";
const POOL_LEDGER_FORMAT_VERSION: u16 = 2;
const POOL_LEDGER_FILE_PREFIX: &str = "pool-ledger-v2";
const POOL_LEDGER_CHECKSUM_DOMAIN: &str = "CMFD/POOL/LEDGER/V2";
const LEGACY_POOL_LEDGER_FORMAT_VERSION: u16 = 1;
const LEGACY_POOL_LEDGER_FILE_PREFIX: &str = "pool-ledger-v1";
const LEGACY_POOL_LEDGER_CHECKSUM_DOMAIN: &str = "CMFD/POOL/LEDGER/V1";
const POOL_MAX_PAYOUTS_PER_TIP: usize = 16;
const POOL_LEDGER_GUARD_FILE: &str = "pool-ledger-payout-guard-v1.json";
/// Settled block and payment records this many blocks deep leave the live
/// ledger for the append-only archive. Rewards distribute at
/// `COINBASE_MATURITY`; the extra depth covers any reorganization that could
/// still change a settled record.
const POOL_LEDGER_RETIRE_CONFIRMATIONS: u64 = 6 * COINBASE_MATURITY;
/// The newest non-pending blocks always stay live for the dashboard.
const POOL_LEDGER_LIVE_BLOCKS: usize = 100;
const POOL_LEDGER_ARCHIVE_FILE: &str = "pool-ledger-archive-v1.jsonl";
const POOL_LEDGER_ARCHIVE_SCHEMA: &str = "CMFD/POOL/LEDGER-ARCHIVE/V1";

#[path = "pool_payout_protection.rs"]
mod payout_protection;
pub use payout_protection::{
    PoolPayoutInputReservation, PoolPayoutProtectionReport, PoolPayoutProtectionSnapshot,
    PoolPayoutReconciliationRequest, inspect_pool_payout_protection,
    inspect_pool_payout_protection_with_limit, reconcile_pool_payout_protection,
    reconcile_pool_payout_protection_with_limit, require_existing_pool_ledger,
};

#[derive(Debug, Error)]
pub enum PoolError {
    #[error(
        "Production V3 pool shares are not implemented; the ProductionV3 pool service is disabled rather than accepting V2 shares"
    )]
    ProductionV3Unsupported,
    #[error(
        "Production V4 pool shares require a configured replay verifier; the ProductionV4 pool service is disabled rather than trusting miner claims"
    )]
    ProductionV4Unsupported,
    #[error("Production V4 share replay failed: {0}")]
    ProductionV4Replay(String),
    #[error("Production V4 replay returned a chain-winning share without its consensus proof")]
    ProductionV4ChainProofMissing,
    #[error("Production V4 replay returned a proof whose work digest does not match its replay")]
    ProductionV4ProofMismatch,
    #[error("Production V4 replay returned a consensus proof for a non-chain-winning share")]
    ProductionV4UnexpectedChainProof,
    #[error("pool address must be a numeric private or loopback address, received {0}")]
    PublicAddress(SocketAddr),
    #[error("pool worker name must match [A-Za-z0-9._-]{{1,{POOL_MAX_WORKER_BYTES}}}")]
    InvalidWorker,
    #[error("pool connection limit must be between 1 and {POOL_MAX_CONNECTIONS}")]
    InvalidConnectionLimit,
    #[error(
        "pool per-source connection limit must be between 1 and {POOL_MAX_CONNECTIONS_PER_SOURCE}"
    )]
    InvalidSourceConnectionLimit,
    #[error(
        "pool concurrent share-verification limit must be between 1 and {POOL_MAX_CONCURRENT_SHARE_VERIFICATIONS}"
    )]
    InvalidShareVerificationLimit,
    #[error("pool queued share-verification limit exceeds {POOL_MAX_QUEUED_SHARE_VERIFICATIONS}")]
    InvalidShareVerificationQueueLimit,
    #[error("pool share batch size must be between 1 and {POOL_MAX_SHARE_BATCH_SIZE}")]
    InvalidShareBatchSize,
    #[error("pool share batch wait must be between 1 and {POOL_MAX_SHARE_BATCH_WAIT_MS} ms")]
    InvalidShareBatchWait,
    #[error("pool share batching requires the ProductionV4 share verifier")]
    ShareBatchingUnsupported,
    #[error("pool payout policy requires nonzero minimum and fee amounts")]
    InvalidPayoutPolicy,
    #[error("automatic pool payouts require a durable ledger directory")]
    PayoutLedgerRequired,
    #[error("pool operator fee must not exceed 10000 basis points")]
    InvalidOperatorFee,
    #[error(
        "PPLNS window must be automatic or between 1 and {POOL_MAX_PPLNS_WINDOW_SHARES} shares"
    )]
    InvalidPplnsWindow,
    #[error(
        "pool vardiff share seconds must be 0 (off) or between {POOL_MIN_VARDIFF_SHARE_SECONDS} and {POOL_MAX_VARDIFF_SHARE_SECONDS}"
    )]
    InvalidVardiffShareSeconds,
    #[error("pool vardiff share seconds require PPLNS accounting")]
    VardiffRequiresPplns,
    #[error("pool bonus rate must be between 1 and {MAX_POOL_BONUS_RATE_BPS} basis points")]
    InvalidBonusRate,
    #[error("pool bonus sponsor must be a valid x-only key other than the pool wallet key")]
    InvalidBonusSponsor,
    #[error("PPLNS work calculation failed: {0}")]
    PplnsWork(String),
    #[error("pool settlement requires the block-reward destination to be this node's wallet")]
    PayoutWalletMismatch,
    #[error("pool message count exceeds {POOL_MAX_MESSAGES_PER_SESSION}")]
    MessageCountLimit,
    #[error("pool frame length must be between 1 and {POOL_MAX_FRAME_BYTES} bytes")]
    FrameLimit,
    #[error("pool protocol message is not valid: {0}")]
    InvalidMessage(String),
    #[error("pool protocol version mismatch")]
    ProtocolMismatch,
    #[error("pool network identifier mismatch")]
    NetworkMismatch,
    #[error("pool consensus fingerprint mismatch")]
    FingerprintMismatch,
    #[error("pool payout-key authentication failed")]
    PayoutAuthentication,
    #[error("pool certificate SHA-256 pin mismatch")]
    CertificatePinMismatch,
    #[error("pool certificate and private key paths must differ")]
    CertificatePathCollision,
    #[error("pool certificate output already exists: {0:?}")]
    CertificateExists(PathBuf),
    #[error("pool TLS error: {0}")]
    Tls(String),
    #[error("pool connection closed")]
    ConnectionClosed,
    #[error("pool server thread panicked")]
    ThreadPanicked,
    #[error("pool shared state is poisoned")]
    SharedStatePoisoned,
    #[error("pool deadline exceeds the platform monotonic clock range")]
    DeadlineOverflow,
    #[error("pool bounded session ledger has no inactive record available to prune")]
    LedgerCapacity,
    #[error(
        "pool ledger size limit must be between {min} and {max} bytes",
        min = POOL_MIN_LEDGER_MAX_BYTES,
        max = POOL_MAX_LEDGER_MAX_BYTES
    )]
    InvalidLedgerSizeLimit,
    #[error(
        "pool ledger snapshot is {bytes} bytes, above the pool-ledger-max-bytes limit of {limit}; raise --pool-ledger-max-bytes"
    )]
    LedgerSizeLimit { bytes: usize, limit: usize },
    #[error("pool ledger storage is corrupt: {0}")]
    LedgerCorrupt(String),
    #[error("pool ledger is already in use; stop the pool before running offline payout controls")]
    LedgerInUse,
    #[error(
        "pool ledger write failed; restart only after recovering its payout guard and snapshot"
    )]
    LedgerFaulted,
    #[error("pool payout reconciliation refused: {0}")]
    Reconciliation(String),
    #[error("operating-system random number generation failed: {0}")]
    Random(String),
    #[error("pool I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("pool JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error("pool proof evaluation failed: {0}")]
    Pow(#[from] PowError),
    #[error("pool certificate generation failed: {0}")]
    Certificate(#[from] rcgen::Error),
}

#[derive(Debug, Clone)]
pub struct PoolCertificateInfo {
    pub certificate_path: PathBuf,
    pub private_key_path: PathBuf,
    pub certificate_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct PoolServerConfig {
    pub bind: SocketAddr,
    pub certificate_der: Vec<u8>,
    pub private_key_der: Vec<u8>,
    pub block_destination: [u8; 32],
    pub share_target: [u8; 32],
    pub test_credit_atoms_per_share: u64,
    pub max_connections: usize,
    pub max_connections_per_source: usize,
    pub max_concurrent_share_verifications: usize,
    pub max_queued_share_verifications: usize,
    /// Shares replayed together; one disables batching.
    pub share_batch_size: usize,
    /// Longest a share waits for its batch to fill.
    pub share_batch_wait: Duration,
    pub ledger_directory: Option<PathBuf>,
    /// Largest ledger snapshot the pool loads or writes, in bytes.
    pub ledger_max_bytes: usize,
    pub payout_policy: Option<PoolPayoutPolicy>,
    pub pplns_policy: Option<PoolPplnsPolicy>,
    /// Target seconds between one connection's shares when the pool sets
    /// share difficulty per connection; zero keeps one difficulty for all.
    pub vardiff_share_seconds: u64,
    pub bonus_policy: Option<PoolBonusPolicy>,
    pub allow_public_clients: bool,
    pub allow_address_only_payouts: bool,
    pub production_v4_share_verifier: Option<Arc<dyn ProductionV4PoolShareVerifier>>,
}

impl PoolServerConfig {
    pub fn devnet(
        bind: SocketAddr,
        certificate_der: Vec<u8>,
        private_key_der: Vec<u8>,
        block_destination: [u8; 32],
    ) -> Self {
        Self {
            bind,
            certificate_der,
            private_key_der,
            block_destination,
            share_target: target_with_leading_zero_bits(DEFAULT_SHARE_LEADING_ZERO_BITS),
            test_credit_atoms_per_share: DEFAULT_TEST_CREDIT_ATOMS_PER_SHARE,
            max_connections: DEFAULT_POOL_CONNECTIONS,
            max_connections_per_source: DEFAULT_POOL_CONNECTIONS_PER_SOURCE,
            max_concurrent_share_verifications: DEFAULT_POOL_CONCURRENT_SHARE_VERIFICATIONS,
            max_queued_share_verifications: DEFAULT_POOL_QUEUED_SHARE_VERIFICATIONS,
            share_batch_size: DEFAULT_POOL_SHARE_BATCH_SIZE,
            share_batch_wait: Duration::from_millis(DEFAULT_POOL_SHARE_BATCH_WAIT_MS),
            ledger_directory: None,
            ledger_max_bytes: DEFAULT_POOL_LEDGER_MAX_BYTES,
            payout_policy: None,
            pplns_policy: None,
            vardiff_share_seconds: 0,
            bonus_policy: None,
            allow_public_clients: false,
            allow_address_only_payouts: false,
            production_v4_share_verifier: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPplnsPolicy {
    pub operator_fee_bps: u16,
    /// Zero selects an automatic window equal to one block of expected share work.
    pub window_shares: usize,
}

impl Default for PoolPplnsPolicy {
    fn default() -> Self {
        Self {
            operator_fee_bps: DEFAULT_POOL_OPERATOR_FEE_BPS,
            window_shares: DEFAULT_PPLNS_WINDOW_SHARES,
        }
    }
}

/// Sponsor-funded bonus on top of PPLNS credits. The sponsor key's confirmed
/// transfers to the pool wallet fund a reserve; each mature block's net
/// allocations earn `rate_bps` more from that reserve until it is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolBonusPolicy {
    pub rate_bps: u16,
    /// Key whose confirmed transfers to the pool wallet fund the reserve.
    pub sponsor: [u8; 32],
    /// First chain height scanned for sponsor transfers when the ledger has
    /// no scan mark yet; `None` starts at the current tip. Ignored once the
    /// ledger has a mark (the pool logs a warning at startup when the mark
    /// is already at or above this height).
    pub scan_from_height: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPayoutPolicy {
    pub minimum_payout_atoms: u64,
    pub fee_atoms: u64,
}

impl Default for PoolPayoutPolicy {
    fn default() -> Self {
        Self {
            minimum_payout_atoms: DEFAULT_POOL_MINIMUM_PAYOUT_ATOMS,
            fee_atoms: DEFAULT_POOL_PAYOUT_FEE_ATOMS,
        }
    }
}

/// Pool-owned ProductionV4 replay result.
///
/// Ordinary shares need only the exact work digest recomputed from the fixed
/// model and submitted nonce. A chain-winning replay must additionally carry
/// the complete consensus proof so the unchanged node verifier can authorize
/// the block. Implementations are trusted only for pool credit; they never
/// bypass block verification.
#[derive(Debug, Clone)]
pub struct ProductionV4PoolShareEvaluation {
    pub work_digest: [u8; 32],
    pub chain_proof: Option<BlockProof>,
    /// With a chain proof: the block's final activation as this pool's own
    /// replay worker produced it, handed to the node's work check. Only this
    /// crate's replay verifier can fill it in.
    pub replay: Option<PoolReplayResult>,
}

/// Pool-local accelerator boundary for ProductionV4 share verification.
///
/// A production implementation is expected to retain an authenticated model
/// on a pool-owned GPU, replay the nonce, derive the work digest on the CPU,
/// and construct the full proof only when the chain target is met.
pub trait ProductionV4PoolShareVerifier: fmt::Debug + Send + Sync {
    fn evaluate(
        &self,
        template: &crate::BlockTemplate,
        nonce: u64,
        share_target: [u8; 32],
    ) -> Result<ProductionV4PoolShareEvaluation, PoolError>;

    /// Evaluates several shares and returns one result per share, in order.
    /// Implementations may replay them together; the default checks them one
    /// at a time with [`Self::evaluate`].
    fn evaluate_batch(
        &self,
        shares: &[ProductionV4PoolShareRequest<'_>],
    ) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>> {
        shares
            .iter()
            .map(|share| self.evaluate(share.template, share.nonce, share.share_target))
            .collect()
    }

    /// Replay workers that can check batches at the same time, one per GPU.
    fn replay_workers(&self) -> usize {
        1
    }

    /// [`Self::evaluate_batch`] on replay worker `worker` (`0..replay_workers()`).
    fn evaluate_batch_on(
        &self,
        worker: usize,
        shares: &[ProductionV4PoolShareRequest<'_>],
    ) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>> {
        let _ = worker;
        self.evaluate_batch(shares)
    }
}

/// One share handed to [`ProductionV4PoolShareVerifier::evaluate_batch`].
#[derive(Debug, Clone, Copy)]
pub struct ProductionV4PoolShareRequest<'a> {
    pub template: &'a crate::BlockTemplate,
    pub nonce: u64,
    pub share_target: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct PoolClientConfig {
    pub address: SocketAddr,
    pub certificate_sha256: [u8; 32],
    pub worker: String,
    pub payout: [u8; 32],
    pub payout_signer: Option<PoolPayoutSigner>,
    pub expected_network_id: [u8; 32],
    pub expected_consensus_fingerprint: [u8; 32],
    compact_mainnet_compatibility: bool,
}

impl PoolClientConfig {
    /// Permit the exact planned compact-mainnet identity as well as its pinned
    /// predecessor. This is only pool-client negotiation: it does not change
    /// node consensus, accept arbitrary fingerprints, or enable a block prover.
    pub fn with_compact_mainnet_compatibility(mut self) -> Result<Self, PoolError> {
        use cmfd_consensus::compact_mainnet_fork::{
            COMPACT_MAINNET_NETWORK_ID, COMPACT_MAINNET_PREDECESSOR_FINGERPRINT,
        };
        if self.expected_network_id != COMPACT_MAINNET_NETWORK_ID {
            return Err(PoolError::NetworkMismatch);
        }
        if self.expected_consensus_fingerprint != COMPACT_MAINNET_PREDECESSOR_FINGERPRINT
            && self.expected_consensus_fingerprint
                != cmfd_consensus::compact_mainnet_fork::CompactMainnetForkIdentity::pinned()
                    .fingerprint()
        {
            return Err(PoolError::FingerprintMismatch);
        }
        self.compact_mainnet_compatibility = true;
        Ok(self)
    }

    fn accepts_consensus_fingerprint(&self, fingerprint: [u8; 32]) -> bool {
        use cmfd_consensus::compact_mainnet_fork::{
            COMPACT_MAINNET_NETWORK_ID, COMPACT_MAINNET_PREDECESSOR_FINGERPRINT,
            CompactMainnetForkIdentity,
        };
        fingerprint == self.expected_consensus_fingerprint
            || (self.compact_mainnet_compatibility
                && self.expected_network_id == COMPACT_MAINNET_NETWORK_ID
                && (self.expected_consensus_fingerprint == COMPACT_MAINNET_PREDECESSOR_FINGERPRINT
                    || self.expected_consensus_fingerprint
                        == CompactMainnetForkIdentity::pinned().fingerprint())
                && (fingerprint == COMPACT_MAINNET_PREDECESSOR_FINGERPRINT
                    || fingerprint == CompactMainnetForkIdentity::pinned().fingerprint()))
    }

    pub fn devnet(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout_signer: PoolPayoutSigner,
    ) -> Result<Self, PoolError> {
        let params = devnet_pool_params()?;
        Self::new(address, certificate_sha256, worker, payout_signer, params)
    }

    pub fn compiled_network(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout_signer: PoolPayoutSigner,
    ) -> Result<Self, PoolError> {
        let params = crate::thin_miner_network_params().map_err(PoolError::from)?;
        let config = Self::new(address, certificate_sha256, worker, payout_signer, params)?;
        #[cfg(feature = "compact-mainnet")]
        let config = config.with_compact_mainnet_compatibility()?;
        Ok(config)
    }

    pub fn compiled_network_address_only(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout: [u8; 32],
    ) -> Result<Self, PoolError> {
        let params = crate::thin_miner_network_params().map_err(PoolError::from)?;
        let config = Self::address_only(address, certificate_sha256, worker, payout, params)?;
        #[cfg(feature = "compact-mainnet")]
        let config = config.with_compact_mainnet_compatibility()?;
        Ok(config)
    }

    #[cfg(test)]
    fn devnet_address_only(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout: [u8; 32],
    ) -> Result<Self, PoolError> {
        let params = devnet_pool_params()?;
        Self::address_only(address, certificate_sha256, worker, payout, params)
    }

    fn address_only(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout: [u8; 32],
        params: cmfd_consensus::NetworkParams,
    ) -> Result<Self, PoolError> {
        VerifyingKey::from_slice(&payout)
            .map_err(|_| PoolError::Node(NodeError::InvalidMinerDestination))?;
        Ok(Self {
            address,
            certificate_sha256,
            worker: worker.into(),
            payout,
            payout_signer: None,
            expected_network_id: params.network_id,
            expected_consensus_fingerprint: params.fingerprint().map_err(NodeError::from)?,
            compact_mainnet_compatibility: false,
        })
    }

    fn new(
        address: SocketAddr,
        certificate_sha256: [u8; 32],
        worker: impl Into<String>,
        payout_signer: PoolPayoutSigner,
        params: cmfd_consensus::NetworkParams,
    ) -> Result<Self, PoolError> {
        let payout = payout_signer.payout();
        Ok(Self {
            address,
            certificate_sha256,
            worker: worker.into(),
            payout,
            payout_signer: Some(payout_signer),
            expected_network_id: params.network_id,
            expected_consensus_fingerprint: params.fingerprint().map_err(NodeError::from)?,
            compact_mainnet_compatibility: false,
        })
    }
}

#[derive(Clone)]
pub struct PoolPayoutSigner {
    key: Arc<SigningKey>,
}

impl PoolPayoutSigner {
    pub fn new(key: SigningKey) -> Self {
        Self { key: Arc::new(key) }
    }

    pub fn payout(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes().into()
    }

    fn sign(&self, digest: [u8; 32]) -> Vec<u8> {
        let signature: Signature = self.key.sign(&digest);
        signature.to_bytes().to_vec()
    }
}

impl fmt::Debug for PoolPayoutSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolPayoutSigner")
            .field("payout", &hex::encode(self.payout()))
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolJob {
    pub job_id: [u8; 32],
    pub challenge: BlockChallenge,
    pub share_target: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolSessionStats {
    pub session_id: u64,
    pub connected: bool,
    pub worker: String,
    pub payout: String,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub pool_blocks: u64,
    pub credited_devnet_atoms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolPayoutStats {
    pub payout: String,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub stale_shares: u64,
    pub pool_blocks: u64,
    pub credited_devnet_atoms: u64,
    pub reserved_payout_atoms: u64,
    pub confirmed_payout_atoms: u64,
    pub available_payout_atoms: u64,
    #[serde(default)]
    pub payout_on_hold: bool,
    #[serde(default)]
    pub held_payout_atoms: u64,
    /// Lifetime bonus-reserve credit within `credited_devnet_atoms`.
    #[serde(default)]
    pub bonus_atoms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolPayoutTransactionStats {
    pub txid: String,
    pub payout: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub state: String,
    pub confirmations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolBlockStats {
    pub block_id: String,
    pub parent: String,
    pub height: u64,
    pub payout: String,
    pub state: String,
    pub confirmations: u64,
    pub miner_reward_atoms: Option<u64>,
    pub operator_fee_bps: Option<u16>,
    pub operator_fee_atoms: Option<u64>,
    pub distributable_atoms: Option<u64>,
    pub pplns_window_shares: Option<usize>,
    pub pplns_distributed: bool,
    /// Bonus rate and atoms this block's distribution paid from the reserve;
    /// `None` without a PPLNS record.
    #[serde(default)]
    pub bonus_rate_bps: Option<u16>,
    #[serde(default)]
    pub bonus_atoms: Option<u64>,
}

/// One confirmed sponsor transfer registered into the bonus reserve.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolBonusFundingStats {
    pub txid: String,
    pub height: u64,
    pub amount_atoms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolLedgerSnapshot {
    pub accounting_semantics: String,
    pub persistence: String,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub stale_shares: u64,
    pub pool_blocks: u64,
    pub credited_devnet_atoms: u64,
    pub operator_fee_atoms: u64,
    pub pplns_window_shares: usize,
    pub pplns_pending_blocks: u64,
    pub pplns_distributed_blocks: u64,
    pub canonical_pool_blocks: u64,
    pub orphaned_pool_blocks: u64,
    pub sessions: Vec<PoolSessionStats>,
    pub payouts: Vec<PoolPayoutStats>,
    pub blocks: Vec<PoolBlockStats>,
    pub payout_transactions: Vec<PoolPayoutTransactionStats>,
    #[serde(default)]
    pub payout_protection: PoolPayoutProtectionSnapshot,
    /// Bonus reserve: lifetime sponsor funding, lifetime bonus credits and the
    /// balance still available (`funded - credited`).
    #[serde(default)]
    pub bonus_funded_atoms: u64,
    #[serde(default)]
    pub bonus_credited_atoms: u64,
    #[serde(default)]
    pub bonus_reserve_atoms: u64,
    /// Highest chain height fully scanned for sponsor transfers.
    #[serde(default)]
    pub bonus_scanned_height: Option<u64>,
    #[serde(default)]
    pub bonus_funding: Vec<PoolBonusFundingStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PoolDashboardWorkerStats {
    pub worker: String,
    pub payout: String,
    pub connected: bool,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub stale_shares: u64,
    pub pool_blocks: u64,
    pub credited_devnet_atoms: u64,
    pub reported_work_rate_fw_per_second: f64,
    pub reported_average_work_rate_fw_per_second: f64,
    pub telemetry_age_seconds: Option<u64>,
    pub earned_atoms_last_24h: u64,
    pub estimated_24h_earnings_atoms: Option<u64>,
    /// Rejection reasons counted in memory since the pool process started; the
    /// durable ledger only persists the rejected and stale totals.
    #[serde(default)]
    pub low_difficulty_shares: u64,
    #[serde(default)]
    pub duplicate_shares: u64,
    #[serde(default)]
    pub invalid_proof_shares: u64,
    /// Work of one share at the highest share difficulty among the worker's
    /// connected sessions. Reported only by a pool that sets share
    /// difficulty per connection.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub share_difficulty: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PoolDashboardSnapshot {
    pub generated_at_unix_seconds: u64,
    pub network_name: String,
    pub network_short_name: String,
    pub network_notice: String,
    pub network_id: String,
    pub consensus_fingerprint: String,
    pub proof_profile: String,
    pub accepted_height: u64,
    pub tip: String,
    pub expected_target: String,
    pub storage_healthy: bool,
    pub current_job_id: String,
    pub share_target: String,
    /// Share interval the pool aims at for each connection, in seconds, when
    /// it sets share difficulty per connection; `share_target` is then the
    /// minimum share difficulty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vardiff_share_seconds: Option<u64>,
    pub active_connections: usize,
    pub connection_capacity: usize,
    pub max_connections_per_source: usize,
    /// Accepted shares since the pool's last accepted block (the current round); resets when the pool restarts.
    pub round_accepted_shares: u64,
    /// Shares at the current share target expected per block at the current network target.
    pub expected_shares_per_block: u64,
    pub active_share_verifications: usize,
    pub queued_share_verifications: usize,
    pub share_verification_capacity: usize,
    pub share_verification_queue_capacity: usize,
    pub automatic_testnet_payouts: bool,
    pub minimum_payout_atoms: Option<u64>,
    pub payout_fee_atoms: Option<u64>,
    pub operator_fee_bps: Option<u16>,
    pub configured_pplns_window_shares: Option<usize>,
    pub effective_pplns_window_shares: Option<usize>,
    pub reported_work_rate_fw_per_second: f64,
    pub reported_average_work_rate_fw_per_second: f64,
    pub credited_atoms_last_24h: u64,
    pub estimated_24h_credited_atoms: Option<u64>,
    pub earnings_observation_seconds: u64,
    /// Configured bonus policy, when any, and the reserve it draws from.
    #[serde(default)]
    pub bonus_rate_bps: Option<u16>,
    #[serde(default)]
    pub bonus_sponsor: Option<String>,
    #[serde(default)]
    pub bonus_reserve_atoms: u64,
    #[serde(default)]
    pub bonus_funded_atoms: u64,
    #[serde(default)]
    pub bonus_credited_atoms: u64,
    pub workers: Vec<PoolDashboardWorkerStats>,
    pub ledger: PoolLedgerSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolShareResult {
    pub job_id: [u8; 32],
    pub nonce: u64,
    pub accepted: bool,
    pub block_accepted: bool,
    pub code: String,
    pub session: PoolSessionStats,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolClientEvent {
    Job(PoolJob),
    ShareResult(PoolShareResult),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolWorkSearchResult {
    Found {
        nonce: u64,
        work_digest: [u8; 32],
        meets_chain_target: bool,
        attempts_completed: u64,
        next_nonce: u64,
    },
    Exhausted {
        attempts_completed: u64,
        next_nonce: u64,
    },
    Cancelled {
        attempts_completed: u64,
        next_nonce: u64,
    },
}

#[derive(Clone)]
pub struct PoolMiningWork {
    job: PoolJob,
    verifier: ConsensusPowVerifier,
}

impl fmt::Debug for PoolMiningWork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolMiningWork")
            .field("job", &self.job)
            .finish()
    }
}

impl PoolMiningWork {
    pub fn from_job(job: PoolJob) -> Result<Self, PoolError> {
        validate_pool_job(&job, crate::DEVNET_PROFILE.network_id)?;
        let reference =
            v2_reference_for_network(job.challenge.network_id).map_err(PowError::from)?;
        Ok(Self {
            job,
            verifier: ConsensusPowVerifier::v2_reference(reference),
        })
    }

    pub fn job(&self) -> &PoolJob {
        &self.job
    }

    pub fn accelerator_model(&self) -> Result<ForgeMatrixV2AcceleratorModel, PoolError> {
        Ok(self.verifier.v2_accelerator_model()?)
    }

    pub fn prepare_accelerator_batch(
        &self,
        start_nonce: u64,
        count: u32,
    ) -> Result<ForgeMatrixV2AcceleratorBatch, PoolError> {
        Ok(self
            .verifier
            .prepare_v2_accelerator_batch(&self.job.challenge, start_nonce, count)?)
    }

    pub fn verify_accelerator_output(
        &self,
        batch: &ForgeMatrixV2AcceleratorBatch,
        index: usize,
        output: &[u8],
    ) -> Result<[u8; 32], PoolError> {
        self.verifier
            .validate_v2_accelerator_batch(&self.job.challenge, batch)?;
        let work_digest = batch
            .candidate_work_digest(index, output)
            .map_err(PowError::from)?;
        self.verifier.verify_v2_accelerator_candidate(
            &self.job.challenge,
            batch,
            index,
            work_digest,
        )?;
        Ok(work_digest)
    }

    /// Scans untrusted accelerator outputs and fully recomputes any claimed
    /// share before returning it to the pool client.
    pub fn complete_accelerator_batch(
        &self,
        batch: &ForgeMatrixV2AcceleratorBatch,
        outputs: &[u8],
    ) -> Result<PoolWorkSearchResult, PoolError> {
        self.verifier
            .validate_v2_accelerator_batch(&self.job.challenge, batch)?;
        let expected_len = batch
            .count()
            .checked_mul(batch.activation_len() as u32)
            .map(|length| length as usize)
            .ok_or(PowError::V2(ForgeMatrixV2Error::AcceleratorOutputShape))?;
        if outputs.len() != expected_len {
            return Err(PoolError::Pow(PowError::V2(
                ForgeMatrixV2Error::AcceleratorOutputShape,
            )));
        }

        for (index, output) in outputs.chunks_exact(batch.activation_len()).enumerate() {
            let work_digest = batch
                .candidate_work_digest(index, output)
                .map_err(PowError::from)?;
            if work_digest <= self.job.share_target {
                self.verifier.verify_v2_accelerator_candidate(
                    &self.job.challenge,
                    batch,
                    index,
                    work_digest,
                )?;
                let nonce = batch
                    .nonce_at(index)
                    .ok_or(PowError::V2(ForgeMatrixV2Error::AcceleratorOutputShape))?;
                return Ok(PoolWorkSearchResult::Found {
                    nonce,
                    work_digest,
                    meets_chain_target: work_digest <= self.job.challenge.target,
                    attempts_completed: index as u64 + 1,
                    next_nonce: nonce.wrapping_add(1),
                });
            }
        }

        Ok(PoolWorkSearchResult::Exhausted {
            attempts_completed: batch.count().into(),
            next_nonce: batch.start_nonce().wrapping_add(u64::from(batch.count())),
        })
    }

    pub fn search_range<F>(
        &self,
        start_nonce: u64,
        attempts: u64,
        mut should_cancel: F,
    ) -> Result<PoolWorkSearchResult, PoolError>
    where
        F: FnMut() -> bool,
    {
        if attempts == 0 || attempts > MAX_MINING_SEARCH_ATTEMPTS {
            return Err(PoolError::Node(NodeError::InvalidMiningSearchAttempts));
        }
        let mut attempts_completed = 0_u64;
        while attempts_completed < attempts {
            let nonce = start_nonce.wrapping_add(attempts_completed);
            if should_cancel() {
                return Ok(PoolWorkSearchResult::Cancelled {
                    attempts_completed,
                    next_nonce: nonce,
                });
            }
            let proof = self.verifier.evaluate(&self.job.challenge, nonce)?;
            let work_digest = proof.work_digest();
            attempts_completed += 1;
            if work_digest <= self.job.share_target {
                return Ok(PoolWorkSearchResult::Found {
                    nonce,
                    work_digest,
                    meets_chain_target: work_digest <= self.job.challenge.target,
                    attempts_completed,
                    next_nonce: nonce.wrapping_add(1),
                });
            }
        }
        Ok(PoolWorkSearchResult::Exhausted {
            attempts_completed,
            next_nonce: start_nonce.wrapping_add(attempts_completed),
        })
    }
}

fn devnet_pool_params() -> Result<cmfd_consensus::NetworkParams, PoolError> {
    crate::network_params_and_verifier_for_profile(crate::DEVNET_PROFILE, None, None)
        .map(|(params, _)| params)
        .map_err(PoolError::from)
}

fn validate_pool_job(job: &PoolJob, expected_network_id: [u8; 32]) -> Result<(), PoolError> {
    if job.challenge.network_id != expected_network_id {
        return Err(PoolError::NetworkMismatch);
    }
    if job.share_target < job.challenge.target {
        return Err(PoolError::InvalidMessage(
            "share target is harder than the immutable chain target".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ClientMessage {
    Hello {
        protocol_version: u16,
        network_id: [u8; 32],
        consensus_fingerprint: [u8; 32],
        worker: String,
        payout: [u8; 32],
        payout_signature: Vec<u8>,
    },
    SubmitShare {
        job_id: [u8; 32],
        nonce: u64,
    },
    WorkProgress {
        completed_work: u64,
        search_micros: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ServerMessage {
    AuthChallenge {
        protocol_version: u16,
        network_id: [u8; 32],
        consensus_fingerprint: [u8; 32],
        nonce: [u8; 32],
    },
    HelloAck {
        protocol_version: u16,
        network_id: [u8; 32],
        consensus_fingerprint: [u8; 32],
        session_id: u64,
        accounting_semantics: String,
        persistence: String,
    },
    Job {
        job: PoolJob,
    },
    ShareResult {
        result: PoolShareResult,
    },
    Error {
        code: String,
        message: String,
    },
}

struct ActiveJob {
    wire: PoolJob,
    mining: MiningJob,
    seen_nonces: Mutex<HashSet<u64>>,
}

/// The job of a session whose share difficulty is above the pool's minimum,
/// for the current block.
#[derive(Clone, Copy)]
struct SessionJob {
    job_id: [u8; 32],
    share_target: [u8; 32],
    /// Share difficulty level of `share_target`.
    k: u32,
    /// First nonce of the session's range; no two session jobs share a nonce.
    origin: u64,
}

struct ServerState {
    current: Arc<ActiveJob>,
    next_job_sequence: u64,
    /// Share difficulty measurement of sessions that had a share accepted.
    /// Empty when the pool keeps one share difficulty for every connection.
    vardiff: HashMap<u64, SessionVardiff>,
    /// Jobs of the sessions above the minimum share difficulty, for the
    /// current block only.
    session_jobs: HashMap<u64, SessionJob>,
}

#[derive(Clone, Default)]
struct Ledger {
    generation: u64,
    guard_version: u16,
    accepted_shares: u64,
    rejected_shares: u64,
    stale_shares: u64,
    pool_blocks: u64,
    credited_devnet_atoms: u64,
    sessions: BTreeMap<u64, SessionRecord>,
    payouts: BTreeMap<[u8; 32], PayoutRecord>,
    blocks: BTreeMap<[u8; 32], BlockRecord>,
    payout_transactions: BTreeMap<[u8; 32], PayoutTransactionRecord>,
    pplns_shares: VecDeque<PplnsShareRecord>,
    pplns_blocks: BTreeMap<[u8; 32], PplnsBlockRecord>,
    operator_fee_atoms: u64,
    /// Settled blocks moved to the archive; still counted in `pool_blocks`.
    archived_canonical_blocks: u64,
    archived_orphaned_blocks: u64,
    /// Operator fees of archived distributed blocks; still counted in
    /// `operator_fee_atoms`.
    archived_operator_fee_atoms: u64,
    earning_history_started_at_unix_seconds: u64,
    earning_events: VecDeque<EarningRecord>,
    payout_protection: payout_protection::ProtectionState,
    /// Chain height the ledger last reconciled against. A node below it is
    /// still catching up, not reporting a reorganization.
    observed_chain_height: u64,
    /// Sponsor-funded bonus reserve: lifetime funding, lifetime credits and
    /// the balance between them (`reserve == funded - credited`). The reserve
    /// is not a payout-protection liability: a funding transaction later
    /// reorganized away is not reversed, the wallet simply holds less than
    /// the reserve says, and only the ordinary funding checks notice.
    bonus_funded_atoms: u64,
    bonus_credited_atoms: u64,
    bonus_reserve_atoms: u64,
    bonus_funding: BTreeMap<[u8; 32], BonusFundingRecord>,
    /// Last chain height fully scanned for sponsor transfers and the active
    /// block there; a mismatch later means that height was reorganized.
    bonus_scan: Option<BonusScanMark>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BonusFundingRecord {
    height: u64,
    amount_atoms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BonusScanMark {
    height: u64,
    block_id: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRecord {
    connected: bool,
    worker: String,
    payout: [u8; 32],
    accepted_shares: u64,
    rejected_shares: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    stale_shares: u64,
    pool_blocks: u64,
    credited_devnet_atoms: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayoutRecord {
    accepted_shares: u64,
    rejected_shares: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    stale_shares: u64,
    pool_blocks: u64,
    credited_devnet_atoms: u64,
    last_session_id: u64,
    /// Confirmed payments whose transaction records moved to the archive.
    /// They stay reserved and confirmed for every credit calculation.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    settled_atoms: u64,
    /// Lifetime bonus-reserve credit, already within `credited_devnet_atoms`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    bonus_atoms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PoolBlockState {
    Pending,
    Canonical,
    Orphaned,
    Unknown,
}

impl PoolBlockState {
    const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Canonical => "canonical",
            Self::Orphaned => "orphaned",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockRecord {
    parent: [u8; 32],
    height: u64,
    session_id: u64,
    payout: [u8; 32],
    atoms: u64,
    state: PoolBlockState,
    confirmations: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PplnsShareRecord {
    session_id: u64,
    payout: [u8; 32],
    #[serde(default, skip_serializing_if = "String::is_empty")]
    worker: String,
    work: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_block_id: Option<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PplnsAllocationRecord {
    session_id: u64,
    payout: [u8; 32],
    #[serde(default, skip_serializing_if = "String::is_empty")]
    worker: String,
    atoms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PplnsBlockRecord {
    miner_reward_atoms: u64,
    operator_fee_bps: u16,
    share_work: Vec<u8>,
    window_target_work: Vec<u8>,
    configured_window_shares: usize,
    operator_fee_atoms: u64,
    distributable_atoms: u64,
    window_share_count: usize,
    window_work: Vec<u8>,
    allocations: Vec<PplnsAllocationRecord>,
    distributed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_backing_mature: Option<bool>,
    /// Bonus rate applied at distribution and the atoms it paid from the
    /// reserve; zero when no bonus was paid.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    bonus_rate_bps: u16,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    bonus_atoms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EarningRecord {
    credited_at_unix_seconds: u64,
    session_id: u64,
    worker: String,
    payout: [u8; 32],
    atoms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PoolPayoutTransactionState {
    Prepared,
    Broadcast,
    Confirmed,
    Abandoned,
}

impl PoolPayoutTransactionState {
    const fn label(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Broadcast => "broadcast",
            Self::Confirmed => "confirmed",
            Self::Abandoned => "abandoned",
        }
    }

    const fn reserves_credit(self) -> bool {
        !matches!(self, Self::Abandoned)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayoutTransactionRecord {
    payout: [u8; 32],
    amount_atoms: u64,
    fee_atoms: u64,
    transaction: Transaction,
    state: PoolPayoutTransactionState,
    confirmations: u64,
    /// The chain tip the payout was created at. Its transaction did not exist
    /// before, so no block of that chain holds it: a lookup starts above the
    /// tip while it is active, and above the fork point below it after a
    /// reorganization. `None` for a record from before this field existed,
    /// which costs one unbounded sweep before `absent_through` bounds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<PayoutTransactionLocation>,
    /// Where the transaction was last found on the active chain. While that
    /// block is still active at that height the record is confirmed without
    /// reading any block; after a reorganization below it the lookup starts
    /// above the fork point, as the transaction was not below its block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<PayoutTransactionLocation>,
    /// The active tip the transaction was last known absent through, so the
    /// next lookup starts above it, or above the fork point below it once a
    /// reorganization has replaced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    absent_through: Option<PayoutTransactionLocation>,
}

/// A position on the chain the pool saw at the time, verified by block
/// identifier before it is trusted: a block's content is fixed by its
/// identifier, and a chain that no longer holds the block still agrees with
/// the chain it was on up to their fork point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayoutTransactionLocation {
    height: u64,
    block_id: [u8; 32],
}

impl From<TransactionLocation> for PayoutTransactionLocation {
    fn from(location: TransactionLocation) -> Self {
        Self {
            height: location.height,
            block_id: location.block_id,
        }
    }
}

impl From<PayoutTransactionLocation> for TransactionLocation {
    fn from(location: PayoutTransactionLocation) -> Self {
        Self {
            height: location.height,
            block_id: location.block_id,
        }
    }
}

/// Ledger updates are applied in memory one at a time, then persisted in
/// groups: one snapshot write covers every update applied since the previous
/// write. `transaction` still returns only after its update is durable, and
/// readers of `state` only ever see durable snapshots, so they never wait for
/// disk I/O.
struct DurableLedger {
    /// Latest durable ledger.
    state: Mutex<Ledger>,
    /// Updates applied after `state`, not yet durable.
    working: Mutex<WorkingLedger>,
    commit: Mutex<CommitProgress>,
    committed: Condvar,
    /// Held while a snapshot is persisted; a payout send decision takes it to
    /// serialize with persistence failures.
    writer: Mutex<()>,
    store: Option<LedgerStore>,
    faulted: AtomicBool,
    #[cfg(test)]
    persist_count: AtomicU64,
    #[cfg(test)]
    persist_delay_millis: AtomicU64,
}

#[derive(Default)]
struct WorkingLedger {
    /// `None` when every applied update is already in `state`.
    pending: Option<Ledger>,
    applied: u64,
}

#[derive(Default)]
struct CommitProgress {
    persisted: u64,
    persisting: bool,
}

struct LedgerStore {
    directory: PathBuf,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    /// Largest snapshot this store loads or writes.
    max_bytes: usize,
    /// Snapshot slot for the next write: never the slot that holds the latest
    /// durable snapshot.
    next_slot: AtomicU8,
    _lock: std::fs::File,
}

#[derive(Debug, Serialize)]
pub struct PoolLedgerRebindReport {
    pub source_generation: u64,
    pub network_id: String,
    pub source_fingerprint: String,
    pub target_fingerprint: String,
    pub source_payload_blake3: String,
    pub target_payload_blake3: String,
    pub archive_bytes: Option<u64>,
    pub archive_blake3: Option<String>,
    pub output_ledger: PathBuf,
}

/// Rebind an intact, stopped v2 pool ledger to a reviewed new consensus
/// fingerprint. The source is never written; the result is a new directory.
pub fn rebind_pool_ledger_fingerprint(
    source_directory: &Path,
    output_directory: &Path,
    network_id: [u8; 32],
    source_fingerprint: [u8; 32],
    target_fingerprint: [u8; 32],
    expected_generation: u64,
    max_bytes: usize,
) -> Result<PoolLedgerRebindReport, PoolError> {
    validate_ledger_size_limit(max_bytes)?;
    if source_fingerprint == target_fingerprint {
        return Err(PoolError::Reconciliation(
            "source and target consensus fingerprints are identical".into(),
        ));
    }
    let source_directory = fs::canonicalize(source_directory)?;
    let output_parent = output_directory.parent().ok_or_else(|| {
        PoolError::Reconciliation("output ledger needs an existing parent directory".into())
    })?;
    let output_parent = fs::canonicalize(output_parent)?;
    let output_name = output_directory
        .file_name()
        .ok_or_else(|| PoolError::Reconciliation("output ledger needs a directory name".into()))?;
    let output_directory = output_parent.join(output_name);
    if output_parent.starts_with(&source_directory) || output_directory.exists() {
        return Err(PoolError::Reconciliation(
            "output must be a new directory outside the source ledger".into(),
        ));
    }

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(source_directory.join("pool-ledger.lock"))?;
    FileExt::try_lock_exclusive(&lock).map_err(|error| {
        let expected = fs2::lock_contended_error();
        let contended = match (error.raw_os_error(), expected.raw_os_error()) {
            (Some(actual), Some(expected)) => actual == expected,
            _ => error.kind() == expected.kind(),
        };
        if contended {
            PoolError::LedgerInUse
        } else {
            PoolError::Io(error)
        }
    })?;
    let source = LedgerStore {
        directory: source_directory.clone(),
        network_id,
        consensus_fingerprint: source_fingerprint,
        max_bytes,
        next_slot: AtomicU8::new(0),
        _lock: lock,
    };
    let guard_path = source_directory.join(POOL_LEDGER_GUARD_FILE);
    if !fs::symlink_metadata(&guard_path)?.file_type().is_file() {
        return Err(PoolError::LedgerCorrupt(
            "source payout guard must be a regular file".into(),
        ));
    }
    let (ledger, slot) = source.load()?;
    let slot = slot.ok_or_else(|| {
        PoolError::Reconciliation("migration requires a protected format_version 2 snapshot".into())
    })?;
    if ledger.guard_version != 1 || ledger.generation != expected_generation {
        return Err(PoolError::Reconciliation(
            "protected ledger generation differs from the expected generation".into(),
        ));
    }
    let source_path = source.slot_path(slot);
    if !fs::symlink_metadata(&source_path)?.file_type().is_file() {
        return Err(PoolError::LedgerCorrupt(
            "source snapshot must be a regular file".into(),
        ));
    }
    let stored: StoredLedgerV1 = serde_json::from_slice(&fs::read(&source_path)?)?;
    let guard = source.load_guard()?.ok_or_else(|| {
        PoolError::Reconciliation("protected source payout guard is missing".into())
    })?;
    if stored.generation != expected_generation
        || stored.format_version != POOL_LEDGER_FORMAT_VERSION
        || stored.network_id != network_id
        || stored.consensus_fingerprint != source_fingerprint
        || stored.payload_blake3 != guard.payload_blake3
        || ledger_payload_checksum(
            stored.generation,
            network_id,
            source_fingerprint,
            &stored.payload,
        )? != stored.payload_blake3
    {
        return Err(PoolError::LedgerCorrupt(
            "source snapshot changed or no longer matches its payout guard".into(),
        ));
    }

    let archive_path = source_directory.join(POOL_LEDGER_ARCHIVE_FILE);
    let archive = match fs::symlink_metadata(&archive_path) {
        Ok(metadata) if metadata.file_type().is_file() => Some(metadata.len()),
        Ok(_) => {
            return Err(PoolError::LedgerCorrupt(
                "pool archive must be a regular file".into(),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if archive.is_none()
        && (ledger.archived_canonical_blocks != 0
            || ledger.archived_orphaned_blocks != 0
            || ledger.archived_operator_fee_atoms != 0
            || ledger
                .payouts
                .values()
                .any(|record| record.settled_atoms != 0))
    {
        return Err(PoolError::LedgerCorrupt(
            "ledger has retired history but its archive is missing".into(),
        ));
    }

    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|error| PoolError::Random(error.to_string()))?;
    let stage = output_parent.join(format!(
        ".{}.migrating-{}",
        output_name.to_string_lossy(),
        hex::encode(random)
    ));
    fs::create_dir(&stage)?;
    let stage_lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(stage.join("pool-ledger.lock"))?;
    let target = LedgerStore {
        directory: stage.clone(),
        network_id,
        consensus_fingerprint: target_fingerprint,
        max_bytes,
        next_slot: AtomicU8::new(0),
        _lock: stage_lock,
    };
    let target_digest = ledger_payload_checksum(
        expected_generation,
        network_id,
        target_fingerprint,
        &stored.payload,
    )?;
    let target_stored = StoredLedgerV1 {
        consensus_fingerprint: target_fingerprint,
        payload_blake3: target_digest,
        ..stored
    };
    let archive_blake3 = if archive.is_some() {
        let mut input = std::fs::File::open(&archive_path)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(stage.join(POOL_LEDGER_ARCHIVE_FILE))?;
        let mut hasher = blake3::Hasher::new();
        let mut copied = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count])?;
            hasher.update(&buffer[..count]);
            copied = copied
                .checked_add(count as u64)
                .ok_or_else(|| PoolError::LedgerCorrupt("pool archive size overflow".into()))?;
        }
        output.sync_all()?;
        if Some(copied) != archive {
            return Err(PoolError::LedgerCorrupt(
                "pool archive changed during migration".into(),
            ));
        }
        Some(hasher.finalize().to_hex().to_string())
    } else {
        None
    };
    target.write_guard(&target_stored)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target.slot_path(slot))?;
    let bytes = serde_json::to_vec(&target_stored)?;
    if bytes.len() > max_bytes {
        return Err(PoolError::LedgerSizeLimit {
            bytes: bytes.len(),
            limit: max_bytes,
        });
    }
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    sync_ledger_directory(&stage)?;
    let (reloaded, _) = target.load()?;
    if reloaded.generation != expected_generation || reloaded.guard_version != 1 {
        return Err(PoolError::LedgerCorrupt(
            "migrated ledger did not verify".into(),
        ));
    }
    drop(target);
    fs::rename(&stage, &output_directory)?;
    sync_ledger_directory(&output_parent)?;
    Ok(PoolLedgerRebindReport {
        source_generation: expected_generation,
        network_id: hex::encode(network_id),
        source_fingerprint: hex::encode(source_fingerprint),
        target_fingerprint: hex::encode(target_fingerprint),
        source_payload_blake3: hex::encode(guard.payload_blake3),
        target_payload_blake3: hex::encode(target_digest),
        archive_bytes: archive,
        archive_blake3,
        output_ledger: output_directory,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerGuard {
    format_version: u16,
    generation: u64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    payload_blake3: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredLedgerV1 {
    format_version: u16,
    generation: u64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    payload: StoredLedgerPayloadV1,
    payload_blake3: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredLedgerPayloadV1 {
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    guard_version: u16,
    accepted_shares: u64,
    rejected_shares: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    stale_shares: u64,
    pool_blocks: u64,
    credited_devnet_atoms: u64,
    sessions: Vec<StoredSessionRecordV1>,
    payouts: Vec<StoredPayoutRecordV1>,
    blocks: Vec<StoredBlockRecordV1>,
    payout_transactions: Vec<StoredPayoutTransactionRecordV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pplns_shares: Vec<PplnsShareRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pplns_blocks: Vec<StoredPplnsBlockRecordV1>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    operator_fee_atoms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    archived_canonical_blocks: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    archived_orphaned_blocks: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    archived_operator_fee_atoms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    earning_history_started_at_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earning_events: Vec<EarningRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    observed_chain_height: u64,
    #[serde(
        default,
        skip_serializing_if = "payout_protection::ProtectionState::is_empty"
    )]
    payout_protection: payout_protection::ProtectionState,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    bonus_funded_atoms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    bonus_credited_atoms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    bonus_reserve_atoms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bonus_funding: Vec<StoredBonusFundingRecordV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bonus_scan: Option<BonusScanMark>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBonusFundingRecordV1 {
    txid: [u8; 32],
    record: BonusFundingRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSessionRecordV1 {
    session_id: u64,
    record: SessionRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPayoutRecordV1 {
    payout: [u8; 32],
    record: PayoutRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBlockRecordV1 {
    block_id: [u8; 32],
    record: BlockRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPayoutTransactionRecordV1 {
    txid: [u8; 32],
    record: PayoutTransactionRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPplnsBlockRecordV1 {
    block_id: [u8; 32],
    record: PplnsBlockRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyStoredLedgerV1 {
    format_version: u16,
    generation: u64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    payload: LegacyStoredLedgerPayloadV1,
    payload_blake3: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyStoredLedgerPayloadV1 {
    accepted_shares: u64,
    rejected_shares: u64,
    pool_blocks: u64,
    credited_devnet_atoms: u64,
    sessions: Vec<StoredSessionRecordV1>,
    payouts: Vec<StoredPayoutRecordV1>,
    blocks: Vec<StoredBlockRecordV1>,
}

impl DurableLedger {
    /// Open with the default snapshot size limit.
    #[cfg(test)]
    fn open(
        directory: Option<PathBuf>,
        network_id: [u8; 32],
        consensus_fingerprint: [u8; 32],
    ) -> Result<Self, PoolError> {
        Self::open_with_limit(
            directory,
            network_id,
            consensus_fingerprint,
            DEFAULT_POOL_LEDGER_MAX_BYTES,
        )
    }

    /// Open the ledger with an explicit snapshot size limit. The limit must
    /// already be validated (`POOL_MIN_LEDGER_MAX_BYTES..=POOL_MAX_LEDGER_MAX_BYTES`).
    fn open_with_limit(
        directory: Option<PathBuf>,
        network_id: [u8; 32],
        consensus_fingerprint: [u8; 32],
        max_bytes: usize,
    ) -> Result<Self, PoolError> {
        let Some(directory) = directory else {
            return Ok(Self::with_store(Ledger::default(), None));
        };
        fs::create_dir_all(&directory)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("pool-ledger.lock"))?;
        if let Err(source) = FileExt::try_lock_exclusive(&lock) {
            let expected = fs2::lock_contended_error();
            let contended = match (source.raw_os_error(), expected.raw_os_error()) {
                (Some(actual), Some(expected)) => actual == expected,
                _ => source.kind() == expected.kind(),
            };
            if contended {
                return Err(PoolError::LedgerInUse);
            }
            return Err(PoolError::Io(source));
        }
        let store = LedgerStore {
            directory,
            network_id,
            consensus_fingerprint,
            max_bytes,
            next_slot: AtomicU8::new(0),
            _lock: lock,
        };
        let (mut state, loaded_slot) = store.load()?;
        store.next_slot.store(
            loaded_slot.map_or((state.generation & 1) as u8, |slot| slot ^ 1),
            Ordering::Release,
        );
        if state.guard_version == 0 {
            state.guard_version = 1;
            store.persist(&state)?;
        }
        Ok(Self::with_store(state, Some(store)))
    }

    fn with_store(state: Ledger, store: Option<LedgerStore>) -> Self {
        Self {
            state: Mutex::new(state),
            working: Mutex::new(WorkingLedger::default()),
            commit: Mutex::new(CommitProgress::default()),
            committed: Condvar::new(),
            writer: Mutex::new(()),
            store,
            faulted: AtomicBool::new(false),
            #[cfg(test)]
            persist_count: AtomicU64::new(0),
            #[cfg(test)]
            persist_delay_millis: AtomicU64::new(0),
        }
    }

    /// Appends the retired records to the archive file. Memory-only ledgers
    /// keep no archive.
    fn archive(&self, retired: &RetiredPoolRecords) -> Result<(), PoolError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        if retired.is_empty() {
            return Ok(());
        }
        let archived_at_unix_seconds = unix_time_seconds()?;
        let mut lines = Vec::new();
        for (block_id, record, pplns) in &retired.blocks {
            serde_json::to_writer(
                &mut lines,
                &ArchivedPoolRecordV1::Block {
                    schema: POOL_LEDGER_ARCHIVE_SCHEMA,
                    archived_at_unix_seconds,
                    block_id: hex::encode(block_id),
                    record,
                    pplns: pplns.as_ref(),
                },
            )?;
            lines.push(b'\n');
        }
        for (txid, record) in &retired.payout_transactions {
            serde_json::to_writer(
                &mut lines,
                &ArchivedPoolRecordV1::PayoutTransaction {
                    schema: POOL_LEDGER_ARCHIVE_SCHEMA,
                    archived_at_unix_seconds,
                    txid: hex::encode(txid),
                    record,
                },
            )?;
            lines.push(b'\n');
        }
        store.append_archive(&lines)
    }

    fn next_session_id(&self) -> Result<u64, PoolError> {
        self.state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .sessions
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| PoolError::LedgerCorrupt("session identifier exhausted".to_owned()))
    }

    fn transaction<T>(
        &self,
        update: impl FnOnce(&mut Ledger) -> Result<T, PoolError>,
    ) -> Result<T, PoolError> {
        let (output, sequence) = {
            let mut working = self
                .working
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            if self.faulted.load(Ordering::Acquire) {
                return Err(PoolError::LedgerFaulted);
            }
            let mut candidate = match &working.pending {
                Some(pending) => pending.clone(),
                None => self
                    .state
                    .lock()
                    .map_err(|_| PoolError::SharedStatePoisoned)?
                    .clone(),
            };
            let output = update(&mut candidate)?;
            candidate.generation = candidate.generation.checked_add(1).ok_or_else(|| {
                PoolError::LedgerCorrupt("ledger generation exhausted".to_owned())
            })?;
            // Invariants are checked once per persisted snapshot (below), not
            // per update: validate_ledger walks every PPLNS share record and
            // cost ~260 ms on a full 65,536-share window, which serialized all
            // share credits and session handshakes behind one lock.
            working.pending = Some(candidate);
            working.applied = working.applied.wrapping_add(1);
            (output, working.applied)
        };
        self.wait_until_durable(sequence)?;
        Ok(output)
    }

    /// Returns once update `sequence` is durable. The first waiter that finds
    /// no write in progress persists everything applied so far for all waiters.
    fn wait_until_durable(&self, sequence: u64) -> Result<(), PoolError> {
        let mut progress = self
            .commit
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        loop {
            if progress.persisted >= sequence {
                return Ok(());
            }
            if self.faulted.load(Ordering::Acquire) {
                return Err(PoolError::LedgerFaulted);
            }
            if progress.persisting {
                progress = self
                    .committed
                    .wait(progress)
                    .map_err(|_| PoolError::SharedStatePoisoned)?;
                continue;
            }
            progress.persisting = true;
            drop(progress);
            let mut finish = PersistFinish {
                ledger: self,
                done: false,
            };
            let result = self.persist_working();
            finish.done = true;
            progress = self
                .commit
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            progress.persisting = false;
            let failure = match result {
                Ok(persisted) => {
                    progress.persisted = progress.persisted.max(persisted);
                    None
                }
                Err(error) => {
                    self.faulted.store(true, Ordering::Release);
                    Some(error)
                }
            };
            self.committed.notify_all();
            if let Some(error) = failure {
                return Err(error);
            }
        }
    }

    fn persist_working(&self) -> Result<u64, PoolError> {
        let _writer = self
            .writer
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if self.faulted.load(Ordering::Acquire) {
            return Err(PoolError::LedgerFaulted);
        }
        let (snapshot, applied) = {
            let working = self
                .working
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            let Some(pending) = &working.pending else {
                return Ok(working.applied);
            };
            (pending.clone(), working.applied)
        };
        // Nothing invalid becomes durable or visible to readers: the batch is
        // validated here, before it is written and before `state` is replaced.
        validate_ledger(&snapshot)?;
        #[cfg(test)]
        {
            self.persist_count.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(
                self.persist_delay_millis.load(Ordering::Relaxed),
            ));
        }
        if let Some(store) = &self.store {
            store.persist(&snapshot)?;
        }
        *self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)? = snapshot;
        let mut working = self
            .working
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if working.applied == applied {
            working.pending = None;
        }
        Ok(applied)
    }
}

/// Faults the ledger and wakes waiters if a persisting thread unwinds.
struct PersistFinish<'a> {
    ledger: &'a DurableLedger,
    done: bool,
}

impl Drop for PersistFinish<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.ledger.faulted.store(true, Ordering::Release);
        if let Ok(mut progress) = self.ledger.commit.lock() {
            progress.persisting = false;
        }
        self.ledger.committed.notify_all();
    }
}

impl LedgerStore {
    fn load(&self) -> Result<(Ledger, Option<u8>), PoolError> {
        fs::create_dir_all(&self.directory)?;
        if !self.directory.is_dir() {
            return Err(PoolError::LedgerCorrupt(format!(
                "ledger path is not a directory: {}",
                self.directory.display()
            )));
        }
        let guard = self.load_guard()?;
        let mut valid = Vec::new();
        let mut errors = Vec::new();
        for slot in 0..=1 {
            match self.load_slot(slot) {
                Ok(Some((ledger, digest))) => valid.push((ledger, digest, slot)),
                Ok(None) => {}
                Err(error) => errors.push(error.to_string()),
            }
        }
        if let Some(guard) = guard {
            if valid.iter().any(|(ledger, digest, _)| {
                ledger.generation > guard.generation
                    || (ledger.generation == guard.generation && *digest != guard.payload_blake3)
            }) {
                return Err(PoolError::LedgerCorrupt(
                    "payout guard is older than or conflicts with a valid snapshot".into(),
                ));
            }
            return valid
                .into_iter()
                .find_map(|(ledger, digest, slot)| {
                    (ledger.guard_version == 1
                        && ledger.generation == guard.generation
                        && digest == guard.payload_blake3)
                        .then_some((ledger, Some(slot)))
                })
                .ok_or_else(|| {
                    // Name the slot errors too: a snapshot refused for its
                    // size is otherwise reported only as a guard mismatch.
                    let mut message =
                        "no snapshot matches the durable payout guard; refusing older payout state"
                            .to_owned();
                    if !errors.is_empty() {
                        message.push_str("; ");
                        message.push_str(&errors.join("; "));
                    }
                    PoolError::LedgerCorrupt(message)
                });
        }
        if !errors.is_empty() {
            return Err(PoolError::LedgerCorrupt(errors.join("; ")));
        }
        if valid.iter().any(|(ledger, _, _)| ledger.guard_version != 0) {
            return Err(PoolError::LedgerCorrupt(
                "protected ledger is missing its payout guard".into(),
            ));
        }
        if let Some((ledger, _, slot)) = valid
            .into_iter()
            .max_by_key(|(ledger, _, _)| ledger.generation)
        {
            return Ok((ledger, Some(slot)));
        }

        let mut legacy = Vec::new();
        for slot in 0..=1 {
            match self.load_legacy_slot(slot) {
                Ok(Some(ledger)) => legacy.push(ledger),
                Ok(None) => {}
                Err(error) => errors.push(error.to_string()),
            }
        }
        if !errors.is_empty() {
            return Err(PoolError::LedgerCorrupt(errors.join("; ")));
        }
        Ok((
            legacy
                .into_iter()
                .max_by_key(|ledger| ledger.generation)
                .unwrap_or_default(),
            None,
        ))
    }

    fn load_slot(&self, slot: u8) -> Result<Option<(Ledger, [u8; 32])>, PoolError> {
        let path = self.slot_path(slot);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        self.check_snapshot_size(&path, bytes.len())?;
        let stored: StoredLedgerV1 = serde_json::from_slice(&bytes)
            .map_err(|error| PoolError::LedgerCorrupt(format!("{}: {error}", path.display())))?;
        if stored.format_version != POOL_LEDGER_FORMAT_VERSION
            || stored.network_id != self.network_id
            || stored.consensus_fingerprint != self.consensus_fingerprint
        {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} has the wrong format or network identity",
                path.display()
            )));
        }
        let expected = ledger_payload_checksum(
            stored.generation,
            stored.network_id,
            stored.consensus_fingerprint,
            &stored.payload,
        )?;
        if stored.payload_blake3 != expected {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} checksum mismatch",
                path.display()
            )));
        }
        let mut ledger = ledger_from_payload(stored.generation, stored.payload)?;
        for session in ledger.sessions.values_mut() {
            session.connected = false;
        }
        Ok(Some((ledger, stored.payload_blake3)))
    }

    fn load_guard(&self) -> Result<Option<LedgerGuard>, PoolError> {
        let path = self.directory.join(POOL_LEDGER_GUARD_FILE);
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err(PoolError::LedgerCorrupt("oversized payout guard".into()));
        }
        let guard: LedgerGuard = serde_json::from_slice(&bytes).map_err(|_| {
            PoolError::LedgerCorrupt("invalid payout guard; refusing snapshot rollback".into())
        })?;
        if guard.format_version != 1
            || guard.network_id != self.network_id
            || guard.consensus_fingerprint != self.consensus_fingerprint
        {
            return Err(PoolError::LedgerCorrupt(
                "payout guard identity mismatch".into(),
            ));
        }
        Ok(Some(guard))
    }

    fn write_guard(&self, ledger: &StoredLedgerV1) -> Result<(), PoolError> {
        let path = self.directory.join(POOL_LEDGER_GUARD_FILE);
        if let Ok(metadata) = fs::symlink_metadata(&path)
            && !metadata.file_type().is_file()
        {
            return Err(PoolError::LedgerCorrupt(
                "payout guard must be a regular file".into(),
            ));
        }
        let guard = LedgerGuard {
            format_version: 1,
            generation: ledger.generation,
            network_id: self.network_id,
            consensus_fingerprint: self.consensus_fingerprint,
            payload_blake3: ledger.payload_blake3,
        };
        // Write-ahead intent: an interrupted update must stop settlement, never
        // silently fall back to a snapshot that predates a signed payout/hold.
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(&serde_json::to_vec(&guard)?)?;
        file.sync_all()?;
        sync_ledger_directory(&self.directory)?;
        Ok(())
    }

    fn persist(&self, ledger: &Ledger) -> Result<(), PoolError> {
        let payload = ledger_payload(ledger);
        let stored = StoredLedgerV1 {
            format_version: POOL_LEDGER_FORMAT_VERSION,
            generation: ledger.generation,
            network_id: self.network_id,
            consensus_fingerprint: self.consensus_fingerprint,
            payload_blake3: ledger_payload_checksum(
                ledger.generation,
                self.network_id,
                self.consensus_fingerprint,
                &payload,
            )?,
            payload,
        };
        let bytes = serde_json::to_vec(&stored)?;
        if bytes.len() > self.max_bytes {
            return Err(PoolError::LedgerSizeLimit {
                bytes: bytes.len(),
                limit: self.max_bytes,
            });
        }
        self.write_guard(&stored)?;
        let slot = self.next_slot.load(Ordering::Acquire);
        let destination = self.slot_path(slot);
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).map_err(|error| PoolError::Random(error.to_string()))?;
        let temporary = self.directory.join(format!(
            "{POOL_LEDGER_FILE_PREFIX}.tmp-{}",
            hex::encode(random)
        ));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            match fs::remove_file(&destination) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(PoolError::Io(error)),
            }
            fs::rename(&temporary, &destination)?;
            sync_ledger_directory(&self.directory)?;
            self.next_slot.store(slot ^ 1, Ordering::Release);
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn check_snapshot_size(&self, path: &Path, bytes: usize) -> Result<(), PoolError> {
        if bytes == 0 {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} is empty",
                path.display()
            )));
        }
        if bytes > self.max_bytes {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} is {bytes} bytes, above the pool-ledger-max-bytes limit of {}; raise --pool-ledger-max-bytes to load it",
                path.display(),
                self.max_bytes
            )));
        }
        Ok(())
    }

    fn slot_path(&self, slot: u8) -> PathBuf {
        self.directory
            .join(format!("{POOL_LEDGER_FILE_PREFIX}.{slot}.json"))
    }

    fn append_archive(&self, lines: &[u8]) -> Result<(), PoolError> {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.directory.join(POOL_LEDGER_ARCHIVE_FILE))?;
        file.write_all(lines)?;
        file.sync_all()?;
        sync_ledger_directory(&self.directory)
    }

    fn load_legacy_slot(&self, slot: u8) -> Result<Option<Ledger>, PoolError> {
        let path = self
            .directory
            .join(format!("{LEGACY_POOL_LEDGER_FILE_PREFIX}.{slot}.json"));
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        self.check_snapshot_size(&path, bytes.len())?;
        let stored: LegacyStoredLedgerV1 = serde_json::from_slice(&bytes)
            .map_err(|error| PoolError::LedgerCorrupt(format!("{}: {error}", path.display())))?;
        if stored.format_version != LEGACY_POOL_LEDGER_FORMAT_VERSION
            || stored.network_id != self.network_id
            || stored.consensus_fingerprint != self.consensus_fingerprint
        {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} has the wrong format or network identity",
                path.display()
            )));
        }
        let expected = legacy_ledger_payload_checksum(
            stored.generation,
            stored.network_id,
            stored.consensus_fingerprint,
            &stored.payload,
        )?;
        if stored.payload_blake3 != expected {
            return Err(PoolError::LedgerCorrupt(format!(
                "{} checksum mismatch",
                path.display()
            )));
        }
        let payload = StoredLedgerPayloadV1 {
            guard_version: 0,
            observed_chain_height: 0,
            accepted_shares: stored.payload.accepted_shares,
            rejected_shares: stored.payload.rejected_shares,
            stale_shares: 0,
            pool_blocks: stored.payload.pool_blocks,
            credited_devnet_atoms: stored.payload.credited_devnet_atoms,
            sessions: stored.payload.sessions,
            payouts: stored.payload.payouts,
            blocks: stored.payload.blocks,
            payout_transactions: Vec::new(),
            pplns_shares: Vec::new(),
            pplns_blocks: Vec::new(),
            operator_fee_atoms: 0,
            archived_canonical_blocks: 0,
            archived_orphaned_blocks: 0,
            archived_operator_fee_atoms: 0,
            earning_history_started_at_unix_seconds: 0,
            earning_events: Vec::new(),
            payout_protection: payout_protection::ProtectionState::default(),
            bonus_funded_atoms: 0,
            bonus_credited_atoms: 0,
            bonus_reserve_atoms: 0,
            bonus_funding: Vec::new(),
            bonus_scan: None,
        };
        let mut ledger = ledger_from_payload(stored.generation, payload)?;
        for session in ledger.sessions.values_mut() {
            session.connected = false;
        }
        Ok(Some(ledger))
    }
}

fn ledger_payload(ledger: &Ledger) -> StoredLedgerPayloadV1 {
    StoredLedgerPayloadV1 {
        guard_version: ledger.guard_version,
        accepted_shares: ledger.accepted_shares,
        rejected_shares: ledger.rejected_shares,
        stale_shares: ledger.stale_shares,
        pool_blocks: ledger.pool_blocks,
        credited_devnet_atoms: ledger.credited_devnet_atoms,
        sessions: ledger
            .sessions
            .iter()
            .map(|(session_id, record)| StoredSessionRecordV1 {
                session_id: *session_id,
                record: record.clone(),
            })
            .collect(),
        payouts: ledger
            .payouts
            .iter()
            .map(|(payout, record)| StoredPayoutRecordV1 {
                payout: *payout,
                record: record.clone(),
            })
            .collect(),
        blocks: ledger
            .blocks
            .iter()
            .map(|(block_id, record)| StoredBlockRecordV1 {
                block_id: *block_id,
                record: *record,
            })
            .collect(),
        payout_transactions: ledger
            .payout_transactions
            .iter()
            .map(|(txid, record)| StoredPayoutTransactionRecordV1 {
                txid: *txid,
                record: record.clone(),
            })
            .collect(),
        pplns_shares: ledger.pplns_shares.iter().cloned().collect(),
        pplns_blocks: ledger
            .pplns_blocks
            .iter()
            .map(|(block_id, record)| StoredPplnsBlockRecordV1 {
                block_id: *block_id,
                record: record.clone(),
            })
            .collect(),
        operator_fee_atoms: ledger.operator_fee_atoms,
        archived_canonical_blocks: ledger.archived_canonical_blocks,
        archived_orphaned_blocks: ledger.archived_orphaned_blocks,
        archived_operator_fee_atoms: ledger.archived_operator_fee_atoms,
        earning_history_started_at_unix_seconds: ledger.earning_history_started_at_unix_seconds,
        observed_chain_height: ledger.observed_chain_height,
        earning_events: ledger.earning_events.iter().cloned().collect(),
        payout_protection: ledger.payout_protection.clone(),
        bonus_funded_atoms: ledger.bonus_funded_atoms,
        bonus_credited_atoms: ledger.bonus_credited_atoms,
        bonus_reserve_atoms: ledger.bonus_reserve_atoms,
        bonus_funding: ledger
            .bonus_funding
            .iter()
            .map(|(txid, record)| StoredBonusFundingRecordV1 {
                txid: *txid,
                record: *record,
            })
            .collect(),
        bonus_scan: ledger.bonus_scan,
    }
}

fn ledger_from_payload(
    generation: u64,
    payload: StoredLedgerPayloadV1,
) -> Result<Ledger, PoolError> {
    let mut sessions = BTreeMap::new();
    for entry in payload.sessions {
        if sessions.insert(entry.session_id, entry.record).is_some() {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored session identifier".to_owned(),
            ));
        }
    }
    let mut payouts = BTreeMap::new();
    for entry in payload.payouts {
        if payouts.insert(entry.payout, entry.record).is_some() {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored payout identifier".to_owned(),
            ));
        }
    }
    let mut blocks = BTreeMap::new();
    for entry in payload.blocks {
        if blocks.insert(entry.block_id, entry.record).is_some() {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored pool block identifier".to_owned(),
            ));
        }
    }
    let mut payout_transactions = BTreeMap::new();
    for entry in payload.payout_transactions {
        if payout_transactions
            .insert(entry.txid, entry.record)
            .is_some()
        {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored payout transaction".to_owned(),
            ));
        }
    }
    let mut pplns_blocks = BTreeMap::new();
    for entry in payload.pplns_blocks {
        if pplns_blocks.insert(entry.block_id, entry.record).is_some() {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored PPLNS block identifier".to_owned(),
            ));
        }
    }
    let mut bonus_funding = BTreeMap::new();
    for entry in payload.bonus_funding {
        if bonus_funding.insert(entry.txid, entry.record).is_some() {
            return Err(PoolError::LedgerCorrupt(
                "duplicate stored bonus funding transaction".to_owned(),
            ));
        }
    }
    let ledger = Ledger {
        generation,
        guard_version: payload.guard_version,
        accepted_shares: payload.accepted_shares,
        rejected_shares: payload.rejected_shares,
        stale_shares: payload.stale_shares,
        pool_blocks: payload.pool_blocks,
        credited_devnet_atoms: payload.credited_devnet_atoms,
        sessions,
        payouts,
        blocks,
        payout_transactions,
        pplns_shares: payload.pplns_shares.into(),
        pplns_blocks,
        operator_fee_atoms: payload.operator_fee_atoms,
        archived_canonical_blocks: payload.archived_canonical_blocks,
        archived_orphaned_blocks: payload.archived_orphaned_blocks,
        archived_operator_fee_atoms: payload.archived_operator_fee_atoms,
        earning_history_started_at_unix_seconds: payload.earning_history_started_at_unix_seconds,
        earning_events: payload.earning_events.into(),
        payout_protection: payload.payout_protection,
        observed_chain_height: payload.observed_chain_height,
        bonus_funded_atoms: payload.bonus_funded_atoms,
        bonus_credited_atoms: payload.bonus_credited_atoms,
        bonus_reserve_atoms: payload.bonus_reserve_atoms,
        bonus_funding,
        bonus_scan: payload.bonus_scan,
    };
    validate_ledger(&ledger)?;
    Ok(ledger)
}

fn ledger_payload_checksum(
    generation: u64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    payload: &StoredLedgerPayloadV1,
) -> Result<[u8; 32], PoolError> {
    let bytes = serde_json::to_vec(payload)?;
    let mut hasher = blake3::Hasher::new_derive_key(POOL_LEDGER_CHECKSUM_DOMAIN);
    hasher.update(&POOL_LEDGER_FORMAT_VERSION.to_le_bytes());
    hasher.update(&generation.to_le_bytes());
    hasher.update(&network_id);
    hasher.update(&consensus_fingerprint);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

const fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

fn legacy_ledger_payload_checksum(
    generation: u64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    payload: &LegacyStoredLedgerPayloadV1,
) -> Result<[u8; 32], PoolError> {
    let bytes = serde_json::to_vec(payload)?;
    let mut hasher = blake3::Hasher::new_derive_key(LEGACY_POOL_LEDGER_CHECKSUM_DOMAIN);
    hasher.update(&LEGACY_POOL_LEDGER_FORMAT_VERSION.to_le_bytes());
    hasher.update(&generation.to_le_bytes());
    hasher.update(&network_id);
    hasher.update(&consensus_fingerprint);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

fn validate_ledger(ledger: &Ledger) -> Result<(), PoolError> {
    if ledger.guard_version > 1 {
        return Err(PoolError::LedgerCorrupt(
            "unsupported payout guard version".into(),
        ));
    }
    payout_protection::validate(ledger)?;
    if ledger.sessions.len() > POOL_MAX_LEDGER_SESSIONS
        || ledger.payouts.len() > POOL_MAX_LEDGER_PAYOUTS
        || ledger.blocks.len() > POOL_MAX_LEDGER_BLOCKS
        || ledger.payout_transactions.len() > POOL_MAX_LEDGER_PAYOUT_TRANSACTIONS
        || ledger.pplns_shares.len() > POOL_MAX_PPLNS_WINDOW_SHARES
        || ledger.pplns_blocks.len() > POOL_MAX_LEDGER_BLOCKS
        || ledger.earning_events.len() > POOL_MAX_EARNING_EVENTS
        || ledger.bonus_funding.len() > POOL_MAX_BONUS_FUNDING_RECORDS
    {
        return Err(PoolError::LedgerCapacity);
    }
    let funded = ledger
        .bonus_funding
        .values()
        .try_fold(0_u64, |total, record| {
            if record.amount_atoms == 0 {
                return Err(PoolError::LedgerCorrupt(
                    "stored bonus funding record is invalid".to_owned(),
                ));
            }
            checked_ledger_add(total, record.amount_atoms, "bonus funding total")
        })?;
    if funded != ledger.bonus_funded_atoms
        || checked_ledger_add(
            ledger.bonus_credited_atoms,
            ledger.bonus_reserve_atoms,
            "bonus reserve total",
        )? != ledger.bonus_funded_atoms
    {
        return Err(PoolError::LedgerCorrupt(
            "stored bonus reserve does not match its funding and credits".to_owned(),
        ));
    }
    let payout_bonus = ledger.payouts.values().try_fold(0_u64, |total, record| {
        if record.bonus_atoms > record.credited_devnet_atoms {
            return Err(PoolError::LedgerCorrupt(
                "stored payout bonus exceeds its credit".to_owned(),
            ));
        }
        checked_ledger_add(total, record.bonus_atoms, "payout bonus total")
    })?;
    if payout_bonus != ledger.bonus_credited_atoms {
        return Err(PoolError::LedgerCorrupt(
            "stored payout bonus totals do not match the credited bonus".to_owned(),
        ));
    }
    // Decompressing a payout key costs microseconds; a full share window
    // holds tens of thousands of shares over a few dozen keys, so every key is
    // checked once per pass.
    let mut verified_payouts = HashSet::new();
    for share in &ledger.pplns_shares {
        verify_stored_payout(
            &mut verified_payouts,
            &share.payout,
            "stored PPLNS share payout is invalid",
        )?;
        if !share.worker.is_empty() {
            validate_worker(&share.worker)?;
        }
        decode_work(&share.work, "stored PPLNS share work")?;
        if share.pending_block_id.is_some_and(|block_id| {
            ledger
                .blocks
                .get(&block_id)
                .is_none_or(|block| block.state != PoolBlockState::Pending)
                || !ledger.pplns_blocks.contains_key(&block_id)
        }) {
            return Err(PoolError::LedgerCorrupt(
                "stored pending PPLNS share has no pending block".to_owned(),
            ));
        }
    }
    let mut distributed_operator_fee_atoms = 0_u64;
    for (block_id, pplns) in &ledger.pplns_blocks {
        if !ledger.blocks.contains_key(block_id)
            || pplns.miner_reward_atoms == 0
            || pplns.operator_fee_bps > 10_000
            || pplns.bonus_rate_bps > MAX_POOL_BONUS_RATE_BPS
            || (pplns.bonus_atoms != 0 && !pplns.distributed)
            || (pplns.configured_window_shares != 0
                && !(1..=POOL_MAX_PPLNS_WINDOW_SHARES).contains(&pplns.configured_window_shares))
        {
            return Err(PoolError::LedgerCorrupt(
                "stored PPLNS block policy is invalid".to_owned(),
            ));
        }
        decode_work(&pplns.share_work, "stored PPLNS share work")?;
        decode_work(&pplns.window_target_work, "stored PPLNS window target work")?;
        let reward_total = pplns
            .operator_fee_atoms
            .checked_add(pplns.distributable_atoms)
            .ok_or_else(|| PoolError::LedgerCorrupt("PPLNS reward overflow".to_owned()))?;
        if reward_total != pplns.miner_reward_atoms {
            return Err(PoolError::LedgerCorrupt(
                "stored PPLNS reward split is inconsistent".to_owned(),
            ));
        }
        if pplns.window_share_count == 0 {
            if !pplns.allocations.is_empty() || pplns.distributed {
                return Err(PoolError::LedgerCorrupt(
                    "stored PPLNS block has no share window".to_owned(),
                ));
            }
        } else {
            decode_work(&pplns.window_work, "stored PPLNS window work")?;
            let mut keys = HashSet::new();
            let allocated = pplns
                .allocations
                .iter()
                .try_fold(0_u64, |total, allocation| {
                    if allocation.atoms == 0
                        || !keys.insert((allocation.payout, allocation.session_id))
                        || (!allocation.worker.is_empty()
                            && validate_worker(&allocation.worker).is_err())
                    {
                        return Err(PoolError::LedgerCorrupt(
                            "stored PPLNS allocation is invalid".to_owned(),
                        ));
                    }
                    verify_stored_payout(
                        &mut verified_payouts,
                        &allocation.payout,
                        "stored PPLNS allocation is invalid",
                    )?;
                    checked_ledger_add(total, allocation.atoms, "PPLNS allocation total")
                })?;
            if allocated != pplns.distributable_atoms {
                return Err(PoolError::LedgerCorrupt(
                    "stored PPLNS allocations do not equal the distributable reward".to_owned(),
                ));
            }
        }
        if pplns.distributed {
            distributed_operator_fee_atoms = checked_ledger_add(
                distributed_operator_fee_atoms,
                pplns.operator_fee_atoms,
                "distributed operator fees",
            )?;
        }
    }
    if checked_ledger_add(
        distributed_operator_fee_atoms,
        ledger.archived_operator_fee_atoms,
        "operator fee total",
    )? != ledger.operator_fee_atoms
    {
        return Err(PoolError::LedgerCorrupt(
            "stored operator-fee total does not match distributed PPLNS blocks".to_owned(),
        ));
    }
    let live_pool_blocks = ledger
        .blocks
        .values()
        .filter(|record| record.state != PoolBlockState::Pending)
        .count() as u64;
    let archived_pool_blocks = checked_ledger_add(
        ledger.archived_canonical_blocks,
        ledger.archived_orphaned_blocks,
        "archived pool blocks",
    )?;
    let payout_totals = ledger.payouts.values().try_fold(
        (0_u64, 0_u64, 0_u64, 0_u64, 0_u64),
        |totals, record| {
            Ok::<_, PoolError>((
                totals
                    .0
                    .checked_add(record.accepted_shares)
                    .ok_or_else(|| {
                        PoolError::LedgerCorrupt("accepted-share total overflow".to_owned())
                    })?,
                totals
                    .1
                    .checked_add(record.rejected_shares)
                    .ok_or_else(|| {
                        PoolError::LedgerCorrupt("rejected-share total overflow".to_owned())
                    })?,
                totals.2.checked_add(record.pool_blocks).ok_or_else(|| {
                    PoolError::LedgerCorrupt("pool-block total overflow".to_owned())
                })?,
                totals
                    .3
                    .checked_add(record.credited_devnet_atoms)
                    .ok_or_else(|| PoolError::LedgerCorrupt("credit total overflow".to_owned()))?,
                totals.4.checked_add(record.stale_shares).ok_or_else(|| {
                    PoolError::LedgerCorrupt("stale-share total overflow".to_owned())
                })?,
            ))
        },
    )?;
    if payout_totals
        != (
            ledger.accepted_shares,
            ledger.rejected_shares,
            ledger.pool_blocks,
            ledger.credited_devnet_atoms,
            ledger.stale_shares,
        )
        || checked_ledger_add(live_pool_blocks, archived_pool_blocks, "pool block total")?
            != ledger.pool_blocks
    {
        return Err(PoolError::LedgerCorrupt(
            "stored aggregate totals do not match their records".to_owned(),
        ));
    }
    for session in ledger.sessions.values() {
        validate_worker(&session.worker)?;
        if session.stale_shares > session.rejected_shares {
            return Err(PoolError::LedgerCorrupt(
                "stored session stale shares exceed rejected shares".to_owned(),
            ));
        }
        verify_stored_payout(
            &mut verified_payouts,
            &session.payout,
            "stored session payout key is invalid",
        )?;
    }
    for payout in ledger.payouts.keys() {
        verify_stored_payout(
            &mut verified_payouts,
            payout,
            "stored payout key is invalid",
        )?;
    }
    if ledger.stale_shares > ledger.rejected_shares
        || ledger
            .payouts
            .values()
            .any(|record| record.stale_shares > record.rejected_shares)
    {
        return Err(PoolError::LedgerCorrupt(
            "stored stale shares exceed rejected shares".to_owned(),
        ));
    }
    for earning in &ledger.earning_events {
        if earning.credited_at_unix_seconds == 0
            || earning.atoms == 0
            || ledger.earning_history_started_at_unix_seconds == 0
            || earning.credited_at_unix_seconds < ledger.earning_history_started_at_unix_seconds
        {
            return Err(PoolError::LedgerCorrupt(
                "stored earning history is invalid".to_owned(),
            ));
        }
        validate_worker(&earning.worker)?;
        verify_stored_payout(
            &mut verified_payouts,
            &earning.payout,
            "stored earning payout key is invalid",
        )?;
    }
    let mut reserved_by_payout = BTreeMap::<[u8; 32], u64>::new();
    for (txid, record) in &ledger.payout_transactions {
        if record.transaction.txid() != *txid
            || record.amount_atoms == 0
            || record.transaction.outputs.first().is_none_or(|output| {
                output.value != record.amount_atoms || output.lock != OutputLock::Key(record.payout)
            })
            || (record.state == PoolPayoutTransactionState::Confirmed) != (record.confirmations > 0)
            || !ledger.payouts.contains_key(&record.payout)
        {
            return Err(PoolError::LedgerCorrupt(
                "stored payout transaction is inconsistent".to_owned(),
            ));
        }
        if record.state.reserves_credit() {
            let reserved = reserved_by_payout.entry(record.payout).or_default();
            *reserved = checked_ledger_add(*reserved, record.amount_atoms, "reserved payout")?;
        }
    }
    for (payout, record) in &ledger.payouts {
        let reserved = reserved_by_payout.get(payout).copied().unwrap_or(0);
        if checked_ledger_add(reserved, record.settled_atoms, "settled payout")?
            > record.credited_devnet_atoms
        {
            return Err(PoolError::LedgerCorrupt(
                "stored payout transaction exceeds earned credit".to_owned(),
            ));
        }
    }
    Ok(())
}

fn verify_stored_payout(
    verified: &mut HashSet<[u8; 32]>,
    payout: &[u8; 32],
    label: &str,
) -> Result<(), PoolError> {
    if verified.contains(payout) {
        return Ok(());
    }
    VerifyingKey::from_slice(payout).map_err(|_| PoolError::LedgerCorrupt(label.to_owned()))?;
    verified.insert(*payout);
    Ok(())
}

#[cfg(unix)]
fn sync_ledger_directory(path: &Path) -> Result<(), PoolError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_ledger_directory(_path: &Path) -> Result<(), PoolError> {
    Ok(())
}

struct PoolSourceAdmission {
    state: Mutex<PoolSourceAdmissionState>,
    max_connections_per_source: usize,
}

#[derive(Default)]
struct PoolSourceAdmissionState {
    sources: HashMap<IpAddr, PoolSourceRecord>,
}

#[derive(Default)]
struct PoolSourceRecord {
    active_connections: usize,
    failures: u32,
    failure_window_started: Option<Instant>,
    banned_until: Option<Instant>,
}

impl PoolSourceAdmission {
    fn new(max_connections_per_source: usize) -> Self {
        Self {
            state: Mutex::new(PoolSourceAdmissionState::default()),
            max_connections_per_source,
        }
    }

    fn admit(&self, source: IpAddr, now: Instant) -> Result<bool, PoolError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if !state.sources.contains_key(&source) && state.sources.len() >= POOL_MAX_SOURCE_RECORDS {
            state.sources.retain(|_, record| {
                record.active_connections > 0
                    || record.banned_until.is_some_and(|until| until > now)
                    || record.failure_window_started.is_some_and(|started| {
                        now.saturating_duration_since(started) < POOL_SOURCE_FAILURE_WINDOW
                    })
            });
            if state.sources.len() >= POOL_MAX_SOURCE_RECORDS {
                return Ok(false);
            }
        }
        let record = state.sources.entry(source).or_default();
        if record.banned_until.is_some_and(|until| until > now) {
            return Ok(false);
        }
        if record.banned_until.take().is_some() {
            record.failures = 0;
            record.failure_window_started = None;
        }
        if record.active_connections >= self.max_connections_per_source {
            return Ok(false);
        }
        record.active_connections += 1;
        Ok(true)
    }

    fn release(&self, source: IpAddr) {
        if let Ok(mut state) = self.state.lock()
            && let Some(record) = state.sources.get_mut(&source)
        {
            record.active_connections = record.active_connections.saturating_sub(1);
        }
    }

    fn record_failure(&self, source: IpAddr, now: Instant) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let record = state.sources.entry(source).or_default();
        if record.failure_window_started.is_none_or(|started| {
            now.saturating_duration_since(started) >= POOL_SOURCE_FAILURE_WINDOW
        }) {
            record.failures = 0;
            record.failure_window_started = Some(now);
        }
        record.failures = record.failures.saturating_add(1);
        if record.failures >= POOL_SOURCE_FAILURE_LIMIT {
            record.banned_until = now.checked_add(POOL_SOURCE_BAN_DURATION);
            record.failures = 0;
            record.failure_window_started = None;
        }
    }
}

struct ShareVerificationGate {
    state: Mutex<ShareVerificationState>,
    ready: Condvar,
    max_active: usize,
    max_waiting: usize,
}

#[derive(Default)]
struct ShareVerificationState {
    active: usize,
    waiting: usize,
}

impl ShareVerificationGate {
    fn new(max_active: usize, max_waiting: usize) -> Self {
        Self {
            state: Mutex::new(ShareVerificationState::default()),
            ready: Condvar::new(),
            max_active,
            max_waiting,
        }
    }

    fn acquire(&self, stop: &AtomicBool) -> Result<Option<ShareVerificationPermit<'_>>, PoolError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if state.active < self.max_active {
            state.active += 1;
            return Ok(Some(ShareVerificationPermit { gate: self }));
        }
        if state.waiting >= self.max_waiting {
            return Ok(None);
        }
        state.waiting += 1;
        let deadline = checked_pool_deadline(Instant::now(), POOL_SHARE_VERIFICATION_WAIT)?;
        loop {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                state.waiting -= 1;
                return Ok(None);
            }
            if state.active < self.max_active {
                state.waiting -= 1;
                state.active += 1;
                return Ok(Some(ShareVerificationPermit { gate: self }));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (next, _) = self
                .ready
                .wait_timeout(state, remaining)
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            state = next;
        }
    }

    fn wake_all(&self) {
        self.ready.notify_all();
    }
}

struct ShareVerificationPermit<'a> {
    gate: &'a ShareVerificationGate,
}

impl Drop for ShareVerificationPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            state.active = state.active.saturating_sub(1);
            self.gate.ready.notify_one();
        }
    }
}

/// Collects shares from session threads so one replay-worker call can check
/// several (`--pool-share-batch-size`). A batch runs as soon as it is full or
/// its oldest share has waited `max_wait`. Only built when batching is on.
struct ShareBatcher<P> {
    queue: Mutex<VecDeque<BatchedShare<P>>>,
    ready: Condvar,
    batch_size: usize,
    max_wait: Duration,
    capacity: usize,
}

struct BatchedShare<P> {
    payload: P,
    nonce: u64,
    queued_at: Instant,
    reply: std::sync::mpsc::SyncSender<Result<ProductionV4PoolShareEvaluation, PoolError>>,
}

impl<P> ShareBatcher<P> {
    /// Each of `workers` batch threads collects up to `batch_size` shares;
    /// `max_queued` more may wait beyond those.
    fn new(batch_size: usize, max_wait: Duration, max_queued: usize, workers: usize) -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            batch_size,
            max_wait,
            capacity: batch_size
                .saturating_mul(workers.max(1))
                .saturating_add(max_queued),
        }
    }

    /// Queues one share and waits for its result. `None` means the queue is
    /// full or the pool is stopping, which the caller reports as busy.
    fn submit(
        &self,
        stop: &AtomicBool,
        payload: P,
        nonce: u64,
    ) -> Result<Option<ProductionV4PoolShareEvaluation>, PoolError> {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        {
            let mut queue = self
                .queue
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            if stop.load(Ordering::Acquire) || queue.len() >= self.capacity {
                return Ok(None);
            }
            queue.push_back(BatchedShare {
                payload,
                nonce,
                queued_at: Instant::now(),
                reply,
            });
        }
        self.ready.notify_all();
        loop {
            match result.recv_timeout(POOL_SHARE_BATCH_POLL) {
                Ok(evaluation) => return evaluation.map(Some),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if stop.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                }
                // The batch thread dropped the share because the pool is stopping.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    /// Waits for the next batch. `None` once the pool stops; queued shares
    /// are then dropped and their submitters see busy.
    fn next_batch(&self, stop: &AtomicBool) -> Result<Option<Vec<BatchedShare<P>>>, PoolError> {
        let mut queue = self
            .queue
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        loop {
            if stop.load(Ordering::Acquire) {
                queue.clear();
                return Ok(None);
            }
            let wait = match queue.front() {
                None => POOL_SHARE_BATCH_POLL,
                Some(oldest) => {
                    let deadline = checked_pool_deadline(oldest.queued_at, self.max_wait)?;
                    let now = Instant::now();
                    if queue.len() >= self.batch_size || now >= deadline {
                        let count = queue.len().min(self.batch_size);
                        return Ok(Some(queue.drain(..count).collect()));
                    }
                    deadline
                        .saturating_duration_since(now)
                        .min(POOL_SHARE_BATCH_POLL)
                }
            };
            queue = self
                .ready
                .wait_timeout(queue, wait)
                .map_err(|_| PoolError::SharedStatePoisoned)?
                .0;
        }
    }

    /// Checks batches until the pool stops. A panic or a wrong result count
    /// fails only that batch's shares, never the batch thread.
    fn run(
        &self,
        stop: &AtomicBool,
        evaluate: impl Fn(&[BatchedShare<P>]) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>>,
    ) -> Result<(), PoolError> {
        while let Some(batch) = self.next_batch(stop)? {
            let results =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| evaluate(&batch))) {
                    Ok(results) if results.len() == batch.len() => results,
                    Ok(_) => batch_failure(
                        batch.len(),
                        "share batch returned the wrong number of results",
                    ),
                    Err(_) => batch_failure(batch.len(), "share batch evaluation panicked"),
                };
            for (share, result) in batch.into_iter().zip(results) {
                let _ = share.reply.send(result);
            }
        }
        Ok(())
    }

    fn wake(&self) {
        self.ready.notify_all();
    }
}

fn batch_failure(
    count: usize,
    message: &str,
) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>> {
    (0..count)
        .map(|_| Err(PoolError::ProductionV4Replay(message.to_owned())))
        .collect()
}

struct ShareRateLimiter {
    available: u32,
    last_refill: Instant,
}

impl ShareRateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            available: POOL_SHARE_RATE_BURST,
            last_refill: now,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let intervals = now.saturating_duration_since(self.last_refill).as_nanos()
            / POOL_SHARE_RATE_INTERVAL.as_nanos();
        if intervals > 0 {
            let refill = u32::try_from(intervals).unwrap_or(u32::MAX);
            self.available = self
                .available
                .saturating_add(refill)
                .min(POOL_SHARE_RATE_BURST);
            self.last_refill = now;
        }
        if self.available == 0 {
            return false;
        }
        self.available -= 1;
        true
    }
}

/// Share difficulty measurement for one session. Level `k` asks for shares
/// with `2^k` times the work of the pool's minimum share target.
struct SessionVardiff {
    k: u32,
    window_started: Instant,
    /// Work of the shares accepted in the window; a rate estimate, not credit.
    window_work: f64,
    window_shares: u32,
    /// A share in the window was answered as busy.
    window_busy: bool,
    /// Accepted shares in a row inside the session's own nonce range.
    in_range_run: u32,
    /// Shared job id of the block the level was last decided for.
    decided_for: [u8; 32],
    connected: bool,
    last_seen: Instant,
}

impl SessionVardiff {
    fn new(now: Instant, decided_for: [u8; 32]) -> Self {
        Self {
            k: 0,
            window_started: now,
            window_work: 0.0,
            window_shares: 0,
            window_busy: false,
            in_range_run: 0,
            decided_for,
            connected: true,
            last_seen: now,
        }
    }

    /// Counts an accepted share of `work`; `in_range` is whether its nonce was
    /// inside the session's own nonce range.
    fn record_share(&mut self, now: Instant, work: U512, in_range: bool) {
        self.window_work += work_as_f64(work);
        self.window_shares = self.window_shares.saturating_add(1);
        self.last_seen = now;
        self.in_range_run = if in_range {
            self.in_range_run.saturating_add(1)
        } else {
            0
        };
    }

    /// Records that a share in the window was answered as busy.
    fn note_busy(&mut self) {
        self.window_busy = true;
    }

    /// Whether the session's share difficulty may rise.
    fn eligible(&self) -> bool {
        self.in_range_run >= POOL_VARDIFF_ELIGIBLE_RUN
    }

    fn restart_window(&mut self, now: Instant) {
        self.window_started = now;
        self.window_work = 0.0;
        self.window_shares = 0;
        self.window_busy = false;
    }

    /// Decides the level for a new block from the shares accepted since the
    /// window started, aiming at one share every `share_seconds`, and returns
    /// it. `floor_work` is the work of the pool's minimum share target and
    /// `k_max` the highest level the block allows; the level never exceeds it.
    ///
    /// A window that saw a busy answer raises an eligible session one level
    /// and does not lower one for its share rate. Otherwise the share rate is
    /// used once the window holds enough shares over at least one interval, or
    /// is sixteen intervals long: a rate at least twice the aim raises the
    /// level, at most half of it lowers the level, by at most two levels at a
    /// time. A session that is not eligible returns to level zero at such a
    /// decision.
    fn retarget(
        &mut self,
        now: Instant,
        share_seconds: u64,
        floor_work: U512,
        k_max: u32,
        eligible: bool,
    ) -> u32 {
        let before = self.k;
        if self.window_busy {
            if eligible {
                self.k = self.k.saturating_add(1);
            }
            self.k = self.k.min(k_max);
            self.restart_window(now);
            return self.k;
        }
        let elapsed = now.saturating_duration_since(self.window_started);
        let interval = Duration::from_secs(share_seconds);
        if (self.window_shares >= POOL_VARDIFF_MIN_WINDOW_SHARES && elapsed >= interval)
            || elapsed >= interval * POOL_VARDIFF_SPARSE_WINDOW_INTERVALS
        {
            if !eligible {
                self.k = 0;
            } else if self.window_shares == 0 {
                self.k = self.k.saturating_sub(POOL_VARDIFF_MAX_STEP);
            } else {
                let expected = work_as_f64(floor_work) * 2_f64.powi(self.k as i32);
                let ratio =
                    self.window_work * share_seconds as f64 / (elapsed.as_secs_f64() * expected);
                if ratio >= 2.0 {
                    let levels = (ratio.log2().round() as u32).min(POOL_VARDIFF_MAX_STEP);
                    self.k = self.k.saturating_add(levels);
                } else if ratio <= 0.5 {
                    let levels = ((1.0 / ratio).log2().round() as u32).min(POOL_VARDIFF_MAX_STEP);
                    self.k = self.k.saturating_sub(levels);
                }
            }
        }
        self.k = self.k.min(k_max);
        if self.k != before || elapsed >= interval * POOL_VARDIFF_MAX_WINDOW_INTERVALS {
            self.restart_window(now);
        }
        self.k
    }
}

/// Tip-change reconciliation requests for the reconcile thread. A request made
/// while one is pending is covered by the same run; `requests` counts every
/// request and `completed` the requests the finished runs covered, so a waiter
/// can tell when the work requested so far has run.
#[derive(Default)]
struct ReconcileSignal {
    state: Mutex<ReconcileState>,
    changed: Condvar,
}

#[derive(Default)]
struct ReconcileState {
    requested: bool,
    requests: u64,
    completed: u64,
}

impl ReconcileSignal {
    fn request(&self) -> Result<(), PoolError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        state.requested = true;
        state.requests = state.requests.wrapping_add(1);
        self.changed.notify_all();
        Ok(())
    }

    /// Waits at most `timeout` for a request, or for `stop`, and takes the
    /// request, returning the request count the run covers; `None` when none
    /// arrived in time or the server is stopping.
    fn take_request(&self, stop: &AtomicBool, timeout: Duration) -> Result<Option<u64>, PoolError> {
        let state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| {
                !state.requested && !stop.load(Ordering::Acquire)
            })
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if !state.requested || stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        state.requested = false;
        Ok(Some(state.requests))
    }

    fn complete(&self, covered: u64) -> Result<(), PoolError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        state.completed = covered;
        self.changed.notify_all();
        Ok(())
    }

    /// Waits until every request made before this call has been run, or
    /// until `deadline`; returns whether they have.
    #[cfg(test)]
    fn wait_idle(&self, deadline: Instant) -> Result<bool, PoolError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let target = state.requests;
        while state.completed < target {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            state = self
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| PoolError::SharedStatePoisoned)?
                .0;
        }
        Ok(true)
    }
}

struct SharedServer {
    node: Arc<Mutex<Node>>,
    state: Mutex<ServerState>,
    ledger: DurableLedger,
    stop: AtomicBool,
    /// Set on a tip change; the reconcile thread runs block and payout
    /// reconciliation so no listener or share thread does.
    reconcile: ReconcileSignal,
    active_connections: AtomicUsize,
    /// Accepted shares since the last accepted pool block.
    round_accepted_shares: AtomicU64,
    active_sockets: Mutex<HashMap<u64, TcpStream>>,
    worker_telemetry: Mutex<HashMap<u64, WorkerTelemetry>>,
    rejected_share_reasons: Mutex<HashMap<u64, RejectedShareReasons>>,
    source_admission: PoolSourceAdmission,
    share_verification: ShareVerificationGate,
    /// Present only with `--pool-share-batch-size` above one.
    share_batcher: Option<ShareBatcher<Arc<ActiveJob>>>,
    next_connection_id: AtomicU64,
    next_session_id: AtomicU64,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    block_destination: [u8; 32],
    configured_share_target: [u8; 32],
    test_credit_atoms_per_share: u64,
    payout_policy: Option<PoolPayoutPolicy>,
    pplns_policy: Option<PoolPplnsPolicy>,
    /// Zero keeps one share difficulty for every connection.
    vardiff_share_seconds: u64,
    bonus_policy: Option<PoolBonusPolicy>,
    max_connections: usize,
    allow_public_clients: bool,
    allow_address_only_payouts: bool,
    proof_profile: ProofProfile,
    production_v4_share_verifier: Option<Arc<dyn ProductionV4PoolShareVerifier>>,
    tls: Arc<ServerConfig>,
    startup_nonce: [u8; 32],
    payout_pause: PayoutPause,
}

/// Whether pool payouts are waiting for coins in blocks this node has not
/// finished checking, so that the wait is logged at warn once, when it
/// starts, and at debug while it lasts. It ends when a payment can be
/// prepared or no payout is due.
#[derive(Debug, Default)]
struct PayoutPause(AtomicBool);

impl PayoutPause {
    /// Records that payouts wait; whether this starts a pause.
    fn begin(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Records that a payment could be prepared, or that none is due: a
    /// pause is over.
    fn end(&self) {
        self.0.store(false, Ordering::Release);
    }
}

impl SharedServer {
    /// Bonus rate each mature block's allocations earn; zero without a policy.
    fn bonus_rate_bps(&self) -> u16 {
        self.bonus_policy.map_or(0, |policy| policy.rate_bps)
    }
}

/// Per-session rejection reasons beyond the ledger's rejected/stale totals.
/// Memory-only: pruned to live ledger sessions on every dashboard snapshot and
/// cleared outright if it outgrows the ledger's session cap without a poll.
#[derive(Clone, Copy, Default)]
struct RejectedShareReasons {
    low_difficulty: u64,
    duplicate: u64,
    invalid_proof: u64,
}

const MAX_REJECTED_SHARE_REASON_SESSIONS: usize = 4096;

#[derive(Clone, Copy)]
struct WorkerTelemetry {
    completed_work: u64,
    search_micros: u64,
    work_rate_fw_per_second: f64,
    average_work_rate_fw_per_second: f64,
    updated_at: Instant,
}

pub struct PoolServerHandle {
    address: SocketAddr,
    shared: Arc<SharedServer>,
    thread: Option<JoinHandle<Result<(), PoolError>>>,
    share_batch_threads: Vec<JoinHandle<Result<(), PoolError>>>,
    reconcile_thread: Option<JoinHandle<Result<(), PoolError>>>,
}

#[derive(Clone)]
pub struct PoolDashboardSource {
    shared: Arc<SharedServer>,
}

impl fmt::Debug for PoolDashboardSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolDashboardSource")
            .finish_non_exhaustive()
    }
}

impl PoolDashboardSource {
    pub fn snapshot(&self) -> Result<PoolDashboardSnapshot, PoolError> {
        // The pool listener reconciles blocks and payouts whenever the active
        // tip changes. Keep this read-only path cheap so dashboard polling
        // cannot queue behind a full chain-wide reconciliation.
        let generated_at_unix_seconds = unix_time_seconds()?;
        let (session_stales, earning_history_started_at, earning_events) = {
            let ledger = self
                .shared
                .ledger
                .state
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            (
                ledger
                    .sessions
                    .iter()
                    .map(|(session_id, record)| (*session_id, record.stale_shares))
                    .collect::<BTreeMap<_, _>>(),
                ledger.earning_history_started_at_unix_seconds,
                ledger.earning_events.iter().cloned().collect::<Vec<_>>(),
            )
        };
        let session_reasons = {
            let mut reasons = self
                .shared
                .rejected_share_reasons
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            reasons.retain(|session_id, _| session_stales.contains_key(session_id));
            reasons.clone()
        };
        let mut ledger = snapshot_ledger(&self.shared.ledger)?;
        // With share difficulty set per connection: the work of a share at
        // the pool's minimum target and at the target of each session above
        // it.
        let session_share_work = if self.shared.vardiff_share_seconds == 0 {
            None
        } else {
            let share_work = |target| {
                target_work(target).map(|work| {
                    if work > U512::from(u64::MAX) {
                        u64::MAX
                    } else {
                        work.low_u64()
                    }
                })
            };
            let state = self
                .shared
                .state
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            let raised = state
                .session_jobs
                .iter()
                .map(|(session_id, job)| Ok((*session_id, share_work(job.share_target)?)))
                .collect::<Result<HashMap<_, _>, PoolError>>()?;
            Some((share_work(state.current.wire.share_target)?, raised))
        };
        let telemetry = self
            .shared
            .worker_telemetry
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let telemetry_now = Instant::now();
        let mut workers = BTreeMap::<(String, String), PoolDashboardWorkerStats>::new();
        for session in &ledger.sessions {
            let key = (session.payout.clone(), session.worker.clone());
            let worker = workers
                .entry(key)
                .or_insert_with(|| PoolDashboardWorkerStats {
                    worker: session.worker.clone(),
                    payout: session.payout.clone(),
                    connected: false,
                    accepted_shares: 0,
                    rejected_shares: 0,
                    stale_shares: 0,
                    pool_blocks: 0,
                    credited_devnet_atoms: 0,
                    reported_work_rate_fw_per_second: 0.0,
                    reported_average_work_rate_fw_per_second: 0.0,
                    telemetry_age_seconds: None,
                    earned_atoms_last_24h: 0,
                    estimated_24h_earnings_atoms: None,
                    low_difficulty_shares: 0,
                    duplicate_shares: 0,
                    invalid_proof_shares: 0,
                    share_difficulty: 0,
                });
            worker.connected |= session.connected;
            worker.accepted_shares = checked_ledger_add(
                worker.accepted_shares,
                session.accepted_shares,
                "dashboard worker accepted shares",
            )?;
            worker.rejected_shares = checked_ledger_add(
                worker.rejected_shares,
                session.rejected_shares,
                "dashboard worker rejected shares",
            )?;
            worker.stale_shares = checked_ledger_add(
                worker.stale_shares,
                session_stales
                    .get(&session.session_id)
                    .copied()
                    .unwrap_or_default(),
                "dashboard worker stale shares",
            )?;
            if let Some(reasons) = session_reasons.get(&session.session_id) {
                worker.low_difficulty_shares = checked_ledger_add(
                    worker.low_difficulty_shares,
                    reasons.low_difficulty,
                    "dashboard worker low-difficulty shares",
                )?;
                worker.duplicate_shares = checked_ledger_add(
                    worker.duplicate_shares,
                    reasons.duplicate,
                    "dashboard worker duplicate shares",
                )?;
                worker.invalid_proof_shares = checked_ledger_add(
                    worker.invalid_proof_shares,
                    reasons.invalid_proof,
                    "dashboard worker invalid-proof shares",
                )?;
            }
            worker.pool_blocks = checked_ledger_add(
                worker.pool_blocks,
                session.pool_blocks,
                "dashboard worker blocks",
            )?;
            worker.credited_devnet_atoms = checked_ledger_add(
                worker.credited_devnet_atoms,
                session.credited_devnet_atoms,
                "dashboard worker credit",
            )?;
            if session.connected
                && let Some((minimum, raised)) = &session_share_work
            {
                worker.share_difficulty = worker
                    .share_difficulty
                    .max(raised.get(&session.session_id).copied().unwrap_or(*minimum));
            }
            if session.connected
                && let Some(sample) = telemetry.get(&session.session_id)
                && telemetry_now.saturating_duration_since(sample.updated_at)
                    <= POOL_WORK_RATE_FRESHNESS
            {
                let age = telemetry_now
                    .saturating_duration_since(sample.updated_at)
                    .as_secs();
                worker.reported_work_rate_fw_per_second += sample.work_rate_fw_per_second;
                worker.reported_average_work_rate_fw_per_second +=
                    sample.average_work_rate_fw_per_second;
                worker.telemetry_age_seconds = Some(
                    worker
                        .telemetry_age_seconds
                        .map_or(age, |current| current.min(age)),
                );
            }
        }
        let earnings_cutoff = generated_at_unix_seconds.saturating_sub(POOL_EARNING_WINDOW_SECONDS);
        let mut credited_atoms_last_24h = 0_u64;
        for earning in earning_events
            .iter()
            .filter(|earning| earning.credited_at_unix_seconds >= earnings_cutoff)
        {
            credited_atoms_last_24h = checked_ledger_add(
                credited_atoms_last_24h,
                earning.atoms,
                "dashboard 24-hour pool earnings",
            )?;
            let key = (hex::encode(earning.payout), earning.worker.clone());
            let worker = workers
                .entry(key)
                .or_insert_with(|| PoolDashboardWorkerStats {
                    worker: earning.worker.clone(),
                    payout: hex::encode(earning.payout),
                    connected: false,
                    accepted_shares: 0,
                    rejected_shares: 0,
                    stale_shares: 0,
                    pool_blocks: 0,
                    credited_devnet_atoms: 0,
                    reported_work_rate_fw_per_second: 0.0,
                    reported_average_work_rate_fw_per_second: 0.0,
                    telemetry_age_seconds: None,
                    earned_atoms_last_24h: 0,
                    estimated_24h_earnings_atoms: None,
                    low_difficulty_shares: 0,
                    duplicate_shares: 0,
                    invalid_proof_shares: 0,
                    share_difficulty: 0,
                });
            worker.earned_atoms_last_24h = checked_ledger_add(
                worker.earned_atoms_last_24h,
                earning.atoms,
                "dashboard 24-hour worker earnings",
            )?;
        }
        let mut workers = workers.into_values().collect::<Vec<_>>();
        let reported_work_rate_fw_per_second = workers
            .iter()
            .map(|worker| worker.reported_work_rate_fw_per_second)
            .sum();
        let reported_average_work_rate_fw_per_second = workers
            .iter()
            .map(|worker| worker.reported_average_work_rate_fw_per_second)
            .sum::<f64>();
        let earnings_observation_seconds = if earning_history_started_at == 0 {
            0
        } else {
            generated_at_unix_seconds
                .saturating_sub(earning_history_started_at.max(earnings_cutoff))
        };
        let estimated_24h_credited_atoms = (earnings_observation_seconds
            >= POOL_MIN_PACE_SAMPLE_SECONDS
            && credited_atoms_last_24h != 0
            && reported_average_work_rate_fw_per_second > 0.0)
            .then(|| {
                let projected = u128::from(credited_atoms_last_24h)
                    .saturating_mul(u128::from(POOL_EARNING_WINDOW_SECONDS))
                    / u128::from(earnings_observation_seconds.max(1));
                u64::try_from(projected).unwrap_or(u64::MAX)
            });
        if let Some(pool_estimate) = estimated_24h_credited_atoms {
            for worker in &mut workers {
                if worker.reported_average_work_rate_fw_per_second > 0.0 {
                    worker.estimated_24h_earnings_atoms = Some(
                        (pool_estimate as f64 * worker.reported_average_work_rate_fw_per_second
                            / reported_average_work_rate_fw_per_second)
                            .round()
                            .clamp(0.0, u64::MAX as f64) as u64,
                    );
                }
            }
        }
        workers.sort_by(|left, right| {
            right
                .connected
                .cmp(&left.connected)
                .then_with(|| right.accepted_shares.cmp(&left.accepted_shares))
                .then_with(|| left.worker.cmp(&right.worker))
        });
        workers.truncate(256);
        ledger.sessions.clear();
        ledger.payouts.sort_by(|left, right| {
            right
                .credited_devnet_atoms
                .cmp(&left.credited_devnet_atoms)
                .then_with(|| left.payout.cmp(&right.payout))
        });
        ledger.payouts.truncate(256);
        ledger.blocks.sort_by(|left, right| {
            right
                .height
                .cmp(&left.height)
                .then_with(|| left.block_id.cmp(&right.block_id))
        });
        ledger.blocks.truncate(100);
        retain_recent_payout_transactions(&mut ledger.payout_transactions);

        let node_status = self
            .shared
            .node
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .status()?;
        let current = self
            .shared
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .current
            .wire
            .clone();
        let verification = self
            .shared
            .share_verification
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let payout_policy = self.shared.payout_policy;
        let pplns_policy = self.shared.pplns_policy;
        let effective_pplns_window_shares = pplns_policy
            .map(|policy| {
                effective_pplns_window_shares(
                    policy,
                    current.challenge.target,
                    current.share_target,
                )
            })
            .transpose()?;
        Ok(PoolDashboardSnapshot {
            generated_at_unix_seconds,
            network_name: node_status.network.to_owned(),
            network_short_name: node_status.network_short_name.to_owned(),
            network_notice: node_status.network_notice.to_owned(),
            network_id: node_status.network_id,
            consensus_fingerprint: node_status.consensus_fingerprint,
            proof_profile: node_status.proof_profile.to_owned(),
            accepted_height: node_status.accepted_height,
            tip: node_status.tip,
            expected_target: node_status.expected_target,
            storage_healthy: node_status.storage_healthy,
            current_job_id: hex::encode(current.job_id),
            share_target: hex::encode(current.share_target),
            vardiff_share_seconds: (self.shared.vardiff_share_seconds != 0)
                .then_some(self.shared.vardiff_share_seconds),
            active_connections: self.shared.active_connections.load(Ordering::Acquire),
            connection_capacity: self.shared.max_connections,
            max_connections_per_source: self.shared.source_admission.max_connections_per_source,
            round_accepted_shares: self.shared.round_accepted_shares.load(Ordering::Acquire),
            expected_shares_per_block: expected_shares_per_block(
                current.challenge.target,
                current.share_target,
            )?,
            active_share_verifications: verification.active,
            queued_share_verifications: verification.waiting,
            share_verification_capacity: self.shared.share_verification.max_active,
            share_verification_queue_capacity: self.shared.share_verification.max_waiting,
            automatic_testnet_payouts: payout_policy.is_some(),
            minimum_payout_atoms: payout_policy.map(|policy| policy.minimum_payout_atoms),
            payout_fee_atoms: payout_policy.map(|policy| policy.fee_atoms),
            operator_fee_bps: pplns_policy.map(|policy| policy.operator_fee_bps),
            configured_pplns_window_shares: pplns_policy
                .and_then(|policy| (policy.window_shares != 0).then_some(policy.window_shares)),
            effective_pplns_window_shares,
            reported_work_rate_fw_per_second,
            reported_average_work_rate_fw_per_second,
            credited_atoms_last_24h,
            estimated_24h_credited_atoms,
            earnings_observation_seconds,
            bonus_rate_bps: self.shared.bonus_policy.map(|policy| policy.rate_bps),
            bonus_sponsor: self
                .shared
                .bonus_policy
                .map(|policy| hex::encode(policy.sponsor)),
            bonus_reserve_atoms: ledger.bonus_reserve_atoms,
            bonus_funded_atoms: ledger.bonus_funded_atoms,
            bonus_credited_atoms: ledger.bonus_credited_atoms,
            workers,
            ledger,
        })
    }
}

fn retain_recent_payout_transactions(transactions: &mut Vec<PoolPayoutTransactionStats>) {
    // An unconfirmed payment is newest; among confirmed payments, fewer
    // confirmations means a more recent transaction.
    transactions.sort_by(|left, right| {
        left.confirmations
            .cmp(&right.confirmations)
            .then_with(|| left.txid.cmp(&right.txid))
    });
    transactions.truncate(100);
}

impl PoolServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Whether the listener or the reconcile thread has exited; either ends
    /// the pool service, as reconciliation ending would otherwise leave pool
    /// blocks and payouts unreconciled while miners keep submitting.
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
            || self
                .reconcile_thread
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
    }

    pub fn ledger_snapshot(&self) -> Result<PoolLedgerSnapshot, PoolError> {
        reconcile_pool_blocks(&self.shared)?;
        reconcile_pool_payouts(&self.shared, false)?;
        snapshot_ledger(&self.shared.ledger)
    }

    pub fn dashboard_source(&self) -> PoolDashboardSource {
        PoolDashboardSource {
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn current_job(&self) -> Result<PoolJob, PoolError> {
        Ok(self
            .shared
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .current
            .wire
            .clone())
    }

    pub fn stop(mut self) -> Result<(), PoolError> {
        self.stop_inner()
    }

    /// Waits until every tip-change reconciliation requested so far has run
    /// on the reconcile thread, for at most `timeout`; returns whether it has.
    #[cfg(test)]
    fn wait_for_reconcile(&self, timeout: Duration) -> Result<bool, PoolError> {
        self.shared.reconcile.wait_idle(Instant::now() + timeout)
    }

    fn stop_inner(&mut self) -> Result<(), PoolError> {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(batcher) = &self.shared.share_batcher {
            batcher.wake();
        }
        self.shared.reconcile.changed.notify_all();
        let socket_result = shutdown_active_connections(&self.shared);
        let thread_result = match self.thread.take() {
            Some(thread) => thread.join().map_err(|_| PoolError::ThreadPanicked)?,
            None => Ok(()),
        };
        let mut batch_result = Ok(());
        for thread in self.share_batch_threads.drain(..) {
            let result = thread.join().map_err(|_| PoolError::ThreadPanicked)?;
            if batch_result.is_ok() {
                batch_result = result;
            }
        }
        let reconcile_result = match self.reconcile_thread.take() {
            Some(thread) => thread.join().map_err(|_| PoolError::ThreadPanicked)?,
            None => Ok(()),
        };
        socket_result?;
        thread_result?;
        batch_result?;
        reconcile_result
    }
}

impl Drop for PoolServerHandle {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

/// Reject `--pool-share-batch-size` / `--pool-share-batch-wait-ms` values
/// outside the supported range.
pub fn validate_share_batching(batch_size: usize, wait: Duration) -> Result<(), PoolError> {
    if !(1..=POOL_MAX_SHARE_BATCH_SIZE).contains(&batch_size) {
        return Err(PoolError::InvalidShareBatchSize);
    }
    if wait < Duration::from_millis(1) || wait > Duration::from_millis(POOL_MAX_SHARE_BATCH_WAIT_MS)
    {
        return Err(PoolError::InvalidShareBatchWait);
    }
    Ok(())
}

/// Reject a `--pool-ledger-max-bytes` value outside the supported range.
pub fn validate_ledger_size_limit(max_bytes: usize) -> Result<(), PoolError> {
    if !(POOL_MIN_LEDGER_MAX_BYTES..=POOL_MAX_LEDGER_MAX_BYTES).contains(&max_bytes) {
        return Err(PoolError::InvalidLedgerSizeLimit);
    }
    Ok(())
}

pub fn spawn_pool_server(
    node: Arc<Mutex<Node>>,
    config: PoolServerConfig,
) -> Result<PoolServerHandle, PoolError> {
    let (profile, wallet_destination) = {
        let node = node.lock().map_err(|_| PoolError::SharedStatePoisoned)?;
        (node.network_profile(), node.wallet_destination())
    };
    ensure_pool_profile_supported(profile, config.production_v4_share_verifier.is_some())?;
    validate_private_address(config.bind)?;
    validate_connection_limits(config.max_connections, config.max_connections_per_source)?;
    if config.max_concurrent_share_verifications == 0
        || config.max_concurrent_share_verifications > POOL_MAX_CONCURRENT_SHARE_VERIFICATIONS
    {
        return Err(PoolError::InvalidShareVerificationLimit);
    }
    if config.max_queued_share_verifications > POOL_MAX_QUEUED_SHARE_VERIFICATIONS {
        return Err(PoolError::InvalidShareVerificationQueueLimit);
    }
    validate_share_batching(config.share_batch_size, config.share_batch_wait)?;
    if config.share_batch_size > 1 && config.production_v4_share_verifier.is_none() {
        return Err(PoolError::ShareBatchingUnsupported);
    }
    let replay_workers = config
        .production_v4_share_verifier
        .as_ref()
        .map_or(1, |verifier| verifier.replay_workers().max(1));
    validate_ledger_size_limit(config.ledger_max_bytes)?;
    if let Some(policy) = config.payout_policy {
        if policy.minimum_payout_atoms == 0
            || policy.fee_atoms == 0
            || policy.fee_atoms
                < cmfd_consensus::economics::minimum_transaction_fee(
                    node.lock()
                        .map_err(|_| PoolError::SharedStatePoisoned)?
                        .params
                        .network_id,
                )
        {
            return Err(PoolError::InvalidPayoutPolicy);
        }
        if config.block_destination != wallet_destination {
            return Err(PoolError::PayoutWalletMismatch);
        }
        if config.ledger_directory.is_none() {
            return Err(PoolError::PayoutLedgerRequired);
        }
    }
    if let Some(policy) = config.pplns_policy {
        if policy.operator_fee_bps > 10_000 {
            return Err(PoolError::InvalidOperatorFee);
        }
        if policy.window_shares > POOL_MAX_PPLNS_WINDOW_SHARES {
            return Err(PoolError::InvalidPplnsWindow);
        }
    }
    if config.vardiff_share_seconds != 0 {
        if !(POOL_MIN_VARDIFF_SHARE_SECONDS..=POOL_MAX_VARDIFF_SHARE_SECONDS)
            .contains(&config.vardiff_share_seconds)
        {
            return Err(PoolError::InvalidVardiffShareSeconds);
        }
        // Flat per-share credit would not pay for harder shares.
        if config.pplns_policy.is_none() {
            return Err(PoolError::VardiffRequiresPplns);
        }
    }
    if let Some(policy) = config.bonus_policy {
        if policy.rate_bps == 0 || policy.rate_bps > MAX_POOL_BONUS_RATE_BPS {
            return Err(PoolError::InvalidBonusRate);
        }
        // The wallet key's own transfers never fund the reserve.
        if policy.sponsor == wallet_destination
            || VerifyingKey::from_slice(&policy.sponsor).is_err()
        {
            return Err(PoolError::InvalidBonusSponsor);
        }
    }
    VerifyingKey::from_slice(&config.block_destination)
        .map_err(|_| PoolError::Node(NodeError::InvalidMinerDestination))?;
    let tls = Arc::new(server_tls_config(
        config.certificate_der,
        config.private_key_der,
    )?);
    let listener = TcpListener::bind(config.bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;

    let (network_id, consensus_fingerprint, mining) = {
        let node = node.lock().map_err(|_| PoolError::SharedStatePoisoned)?;
        let status = node.status()?;
        (
            node.params.network_id,
            decode_hex_32(&status.consensus_fingerprint)?,
            node.build_mining_job(config.block_destination, unix_time_seconds()?)?,
        )
    };
    let startup_nonce = random_nonce()?;
    let first_job_nonce = random_nonce()?;
    let share_target = easier_target(config.share_target, mining.challenge().target);
    let first = Arc::new(ActiveJob {
        wire: PoolJob {
            job_id: make_job_id(
                startup_nonce,
                first_job_nonce,
                0,
                mining.challenge(),
                share_target,
            ),
            challenge: *mining.challenge(),
            share_target,
        },
        mining,
        seen_nonces: Mutex::new(HashSet::new()),
    });
    let ledger = DurableLedger::open_with_limit(
        config.ledger_directory,
        network_id,
        consensus_fingerprint,
        config.ledger_max_bytes,
    )?;
    let next_session_id = ledger.next_session_id()?;
    if let Some(from_height) = config
        .bonus_policy
        .and_then(|policy| policy.scan_from_height)
        && let Some(mark) = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .bonus_scan
        && mark.height >= from_height
    {
        tracing::warn!(
            scan_from_height = from_height,
            scanned_height = mark.height,
            "bonus scan-from-height ignored: the ledger already scanned past it, and sponsor transfers below its mark are never registered"
        );
    }
    let shared = Arc::new(SharedServer {
        node,
        state: Mutex::new(ServerState {
            current: first,
            next_job_sequence: 1,
            vardiff: HashMap::new(),
            session_jobs: HashMap::new(),
        }),
        ledger,
        stop: AtomicBool::new(false),
        reconcile: ReconcileSignal::default(),
        active_connections: AtomicUsize::new(0),
        round_accepted_shares: AtomicU64::new(0),
        active_sockets: Mutex::new(HashMap::new()),
        worker_telemetry: Mutex::new(HashMap::new()),
        rejected_share_reasons: Mutex::new(HashMap::new()),
        source_admission: PoolSourceAdmission::new(config.max_connections_per_source),
        share_verification: ShareVerificationGate::new(
            config.max_concurrent_share_verifications,
            config.max_queued_share_verifications,
        ),
        share_batcher: (config.share_batch_size > 1 || replay_workers > 1).then(|| {
            ShareBatcher::new(
                config.share_batch_size,
                config.share_batch_wait,
                config.max_queued_share_verifications,
                replay_workers,
            )
        }),
        next_connection_id: AtomicU64::new(0),
        next_session_id: AtomicU64::new(next_session_id),
        network_id,
        consensus_fingerprint,
        block_destination: config.block_destination,
        configured_share_target: config.share_target,
        test_credit_atoms_per_share: config.test_credit_atoms_per_share,
        payout_policy: config.payout_policy,
        pplns_policy: config.pplns_policy,
        vardiff_share_seconds: config.vardiff_share_seconds,
        bonus_policy: config.bonus_policy,
        max_connections: config.max_connections,
        allow_public_clients: config.allow_public_clients,
        allow_address_only_payouts: config.allow_address_only_payouts,
        proof_profile: profile.proof,
        production_v4_share_verifier: config.production_v4_share_verifier,
        tls,
        startup_nonce,
        payout_pause: PayoutPause::default(),
    });
    reconcile_pool_blocks_with_recovery(&shared, true)?;
    reconcile_pool_payouts(&shared, true)?;
    // One batch thread per replay worker, all taking batches from one queue.
    let mut share_batch_threads = Vec::new();
    if shared.share_batcher.is_some() {
        for worker in 0..replay_workers {
            let runtime = Arc::clone(&shared);
            share_batch_threads.push(
                thread::Builder::new()
                    .name(format!("cmfd-pool-share-batch-{worker}"))
                    .spawn(move || run_share_batches(&runtime, worker))?,
            );
        }
    }
    let runtime = Arc::clone(&shared);
    let thread = thread::Builder::new()
        .name("cmfd-pool-listener".to_owned())
        .spawn(move || pool_listener(listener, runtime))?;
    // Later tip changes reconcile on this thread, never on the listener or a
    // share thread: a payout lookup or ledger write must not stall accepts.
    let runtime = Arc::clone(&shared);
    let reconcile_thread = thread::Builder::new()
        .name("cmfd-pool-reconcile".to_owned())
        .spawn(move || run_reconciliations(&runtime))?;
    Ok(PoolServerHandle {
        address,
        shared,
        thread: Some(thread),
        share_batch_threads,
        reconcile_thread: Some(reconcile_thread),
    })
}

/// The reconcile thread: after each tip change it reconciles pool blocks and
/// payouts once, logging a failure and serving the next request, until `stop`.
fn run_reconciliations(shared: &SharedServer) -> Result<(), PoolError> {
    while !shared.stop.load(Ordering::Acquire) {
        let Some(covered) = shared
            .reconcile
            .take_request(&shared.stop, POOL_ACCEPT_POLL)?
        else {
            continue;
        };
        if let Err(error) = reconcile_pool_blocks(shared) {
            tracing::warn!(%error, "pool block reconciliation failed; retrying on the next tip change");
        }
        if let Err(error) = reconcile_pool_payouts(shared, true) {
            tracing::warn!(%error, "pool payout reconciliation failed; retrying on the next tip change");
        }
        shared.reconcile.complete(covered)?;
    }
    Ok(())
}

/// A batch thread: replays queued shares together on replay worker `worker`.
fn run_share_batches(shared: &SharedServer, worker: usize) -> Result<(), PoolError> {
    let (Some(batcher), Some(verifier)) = (
        &shared.share_batcher,
        shared.production_v4_share_verifier.as_deref(),
    ) else {
        return Ok(());
    };
    batcher.run(&shared.stop, |batch| {
        let requests = batch
            .iter()
            .map(|share| ProductionV4PoolShareRequest {
                template: &share.payload.mining.template,
                nonce: share.nonce,
                share_target: share.payload.wire.share_target,
            })
            .collect::<Vec<_>>();
        let started = Instant::now();
        let results = evaluate_batch_with_retry(verifier, worker, &requests);
        tracing::debug!(
            worker,
            shares = batch.len(),
            seconds = started.elapsed().as_secs_f64(),
            "pool share batch checked"
        );
        results
    })
}

/// Checks a batch on `worker`; shares that failed because the replay worker
/// failed are retried once on the next worker (or the same one, restarted,
/// when there is only one) if the failure came quickly. A hang that ran into
/// the worker deadline is not retried: its miners have already moved on.
fn evaluate_batch_with_retry(
    verifier: &dyn ProductionV4PoolShareVerifier,
    worker: usize,
    requests: &[ProductionV4PoolShareRequest<'_>],
) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>> {
    let started = Instant::now();
    let mut results = verifier.evaluate_batch_on(worker, requests);
    let failed = results
        .iter()
        .enumerate()
        .filter(|(_, result)| matches!(result, Err(PoolError::ProductionV4Replay(_))))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if failed.is_empty() || started.elapsed() >= POOL_SHARE_BATCH_RETRY_WINDOW {
        return results;
    }
    let retry_worker = (worker + 1) % verifier.replay_workers().max(1);
    tracing::warn!(
        worker,
        retry_worker,
        shares = failed.len(),
        "pool share batch failed on its replay worker; retrying once"
    );
    let retry = failed
        .iter()
        .map(|&index| requests[index])
        .collect::<Vec<_>>();
    for (index, result) in failed
        .into_iter()
        .zip(verifier.evaluate_batch_on(retry_worker, &retry))
    {
        results[index] = result;
    }
    results
}

fn ensure_pool_profile_supported(
    profile: NetworkProfile,
    has_production_v4_share_verifier: bool,
) -> Result<(), PoolError> {
    match profile.proof {
        ProofProfile::ProductionV3 => Err(PoolError::ProductionV3Unsupported),
        ProofProfile::ProductionV4 | ProofProfile::ProductionV4Direct
            if !has_production_v4_share_verifier =>
        {
            Err(PoolError::ProductionV4Unsupported)
        }
        ProofProfile::ProductionV4
        | ProofProfile::ProductionV4Direct
        | ProofProfile::DevnetV2Reference => Ok(()),
    }
}

fn pool_listener(listener: TcpListener, shared: Arc<SharedServer>) -> Result<(), PoolError> {
    let mut connections = Vec::new();
    while !shared.stop.load(Ordering::Acquire) {
        reap_finished_connections(&mut connections)?;
        let _ = rotate_if_tip_changed(&shared);
        match listener.accept() {
            Ok((stream, peer)) => {
                if (!shared.allow_public_clients && validate_private_address(peer).is_err())
                    || shared.active_connections.load(Ordering::Acquire) >= shared.max_connections
                {
                    drop(stream);
                    continue;
                }
                let source = peer.ip();
                if !shared.source_admission.admit(source, Instant::now())? {
                    drop(stream);
                    continue;
                }
                let source_guard = SourceAdmissionGuard {
                    shared: Arc::clone(&shared),
                    source,
                };
                let shutdown_stream = match stream.try_clone() {
                    Ok(stream) => stream,
                    Err(_) => {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                let socket_guard = match register_active_connection(&shared, shutdown_stream)? {
                    Some(guard) => guard,
                    None => {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                shared.active_connections.fetch_add(1, Ordering::AcqRel);
                let connection_shared = Arc::clone(&shared);
                let connection_guard = ConnectionGuard {
                    shared: Arc::clone(&shared),
                    _socket: socket_guard,
                    _source: source_guard,
                };
                connections.push(
                    thread::Builder::new()
                        .name("cmfd-pool-session".to_owned())
                        .spawn(move || {
                            let _guard = connection_guard;
                            match handle_connection(stream, peer, Arc::clone(&connection_shared)) {
                                Ok(()) => tracing::debug!(peer = %peer, "miner disconnected"),
                                Err(error) if is_pool_source_failure(&error) => {
                                    tracing::debug!(peer = %peer, error = %error, "miner session rejected");
                                    connection_shared
                                        .source_admission
                                        .record_failure(source, Instant::now());
                                }
                                // A pool-side failure (verifier, proof worker, ledger, node)
                                // closes the miner's session; say so, or operators only see
                                // unexplained reconnects.
                                Err(error) => tracing::warn!(
                                    peer = %peer,
                                    error = %error,
                                    "miner session closed by a pool-side error"
                                ),
                            }
                        })?,
                );
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(POOL_ACCEPT_POLL);
            }
            Err(error) => return Err(PoolError::Io(error)),
        }
    }
    for connection in connections {
        connection.join().map_err(|_| PoolError::ThreadPanicked)?;
    }
    Ok(())
}

fn reap_finished_connections(connections: &mut Vec<JoinHandle<()>>) -> Result<(), PoolError> {
    let mut index = 0;
    while index < connections.len() {
        if connections[index].is_finished() {
            connections
                .swap_remove(index)
                .join()
                .map_err(|_| PoolError::ThreadPanicked)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn register_active_connection(
    shared: &Arc<SharedServer>,
    stream: TcpStream,
) -> Result<Option<ActiveSocketGuard>, PoolError> {
    let mut sockets = shared
        .active_sockets
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if shared.stop.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return Ok(None);
    }
    let id = shared.next_connection_id.fetch_add(1, Ordering::AcqRel);
    sockets.insert(id, stream);
    Ok(Some(ActiveSocketGuard {
        shared: Arc::clone(shared),
        id,
    }))
}

fn shutdown_active_connections(shared: &SharedServer) -> Result<(), PoolError> {
    shared.share_verification.wake_all();
    let sockets = shared
        .active_sockets
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    for stream in sockets.values() {
        let _ = stream.shutdown(Shutdown::Both);
    }
    Ok(())
}

struct ActiveSocketGuard {
    shared: Arc<SharedServer>,
    id: u64,
}

impl Drop for ActiveSocketGuard {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.shared.active_sockets.lock() {
            sockets.remove(&self.id);
        }
    }
}

struct ConnectionGuard {
    shared: Arc<SharedServer>,
    _socket: ActiveSocketGuard,
    _source: SourceAdmissionGuard,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.shared
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct SourceAdmissionGuard {
    shared: Arc<SharedServer>,
    source: IpAddr,
}

impl Drop for SourceAdmissionGuard {
    fn drop(&mut self) {
        self.shared.source_admission.release(self.source);
    }
}

fn is_pool_source_failure(error: &PoolError) -> bool {
    matches!(
        error,
        PoolError::ConnectionClosed
            | PoolError::ProtocolMismatch
            | PoolError::NetworkMismatch
            | PoolError::FingerprintMismatch
            | PoolError::PayoutAuthentication
            | PoolError::MessageCountLimit
            | PoolError::FrameLimit
            | PoolError::InvalidMessage(_)
            | PoolError::Json(_)
            | PoolError::Tls(_)
    ) || matches!(
        error,
        PoolError::Io(error)
            if matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut)
    )
}

fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<SharedServer>,
) -> Result<(), PoolError> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(POOL_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(POOL_WRITE_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let connection = ServerConnection::new(Arc::clone(&shared.tls))
        .map_err(|error| PoolError::Tls(error.to_string()))?;
    let mut stream = StreamOwned::new(connection, stream);
    let handshake_deadline = checked_pool_deadline(Instant::now(), POOL_HANDSHAKE_TIMEOUT)?;
    let authentication_nonce = random_nonce()?;
    let offered_job = current_job(&shared)?;
    let session_fingerprint = pool_job_fingerprint(&shared, offered_job.challenge.height);
    write_frame(
        &mut stream,
        &ServerMessage::AuthChallenge {
            protocol_version: POOL_PROTOCOL_VERSION,
            network_id: shared.network_id,
            consensus_fingerprint: session_fingerprint,
            nonce: authentication_nonce,
        },
    )?;
    let hello: ClientMessage =
        read_frame_interruptible_until(&mut stream, &shared.stop, handshake_deadline)?;
    let (worker, payout) = match hello {
        ClientMessage::Hello {
            protocol_version,
            network_id,
            consensus_fingerprint,
            worker,
            payout,
            payout_signature,
        } => {
            if protocol_version != POOL_PROTOCOL_VERSION {
                send_error(
                    &mut stream,
                    "protocol_mismatch",
                    "pool protocol version mismatch",
                )?;
                return Err(PoolError::ProtocolMismatch);
            }
            if network_id != shared.network_id {
                send_error(
                    &mut stream,
                    "network_mismatch",
                    "pool network identifier mismatch",
                )?;
                return Err(PoolError::NetworkMismatch);
            }
            if consensus_fingerprint != session_fingerprint {
                send_error(
                    &mut stream,
                    "fingerprint_mismatch",
                    "pool consensus fingerprint mismatch",
                )?;
                return Err(PoolError::FingerprintMismatch);
            }
            validate_worker(&worker)?;
            if VerifyingKey::from_slice(&payout).is_err() {
                send_error(
                    &mut stream,
                    "payout_authentication_failed",
                    "pool payout address is invalid",
                )?;
                return Err(PoolError::PayoutAuthentication);
            }
            let authenticated = if payout_signature.is_empty() {
                shared.allow_address_only_payouts
            } else {
                let digest = payout_auth_digest(
                    network_id,
                    consensus_fingerprint,
                    authentication_nonce,
                    &worker,
                    payout,
                );
                verify_payout_authentication(payout, digest, &payout_signature).is_ok()
            };
            if !authenticated {
                send_error(
                    &mut stream,
                    "payout_authentication_failed",
                    "pool payout-key authentication failed",
                )?;
                return Err(PoolError::PayoutAuthentication);
            }
            (worker, payout)
        }
        ClientMessage::SubmitShare { .. } | ClientMessage::WorkProgress { .. } => {
            send_error(&mut stream, "hello_required", "first message must be hello")?;
            return Err(PoolError::InvalidMessage("hello required".to_owned()));
        }
    };

    if pool_job_fingerprint(&shared, current_job(&shared)?.challenge.height) != session_fingerprint
    {
        return Ok(());
    }

    // A fresh ID is only used when no disconnected session of this worker
    // and payout can be reconnected; an unused ID leaves a harmless gap.
    let session_id = register_session(
        &shared.ledger,
        shared.next_session_id.fetch_add(1, Ordering::AcqRel),
        worker.clone(),
        payout,
    )?;
    tracing::debug!(
        session = session_id,
        worker = %worker,
        payout = %hex::encode(payout),
        peer = %peer,
        "miner connected"
    );
    let _session_guard = SessionGuard {
        ledger: &shared.ledger,
        worker_telemetry: &shared.worker_telemetry,
        vardiff: (shared.vardiff_share_seconds != 0).then_some(&shared.state),
        session_id,
    };
    vardiff_session_connected(&shared, session_id)?;
    write_frame(
        &mut stream,
        &ServerMessage::HelloAck {
            protocol_version: POOL_PROTOCOL_VERSION,
            network_id: shared.network_id,
            consensus_fingerprint: session_fingerprint,
            session_id,
            accounting_semantics: POOL_ACCOUNTING_SEMANTICS.to_owned(),
            persistence: ledger_persistence(&shared.ledger).to_owned(),
        },
    )?;
    let initial_job = session_job(&shared, session_id)?;
    if pool_job_fingerprint(&shared, initial_job.challenge.height) != session_fingerprint {
        return Ok(());
    }
    let mut sent_job_id = initial_job.job_id;
    write_frame(&mut stream, &ServerMessage::Job { job: initial_job })?;
    stream.sock.set_read_timeout(Some(POOL_READ_TIMEOUT))?;

    let mut message_count = 0_u64;
    let mut share_rate = ShareRateLimiter::new(Instant::now());
    let mut rejected_share_run = 0_u32;
    let mut frame_reader = FrameReadState::default();
    while !shared.stop.load(Ordering::Acquire) {
        let message = match read_frame_stateful::<_, ClientMessage>(&mut stream, &mut frame_reader)
        {
            Ok(message) => message,
            Err(PoolError::ConnectionClosed) => return Ok(()),
            Err(PoolError::Io(error)) if is_timeout(&error) => {
                // The listener rotates the job as soon as the tip changes.
                // Push the replacement now so miners stop searching a stale
                // parent instead of learning about it only with their next share.
                let job = session_job(&shared, session_id)?;
                if pool_job_fingerprint(&shared, job.challenge.height) != session_fingerprint {
                    return Ok(());
                }
                if job.job_id != sent_job_id {
                    sent_job_id = job.job_id;
                    write_frame(&mut stream, &ServerMessage::Job { job })?;
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        if pool_job_fingerprint(&shared, current_job(&shared)?.challenge.height)
            != session_fingerprint
        {
            return Ok(());
        }
        message_count = message_count
            .checked_add(1)
            .ok_or(PoolError::MessageCountLimit)?;
        if let Err(error) = validate_message_count(message_count) {
            send_error(
                &mut stream,
                "message_count_limit",
                "session message limit exceeded",
            )?;
            return Err(error);
        }
        let (job_id, nonce) = match message {
            ClientMessage::SubmitShare { job_id, nonce } => (job_id, nonce),
            ClientMessage::WorkProgress {
                completed_work,
                search_micros,
            } => {
                record_work_progress(&shared, session_id, completed_work, search_micros)?;
                continue;
            }
            ClientMessage::Hello { .. } => {
                send_error(
                    &mut stream,
                    "unexpected_hello",
                    "hello may only be sent once",
                )?;
                return Err(PoolError::InvalidMessage("duplicate hello".to_owned()));
            }
        };
        // The tip may have changed while this session was blocked waiting for
        // its next frame. Rotate again immediately before classifying work.
        rotate_if_tip_changed(&shared)?;
        let before = session_job(&shared, session_id)?;
        if pool_job_fingerprint(&shared, before.challenge.height) != session_fingerprint {
            return Ok(());
        }
        let result = if share_rate.allow(Instant::now()) {
            match process_share(&shared, session_id, job_id, nonce) {
                Ok(result) => result,
                Err(error) => {
                    // A chain-winning share whose proof worker fails ends up here;
                    // without this line it vanished as a silent disconnect.
                    tracing::warn!(
                        session = session_id,
                        peer = %peer,
                        height = before.challenge.height,
                        nonce,
                        error = %error,
                        "share evaluation failed; closing the miner session"
                    );
                    return Err(error);
                }
            }
        } else {
            retryable_result(&shared, session_id, job_id, nonce, "share_rate_limited")?
        };
        // An accepted share ends the run; stale, duplicate, busy and
        // rate-limited answers leave it as it is.
        rejected_share_run = match result.code.as_str() {
            _ if result.accepted => 0,
            "low_difficulty_share" | "nonce_out_of_range" => rejected_share_run.saturating_add(1),
            _ => rejected_share_run,
        };
        let after = session_job(&shared, session_id)?;
        if pool_job_fingerprint(&shared, after.challenge.height) != session_fingerprint {
            return Ok(());
        }
        if before.job_id != after.job_id || job_id != before.job_id || after.job_id != sent_job_id {
            sent_job_id = after.job_id;
            write_frame(&mut stream, &ServerMessage::Job { job: after })?;
        }
        write_frame(&mut stream, &ServerMessage::ShareResult { result })?;
        if rejected_share_run >= POOL_MAX_CONSECUTIVE_REJECTED_SHARES {
            tracing::info!(
                session = session_id,
                peer = %peer,
                "closing the miner session after repeated rejected shares"
            );
            return Ok(());
        }
    }
    Ok(())
}

fn checked_pool_deadline(now: Instant, duration: Duration) -> Result<Instant, PoolError> {
    now.checked_add(duration).ok_or(PoolError::DeadlineOverflow)
}

struct SessionGuard<'a> {
    ledger: &'a DurableLedger,
    worker_telemetry: &'a Mutex<HashMap<u64, WorkerTelemetry>>,
    /// The pool state, when the pool sets share difficulty per connection.
    vardiff: Option<&'a Mutex<ServerState>>,
    session_id: u64,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        // Before the ledger lets a new connection take over this session, so
        // that connection's mark is the later one.
        if let Some(state) = self.vardiff
            && let Ok(mut state) = state.lock()
            && let Some(session) = state.vardiff.get_mut(&self.session_id)
        {
            session.connected = false;
            session.last_seen = Instant::now();
        }
        let _ = self.ledger.transaction(|ledger| {
            if let Some(session) = ledger.sessions.get_mut(&self.session_id) {
                session.connected = false;
            }
            Ok(())
        });
        if let Ok(mut telemetry) = self.worker_telemetry.lock() {
            telemetry.remove(&self.session_id);
        }
    }
}

fn record_work_progress(
    shared: &SharedServer,
    session_id: u64,
    completed_work: u64,
    search_micros: u64,
) -> Result<(), PoolError> {
    let now = Instant::now();
    let mut telemetry = shared
        .worker_telemetry
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    let (previous_work, previous_micros) = telemetry.get(&session_id).map_or((0, 0), |sample| {
        (sample.completed_work, sample.search_micros)
    });
    let counters_advanced = completed_work >= previous_work && search_micros > previous_micros;
    let (work_delta, micros_delta) = if counters_advanced {
        (
            completed_work.saturating_sub(previous_work),
            search_micros.saturating_sub(previous_micros),
        )
    } else {
        (completed_work, search_micros)
    };
    let work_rate_fw_per_second = if micros_delta == 0 {
        0.0
    } else {
        work_delta as f64 * 1_000_000.0 / micros_delta as f64
    };
    let average_work_rate_fw_per_second = if search_micros == 0 {
        0.0
    } else {
        completed_work as f64 * 1_000_000.0 / search_micros as f64
    };
    telemetry.insert(
        session_id,
        WorkerTelemetry {
            completed_work,
            search_micros,
            work_rate_fw_per_second,
            average_work_rate_fw_per_second,
            updated_at: now,
        },
    );
    Ok(())
}

fn process_share(
    shared: &Arc<SharedServer>,
    session_id: u64,
    job_id: [u8; 32],
    nonce: u64,
) -> Result<PoolShareResult, PoolError> {
    let processing_started = Instant::now();
    // The session's own job for this block, when it has one, and whether the
    // nonce is outside the range the session may submit for its job.
    let (active, own_job, nonce_out_of_range) = {
        let mut state = shared
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let active = Arc::clone(&state.current);
        let mut own_job = None;
        let mut nonce_out_of_range = false;
        if shared.vardiff_share_seconds != 0 {
            own_job = state.session_jobs.get(&session_id).copied();
            match own_job {
                // A session with its own job submits only nonces of its own
                // range. One that does not returns to the minimum share
                // difficulty with the next block.
                Some(job) => {
                    nonce_out_of_range =
                        job_id == job.job_id && !nonce_in_session_range(job.origin, nonce);
                    if nonce_out_of_range && let Some(session) = state.vardiff.get_mut(&session_id)
                    {
                        session.k = 0;
                        session.in_range_run = 0;
                    }
                }
                // Every other session leaves those ranges alone.
                None => {
                    nonce_out_of_range = job_id == active.wire.job_id
                        && state
                            .session_jobs
                            .values()
                            .any(|job| nonce_in_session_range(job.origin, nonce));
                }
            }
        }
        (active, own_job, nonce_out_of_range)
    };
    let (expected_job_id, share_target, share_weight) = match own_job {
        Some(job) => (
            job.job_id,
            job.share_target,
            1_u64.checked_shl(job.k).unwrap_or(u64::MAX),
        ),
        None => (active.wire.job_id, active.wire.share_target, 1),
    };
    if job_id != expected_job_id {
        return rejected_result(shared, session_id, job_id, nonce, "stale_job");
    }
    if nonce_out_of_range {
        return rejected_result(shared, session_id, job_id, nonce, "nonce_out_of_range");
    }
    // The check is the same for every session: it runs on the pool's job for
    // the block, and its digest is then compared with the session's target.
    let evaluation_started = Instant::now();
    let evaluation = match &shared.share_batcher {
        Some(batcher) => {
            let Some(evaluation) = batcher.submit(&shared.stop, Arc::clone(&active), nonce)? else {
                note_vardiff_busy(shared, session_id)?;
                return retryable_result(shared, session_id, job_id, nonce, "verifier_busy");
            };
            verified_production_v4_share(&active.mining.template, evaluation)?
        }
        None => {
            let Some(_verification_permit) = shared.share_verification.acquire(&shared.stop)?
            else {
                note_vardiff_busy(shared, session_id)?;
                return retryable_result(shared, session_id, job_id, nonce, "verifier_busy");
            };
            evaluate_pool_share(shared, &active, nonce)?
        }
    };
    let share_evaluation_seconds = evaluation_started.elapsed().as_secs_f64();
    if evaluation.work_digest > share_target {
        return rejected_result(shared, session_id, job_id, nonce, "low_difficulty_share");
    }
    let block = if let Some(proof) = &evaluation.chain_proof {
        match active.mining.build_block_if_chain_valid(proof) {
            Ok(Some(block)) => Some(block),
            Ok(None) => {
                log_pool_block(&active, nonce, "invalid_chain_proof", None);
                return rejected_result(shared, session_id, job_id, nonce, "invalid_chain_proof");
            }
            Err(error) => {
                log_pool_block(
                    &active,
                    nonce,
                    &format!("verification_error: {error}"),
                    None,
                );
                return Err(error.into());
            }
        }
    } else {
        None
    };

    // Evaluation is intentionally outside the node lock. Recheck the active
    // parent afterwards, then keep the node lock through duplicate reservation
    // (and, for a block, its pending ledger reservation) so P2P cannot advance
    // the tip between those steps.
    let node = shared
        .node
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if node.state.tip() != active.wire.challenge.previous_block {
        if block.is_some() {
            log_pool_block(
                &active,
                nonce,
                "stale_before_reservation",
                Some(node.state.tip()),
            );
        }
        drop(node);
        rotate_if_tip_changed(shared)?;
        return rejected_result(shared, session_id, job_id, nonce, "stale_job");
    }
    // Only valid, current shares consume the bounded duplicate set. Unique
    // low-work or stale nonces cannot force a job-capacity denial of service.
    let nonce_reserved = match reserve_valid_share(&active, nonce)? {
        NonceReservation::Reserved => true,
        NonceReservation::Duplicate => {
            drop(node);
            return rejected_result(shared, session_id, job_id, nonce, "duplicate_share");
        }
        NonceReservation::Full => {
            // The bounded accounting set must never become a consensus-work
            // gate. A chain-valid nonce may bypass a full share ledger and
            // submit its block; successful submission rotates the tip/job.
            if block.is_none() {
                drop(node);
                return rejected_result(shared, session_id, job_id, nonce, "job_share_limit");
            }
            false
        }
    };

    let Some(block) = block else {
        // The share was checked against the current tip above. Persisting its
        // credit rewrites the whole ledger, so do it without the node lock:
        // holding the lock here starved block import under many miners and
        // left the pool mining on stale parents.
        drop(node);
        let session = record_accepted_share(
            &shared.ledger,
            session_id,
            shared.test_credit_atoms_per_share,
            shared.pplns_policy,
            share_target,
        )?;
        shared
            .round_accepted_shares
            .fetch_add(share_weight, Ordering::AcqRel);
        record_vardiff_share(shared, session_id, &active, own_job, nonce)?;
        return Ok(PoolShareResult {
            job_id,
            nonce,
            accepted: true,
            block_accepted: false,
            code: "share_accepted".to_owned(),
            session,
        });
    };

    let block_credit = PoolBlockCredit {
        block_id: block.block_id(),
        parent: block.challenge.previous_block,
        height: block.challenge.height,
        miner_reward_atoms: block
            .coinbase
            .outputs
            .first()
            .ok_or_else(|| PoolError::LedgerCorrupt("pool block has no miner reward".to_owned()))?
            .value,
        share_target,
        block_target: active.wire.challenge.target,
        window_by_work: shared.vardiff_share_seconds != 0,
    };
    reserve_pending_pool_block(
        &shared.ledger,
        session_id,
        block_credit,
        shared.test_credit_atoms_per_share,
        shared.pplns_policy,
    )?;

    // The block's work check can use the pool's own replay of it instead of
    // running it again: that result comes from the evaluation above, never
    // from the block or the miner.
    if let Some(replay) = evaluation.replay {
        node.record_pool_replay(replay);
    }
    // A ProductionV3 proof and side-branch reconstruction can take seconds.
    // Release the shared node before the bounded verifier worker runs; the
    // revision-bound helper rechecks the authoritative chain on commit.
    drop(node);
    let node_submission_started = Instant::now();
    loop {
        match submit_shared_tip_block(&shared.node, (*block).clone(), unix_time_seconds()?) {
            Ok(_) => {
                log_pool_block(&active, nonce, "accepted", None);
                shared.round_accepted_shares.store(0, Ordering::Release);
                break;
            }
            Err(NodeError::StaleBlockAdmission | NodeError::UnknownParent(_)) => {
                log_pool_block(&active, nonce, "stale_at_submission", None);
                discard_pending_pool_block(&shared.ledger, block_credit.block_id)?;
                rotate_if_tip_changed(shared)?;
                return rejected_result(shared, session_id, job_id, nonce, "stale_job");
            }
            Err(NodeError::DuplicateBlock(_)) => {
                log_pool_block(&active, nonce, "duplicate", None);
                shared.round_accepted_shares.store(0, Ordering::Release);
                reconcile_pool_blocks_without_funding(shared, false)?;
                let session = pool_block_session_snapshot(&shared.ledger, block_credit.block_id)?;
                record_vardiff_share(shared, session_id, &active, own_job, nonce)?;
                rotate_if_tip_changed(shared)?;
                return Ok(PoolShareResult {
                    job_id,
                    nonce,
                    accepted: true,
                    block_accepted: true,
                    code: "block_accepted".to_owned(),
                    session,
                });
            }
            // A busy verifier, a work check that cannot run yet, and a halted
            // node are all retried while the block still extends the tip: a
            // found block is never discarded for those reasons.
            Err(
                error @ (NodeError::ProofVerificationQueueFull
                | NodeError::ProofVerificationQueueTimeout
                | NodeError::WorkCheckUnavailable
                | NodeError::WorkCheckPending
                | NodeError::WorkCheckRequired
                | NodeError::WorkRuleHalted),
            ) => {
                if shared.stop.load(Ordering::Acquire) {
                    if nonce_reserved {
                        release_valid_share(&active, nonce)?;
                    }
                    discard_pending_pool_block(&shared.ledger, block_credit.block_id)?;
                    return retryable_result(shared, session_id, job_id, nonce, "verifier_busy");
                }
                let parent_is_current = shared
                    .node
                    .lock()
                    .map_err(|_| PoolError::SharedStatePoisoned)?
                    .state
                    .tip()
                    == active.wire.challenge.previous_block;
                if !parent_is_current {
                    log_pool_block(&active, nonce, "stale_while_verifier_busy", None);
                    discard_pending_pool_block(&shared.ledger, block_credit.block_id)?;
                    rotate_if_tip_changed(shared)?;
                    return rejected_result(shared, session_id, job_id, nonce, "stale_job");
                }
                thread::sleep(pool_block_retry_pause(&error));
            }
            Err(error) if error.client_error().retryable => {
                log_pool_block(&active, nonce, &format!("verifier_busy: {error}"), None);
                if nonce_reserved {
                    release_valid_share(&active, nonce)?;
                }
                discard_pending_pool_block(&shared.ledger, block_credit.block_id)?;
                return retryable_result(shared, session_id, job_id, nonce, "verifier_busy");
            }
            Err(error) => {
                log_pool_block(&active, nonce, &format!("submit_error: {error}"), None);
                reconcile_pool_blocks_without_funding(shared, true)?;
                return Err(PoolError::Node(error));
            }
        }
    }

    let session = finalize_pending_pool_block(
        &shared.ledger,
        block_credit.block_id,
        PoolBlockState::Canonical,
        1,
        shared.bonus_rate_bps(),
    )?;
    let node_submission_seconds = node_submission_started.elapsed().as_secs_f64();
    record_vardiff_share(shared, session_id, &active, own_job, nonce)?;
    rotate_if_tip_changed(shared)?;
    crate::pool_timing::AcceptanceTiming {
        network_id: shared.network_id,
        height: block_credit.height,
        parent: block_credit.parent,
        block_id: block_credit.block_id,
        nonce,
        share_evaluation_seconds,
        node_submission_seconds,
        total_acceptance_seconds: processing_started.elapsed().as_secs_f64(),
    }
    .record();
    if std::env::var("CMFD_DROPOUT_REHEARSAL_TELEMETRY").as_deref() == Ok("1") {
        eprintln!(
            "CMFD_DROPOUT_POOL_ADMISSION {}",
            serde_json::json!({
                "network_id": hex::encode(shared.network_id),
                "height": block_credit.height,
                "block_id": hex::encode(block_credit.block_id),
                "parent": hex::encode(block_credit.parent),
                "nonce": nonce,
                "node_submission_seconds": node_submission_seconds,
            })
        );
    }
    Ok(PoolShareResult {
        job_id,
        nonce,
        accepted: true,
        block_accepted: true,
        code: "block_accepted".to_owned(),
        session,
    })
}

/// Every chain-winning share is rare and valuable; record what happened to it.
fn log_pool_block(active: &ActiveJob, nonce: u64, outcome: &str, node_tip: Option<[u8; 32]>) {
    tracing::warn!(
        height = active.wire.challenge.height,
        parent = %hex::encode(&active.wire.challenge.previous_block[..8]),
        node_tip = %node_tip.map(|tip| hex::encode(&tip[..8])).unwrap_or_default(),
        nonce,
        outcome,
        "pool block candidate"
    );
}

/// How long a found block waits before it is submitted again: briefly for a
/// busy proof queue, longer while the block's work cannot be checked yet.
fn pool_block_retry_pause(error: &NodeError) -> Duration {
    match error {
        NodeError::ProofVerificationQueueFull | NodeError::ProofVerificationQueueTimeout => {
            Duration::from_millis(10)
        }
        _ => Duration::from_millis(250),
    }
}

fn rejected_result(
    shared: &SharedServer,
    session_id: u64,
    job_id: [u8; 32],
    nonce: u64,
    code: &str,
) -> Result<PoolShareResult, PoolError> {
    let session = credit_rejected_share(&shared.ledger, session_id, code == "stale_job")?;
    record_rejected_share_reason(shared, session_id, code)?;
    // One line per rejected share so operators can see why a miner's shares fail.
    tracing::info!(
        session = session_id,
        worker = %session.worker,
        payout = %session.payout,
        job = %hex::encode(&job_id[..8]),
        nonce,
        reason = code,
        "pool share rejected"
    );
    Ok(PoolShareResult {
        job_id,
        nonce,
        accepted: false,
        block_accepted: false,
        code: code.to_owned(),
        session,
    })
}

fn record_rejected_share_reason(
    shared: &SharedServer,
    session_id: u64,
    code: &str,
) -> Result<(), PoolError> {
    let mut reasons = shared
        .rejected_share_reasons
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if reasons.len() >= MAX_REJECTED_SHARE_REASON_SESSIONS && !reasons.contains_key(&session_id) {
        reasons.clear();
    }
    let entry = reasons.entry(session_id).or_default();
    match code {
        "low_difficulty_share" => entry.low_difficulty = entry.low_difficulty.saturating_add(1),
        "duplicate_share" => entry.duplicate = entry.duplicate.saturating_add(1),
        "invalid_chain_proof" => entry.invalid_proof = entry.invalid_proof.saturating_add(1),
        _ => {}
    }
    Ok(())
}

fn retryable_result(
    shared: &SharedServer,
    session_id: u64,
    job_id: [u8; 32],
    nonce: u64,
    code: &str,
) -> Result<PoolShareResult, PoolError> {
    let ledger = shared
        .ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    let session = session_snapshot(
        session_id,
        ledger
            .sessions
            .get(&session_id)
            .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?,
    )?;
    // Miners count these as rejected too. Rate-limited shares are not bounded
    // by the share rate, so they are logged only at debug level.
    if code == "share_rate_limited" {
        tracing::debug!(
            session = session_id,
            worker = %session.worker,
            reason = code,
            retryable = true,
            "pool share rejected"
        );
    } else {
        tracing::info!(
            session = session_id,
            worker = %session.worker,
            payout = %session.payout,
            job = %hex::encode(&job_id[..8]),
            nonce,
            reason = code,
            retryable = true,
            "pool share rejected"
        );
    }
    Ok(PoolShareResult {
        job_id,
        nonce,
        accepted: false,
        block_accepted: false,
        code: code.to_owned(),
        session,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceReservation {
    Reserved,
    Duplicate,
    Full,
}

fn reserve_valid_share(active: &ActiveJob, nonce: u64) -> Result<NonceReservation, PoolError> {
    let mut seen = active
        .seen_nonces
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if seen.contains(&nonce) {
        return Ok(NonceReservation::Duplicate);
    }
    if seen.len() >= POOL_MAX_SHARES_PER_JOB {
        return Ok(NonceReservation::Full);
    }
    seen.insert(nonce);
    Ok(NonceReservation::Reserved)
}

fn release_valid_share(active: &ActiveJob, nonce: u64) -> Result<(), PoolError> {
    active
        .seen_nonces
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?
        .remove(&nonce);
    Ok(())
}

fn rotate_if_tip_changed(shared: &Arc<SharedServer>) -> Result<bool, PoolError> {
    let changed = {
        // Node then pool-state is the only nested lock order in this module.
        // Keep both locks through template capture and installation so no
        // stale job can be published between the two operations.
        let node = shared
            .node
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let tip = node.state.tip();
        let mut state = shared
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if state.current.wire.challenge.previous_block == tip {
            false
        } else {
            let mining = node.build_mining_job(shared.block_destination, unix_time_seconds()?)?;
            debug_assert_eq!(mining.challenge().previous_block, tip);
            let sequence = state.next_job_sequence;
            state.next_job_sequence = state.next_job_sequence.wrapping_add(1);
            let share_target =
                easier_target(shared.configured_share_target, mining.challenge().target);
            let job_nonce = random_nonce()?;
            state.current = Arc::new(ActiveJob {
                wire: PoolJob {
                    job_id: make_job_id(
                        shared.startup_nonce,
                        job_nonce,
                        sequence,
                        mining.challenge(),
                        share_target,
                    ),
                    challenge: *mining.challenge(),
                    share_target,
                },
                mining,
                seen_nonces: Mutex::new(HashSet::new()),
            });
            // Session jobs belong to the block they were made for.
            state.session_jobs.clear();
            true
        }
    };
    if changed {
        // Reconciliation reads blocks and writes the ledger; it runs on the
        // reconcile thread so this caller (listener or share thread) returns
        // to its miners at once.
        shared.reconcile.request()?;
    }
    Ok(changed)
}

/// How the chain currently sees a pool block. A block the node no longer
/// holds is `Unknown` while the chain could still change at its height, and
/// `Orphaned` once it is at or below the prune point or
/// `POOL_LEDGER_RETIRE_CONFIRMATIONS` deep, so a block lost with a dropped
/// branch is retired instead of staying unknown forever.
fn classify_pool_block(
    canonical_confirmations: Option<u64>,
    held_by_node: bool,
    pruned_height: Option<u64>,
    chain_height: u64,
    height: u64,
) -> (PoolBlockState, u64) {
    if let Some(confirmations) = canonical_confirmations {
        (PoolBlockState::Canonical, confirmations)
    } else if held_by_node
        // A prune drops side blocks at or below the prune height, and the
        // active chain there can no longer change.
        || pruned_height.is_some_and(|pruned| height <= pruned)
        || chain_height.saturating_sub(height) >= POOL_LEDGER_RETIRE_CONFIRMATIONS
    {
        (PoolBlockState::Orphaned, 0)
    } else {
        (PoolBlockState::Unknown, 0)
    }
}

fn reconcile_pool_blocks(shared: &SharedServer) -> Result<(), PoolError> {
    reconcile_pool_blocks_with_recovery(shared, false)
}

fn reconcile_pool_blocks_with_recovery(
    shared: &SharedServer,
    recover_missing_pending: bool,
) -> Result<(), PoolError> {
    let mut node = shared
        .node
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    // Funding registered this tick is available to a block maturing this
    // tick. This path also runs for pools without automatic payouts, and
    // `reconcile_pool_payouts` always follows it, so the scan runs once per
    // tick. A failed scan is retried next tick and never stops block
    // reconciliation.
    if let Some(policy) = shared.bonus_policy
        && let Err(error) = credit_bonus_funding(&shared.ledger, &mut node, policy)
    {
        tracing::warn!(%error, "bonus funding scan failed; retrying on the next tick");
    }
    reconcile_pool_blocks_for_node(
        &shared.ledger,
        &node,
        recover_missing_pending,
        shared.bonus_rate_bps(),
    )
}

/// Block reconciliation without the bonus funding scan, for a share thread
/// answering a miner: it reads no block. The tip change it follows queues a
/// full run, scan included, on the reconcile thread.
fn reconcile_pool_blocks_without_funding(
    shared: &SharedServer,
    recover_missing_pending: bool,
) -> Result<(), PoolError> {
    let node = shared
        .node
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    reconcile_pool_blocks_for_node(
        &shared.ledger,
        &node,
        recover_missing_pending,
        shared.bonus_rate_bps(),
    )
}

/// The node's tip and the chain height the ledger last reconciled against,
/// when the node is still below it: after a restart or a fresh sync the node
/// reports fewer confirmations than the ledger has already seen, which is not
/// a reorganization. Reconciliation and payouts wait until it has caught up.
fn node_behind_ledger(ledger: &Ledger, node: &Node) -> Option<(u64, u64)> {
    let tip = node.state.next_height().saturating_sub(1);
    (tip < ledger.observed_chain_height).then_some((tip, ledger.observed_chain_height))
}

/// Registers the sponsor's confirmed transfers into the pool wallet as bonus
/// reserve funding, once per transaction. Each call scans at most
/// `POOL_BONUS_SCAN_BLOCKS_PER_PASS` heights up to the newest height with
/// `POOL_BONUS_FUNDING_CONFIRMATIONS` confirmations and records how far it
/// got; the next call continues from there. A mark whose block left the
/// active chain restarts `COINBASE_MATURITY` heights lower. Without a mark the
/// scan starts at `scan_from_height`, or at the confirmed tip when unset, so
/// transfers sent before the bonus was enabled are only counted when the
/// operator passes their height. Once `POOL_MAX_BONUS_FUNDING_RECORDS`
/// transfers are registered, further ones are logged and skipped. The caller
/// holds the node lock.
fn credit_bonus_funding(
    ledger: &DurableLedger,
    node: &mut Node,
    policy: PoolBonusPolicy,
) -> Result<(), PoolError> {
    let (mark, behind) = {
        let state = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        (state.bonus_scan, node_behind_ledger(&state, node).is_some())
    };
    if behind {
        return Ok(());
    }
    let chain_height = node.state.next_height().saturating_sub(1);
    let Some(confirmed_tip) = chain_height.checked_sub(POOL_BONUS_FUNDING_CONFIRMATIONS - 1) else {
        return Ok(());
    };
    let start = match mark {
        Some(mark) if node.active_block_id_at(mark.height) == Some(mark.block_id) => {
            mark.height.saturating_add(1)
        }
        Some(mark) => mark.height.saturating_sub(COINBASE_MATURITY),
        None => policy.scan_from_height.unwrap_or(confirmed_tip),
    };
    if start > confirmed_tip {
        return Ok(());
    }
    let end = confirmed_tip.min(start.saturating_add(POOL_BONUS_SCAN_BLOCKS_PER_PASS - 1));
    let Some(block_id) = node.active_block_id_at(end) else {
        return Ok(());
    };
    let transfers = node
        .sponsor_transfers_to_wallet(policy.sponsor, start, end)
        .map_err(PoolError::Node)?;
    let (registered, skipped) = ledger.transaction(|ledger| {
        let mut registered = Vec::new();
        let mut skipped = Vec::new();
        for transfer in &transfers {
            if ledger.bonus_funding.contains_key(&transfer.txid) {
                continue;
            }
            // A full record table skips the transfer rather than failing
            // every later scan at the same height; the mark still advances.
            if ledger.bonus_funding.len() >= POOL_MAX_BONUS_FUNDING_RECORDS {
                skipped.push(*transfer);
                continue;
            }
            ledger.bonus_funded_atoms = checked_ledger_add(
                ledger.bonus_funded_atoms,
                transfer.amount_atoms,
                "bonus funded atoms",
            )?;
            ledger.bonus_reserve_atoms = checked_ledger_add(
                ledger.bonus_reserve_atoms,
                transfer.amount_atoms,
                "bonus reserve atoms",
            )?;
            ledger.bonus_funding.insert(
                transfer.txid,
                BonusFundingRecord {
                    height: transfer.height,
                    amount_atoms: transfer.amount_atoms,
                },
            );
            registered.push((*transfer, ledger.bonus_reserve_atoms));
        }
        ledger.bonus_scan = Some(BonusScanMark {
            height: end,
            block_id,
        });
        Ok((registered, skipped))
    })?;
    for (transfer, reserve_atoms) in registered {
        tracing::info!(
            txid = %hex::encode(transfer.txid),
            amount_atoms = transfer.amount_atoms,
            height = transfer.height,
            reserve_atoms,
            "bonus reserve funded"
        );
    }
    for transfer in skipped {
        tracing::warn!(
            txid = %hex::encode(transfer.txid),
            amount_atoms = transfer.amount_atoms,
            height = transfer.height,
            cap = POOL_MAX_BONUS_FUNDING_RECORDS,
            "bonus funding record cap reached; transfer not registered"
        );
    }
    tracing::debug!(
        from_height = start,
        to_height = end,
        transfers = transfers.len(),
        "bonus funding scan"
    );
    Ok(())
}

fn reconcile_pool_blocks_for_node(
    ledger: &DurableLedger,
    node: &Node,
    recover_missing_pending: bool,
    bonus_rate_bps: u16,
) -> Result<(), PoolError> {
    let blocks = {
        let state = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if let Some((tip, seen)) = node_behind_ledger(&state, node) {
            tracing::warn!(
                node_height = tip,
                ledger_height = seen,
                "pool reconciliation deferred until the node catches up with the chain the ledger last saw"
            );
            return Ok(());
        }
        state
            .blocks
            .iter()
            .map(|(block_id, record)| (*block_id, record.height))
            .collect::<Vec<_>>()
    };
    if blocks.is_empty() {
        return Ok(());
    }
    let pruned_height = node.prune_height();
    let chain_height = node.state.next_height().saturating_sub(1);
    let updates = blocks
        .into_iter()
        .map(|(block_id, height)| {
            let (state, confirmations) = classify_pool_block(
                node.active_chain_confirmations(block_id),
                node.contains_block(block_id),
                pruned_height,
                chain_height,
                height,
            );
            (block_id, state, confirmations)
        })
        .collect::<Vec<_>>();
    let (changed, retired) = {
        let ledger = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let changed = updates.iter().any(|(block_id, state, confirmations)| {
            ledger.blocks.get(block_id).is_some_and(|record| {
                if record.state == PoolBlockState::Pending {
                    *state != PoolBlockState::Unknown || recover_missing_pending
                } else {
                    record.state != *state
                        || record.confirmations != *confirmations
                        || payout_protection::backing_changed(
                            &ledger,
                            *block_id,
                            *state,
                            *confirmations,
                        )
                        || (*state == PoolBlockState::Canonical
                            && *confirmations >= COINBASE_MATURITY
                            && ledger
                                .pplns_blocks
                                .get(block_id)
                                .is_some_and(|pplns| !pplns.distributed))
                }
            })
        });
        let retired = if changed {
            settled_pool_records(
                &ledger,
                &updates,
                node.state.next_height().saturating_sub(1),
            )
        } else {
            RetiredPoolRecords::default()
        };
        (changed, retired)
    };
    if !changed {
        return Ok(());
    }
    // The archive is appended before the live ledger forgets a record, so an
    // interruption can only leave a record in both places, never in neither.
    ledger.archive(&retired)?;
    ledger.transaction(|ledger| {
        ledger.observed_chain_height = ledger.observed_chain_height.max(chain_height);
        for (block_id, state, confirmations) in updates {
            let record = *ledger.blocks.get(&block_id).ok_or_else(|| {
                PoolError::LedgerCorrupt("pool block disappeared during reconciliation".to_owned())
            })?;
            if record.state == PoolBlockState::Pending {
                if state == PoolBlockState::Unknown {
                    if recover_missing_pending {
                        ledger.blocks.remove(&block_id);
                        remove_pending_pplns_share(ledger, block_id);
                        ledger.pplns_blocks.remove(&block_id);
                    }
                    continue;
                }
                finalize_pending_block_accounting(ledger, block_id)?;
            }
            let record = ledger.blocks.get_mut(&block_id).ok_or_else(|| {
                PoolError::LedgerCorrupt("pool block disappeared during reconciliation".to_owned())
            })?;
            record.state = state;
            record.confirmations = confirmations;
            if state == PoolBlockState::Canonical && confirmations >= COINBASE_MATURITY {
                distribute_mature_pplns_block(ledger, block_id, bonus_rate_bps)?;
            }
            payout_protection::observe_backing(ledger, node, block_id)?;
        }
        retire_pool_records(ledger, &retired)
    })
}

#[derive(Default)]
struct RetiredPoolRecords {
    blocks: Vec<([u8; 32], BlockRecord, Option<PplnsBlockRecord>)>,
    payout_transactions: Vec<([u8; 32], PayoutTransactionRecord)>,
}

impl RetiredPoolRecords {
    fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.payout_transactions.is_empty()
    }
}

/// One archive line. Identifiers are hex so the file reads without tooling.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ArchivedPoolRecordV1<'a> {
    Block {
        schema: &'static str,
        archived_at_unix_seconds: u64,
        block_id: String,
        record: &'a BlockRecord,
        #[serde(skip_serializing_if = "Option::is_none")]
        pplns: Option<&'a PplnsBlockRecord>,
    },
    PayoutTransaction {
        schema: &'static str,
        archived_at_unix_seconds: u64,
        txid: String,
        record: &'a PayoutTransactionRecord,
    },
}

/// Settled records that may leave the live ledger: canonical blocks whose
/// reward is distributed, orphaned blocks that never distributed, and
/// confirmed payments, each `POOL_LEDGER_RETIRE_CONFIRMATIONS` deep, outside
/// the newest `POOL_LEDGER_LIVE_BLOCKS` blocks, and not referenced by any
/// payout incident. `updates` carries the fresh chain state of every block.
fn settled_pool_records(
    ledger: &Ledger,
    updates: &[([u8; 32], PoolBlockState, u64)],
    chain_height: u64,
) -> RetiredPoolRecords {
    let mut live = ledger
        .blocks
        .iter()
        .filter(|(_, record)| record.state != PoolBlockState::Pending)
        .map(|(block_id, record)| (record.height, *block_id))
        .collect::<Vec<_>>();
    live.sort_unstable_by(|left, right| right.cmp(left));
    live.truncate(POOL_LEDGER_LIVE_BLOCKS);
    let mut retired = RetiredPoolRecords::default();
    for (block_id, state, confirmations) in updates {
        let Some(record) = ledger.blocks.get(block_id) else {
            continue;
        };
        if record.state == PoolBlockState::Pending
            || live.contains(&(record.height, *block_id))
            || payout_protection::references_block(ledger, *block_id)
        {
            continue;
        }
        let pplns = ledger.pplns_blocks.get(block_id);
        let settled = match state {
            PoolBlockState::Canonical => {
                *confirmations >= POOL_LEDGER_RETIRE_CONFIRMATIONS
                    && pplns.is_none_or(|pplns| pplns.distributed)
            }
            PoolBlockState::Orphaned => {
                chain_height.saturating_sub(record.height) >= POOL_LEDGER_RETIRE_CONFIRMATIONS
                    && pplns.is_none_or(|pplns| !pplns.distributed)
            }
            PoolBlockState::Pending | PoolBlockState::Unknown => false,
        };
        if settled {
            retired.blocks.push((*block_id, *record, pplns.cloned()));
        }
    }
    for (txid, record) in &ledger.payout_transactions {
        if record.state == PoolPayoutTransactionState::Confirmed
            && record.confirmations >= POOL_LEDGER_RETIRE_CONFIRMATIONS
            && !payout_protection::references_payout_transaction(ledger, *txid)
        {
            retired.payout_transactions.push((*txid, record.clone()));
        }
    }
    retired
}

/// Removes the retired records from the live ledger, keeping every total they
/// contributed to. Each record is re-checked against the ledger being updated;
/// one that no longer qualifies simply stays live.
fn retire_pool_records(ledger: &mut Ledger, retired: &RetiredPoolRecords) -> Result<(), PoolError> {
    for (block_id, _, _) in &retired.blocks {
        let Some(record) = ledger.blocks.get(block_id).copied() else {
            continue;
        };
        if record.state == PoolBlockState::Pending
            || payout_protection::references_block(ledger, *block_id)
        {
            continue;
        }
        let pplns = ledger
            .pplns_blocks
            .get(block_id)
            .map(|pplns| (pplns.distributed, pplns.operator_fee_atoms));
        match (record.state, pplns) {
            (PoolBlockState::Canonical, Some((true, operator_fee_atoms))) => {
                ledger.archived_operator_fee_atoms = checked_ledger_add(
                    ledger.archived_operator_fee_atoms,
                    operator_fee_atoms,
                    "archived operator fees",
                )?;
                ledger.archived_canonical_blocks =
                    checked_ledger_add(ledger.archived_canonical_blocks, 1, "archived blocks")?;
            }
            (PoolBlockState::Canonical, None) => {
                ledger.archived_canonical_blocks =
                    checked_ledger_add(ledger.archived_canonical_blocks, 1, "archived blocks")?;
            }
            (PoolBlockState::Orphaned, None | Some((false, _))) => {
                ledger.archived_orphaned_blocks =
                    checked_ledger_add(ledger.archived_orphaned_blocks, 1, "archived blocks")?;
            }
            _ => continue,
        }
        ledger.blocks.remove(block_id);
        ledger.pplns_blocks.remove(block_id);
    }
    for (txid, _) in &retired.payout_transactions {
        let Some((payout, amount_atoms)) = ledger
            .payout_transactions
            .get(txid)
            .filter(|record| record.state == PoolPayoutTransactionState::Confirmed)
            .map(|record| (record.payout, record.amount_atoms))
        else {
            continue;
        };
        if payout_protection::references_payout_transaction(ledger, *txid) {
            continue;
        }
        let record = ledger
            .payouts
            .get_mut(&payout)
            .ok_or_else(|| PoolError::LedgerCorrupt("payout identity is missing".to_owned()))?;
        record.settled_atoms =
            checked_ledger_add(record.settled_atoms, amount_atoms, "settled payout")?;
        ledger.payout_transactions.remove(txid);
    }
    Ok(())
}

fn reconcile_pool_payouts(shared: &SharedServer, create_new: bool) -> Result<(), PoolError> {
    let Some(policy) = shared.payout_policy else {
        return Ok(());
    };
    if shared.ledger.faulted.load(Ordering::Acquire) {
        return Err(PoolError::LedgerFaulted);
    }
    // Node -> ledger is the only nested lock order. Hold the node lock through
    // reconciliation, funding checks, signing and submission so a reorg cannot
    // slip between checking backing and creating a payment.
    let mut node = shared
        .node
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    {
        let state = shared
            .ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if let Some((tip, seen)) = node_behind_ledger(&state, &node) {
            tracing::warn!(
                node_height = tip,
                ledger_height = seen,
                "pool payouts deferred until the node catches up with the chain the ledger last saw"
            );
            return Ok(());
        }
    }
    // Sponsor funding was scanned by the block reconciliation every caller
    // runs first, so it already counts as an asset in the funding check.
    reconcile_pool_blocks_for_node(&shared.ledger, &node, true, shared.bonus_rate_bps())?;
    payout_protection::refresh_payment_states(&shared.ledger, &mut node)?;
    payout_protection::check_funding(&shared.ledger, &node, policy.fee_atoms)?;
    payout_protection::auto_resolve(&shared.ledger, &node, policy.fee_atoms)?;
    let records = shared
        .ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?
        .payout_transactions
        .iter()
        .map(|(txid, record)| (*txid, record.clone()))
        .collect::<Vec<_>>();
    let held = {
        let ledger = shared
            .ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        payout_protection::holds(&ledger)
    };
    for (txid, record) in records {
        if record.state != PoolPayoutTransactionState::Prepared || held.blocks(record.payout) {
            continue;
        }
        let submitted = {
            // Serialize the final send decision with all ledger writers. A
            // concurrent persistence failure must not be followed by a send.
            let _ledger = shared
                .ledger
                .writer
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            if shared.ledger.faulted.load(Ordering::Acquire) {
                return Err(PoolError::LedgerFaulted);
            }
            node.submit_transaction(record.transaction.clone())
        };
        match submitted {
            Ok(_) | Err(NodeError::DuplicateMempoolTransaction(_)) => {
                shared.ledger.transaction(|ledger| {
                    ledger
                        .payout_transactions
                        .get_mut(&txid)
                        .ok_or_else(|| PoolError::LedgerCorrupt("payout disappeared".into()))?
                        .state = PoolPayoutTransactionState::Broadcast;
                    Ok(())
                })?;
            }
            Err(
                NodeError::MempoolTransactionLimit
                | NodeError::MempoolByteLimit
                | NodeError::MempoolInputConflict(_)
                | NodeError::Chain(cmfd_consensus::ChainError::ImmatureInput(_)),
            ) => (),
            Err(NodeError::MempoolUnconfirmedInput(_)) => {
                // A previously signed transaction can become valid again on a
                // later reorg. Keep its reservation; never create a replacement.
                payout_protection::missing_funding(&shared.ledger, &node, txid)?;
                return Ok(());
            }
            Err(error) => return Err(PoolError::Node(error)),
        }
    }
    if !create_new {
        return Ok(());
    }

    for _ in 0..POOL_MAX_PAYOUTS_PER_TIP {
        payout_protection::check_funding(&shared.ledger, &node, policy.fee_atoms)?;
        let Some((payout, amount)) = next_payout_candidate(&shared.ledger, policy)? else {
            // No payout waits: a pause is over.
            shared.payout_pause.end();
            break;
        };
        let reserved_inputs = shared
            .ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .payout_transactions
            .values()
            .filter(|record| record.state != PoolPayoutTransactionState::Confirmed)
            .flat_map(|record| record.transaction.inputs.iter().map(|input| input.previous))
            .collect();
        let (transaction, _) = match node.prepare_pool_wallet_payment(
            payout,
            amount,
            policy.fee_atoms,
            &reserved_inputs,
        ) {
            Ok(prepared) => {
                shared.payout_pause.end();
                prepared
            }
            Err(NodeError::WalletFundsVerifying {
                verifying,
                required,
            }) => {
                let validated_height = node.work_validated_height();
                if shared.payout_pause.begin() {
                    tracing::warn!(
                        verifying,
                        required,
                        validated_height = ?validated_height,
                        "pool payouts wait for coins in blocks this node has not finished checking"
                    );
                } else {
                    tracing::debug!(
                        verifying,
                        required,
                        validated_height = ?validated_height,
                        "pool payouts still wait for coins in blocks this node has not finished checking"
                    );
                }
                break;
            }
            Err(
                NodeError::WalletFundsImmature { .. }
                | NodeError::WalletInsufficientFunds { .. }
                | NodeError::WalletInputLimit { .. },
            ) => break,
            Err(error) => return Err(PoolError::Node(error)),
        };
        let txid = transaction.txid();
        // The chain tip the transaction is created at: it is in no block of
        // that chain.
        let created_at = Some(PayoutTransactionLocation {
            height: node.state.next_height().saturating_sub(1),
            block_id: node.state.tip(),
        });
        let journaled = shared.ledger.transaction(|ledger| {
            if payout_available_atoms(ledger, payout)? < amount {
                return Ok(false);
            }
            if ledger.payout_transactions.len() >= POOL_MAX_LEDGER_PAYOUT_TRANSACTIONS {
                return Err(PoolError::LedgerCapacity);
            }
            if ledger
                .payout_transactions
                .insert(
                    txid,
                    PayoutTransactionRecord {
                        payout,
                        amount_atoms: amount,
                        fee_atoms: policy.fee_atoms,
                        transaction: transaction.clone(),
                        state: PoolPayoutTransactionState::Prepared,
                        confirmations: 0,
                        created_at,
                        confirmed_at: None,
                        absent_through: None,
                    },
                )
                .is_some()
            {
                return Err(PoolError::LedgerCorrupt(
                    "payout transaction was journaled twice".to_owned(),
                ));
            }
            Ok(true)
        })?;
        if !journaled {
            continue;
        }
        let submitted = {
            let _ledger = shared
                .ledger
                .writer
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?;
            if shared.ledger.faulted.load(Ordering::Acquire) {
                return Err(PoolError::LedgerFaulted);
            }
            node.submit_transaction(transaction)
        };
        let state = match submitted {
            Ok(_) | Err(NodeError::DuplicateMempoolTransaction(_)) => {
                PoolPayoutTransactionState::Broadcast
            }
            Err(
                NodeError::MempoolTransactionLimit
                | NodeError::MempoolByteLimit
                | NodeError::MempoolInputConflict(_),
            ) => PoolPayoutTransactionState::Prepared,
            Err(NodeError::MempoolUnconfirmedInput(_)) => {
                payout_protection::missing_funding(&shared.ledger, &node, txid)?;
                PoolPayoutTransactionState::Prepared
            }
            Err(error) => return Err(PoolError::Node(error)),
        };
        if state != PoolPayoutTransactionState::Prepared {
            shared.ledger.transaction(|ledger| {
                let record = ledger.payout_transactions.get_mut(&txid).ok_or_else(|| {
                    PoolError::LedgerCorrupt("journaled payout transaction is missing".to_owned())
                })?;
                record.state = state;
                Ok(())
            })?;
        }
    }
    Ok(())
}

fn next_payout_candidate(
    ledger: &DurableLedger,
    policy: PoolPayoutPolicy,
) -> Result<Option<([u8; 32], u64)>, PoolError> {
    let ledger = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    Ok(payout_candidates(&ledger, policy.minimum_payout_atoms)?
        .into_iter()
        .next())
}

/// Every payout the automatic run would make next, in the order it makes
/// them: unheld identities whose unreserved credit reaches the minimum, each
/// paid its whole available amount. The offline status report lists these as
/// a dry run.
fn payout_candidates(
    ledger: &Ledger,
    minimum_payout_atoms: u64,
) -> Result<Vec<([u8; 32], u64)>, PoolError> {
    let totals = payout_transaction_totals(ledger)?;
    let held = payout_protection::holds(ledger);
    let mut candidates = Vec::new();
    for payout in ledger.payouts.keys().copied() {
        if held.blocks(payout) {
            continue;
        }
        let credited = ledger.payouts[&payout].credited_devnet_atoms;
        let reserved = totals.get(&payout).map_or(0, |totals| totals.0);
        let available = credited.checked_sub(reserved).ok_or_else(|| {
            PoolError::LedgerCorrupt("reserved payout exceeds earned credit".to_owned())
        })?;
        if available >= minimum_payout_atoms {
            candidates.push((payout, available));
        }
    }
    Ok(candidates)
}

fn payout_available_atoms(ledger: &Ledger, payout: [u8; 32]) -> Result<u64, PoolError> {
    if payout_protection::holds(ledger).blocks(payout) {
        return Ok(0);
    }
    let record = ledger
        .payouts
        .get(&payout)
        .ok_or_else(|| PoolError::LedgerCorrupt("payout identity is missing".to_owned()))?;
    let credited = record.credited_devnet_atoms;
    let reserved = ledger
        .payout_transactions
        .values()
        .filter(|record| record.payout == payout && record.state.reserves_credit())
        .try_fold(record.settled_atoms, |total, record| {
            checked_ledger_add(total, record.amount_atoms, "reserved payout")
        })?;
    credited
        .checked_sub(reserved)
        .ok_or_else(|| PoolError::LedgerCorrupt("reserved payout exceeds earned credit".to_owned()))
}

fn payout_transaction_totals(ledger: &Ledger) -> Result<BTreeMap<[u8; 32], (u64, u64)>, PoolError> {
    let mut totals = BTreeMap::<[u8; 32], (u64, u64)>::new();
    for record in ledger.payout_transactions.values() {
        let entry = totals.entry(record.payout).or_default();
        if record.state.reserves_credit() {
            entry.0 = checked_ledger_add(entry.0, record.amount_atoms, "reserved payout")?;
        }
        if record.state == PoolPayoutTransactionState::Confirmed {
            entry.1 = checked_ledger_add(entry.1, record.amount_atoms, "confirmed payout")?;
        }
    }
    for (payout, record) in &ledger.payouts {
        if record.settled_atoms != 0 {
            let entry = totals.entry(*payout).or_default();
            entry.0 = checked_ledger_add(entry.0, record.settled_atoms, "settled payout")?;
            entry.1 = checked_ledger_add(entry.1, record.settled_atoms, "settled payout")?;
        }
    }
    Ok(totals)
}

fn current_job(shared: &SharedServer) -> Result<PoolJob, PoolError> {
    Ok(shared
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?
        .current
        .wire
        .clone())
}

/// Whether `nonce` is in the session nonce range that starts at `origin`. The
/// range wraps past the largest nonce.
fn nonce_in_session_range(origin: u64, nonce: u64) -> bool {
    nonce.wrapping_sub(origin) < POOL_SESSION_NONCE_RANGE
}

/// Whether the session nonce ranges that start at `first` and `second` share
/// a nonce.
fn session_nonce_ranges_overlap(first: u64, second: u64) -> bool {
    nonce_in_session_range(first, second) || nonce_in_session_range(second, first)
}

/// The job `session_id` works on. That is the pool's current job unless the
/// pool sets share difficulty per connection and the session's level is above
/// the minimum; such a session gets its own job id and share target for the
/// same block, and its own nonce range.
///
/// A session's level is decided once per block, with the first job built for
/// it after the tip changed. Later calls for the block return the same job, so
/// a share target never changes inside a block and a session that reconnects
/// continues with the job it had.
fn session_job(shared: &SharedServer, session_id: u64) -> Result<PoolJob, PoolError> {
    let mut state = shared
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    let mut job = state.current.wire.clone();
    if shared.vardiff_share_seconds == 0 {
        return Ok(job);
    }
    let state = &mut *state;
    if !state.session_jobs.contains_key(&session_id)
        && let Some(session) = state.vardiff.get_mut(&session_id)
        && session.decided_for != job.job_id
    {
        let k = session.retarget(
            Instant::now(),
            shared.vardiff_share_seconds,
            target_work(job.share_target)?,
            vardiff_k_max(job.share_target, job.challenge.target)?,
            session.eligible(),
        );
        session.decided_for = job.job_id;
        if k > 0 {
            let share_target = vardiff_target(job.share_target, k);
            let sequence = state.next_job_sequence;
            state.next_job_sequence = state.next_job_sequence.wrapping_add(1);
            // Minted like the pool's job, with the session's target. The job
            // id sets the session's nonce origin; another id is drawn until
            // the range from that origin shares no nonce with another
            // session's range.
            let (job_id, origin) = loop {
                let job_id = make_job_id(
                    shared.startup_nonce,
                    random_nonce()?,
                    sequence,
                    &job.challenge,
                    share_target,
                );
                let origin = pool_nonce_origin(job_id, session_id);
                if !state
                    .session_jobs
                    .values()
                    .any(|other| session_nonce_ranges_overlap(other.origin, origin))
                {
                    break (job_id, origin);
                }
            };
            state.session_jobs.insert(
                session_id,
                SessionJob {
                    job_id,
                    share_target,
                    k,
                    origin,
                },
            );
        }
    }
    if let Some(session) = state.session_jobs.get(&session_id) {
        job.job_id = session.job_id;
        job.share_target = session.share_target;
    }
    Ok(job)
}

/// Marks a returning session's share difficulty measurement as connected. A
/// session that was away for no longer than the share interval continues at
/// its level with the shares measured so far. After a longer absence its
/// level is the minimum again and it is measured from now on; the count of
/// shares in its own nonce range stays.
fn vardiff_session_connected(shared: &SharedServer, session_id: u64) -> Result<(), PoolError> {
    if shared.vardiff_share_seconds == 0 {
        return Ok(());
    }
    let now = Instant::now();
    let mut state = shared
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if let Some(session) = state.vardiff.get_mut(&session_id) {
        session.connected = true;
        if now.saturating_duration_since(session.last_seen)
            > Duration::from_secs(shared.vardiff_share_seconds)
        {
            session.k = 0;
            session.restart_window(now);
        }
    }
    Ok(())
}

/// Records that a share of the session was answered as busy.
fn note_vardiff_busy(shared: &SharedServer, session_id: u64) -> Result<(), PoolError> {
    if shared.vardiff_share_seconds == 0 {
        return Ok(());
    }
    let mut state = shared
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if let Some(session) = state.vardiff.get_mut(&session_id) {
        session.note_busy();
    }
    Ok(())
}

/// Counts an accepted share toward its session's share difficulty
/// measurement. `own_job` is the session's own job for the block, when it
/// has one.
///
/// A session is measured from its first accepted share. When
/// `POOL_MAX_VARDIFF_SESSIONS` are measured already, the one that has been
/// disconnected the longest makes room; when all of them are connected the
/// new session is not measured and stays at the minimum share difficulty.
fn record_vardiff_share(
    shared: &SharedServer,
    session_id: u64,
    active: &ActiveJob,
    own_job: Option<SessionJob>,
    nonce: u64,
) -> Result<(), PoolError> {
    if shared.vardiff_share_seconds == 0 {
        return Ok(());
    }
    let (share_target, origin) = match own_job {
        Some(job) => (job.share_target, job.origin),
        None => (
            active.wire.share_target,
            pool_nonce_origin(active.wire.job_id, session_id),
        ),
    };
    let work = target_work(share_target)?;
    let now = Instant::now();
    let mut state = shared
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if !state.vardiff.contains_key(&session_id) {
        if state.vardiff.len() >= POOL_MAX_VARDIFF_SESSIONS {
            let Some(longest_away) = state
                .vardiff
                .iter()
                .filter(|(_, session)| !session.connected)
                .min_by_key(|(_, session)| session.last_seen)
                .map(|(id, _)| *id)
            else {
                return Ok(());
            };
            state.vardiff.remove(&longest_away);
        }
        state
            .vardiff
            .insert(session_id, SessionVardiff::new(now, active.wire.job_id));
    }
    if let Some(session) = state.vardiff.get_mut(&session_id) {
        session.record_share(now, work, nonce_in_session_range(origin, nonce));
    }
    Ok(())
}

/// Use the identity of the job being offered on the pool wire. The upgraded
/// node and ledger keep the fork identity, but pre-activation mining jobs still
/// use the predecessor rules and must remain reachable by existing miners.
fn pool_job_fingerprint(shared: &SharedServer, height: u64) -> [u8; 32] {
    pool_fingerprint_at_height(shared.network_id, shared.consensus_fingerprint, height)
}

fn pool_fingerprint_at_height(
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    height: u64,
) -> [u8; 32] {
    #[cfg(feature = "compact-mainnet")]
    {
        use cmfd_consensus::compact_mainnet_fork::CompactMainnetForkIdentity;
        let fork = CompactMainnetForkIdentity::pinned();
        if network_id == fork.network_id
            && consensus_fingerprint == fork.fingerprint()
            && height < fork.activation_height
        {
            return fork.predecessor_fingerprint;
        }
    }
    let _ = (network_id, height);
    consensus_fingerprint
}

/// Registers a connection's session and returns its session ID.
///
/// A disconnected session with the same worker and payout is reconnected and
/// keeps its counters, so a miner that reconnects, or opens a short separate
/// session per card for a developer fee as some miners do, does not add a
/// session record each time. Only when no such session exists is `session_id`
/// inserted as a new record.
fn register_session(
    ledger: &DurableLedger,
    session_id: u64,
    worker: String,
    payout: [u8; 32],
) -> Result<u64, PoolError> {
    ledger.transaction(|ledger| {
        let reusable = ledger.sessions.iter().rev().find_map(|(id, session)| {
            (!session.connected && session.worker == worker && session.payout == payout)
                .then_some(*id)
        });
        if let Some(existing) = reusable {
            if let Some(session) = ledger.sessions.get_mut(&existing) {
                session.connected = true;
            }
            ledger.payouts.entry(payout).or_default().last_session_id = existing;
            return Ok(existing);
        }
        while ledger.sessions.len() >= POOL_MAX_LEDGER_SESSIONS {
            let inactive = ledger
                .sessions
                .iter()
                .find_map(|(id, session)| (!session.connected).then_some(*id))
                .ok_or(PoolError::LedgerCapacity)?;
            ledger.sessions.remove(&inactive);
        }
        if !ledger.payouts.contains_key(&payout) && ledger.payouts.len() >= POOL_MAX_LEDGER_PAYOUTS
        {
            return Err(PoolError::LedgerCapacity);
        }
        ledger.sessions.insert(
            session_id,
            SessionRecord {
                connected: true,
                worker,
                payout,
                accepted_shares: 0,
                rejected_shares: 0,
                stale_shares: 0,
                pool_blocks: 0,
                credited_devnet_atoms: 0,
            },
        );
        ledger.payouts.entry(payout).or_default().last_session_id = session_id;
        Ok(session_id)
    })
}

#[derive(Debug, Clone, Copy)]
struct PoolBlockCredit {
    block_id: [u8; 32],
    parent: [u8; 32],
    height: u64,
    miner_reward_atoms: u64,
    share_target: [u8; 32],
    block_target: [u8; 32],
    /// Sessions may have different share targets: an automatic PPLNS window
    /// is then measured by the work of the retained shares.
    window_by_work: bool,
}

fn record_accepted_share(
    ledger: &DurableLedger,
    session_id: u64,
    legacy_atoms: u64,
    pplns_policy: Option<PoolPplnsPolicy>,
    share_target: [u8; 32],
) -> Result<PoolSessionStats, PoolError> {
    ledger.transaction(|ledger| {
        if pplns_policy.is_some() {
            append_pplns_share(ledger, session_id, share_target)?;
            apply_accepted_share_credit(ledger, session_id, 0, false)?;
        } else {
            apply_accepted_share_credit(ledger, session_id, legacy_atoms, false)?;
        }
        session_snapshot(
            session_id,
            ledger.sessions.get(&session_id).expect("checked above"),
        )
    })
}

#[cfg(test)]
fn credit_accepted_share(
    ledger: &DurableLedger,
    session_id: u64,
    atoms: u64,
) -> Result<PoolSessionStats, PoolError> {
    ledger.transaction(|ledger| {
        apply_accepted_share_credit(ledger, session_id, atoms, false)?;
        session_snapshot(
            session_id,
            ledger.sessions.get(&session_id).expect("checked above"),
        )
    })
}

fn reserve_pending_pool_block(
    ledger: &DurableLedger,
    session_id: u64,
    block: PoolBlockCredit,
    atoms: u64,
    pplns_policy: Option<PoolPplnsPolicy>,
) -> Result<(), PoolError> {
    ledger.transaction(|ledger| {
        let payout = ledger
            .sessions
            .get(&session_id)
            .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?
            .payout;
        if ledger.blocks.len() >= POOL_MAX_LEDGER_BLOCKS {
            return Err(PoolError::LedgerCapacity);
        }
        if ledger
            .blocks
            .insert(
                block.block_id,
                BlockRecord {
                    parent: block.parent,
                    height: block.height,
                    session_id,
                    payout,
                    atoms: if pplns_policy.is_some() { 0 } else { atoms },
                    state: PoolBlockState::Pending,
                    confirmations: 0,
                },
            )
            .is_some()
        {
            return Err(PoolError::LedgerCorrupt(
                "pool block was reserved twice".to_owned(),
            ));
        }
        if let Some(policy) = pplns_policy {
            let operator_fee_atoms =
                operator_fee_atoms(block.miner_reward_atoms, policy.operator_fee_bps);
            let distributable_atoms = block
                .miner_reward_atoms
                .checked_sub(operator_fee_atoms)
                .ok_or_else(|| {
                    PoolError::LedgerCorrupt("operator fee exceeds reward".to_owned())
                })?;
            let configured_window_shares = if block.window_by_work && policy.window_shares == 0 {
                pplns_window_shares_by_work(&ledger.pplns_shares, target_work(block.block_target)?)?
            } else {
                effective_pplns_window_shares(policy, block.block_target, block.share_target)?
            };
            let share_work = encode_work(target_work(block.share_target)?);
            append_pplns_share_work(ledger, session_id, share_work.clone(), Some(block.block_id))?;
            let (window_share_count, window_work, allocations) = pplns_allocations(
                &ledger.pplns_shares,
                configured_window_shares,
                distributable_atoms,
            )?;
            if ledger
                .pplns_blocks
                .insert(
                    block.block_id,
                    PplnsBlockRecord {
                        miner_reward_atoms: block.miner_reward_atoms,
                        operator_fee_bps: policy.operator_fee_bps,
                        share_work,
                        window_target_work: encode_work(target_work(block.block_target)?),
                        configured_window_shares,
                        operator_fee_atoms,
                        distributable_atoms,
                        window_share_count,
                        window_work: encode_work(window_work),
                        allocations,
                        distributed: false,
                        last_backing_mature: None,
                        bonus_rate_bps: 0,
                        bonus_atoms: 0,
                    },
                )
                .is_some()
            {
                return Err(PoolError::LedgerCorrupt(
                    "pool PPLNS block was reserved twice".to_owned(),
                ));
            }
        }
        Ok(())
    })
}

fn discard_pending_pool_block(ledger: &DurableLedger, block_id: [u8; 32]) -> Result<(), PoolError> {
    ledger.transaction(|ledger| {
        if ledger
            .blocks
            .get(&block_id)
            .is_some_and(|record| record.state == PoolBlockState::Pending)
        {
            ledger.blocks.remove(&block_id);
            remove_pending_pplns_share(ledger, block_id);
            ledger.pplns_blocks.remove(&block_id);
        }
        Ok(())
    })
}

fn finalize_pending_pool_block(
    ledger: &DurableLedger,
    block_id: [u8; 32],
    state: PoolBlockState,
    confirmations: u64,
    bonus_rate_bps: u16,
) -> Result<PoolSessionStats, PoolError> {
    if matches!(state, PoolBlockState::Pending | PoolBlockState::Unknown) {
        return Err(PoolError::LedgerCorrupt(
            "pool block cannot be finalized into an unresolved state".to_owned(),
        ));
    }
    ledger.transaction(|ledger| {
        let record = *ledger
            .blocks
            .get(&block_id)
            .ok_or_else(|| PoolError::LedgerCorrupt("pending pool block is missing".to_owned()))?;
        if record.state == PoolBlockState::Pending {
            finalize_pending_block_accounting(ledger, block_id)?;
        }
        let stored = ledger
            .blocks
            .get_mut(&block_id)
            .ok_or_else(|| PoolError::LedgerCorrupt("pending pool block is missing".to_owned()))?;
        stored.state = state;
        stored.confirmations = confirmations;
        if state == PoolBlockState::Canonical && confirmations >= COINBASE_MATURITY {
            distribute_mature_pplns_block(ledger, block_id, bonus_rate_bps)?;
        }
        session_snapshot(
            record.session_id,
            ledger
                .sessions
                .get(&record.session_id)
                .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?,
        )
    })
}

fn pool_block_session_snapshot(
    ledger: &DurableLedger,
    block_id: [u8; 32],
) -> Result<PoolSessionStats, PoolError> {
    let ledger = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    let record = ledger
        .blocks
        .get(&block_id)
        .ok_or_else(|| PoolError::LedgerCorrupt("pool block is missing".to_owned()))?;
    if record.state == PoolBlockState::Pending {
        return Err(PoolError::LedgerCorrupt(
            "duplicate pool block did not resolve".to_owned(),
        ));
    }
    session_snapshot(
        record.session_id,
        ledger
            .sessions
            .get(&record.session_id)
            .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?,
    )
}

fn target_work(target: [u8; 32]) -> Result<U512, PoolError> {
    block_work(target).map_err(|error| PoolError::PplnsWork(error.to_string()))
}

/// `work` as a float for rate estimates; exact below 2^53.
fn work_as_f64(work: U512) -> f64 {
    let shift = work.bits().saturating_sub(64);
    (work >> shift).low_u64() as f64 * 2_f64.powi(shift as i32)
}

/// `target` shifted right `k` bits: shares with about `2^k` times its work.
fn vardiff_target(target: [u8; 32], k: u32) -> [u8; 32] {
    let shifted = U512::from_big_endian(&target) >> k;
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&shifted.to_big_endian()[32..]);
    bytes
}

/// Highest share difficulty level a session may have for a block: the largest
/// `k` whose share work stays at or below 1/32 of the block's work and whose
/// target is not harder than the chain target; zero when no level qualifies.
fn vardiff_k_max(floor_target: [u8; 32], chain_target: [u8; 32]) -> Result<u32, PoolError> {
    let floor_work = target_work(floor_target)?;
    let limit = target_work(chain_target)? / U512::from(POOL_VARDIFF_MIN_SHARES_PER_BLOCK);
    let mut k = 0;
    while k < 255
        && (floor_work << (k + 1)) <= limit
        && vardiff_target(floor_target, k + 1) >= chain_target
    {
        k += 1;
    }
    Ok(k)
}

fn encode_work(work: U512) -> Vec<u8> {
    work.to_big_endian().to_vec()
}

fn decode_work(bytes: &[u8], label: &str) -> Result<U512, PoolError> {
    if bytes.len() != 64 {
        return Err(PoolError::LedgerCorrupt(format!(
            "{label} must contain exactly 64 bytes"
        )));
    }
    let work = U512::from_big_endian(bytes);
    if work.is_zero() {
        return Err(PoolError::LedgerCorrupt(format!("{label} is zero")));
    }
    Ok(work)
}

fn effective_pplns_window_shares(
    policy: PoolPplnsPolicy,
    block_target: [u8; 32],
    share_target: [u8; 32],
) -> Result<usize, PoolError> {
    if policy.window_shares != 0 {
        return Ok(policy.window_shares);
    }
    let block_work = target_work(block_target)?;
    let share_work = target_work(share_target)?;
    let expected = (block_work + share_work - U512::one()) / share_work;
    if expected.is_zero() || expected > U512::from(POOL_MAX_PPLNS_WINDOW_SHARES) {
        return Err(PoolError::InvalidPplnsWindow);
    }
    Ok(expected.low_u64() as usize)
}

/// Window count for a block when shares carry different work, taken before
/// the finder's share is recorded: the newest recorded shares whose work
/// first adds up to `block_work`. The finder's share then takes one place in
/// the window. When all recorded shares hold less than `block_work`, the
/// window is all of them and the finder's share.
fn pplns_window_shares_by_work(
    shares: &VecDeque<PplnsShareRecord>,
    block_work: U512,
) -> Result<usize, PoolError> {
    let mut window_work = U512::zero();
    for (index, share) in shares.iter().rev().enumerate() {
        window_work = window_work.saturating_add(decode_work(&share.work, "PPLNS share work")?);
        if window_work >= block_work {
            return Ok((index + 1).min(POOL_MAX_PPLNS_WINDOW_SHARES));
        }
    }
    Ok((shares.len() + 1).min(POOL_MAX_PPLNS_WINDOW_SHARES))
}

/// Shares at `share_target` expected per block at `block_target`, rounded up;
/// the dashboard's round-effort denominator.
fn expected_shares_per_block(
    block_target: [u8; 32],
    share_target: [u8; 32],
) -> Result<u64, PoolError> {
    let block_work = target_work(block_target)?;
    let share_work = target_work(share_target)?;
    let expected = (block_work + share_work - U512::one()) / share_work;
    Ok(if expected > U512::from(u64::MAX) {
        u64::MAX
    } else {
        expected.low_u64()
    })
}

fn operator_fee_atoms(reward_atoms: u64, operator_fee_bps: u16) -> u64 {
    (u128::from(reward_atoms) * u128::from(operator_fee_bps) / 10_000) as u64
}

fn append_pplns_share(
    ledger: &mut Ledger,
    session_id: u64,
    share_target: [u8; 32],
) -> Result<(), PoolError> {
    append_pplns_share_work(
        ledger,
        session_id,
        encode_work(target_work(share_target)?),
        None,
    )
}

fn append_pplns_share_work(
    ledger: &mut Ledger,
    session_id: u64,
    work: Vec<u8>,
    pending_block_id: Option<[u8; 32]>,
) -> Result<(), PoolError> {
    decode_work(&work, "PPLNS share work")?;
    let session = ledger
        .sessions
        .get(&session_id)
        .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?;
    ledger.pplns_shares.push_back(PplnsShareRecord {
        session_id,
        payout: session.payout,
        worker: session.worker.clone(),
        work,
        pending_block_id,
    });
    while ledger.pplns_shares.len() > POOL_MAX_PPLNS_WINDOW_SHARES {
        ledger.pplns_shares.pop_front();
    }
    Ok(())
}

fn remove_pending_pplns_share(ledger: &mut Ledger, block_id: [u8; 32]) {
    ledger
        .pplns_shares
        .retain(|share| share.pending_block_id != Some(block_id));
}

fn pplns_allocations(
    shares: &VecDeque<PplnsShareRecord>,
    window_shares: usize,
    distributable_atoms: u64,
) -> Result<(usize, U512, Vec<PplnsAllocationRecord>), PoolError> {
    let selected = shares.iter().rev().take(window_shares).collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(PoolError::LedgerCorrupt(
            "PPLNS block has no accepted shares".to_owned(),
        ));
    }
    let mut weights = BTreeMap::<[u8; 32], BTreeMap<u64, U512>>::new();
    let mut workers = BTreeMap::<u64, String>::new();
    let mut total_work = U512::zero();
    for share in &selected {
        let work = decode_work(&share.work, "PPLNS share work")?;
        total_work = total_work
            .checked_add(work)
            .ok_or_else(|| PoolError::LedgerCorrupt("PPLNS window work overflow".to_owned()))?;
        let weight = weights
            .entry(share.payout)
            .or_default()
            .entry(share.session_id)
            .or_default();
        *weight = weight.checked_add(work).ok_or_else(|| {
            PoolError::LedgerCorrupt("PPLNS participant work overflow".to_owned())
        })?;
        if !share.worker.is_empty() {
            match workers.entry(share.session_id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(share.worker.clone());
                }
                std::collections::btree_map::Entry::Occupied(entry)
                    if entry.get() != &share.worker =>
                {
                    return Err(PoolError::LedgerCorrupt(
                        "PPLNS session worker changed inside the share window".to_owned(),
                    ));
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
        }
    }
    if distributable_atoms == 0 {
        return Ok((selected.len(), total_work, Vec::new()));
    }

    let mut payout_candidates = weights
        .iter()
        .map(|(payout, sessions)| {
            let payout_work = sessions.values().try_fold(U512::zero(), |total, work| {
                total.checked_add(*work).ok_or_else(|| {
                    PoolError::LedgerCorrupt("PPLNS payout work overflow".to_owned())
                })
            })?;
            let weighted_reward = U512::from(distributable_atoms) * payout_work;
            let atoms = (weighted_reward / total_work).low_u64();
            let remainder = weighted_reward % total_work;
            Ok::<_, PoolError>((*payout, payout_work, atoms, remainder))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let allocated = payout_candidates
        .iter()
        .try_fold(0_u64, |total, candidate| {
            checked_ledger_add(total, candidate.2, "PPLNS rounded allocation")
        })?;
    let remainder_atoms = distributable_atoms.checked_sub(allocated).ok_or_else(|| {
        PoolError::LedgerCorrupt("PPLNS rounded allocation exceeds reward".to_owned())
    })? as usize;
    payout_candidates
        .sort_by(|left, right| right.3.cmp(&left.3).then_with(|| left.0.cmp(&right.0)));
    if remainder_atoms > payout_candidates.len() {
        return Err(PoolError::LedgerCorrupt(
            "PPLNS remainder exceeds payout count".to_owned(),
        ));
    }
    for candidate in payout_candidates.iter_mut().take(remainder_atoms) {
        candidate.2 = checked_ledger_add(candidate.2, 1, "PPLNS remainder allocation")?;
    }
    let mut allocations = Vec::new();
    for (payout, payout_work, payout_atoms, _) in payout_candidates {
        if payout_atoms == 0 {
            continue;
        }
        let sessions = &weights[&payout];
        let mut session_candidates = sessions
            .iter()
            .map(|(session_id, work)| {
                let weighted_reward = U512::from(payout_atoms) * *work;
                (
                    *session_id,
                    (weighted_reward / payout_work).low_u64(),
                    weighted_reward % payout_work,
                )
            })
            .collect::<Vec<_>>();
        let session_allocated = session_candidates
            .iter()
            .try_fold(0_u64, |total, candidate| {
                checked_ledger_add(total, candidate.1, "PPLNS session allocation")
            })?;
        let session_remainder = payout_atoms.checked_sub(session_allocated).ok_or_else(|| {
            PoolError::LedgerCorrupt("PPLNS session allocation exceeds payout".to_owned())
        })? as usize;
        session_candidates
            .sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)));
        if session_remainder > session_candidates.len() {
            return Err(PoolError::LedgerCorrupt(
                "PPLNS remainder exceeds session count".to_owned(),
            ));
        }
        for candidate in session_candidates.iter_mut().take(session_remainder) {
            candidate.1 = checked_ledger_add(candidate.1, 1, "PPLNS session remainder")?;
        }
        allocations.extend(
            session_candidates
                .into_iter()
                .filter_map(|(session_id, atoms, _)| {
                    (atoms != 0).then_some(PplnsAllocationRecord {
                        session_id,
                        payout,
                        worker: workers.get(&session_id).cloned().unwrap_or_default(),
                        atoms,
                    })
                }),
        );
    }
    allocations.sort_by_key(|allocation| (allocation.payout, allocation.session_id));
    Ok((selected.len(), total_work, allocations))
}

fn finalize_pending_block_accounting(
    ledger: &mut Ledger,
    block_id: [u8; 32],
) -> Result<(), PoolError> {
    let block = *ledger
        .blocks
        .get(&block_id)
        .ok_or_else(|| PoolError::LedgerCorrupt("pending pool block is missing".to_owned()))?;
    let Some(pplns) = ledger.pplns_blocks.get(&block_id) else {
        return apply_accepted_share_credit(ledger, block.session_id, block.atoms, true);
    };
    if pplns.window_share_count == 0 {
        return Err(PoolError::LedgerCorrupt(
            "pending PPLNS block has no frozen share window".to_owned(),
        ));
    }
    if let Some(share) = ledger
        .pplns_shares
        .iter_mut()
        .find(|share| share.pending_block_id == Some(block_id))
    {
        share.pending_block_id = None;
    } else if block.state == PoolBlockState::Pending {
        return Err(PoolError::LedgerCorrupt(
            "pending PPLNS block share is missing".to_owned(),
        ));
    }
    apply_accepted_share_credit(ledger, block.session_id, 0, true)?;
    Ok(())
}

/// Credits a mature block's frozen allocations, plus `bonus_rate_bps` of each
/// from the bonus reserve while it lasts. The operator fee never applies to
/// the bonus; with a zero rate or an empty reserve the ledger changes exactly
/// as it did without a bonus policy.
fn distribute_mature_pplns_block(
    ledger: &mut Ledger,
    block_id: [u8; 32],
    bonus_rate_bps: u16,
) -> Result<(), PoolError> {
    let Some(pplns) = ledger.pplns_blocks.get(&block_id) else {
        return Ok(());
    };
    if pplns.distributed {
        return Ok(());
    }
    if pplns.window_share_count == 0 {
        return Err(PoolError::LedgerCorrupt(
            "mature PPLNS block has no frozen share window".to_owned(),
        ));
    }
    let operator_fee = pplns.operator_fee_atoms;
    let distributable = pplns.distributable_atoms;
    let allocations = pplns.allocations.clone();
    let bonuses = bonus_split(
        &allocations
            .iter()
            .map(|allocation| allocation.atoms)
            .collect::<Vec<_>>(),
        bonus_rate_bps,
        ledger.bonus_reserve_atoms,
    );
    let bonus_total = bonuses.iter().try_fold(0_u64, |total, bonus| {
        checked_ledger_add(total, *bonus, "bonus total")
    })?;
    let credited_at = unix_time_seconds()?;
    ledger.operator_fee_atoms = checked_ledger_add(
        ledger.operator_fee_atoms,
        operator_fee,
        "operator fee atoms",
    )?;
    ledger.credited_devnet_atoms = checked_ledger_add(
        ledger.credited_devnet_atoms,
        distributable,
        "PPLNS credited atoms",
    )?;
    if bonus_total != 0 {
        ledger.credited_devnet_atoms = checked_ledger_add(
            ledger.credited_devnet_atoms,
            bonus_total,
            "bonus credited atoms",
        )?;
        ledger.bonus_credited_atoms = checked_ledger_add(
            ledger.bonus_credited_atoms,
            bonus_total,
            "bonus credited atoms",
        )?;
        ledger.bonus_reserve_atoms = ledger
            .bonus_reserve_atoms
            .checked_sub(bonus_total)
            .ok_or_else(|| PoolError::LedgerCorrupt("bonus reserve underflow".to_owned()))?;
    }
    for (allocation, bonus) in allocations.into_iter().zip(bonuses) {
        let atoms = checked_ledger_add(allocation.atoms, bonus, "PPLNS credit with bonus")?;
        if let Some(session) = ledger.sessions.get_mut(&allocation.session_id)
            && session.payout == allocation.payout
        {
            session.credited_devnet_atoms =
                checked_ledger_add(session.credited_devnet_atoms, atoms, "session PPLNS credit")?;
        }
        let payout = ledger.payouts.entry(allocation.payout).or_default();
        if ledger.sessions.contains_key(&allocation.session_id) {
            payout.last_session_id = allocation.session_id;
        }
        payout.credited_devnet_atoms =
            checked_ledger_add(payout.credited_devnet_atoms, atoms, "payout PPLNS credit")?;
        payout.bonus_atoms = checked_ledger_add(payout.bonus_atoms, bonus, "payout bonus")?;
        record_earning_at(
            ledger,
            allocation.session_id,
            allocation.payout,
            allocation.worker,
            atoms,
            credited_at,
        )?;
    }
    let pplns = ledger
        .pplns_blocks
        .get_mut(&block_id)
        .expect("checked above");
    pplns.distributed = true;
    if bonus_total != 0 {
        pplns.bonus_rate_bps = bonus_rate_bps;
        pplns.bonus_atoms = bonus_total;
    }
    Ok(())
}

/// Bonus atoms per allocation: `rate_bps` of each, floored. When the reserve
/// cannot cover the total, each bonus is scaled by `available / total` and
/// the atoms lost to flooring go one each to the largest fractional
/// remainders (ties in allocation order), so the sum is exactly `available`.
fn bonus_split(allocations: &[u64], rate_bps: u16, reserve_atoms: u64) -> Vec<u64> {
    let wants = allocations
        .iter()
        .map(|atoms| u128::from(*atoms) * u128::from(rate_bps) / 10_000)
        .collect::<Vec<_>>();
    let total_want = wants.iter().sum::<u128>();
    let available = total_want.min(u128::from(reserve_atoms));
    if available == 0 {
        return vec![0; allocations.len()];
    }
    if available == total_want {
        return wants.iter().map(|want| *want as u64).collect();
    }
    let mut bonuses = wants
        .iter()
        .map(|want| (want * available / total_want) as u64)
        .collect::<Vec<_>>();
    let mut remainders = wants
        .iter()
        .enumerate()
        .map(|(index, want)| (want * available % total_want, index))
        .collect::<Vec<_>>();
    remainders.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    let short = available - bonuses.iter().map(|bonus| u128::from(*bonus)).sum::<u128>();
    for (_, index) in remainders.into_iter().take(short as usize) {
        bonuses[index] += 1;
    }
    bonuses
}

fn apply_accepted_share_credit(
    ledger: &mut Ledger,
    session_id: u64,
    atoms: u64,
    is_block: bool,
) -> Result<(), PoolError> {
    let payout = ledger
        .sessions
        .get(&session_id)
        .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?
        .payout;
    ledger.accepted_shares = checked_ledger_add(ledger.accepted_shares, 1, "accepted shares")?;
    ledger.credited_devnet_atoms =
        checked_ledger_add(ledger.credited_devnet_atoms, atoms, "credited test atoms")?;
    if is_block {
        ledger.pool_blocks = checked_ledger_add(ledger.pool_blocks, 1, "pool blocks")?;
    }
    {
        let session = ledger.sessions.get_mut(&session_id).expect("checked above");
        session.accepted_shares =
            checked_ledger_add(session.accepted_shares, 1, "session accepted shares")?;
        session.credited_devnet_atoms = checked_ledger_add(
            session.credited_devnet_atoms,
            atoms,
            "session credited test atoms",
        )?;
        if is_block {
            session.pool_blocks =
                checked_ledger_add(session.pool_blocks, 1, "session pool blocks")?;
        }
    }
    {
        let payout = ledger.payouts.entry(payout).or_default();
        payout.last_session_id = session_id;
        payout.accepted_shares =
            checked_ledger_add(payout.accepted_shares, 1, "payout accepted shares")?;
        payout.credited_devnet_atoms = checked_ledger_add(
            payout.credited_devnet_atoms,
            atoms,
            "payout credited test atoms",
        )?;
        if is_block {
            payout.pool_blocks = checked_ledger_add(payout.pool_blocks, 1, "payout pool blocks")?;
        }
    }
    if atoms != 0 {
        let worker = ledger
            .sessions
            .get(&session_id)
            .ok_or_else(|| PoolError::InvalidMessage("unknown earning session".to_owned()))?
            .worker
            .clone();
        record_earning_at(
            ledger,
            session_id,
            payout,
            worker,
            atoms,
            unix_time_seconds()?,
        )?;
    }
    Ok(())
}

fn record_earning_at(
    ledger: &mut Ledger,
    session_id: u64,
    payout: [u8; 32],
    worker: String,
    atoms: u64,
    credited_at_unix_seconds: u64,
) -> Result<(), PoolError> {
    if atoms == 0 {
        return Ok(());
    }
    let worker = if worker.is_empty() {
        ledger
            .sessions
            .get(&session_id)
            .map(|session| session.worker.clone())
            .unwrap_or_else(|| "historical".to_owned())
    } else {
        worker
    };
    if ledger.earning_history_started_at_unix_seconds == 0 {
        ledger.earning_history_started_at_unix_seconds = credited_at_unix_seconds;
    }
    let cutoff = credited_at_unix_seconds.saturating_sub(POOL_EARNING_HISTORY_SECONDS);
    while ledger
        .earning_events
        .front()
        .is_some_and(|event| event.credited_at_unix_seconds < cutoff)
    {
        ledger.earning_events.pop_front();
    }
    while ledger.earning_events.len() >= POOL_MAX_EARNING_EVENTS {
        ledger.earning_events.pop_front();
    }
    ledger.earning_events.push_back(EarningRecord {
        credited_at_unix_seconds,
        session_id,
        worker,
        payout,
        atoms,
    });
    Ok(())
}

fn credit_rejected_share(
    ledger: &DurableLedger,
    session_id: u64,
    stale: bool,
) -> Result<PoolSessionStats, PoolError> {
    ledger.transaction(|ledger| {
        let payout = ledger
            .sessions
            .get(&session_id)
            .ok_or_else(|| PoolError::InvalidMessage("unknown session".to_owned()))?
            .payout;
        ledger.rejected_shares = checked_ledger_add(ledger.rejected_shares, 1, "rejected shares")?;
        if stale {
            ledger.stale_shares = checked_ledger_add(ledger.stale_shares, 1, "stale shares")?;
        }
        let session = ledger.sessions.get_mut(&session_id).expect("checked above");
        session.rejected_shares =
            checked_ledger_add(session.rejected_shares, 1, "session rejected shares")?;
        if stale {
            session.stale_shares =
                checked_ledger_add(session.stale_shares, 1, "session stale shares")?;
        }
        let payout = ledger.payouts.entry(payout).or_default();
        payout.last_session_id = session_id;
        payout.rejected_shares =
            checked_ledger_add(payout.rejected_shares, 1, "payout rejected shares")?;
        if stale {
            payout.stale_shares =
                checked_ledger_add(payout.stale_shares, 1, "payout stale shares")?;
        }
        session_snapshot(
            session_id,
            ledger.sessions.get(&session_id).expect("checked above"),
        )
    })
}

fn checked_ledger_add(value: u64, increment: u64, label: &str) -> Result<u64, PoolError> {
    value
        .checked_add(increment)
        .ok_or_else(|| PoolError::LedgerCorrupt(format!("{label} overflow")))
}

fn session_snapshot(
    session_id: u64,
    record: &SessionRecord,
) -> Result<PoolSessionStats, PoolError> {
    validate_worker(&record.worker)?;
    Ok(PoolSessionStats {
        session_id,
        connected: record.connected,
        worker: record.worker.clone(),
        payout: hex::encode(record.payout),
        accepted_shares: record.accepted_shares,
        rejected_shares: record.rejected_shares,
        pool_blocks: record.pool_blocks,
        credited_devnet_atoms: record.credited_devnet_atoms,
    })
}

fn snapshot_ledger(ledger: &DurableLedger) -> Result<PoolLedgerSnapshot, PoolError> {
    let persistence = ledger_persistence(ledger).to_owned();
    let state = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    if ledger.faulted.load(Ordering::Acquire) {
        return Err(PoolError::LedgerFaulted);
    }
    let ledger = state;
    let payout_transaction_totals = payout_transaction_totals(&ledger)?;
    let payout_holds = payout_protection::holds(&ledger);
    let sessions = ledger
        .sessions
        .iter()
        .map(|(session_id, record)| session_snapshot(*session_id, record))
        .collect::<Result<Vec<_>, _>>()?;
    let payouts = ledger
        .payouts
        .iter()
        .map(|(payout, record)| {
            let (reserved_payout_atoms, confirmed_payout_atoms) = payout_transaction_totals
                .get(payout)
                .copied()
                .unwrap_or_default();
            let available_payout_atoms = record
                .credited_devnet_atoms
                .checked_sub(reserved_payout_atoms)
                .ok_or_else(|| {
                    PoolError::LedgerCorrupt("reserved payout exceeds earned credit".to_owned())
                })?;
            Ok::<_, PoolError>(PoolPayoutStats {
                payout: hex::encode(payout),
                accepted_shares: record.accepted_shares,
                rejected_shares: record.rejected_shares,
                stale_shares: record.stale_shares,
                pool_blocks: record.pool_blocks,
                credited_devnet_atoms: record.credited_devnet_atoms,
                reserved_payout_atoms,
                confirmed_payout_atoms,
                available_payout_atoms: if payout_holds.blocks(*payout) {
                    0
                } else {
                    available_payout_atoms
                },
                payout_on_hold: payout_holds.blocks(*payout),
                held_payout_atoms: if payout_holds.blocks(*payout) {
                    available_payout_atoms
                } else {
                    0
                },
                bonus_atoms: record.bonus_atoms,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let blocks = ledger
        .blocks
        .iter()
        .map(|(block_id, record)| {
            let pplns = ledger.pplns_blocks.get(block_id);
            PoolBlockStats {
                block_id: hex::encode(block_id),
                parent: hex::encode(record.parent),
                height: record.height,
                payout: hex::encode(record.payout),
                state: record.state.label().to_owned(),
                confirmations: record.confirmations,
                miner_reward_atoms: pplns.map(|record| record.miner_reward_atoms),
                operator_fee_bps: pplns.map(|record| record.operator_fee_bps),
                operator_fee_atoms: pplns.map(|record| record.operator_fee_atoms),
                distributable_atoms: pplns.map(|record| record.distributable_atoms),
                pplns_window_shares: pplns.map(|record| record.window_share_count),
                pplns_distributed: pplns.is_some_and(|record| record.distributed),
                bonus_rate_bps: pplns.map(|record| record.bonus_rate_bps),
                bonus_atoms: pplns.map(|record| record.bonus_atoms),
            }
        })
        .collect::<Vec<_>>();
    let payout_transactions = ledger
        .payout_transactions
        .iter()
        .map(|(txid, record)| PoolPayoutTransactionStats {
            txid: hex::encode(txid),
            payout: hex::encode(record.payout),
            amount_atoms: record.amount_atoms,
            fee_atoms: record.fee_atoms,
            state: record.state.label().to_owned(),
            confirmations: record.confirmations,
        })
        .collect::<Vec<_>>();
    let canonical_pool_blocks = ledger
        .blocks
        .values()
        .filter(|record| record.state == PoolBlockState::Canonical)
        .count() as u64
        + ledger.archived_canonical_blocks;
    let orphaned_pool_blocks = ledger
        .blocks
        .values()
        .filter(|record| record.state == PoolBlockState::Orphaned)
        .count() as u64
        + ledger.archived_orphaned_blocks;
    Ok(PoolLedgerSnapshot {
        accounting_semantics: POOL_ACCOUNTING_SEMANTICS.to_owned(),
        persistence,
        accepted_shares: ledger.accepted_shares,
        rejected_shares: ledger.rejected_shares,
        stale_shares: ledger.stale_shares,
        pool_blocks: ledger.pool_blocks,
        credited_devnet_atoms: ledger.credited_devnet_atoms,
        operator_fee_atoms: ledger.operator_fee_atoms,
        pplns_window_shares: ledger.pplns_shares.len(),
        pplns_pending_blocks: ledger
            .pplns_blocks
            .values()
            .filter(|record| !record.distributed)
            .count() as u64,
        pplns_distributed_blocks: ledger
            .pplns_blocks
            .values()
            .filter(|record| record.distributed)
            .count() as u64
            + ledger.archived_canonical_blocks,
        canonical_pool_blocks,
        orphaned_pool_blocks,
        sessions,
        payouts,
        blocks,
        payout_transactions,
        payout_protection: payout_protection::snapshot(&ledger),
        bonus_funded_atoms: ledger.bonus_funded_atoms,
        bonus_credited_atoms: ledger.bonus_credited_atoms,
        bonus_reserve_atoms: ledger.bonus_reserve_atoms,
        bonus_scanned_height: ledger.bonus_scan.map(|mark| mark.height),
        bonus_funding: ledger
            .bonus_funding
            .iter()
            .map(|(txid, record)| PoolBonusFundingStats {
                txid: hex::encode(txid),
                height: record.height,
                amount_atoms: record.amount_atoms,
            })
            .collect(),
    })
}

fn ledger_persistence(ledger: &DurableLedger) -> &'static str {
    if ledger.store.is_some() {
        "durable two-slot ledger; network-bound and checksummed"
    } else {
        "memory-only; reset on pool process restart"
    }
}

pub struct PoolClient {
    stream: StreamOwned<ClientConnection, TcpStream>,
    frame_reader: FrameReadState,
    session_id: u64,
    accounting_semantics: String,
    persistence: String,
    expected_network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    current_job: PoolJob,
}

impl fmt::Debug for PoolClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolClient")
            .field("session_id", &self.session_id)
            .field("current_job", &self.current_job)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct VerifiedPoolShare {
    work_digest: [u8; 32],
    chain_proof: Option<BlockProof>,
    /// The pool's own replay result for a chain-winning share.
    replay: Option<PoolReplayResult>,
}

fn evaluate_pool_share(
    shared: &SharedServer,
    active: &ActiveJob,
    nonce: u64,
) -> Result<VerifiedPoolShare, PoolError> {
    match shared.proof_profile {
        ProofProfile::DevnetV2Reference => {
            let evaluation = active
                .mining
                .evaluate_share(nonce, active.wire.share_target)?;
            // The pool computed this proof itself, so its final activation is
            // the pool's own result for the block. No GPU worker computed it:
            // worker 0 is nominal and it carries no known answer, so it is
            // trusted only where a GPU engine has a ready worker 0 that
            // reproduces one (the devnet tests' scripted engine). A Devnet
            // node without a GPU engine never trusts it and runs the block.
            let replay = match (&evaluation.proof, evaluation.meets_chain_target) {
                (BlockProof::V2Reference(proof), true) => Some(PoolReplayResult::new(
                    proof.challenge_digest,
                    proof.final_activation_digest,
                    0,
                )),
                _ => None,
            };
            Ok(VerifiedPoolShare {
                work_digest: evaluation.work_digest,
                chain_proof: evaluation.meets_chain_target.then_some(evaluation.proof),
                replay,
            })
        }
        ProofProfile::ProductionV3 => Err(PoolError::ProductionV3Unsupported),
        ProofProfile::ProductionV4 | ProofProfile::ProductionV4Direct => {
            evaluate_production_v4_pool_share(
                shared.production_v4_share_verifier.as_deref(),
                &active.mining.template,
                nonce,
                active.wire.share_target,
            )
        }
    }
}

fn evaluate_production_v4_pool_share(
    verifier: Option<&dyn ProductionV4PoolShareVerifier>,
    template: &crate::BlockTemplate,
    nonce: u64,
    share_target: [u8; 32],
) -> Result<VerifiedPoolShare, PoolError> {
    let verifier = verifier.ok_or(PoolError::ProductionV4Unsupported)?;
    let evaluation = verifier.evaluate(template, nonce, share_target)?;
    verified_production_v4_share(template, evaluation)
}

/// Accepts a verifier's result only when its proof matches whether the share
/// meets the chain target.
fn verified_production_v4_share(
    template: &crate::BlockTemplate,
    evaluation: ProductionV4PoolShareEvaluation,
) -> Result<VerifiedPoolShare, PoolError> {
    let meets_chain_target = evaluation.work_digest <= template.challenge.target;
    match (meets_chain_target, evaluation.chain_proof) {
        (true, Some(proof)) if proof.work_digest() == evaluation.work_digest => {
            Ok(VerifiedPoolShare {
                work_digest: evaluation.work_digest,
                chain_proof: Some(proof),
                replay: evaluation.replay,
            })
        }
        (true, Some(_)) => Err(PoolError::ProductionV4ProofMismatch),
        (true, None) => Err(PoolError::ProductionV4ChainProofMissing),
        (false, Some(_)) => Err(PoolError::ProductionV4UnexpectedChainProof),
        (false, None) => Ok(VerifiedPoolShare {
            work_digest: evaluation.work_digest,
            chain_proof: None,
            replay: None,
        }),
    }
}

impl PoolClient {
    pub fn connect(config: PoolClientConfig) -> Result<Self, PoolError> {
        validate_worker(&config.worker)?;
        VerifyingKey::from_slice(&config.payout)
            .map_err(|_| PoolError::Node(NodeError::InvalidMinerDestination))?;
        if let Some(signer) = &config.payout_signer
            && config.payout != signer.payout()
        {
            return Err(PoolError::PayoutAuthentication);
        }
        let mut socket = TcpStream::connect_timeout(&config.address, Duration::from_secs(5))?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(POOL_WRITE_TIMEOUT))?;
        socket.set_nodelay(true)?;
        let tls = client_tls_config(config.certificate_sha256)?;
        let server_name = ServerName::IpAddress(config.address.ip().into());
        let mut connection = ClientConnection::new(Arc::new(tls), server_name)
            .map_err(|error| PoolError::Tls(error.to_string()))?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(map_tls_io_error)?;
        }
        let mut stream = StreamOwned::new(connection, socket);
        let (authentication_nonce, selected_fingerprint) = match read_frame(&mut stream)? {
            ServerMessage::AuthChallenge {
                protocol_version,
                network_id,
                consensus_fingerprint,
                nonce,
            } => {
                if protocol_version != POOL_PROTOCOL_VERSION {
                    return Err(PoolError::ProtocolMismatch);
                }
                if network_id != config.expected_network_id {
                    return Err(PoolError::NetworkMismatch);
                }
                if !config.accepts_consensus_fingerprint(consensus_fingerprint) {
                    return Err(PoolError::FingerprintMismatch);
                }
                (nonce, consensus_fingerprint)
            }
            ServerMessage::Error { code, .. } => return Err(server_error(code)),
            _ => {
                return Err(PoolError::InvalidMessage(
                    "expected pool payout authentication challenge".to_owned(),
                ));
            }
        };
        let payout_signature = config
            .payout_signer
            .as_ref()
            .map_or_else(Vec::new, |signer| {
                signer.sign(payout_auth_digest(
                    config.expected_network_id,
                    selected_fingerprint,
                    authentication_nonce,
                    &config.worker,
                    config.payout,
                ))
            });
        write_frame(
            &mut stream,
            &ClientMessage::Hello {
                protocol_version: POOL_PROTOCOL_VERSION,
                network_id: config.expected_network_id,
                consensus_fingerprint: selected_fingerprint,
                worker: config.worker,
                payout: config.payout,
                payout_signature,
            },
        )?;
        let (session_id, accounting_semantics, persistence) = match read_frame(&mut stream)? {
            ServerMessage::HelloAck {
                protocol_version,
                network_id,
                consensus_fingerprint,
                session_id,
                accounting_semantics,
                persistence,
            } => {
                if protocol_version != POOL_PROTOCOL_VERSION {
                    return Err(PoolError::ProtocolMismatch);
                }
                if network_id != config.expected_network_id {
                    return Err(PoolError::NetworkMismatch);
                }
                if consensus_fingerprint != selected_fingerprint {
                    return Err(PoolError::FingerprintMismatch);
                }
                (session_id, accounting_semantics, persistence)
            }
            ServerMessage::Error { code, .. } => return Err(server_error(code)),
            _ => {
                return Err(PoolError::InvalidMessage(
                    "expected pool hello acknowledgement".to_owned(),
                ));
            }
        };
        let current_job = match read_frame(&mut stream)? {
            ServerMessage::Job { job } => job,
            ServerMessage::Error { code, .. } => return Err(server_error(code)),
            _ => {
                return Err(PoolError::InvalidMessage(
                    "expected initial pool job".to_owned(),
                ));
            }
        };
        validate_pool_job(&current_job, config.expected_network_id)?;
        stream.sock.set_read_timeout(Some(POOL_READ_TIMEOUT))?;
        Ok(Self {
            stream,
            frame_reader: FrameReadState::default(),
            session_id,
            accounting_semantics,
            persistence,
            expected_network_id: config.expected_network_id,
            consensus_fingerprint: selected_fingerprint,
            current_job,
        })
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// The pinned identity selected for this TLS session. A reconnect negotiates
    /// again; an acknowledgement cannot switch identities within a handshake.
    pub fn consensus_fingerprint(&self) -> [u8; 32] {
        self.consensus_fingerprint
    }

    pub fn accounting_semantics(&self) -> &str {
        &self.accounting_semantics
    }

    pub fn persistence(&self) -> &str {
        &self.persistence
    }

    pub fn current_job(&self) -> &PoolJob {
        &self.current_job
    }

    pub fn current_work(&self) -> Result<PoolMiningWork, PoolError> {
        PoolMiningWork::from_job(self.current_job.clone())
    }

    /// A deterministic, session-specific starting nonce for the current job.
    /// Honest workers should resume from each search result's `next_nonce`
    /// until a replacement job arrives, then call this again.
    pub fn current_nonce_origin(&self) -> u64 {
        pool_nonce_origin(self.current_job.job_id, self.session_id)
    }

    pub fn initial_nonce_for_job(&self, job: &PoolJob) -> u64 {
        pool_nonce_origin(job.job_id, self.session_id)
    }

    pub fn submit_share(
        &mut self,
        job_id: [u8; 32],
        nonce: u64,
    ) -> Result<PoolShareResult, PoolError> {
        self.submit_share_until(job_id, nonce, || false)?
            .ok_or(PoolError::ConnectionClosed)
    }

    pub fn report_work_progress(
        &mut self,
        completed_work: u64,
        search_micros: u64,
    ) -> Result<(), PoolError> {
        write_frame(
            &mut self.stream,
            &ClientMessage::WorkProgress {
                completed_work,
                search_micros,
            },
        )
    }

    pub fn submit_share_interruptible(
        &mut self,
        job_id: [u8; 32],
        nonce: u64,
        stop: &AtomicBool,
    ) -> Result<Option<PoolShareResult>, PoolError> {
        self.submit_share_until(job_id, nonce, || stop.load(Ordering::Acquire))
    }

    fn submit_share_until<F>(
        &mut self,
        job_id: [u8; 32],
        nonce: u64,
        should_cancel: F,
    ) -> Result<Option<PoolShareResult>, PoolError>
    where
        F: FnMut() -> bool,
    {
        write_frame(
            &mut self.stream,
            &ClientMessage::SubmitShare { job_id, nonce },
        )?;
        wait_for_share_result(
            Instant::now() + POOL_SHARE_RESPONSE_TIMEOUT,
            should_cancel,
            || self.receive(),
        )
    }

    pub fn receive(&mut self) -> Result<PoolClientEvent, PoolError> {
        match read_frame_stateful(&mut self.stream, &mut self.frame_reader)? {
            ServerMessage::Job { job } => {
                validate_pool_job(&job, self.expected_network_id)?;
                self.current_job = job.clone();
                Ok(PoolClientEvent::Job(job))
            }
            ServerMessage::ShareResult { result } => Ok(PoolClientEvent::ShareResult(result)),
            ServerMessage::Error { code, .. } => Err(server_error(code)),
            ServerMessage::AuthChallenge { .. } | ServerMessage::HelloAck { .. } => Err(
                PoolError::InvalidMessage("unexpected pool handshake message".to_owned()),
            ),
        }
    }
}

fn wait_for_share_result<F, C>(
    deadline: Instant,
    mut should_cancel: C,
    mut receive: F,
) -> Result<Option<PoolShareResult>, PoolError>
where
    F: FnMut() -> Result<PoolClientEvent, PoolError>,
    C: FnMut() -> bool,
{
    loop {
        if should_cancel() {
            return Ok(None);
        }
        if Instant::now() >= deadline {
            return Err(PoolError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "pool share response timed out",
            )));
        }
        match receive() {
            Ok(PoolClientEvent::Job(_)) => {}
            Ok(PoolClientEvent::ShareResult(result)) => return Ok(Some(result)),
            Err(PoolError::Io(error)) if is_timeout(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

pub fn pool_nonce_origin(job_id: [u8; 32], session_id: u64) -> u64 {
    let mut hasher = blake3::Hasher::new_derive_key(POOL_NONCE_ORIGIN_DOMAIN);
    hasher.update(&job_id);
    hasher.update(&session_id.to_le_bytes());
    let digest = hasher.finalize();
    u64::from_le_bytes(
        digest.as_bytes()[..8]
            .try_into()
            .expect("fixed digest length"),
    )
}

#[derive(Debug)]
struct PinnedCertificateVerifier {
    expected_pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if actual != self.expected_pin {
            return Err(rustls::Error::General(
                "pool certificate SHA-256 pin mismatch".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_tls_config(pin: [u8; 32]) -> Result<ClientConfig, PoolError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertificateVerifier {
        expected_pin: pin,
        provider: Arc::clone(&provider),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| PoolError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

fn server_tls_config(certificate: Vec<u8>, key: Vec<u8>) -> Result<ServerConfig, PoolError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| PoolError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|error| PoolError::Tls(error.to_string()))
}

pub fn generate_pool_certificate(
    certificate_path: impl AsRef<Path>,
    private_key_path: impl AsRef<Path>,
) -> Result<PoolCertificateInfo, PoolError> {
    let certificate_path = certificate_path.as_ref();
    let private_key_path = private_key_path.as_ref();
    if certificate_path == private_key_path {
        return Err(PoolError::CertificatePathCollision);
    }
    for path in [certificate_path, private_key_path] {
        if path.exists() {
            return Err(PoolError::CertificateExists(path.to_path_buf()));
        }
    }
    let generated = generate_simple_self_signed(vec!["cmfd-pool.local".to_owned()])?;
    let certificate_der = generated.cert.der().to_vec();
    let private_key_der = generated.signing_key.serialize_der();
    write_new_file(private_key_path, &private_key_der, true)?;
    if let Err(error) = write_new_file(certificate_path, &certificate_der, false) {
        let _ = fs::remove_file(private_key_path);
        return Err(error);
    }
    Ok(PoolCertificateInfo {
        certificate_path: certificate_path.to_path_buf(),
        private_key_path: private_key_path.to_path_buf(),
        certificate_sha256: Sha256::digest(&certificate_der).into(),
    })
}

pub fn certificate_sha256(certificate_der: &[u8]) -> [u8; 32] {
    Sha256::digest(certificate_der).into()
}

fn write_new_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), PoolError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn make_job_id(
    startup_nonce: [u8; 32],
    job_nonce: [u8; 32],
    sequence: u64,
    challenge: &BlockChallenge,
    share_target: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(POOL_JOB_DOMAIN);
    hasher.update(&startup_nonce);
    hasher.update(&job_nonce);
    hasher.update(&sequence.to_le_bytes());
    hasher.update(&challenge.network_id);
    hasher.update(&challenge.previous_block);
    hasher.update(&challenge.transaction_root);
    hasher.update(&challenge.height.to_le_bytes());
    hasher.update(&challenge.timestamp.to_le_bytes());
    hasher.update(&challenge.target);
    hasher.update(&share_target);
    *hasher.finalize().as_bytes()
}

fn payout_auth_digest(
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    challenge_nonce: [u8; 32],
    worker: &str,
    payout: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(POOL_PAYOUT_AUTH_DOMAIN);
    hasher.update(&POOL_PROTOCOL_VERSION.to_le_bytes());
    hasher.update(&network_id);
    hasher.update(&consensus_fingerprint);
    hasher.update(&challenge_nonce);
    hasher.update(&(worker.len() as u64).to_le_bytes());
    hasher.update(worker.as_bytes());
    hasher.update(&payout);
    *hasher.finalize().as_bytes()
}

fn verify_payout_authentication(
    payout: [u8; 32],
    digest: [u8; 32],
    signature: &[u8],
) -> Result<(), PoolError> {
    let key = VerifyingKey::from_slice(&payout).map_err(|_| PoolError::PayoutAuthentication)?;
    let signature = Signature::try_from(signature).map_err(|_| PoolError::PayoutAuthentication)?;
    key.verify(&digest, &signature)
        .map_err(|_| PoolError::PayoutAuthentication)
}

fn random_nonce() -> Result<[u8; 32], PoolError> {
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| PoolError::Random(error.to_string()))?;
    Ok(nonce)
}

fn easier_target(configured: [u8; 32], chain: [u8; 32]) -> [u8; 32] {
    configured.max(chain)
}

/// Checks the total and per-source connection limits against the compiled ceilings.
fn validate_connection_limits(
    max_connections: usize,
    max_connections_per_source: usize,
) -> Result<(), PoolError> {
    if max_connections == 0 || max_connections > POOL_MAX_CONNECTIONS {
        return Err(PoolError::InvalidConnectionLimit);
    }
    if max_connections_per_source == 0
        || max_connections_per_source > POOL_MAX_CONNECTIONS_PER_SOURCE
    {
        return Err(PoolError::InvalidSourceConnectionLimit);
    }
    Ok(())
}

fn validate_private_address(address: SocketAddr) -> Result<(), PoolError> {
    let allowed = match address.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    };
    if allowed {
        Ok(())
    } else {
        Err(PoolError::PublicAddress(address))
    }
}

fn validate_worker(worker: &str) -> Result<(), PoolError> {
    if worker.is_empty()
        || worker.len() > POOL_MAX_WORKER_BYTES
        || !worker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(PoolError::InvalidWorker);
    }
    Ok(())
}

fn validate_message_count(count: u64) -> Result<(), PoolError> {
    if count > POOL_MAX_MESSAGES_PER_SESSION {
        Err(PoolError::MessageCountLimit)
    } else {
        Ok(())
    }
}

fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), PoolError> {
    let body = serde_json::to_vec(value)?;
    if body.is_empty() || body.len() > POOL_MAX_FRAME_BYTES {
        return Err(PoolError::FrameLimit);
    }
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, PoolError> {
    let mut length = [0_u8; 4];
    match reader.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(PoolError::ConnectionClosed);
        }
        Err(error) => return Err(PoolError::Io(error)),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > POOL_MAX_FRAME_BYTES {
        return Err(PoolError::FrameLimit);
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

/// Parser seam used by the out-of-process fuzz target for both pool directions.
#[doc(hidden)]
pub fn fuzz_decode_pool_frames(bytes: &[u8]) {
    let mut client = bytes;
    let mut server = bytes;
    let _ = read_frame::<_, ClientMessage>(&mut client);
    let _ = read_frame::<_, ServerMessage>(&mut server);
}

#[derive(Default)]
struct FrameReadState {
    header: [u8; 4],
    header_offset: usize,
    body: Vec<u8>,
    body_offset: usize,
}

fn read_frame_stateful<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    state: &mut FrameReadState,
) -> Result<T, PoolError> {
    while state.header_offset < state.header.len() {
        match reader.read(&mut state.header[state.header_offset..]) {
            Ok(0) => return Err(PoolError::ConnectionClosed),
            Ok(read) => state.header_offset += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(PoolError::Io(error)),
        }
    }
    if state.body.is_empty() {
        let length = u32::from_be_bytes(state.header) as usize;
        if length == 0 || length > POOL_MAX_FRAME_BYTES {
            return Err(PoolError::FrameLimit);
        }
        state.body = vec![0_u8; length];
    }
    while state.body_offset < state.body.len() {
        match reader.read(&mut state.body[state.body_offset..]) {
            Ok(0) => return Err(PoolError::ConnectionClosed),
            Ok(read) => state.body_offset += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(PoolError::Io(error)),
        }
    }
    let decoded = serde_json::from_slice(&state.body)?;
    *state = FrameReadState::default();
    Ok(decoded)
}

fn read_frame_interruptible_until<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<T, PoolError> {
    read_frame_interruptible_inner(reader, stop, Some(deadline))
}

fn read_frame_interruptible_inner<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    stop: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<T, PoolError> {
    let mut length = [0_u8; 4];
    read_exact_interruptible(reader, &mut length, stop, deadline)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > POOL_MAX_FRAME_BYTES {
        return Err(PoolError::FrameLimit);
    }
    let mut body = vec![0_u8; length];
    read_exact_interruptible(reader, &mut body, stop, deadline)?;
    Ok(serde_json::from_slice(&body)?)
}

fn read_exact_interruptible<R: Read>(
    reader: &mut R,
    output: &mut [u8],
    stop: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<(), PoolError> {
    let mut offset = 0;
    while offset < output.len() {
        if stop.load(Ordering::Acquire) {
            return Err(PoolError::ConnectionClosed);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(PoolError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "pool handshake timed out",
            )));
        }
        match reader.read(&mut output[offset..]) {
            Ok(0) => return Err(PoolError::ConnectionClosed),
            Ok(read) => offset += read,
            Err(error) if is_timeout(&error) => continue,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(PoolError::Io(error)),
        }
    }
    Ok(())
}

fn send_error<W: Write>(writer: &mut W, code: &str, message: &str) -> Result<(), PoolError> {
    write_frame(
        writer,
        &ServerMessage::Error {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    )
}

fn server_error(code: String) -> PoolError {
    match code.as_str() {
        "protocol_mismatch" => PoolError::ProtocolMismatch,
        "network_mismatch" => PoolError::NetworkMismatch,
        "fingerprint_mismatch" => PoolError::FingerprintMismatch,
        "payout_authentication_failed" => PoolError::PayoutAuthentication,
        "message_count_limit" => PoolError::MessageCountLimit,
        _ => PoolError::InvalidMessage(format!("pool server rejected request: {code}")),
    }
}

fn map_tls_io_error(error: io::Error) -> PoolError {
    let message = error.to_string();
    if message.contains("certificate SHA-256 pin mismatch") {
        PoolError::CertificatePinMismatch
    } else if error.kind() == io::ErrorKind::InvalidData {
        PoolError::Tls(message)
    } else {
        PoolError::Io(error)
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], PoolError> {
    let bytes = hex::decode(value)
        .map_err(|_| PoolError::InvalidMessage("invalid 32-byte hex value".to_owned()))?;
    bytes
        .try_into()
        .map_err(|_| PoolError::InvalidMessage("invalid 32-byte hex value".to_owned()))
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "compact-mainnet")]
    #[test]
    fn pool_wire_identity_tracks_the_job_height_across_fork_and_reorg() {
        use super::pool_fingerprint_at_height;
        use cmfd_consensus::compact_mainnet_fork::CompactMainnetForkIdentity;

        let fork = CompactMainnetForkIdentity::pinned();
        let after = fork.fingerprint();
        assert_eq!(
            pool_fingerprint_at_height(fork.network_id, after, fork.activation_height - 1),
            fork.predecessor_fingerprint
        );
        assert_eq!(
            pool_fingerprint_at_height(fork.network_id, after, fork.activation_height),
            after
        );
        assert_eq!(
            pool_fingerprint_at_height(fork.network_id, after, fork.activation_height - 1),
            fork.predecessor_fingerprint
        );
        assert_eq!(
            pool_fingerprint_at_height(fork.network_id, fork.predecessor_fingerprint, 1),
            fork.predecessor_fingerprint
        );
        assert_eq!(pool_fingerprint_at_height([0; 32], after, 1), after);
    }

    #[test]
    fn dashboard_keeps_the_newest_payout_transactions() {
        use super::{PoolPayoutTransactionStats, retain_recent_payout_transactions};

        let mut transactions = (1..=102)
            .rev()
            .map(|confirmations| PoolPayoutTransactionStats {
                txid: format!("{confirmations:064x}"),
                payout: String::new(),
                amount_atoms: 1,
                fee_atoms: 0,
                state: "confirmed".to_owned(),
                confirmations,
            })
            .collect::<Vec<_>>();
        transactions.push(PoolPayoutTransactionStats {
            txid: "pending".to_owned(),
            payout: String::new(),
            amount_atoms: 1,
            fee_atoms: 0,
            state: "broadcast".to_owned(),
            confirmations: 0,
        });

        retain_recent_payout_transactions(&mut transactions);

        assert_eq!(transactions.len(), 100);
        assert_eq!(transactions[0].txid, "pending");
        assert_eq!(transactions[1].confirmations, 1);
        assert_eq!(transactions[99].confirmations, 99);
    }

    #[test]
    fn a_payout_pause_is_reported_once_until_a_payment_is_prepared() {
        let pause = super::PayoutPause::default();
        assert!(pause.begin(), "the first wait starts a pause");
        assert!(!pause.begin());
        assert!(!pause.begin());
        pause.end();
        assert!(pause.begin(), "a wait after a payment starts another");
    }

    #[test]
    fn expected_shares_per_block_is_the_work_ratio_of_the_targets() {
        use super::{expected_shares_per_block, target_with_leading_zero_bits};
        let block = target_with_leading_zero_bits(20);
        let share = target_with_leading_zero_bits(7);
        assert_eq!(expected_shares_per_block(block, share).unwrap(), 1 << 13);
        assert_eq!(expected_shares_per_block(share, share).unwrap(), 1);
    }

    #[test]
    fn connection_limits_accept_the_full_range_and_reject_outside_it() {
        use super::{
            DEFAULT_POOL_CONNECTIONS, DEFAULT_POOL_CONNECTIONS_PER_SOURCE, POOL_MAX_CONNECTIONS,
            POOL_MAX_CONNECTIONS_PER_SOURCE, PoolError, validate_connection_limits,
        };
        assert!(
            validate_connection_limits(
                DEFAULT_POOL_CONNECTIONS,
                DEFAULT_POOL_CONNECTIONS_PER_SOURCE
            )
            .is_ok()
        );
        assert!(validate_connection_limits(128, 32).is_ok());
        assert!(
            validate_connection_limits(POOL_MAX_CONNECTIONS, POOL_MAX_CONNECTIONS_PER_SOURCE)
                .is_ok()
        );
        assert!(matches!(
            validate_connection_limits(0, 8),
            Err(PoolError::InvalidConnectionLimit)
        ));
        assert!(matches!(
            validate_connection_limits(POOL_MAX_CONNECTIONS + 1, 8),
            Err(PoolError::InvalidConnectionLimit)
        ));
        assert!(matches!(
            validate_connection_limits(64, 0),
            Err(PoolError::InvalidSourceConnectionLimit)
        ));
        assert!(matches!(
            validate_connection_limits(64, POOL_MAX_CONNECTIONS_PER_SOURCE + 1),
            Err(PoolError::InvalidSourceConnectionLimit)
        ));
    }

    use super::*;

    include!("pool_lifecycle_tests.rs");
    include!("pool_payout_protection_tests.rs");
    include!("pool_ledger_archive_tests.rs");
    include!("pool_channel_close_tests.rs");

    #[derive(Debug)]
    struct FixedProductionV4ShareVerifier {
        evaluation: ProductionV4PoolShareEvaluation,
    }

    impl ProductionV4PoolShareVerifier for FixedProductionV4ShareVerifier {
        fn evaluate(
            &self,
            _template: &crate::BlockTemplate,
            _nonce: u64,
            _share_target: [u8; 32],
        ) -> Result<ProductionV4PoolShareEvaluation, PoolError> {
            Ok(self.evaluation.clone())
        }
    }

    fn production_v4_share_template() -> crate::BlockTemplate {
        crate::BlockTemplate {
            challenge: BlockChallenge {
                network_id: [1; 32],
                previous_block: [2; 32],
                transaction_root: [3; 32],
                height: 4,
                timestamp: 5,
                target: [0x80; 32],
            },
            coinbase: cmfd_consensus::Coinbase {
                height: 4,
                outputs: Vec::new(),
            },
            transactions: Vec::new(),
            total_fees_burned: 0,
        }
    }

    fn test_proof(work_digest: [u8; 32]) -> BlockProof {
        BlockProof::V1Legacy(cmfd_consensus::ForgeMatrixProof {
            algorithm_version: 1,
            model_version: 1,
            nonce: 7,
            model_root: [8; 32],
            output_digest: [9; 32],
            work_digest,
        })
    }

    #[test]
    fn production_pool_profiles_fail_closed_without_share_verifiers() {
        assert!(matches!(
            ensure_pool_profile_supported(crate::RCNET1_PROFILE, false),
            Err(PoolError::ProductionV4Unsupported)
        ));
        assert!(matches!(
            ensure_pool_profile_supported(crate::PRODUCTION_V4_TESTNET_PROFILE, false),
            Err(PoolError::ProductionV4Unsupported)
        ));
        assert!(ensure_pool_profile_supported(crate::PRODUCTION_V4_TESTNET_PROFILE, true).is_ok());
        assert!(ensure_pool_profile_supported(crate::DEVNET_PROFILE, false).is_ok());
    }

    #[test]
    fn production_v4_share_replay_boundary_is_fail_closed() {
        let template = production_v4_share_template();
        assert!(matches!(
            evaluate_production_v4_pool_share(None, &template, 7, [0xff; 32]),
            Err(PoolError::ProductionV4Unsupported)
        ));

        let replay = PoolReplayResult::new([4; 32], [5; 32], 2);
        let ordinary = FixedProductionV4ShareVerifier {
            evaluation: ProductionV4PoolShareEvaluation {
                work_digest: [0xff; 32],
                chain_proof: None,
                replay: Some(replay),
            },
        };
        let ordinary =
            evaluate_production_v4_pool_share(Some(&ordinary), &template, 7, [0xff; 32]).unwrap();
        assert_eq!(ordinary.work_digest, [0xff; 32]);
        assert!(ordinary.chain_proof.is_none());
        assert!(ordinary.replay.is_none(), "only a block's replay is kept");

        let missing = FixedProductionV4ShareVerifier {
            evaluation: ProductionV4PoolShareEvaluation {
                work_digest: [0; 32],
                chain_proof: None,
                replay: None,
            },
        };
        assert!(matches!(
            evaluate_production_v4_pool_share(Some(&missing), &template, 7, [0xff; 32]),
            Err(PoolError::ProductionV4ChainProofMissing)
        ));

        let mismatched = FixedProductionV4ShareVerifier {
            evaluation: ProductionV4PoolShareEvaluation {
                work_digest: [0; 32],
                chain_proof: Some(test_proof([1; 32])),
                replay: None,
            },
        };
        assert!(matches!(
            evaluate_production_v4_pool_share(Some(&mismatched), &template, 7, [0xff; 32]),
            Err(PoolError::ProductionV4ProofMismatch)
        ));

        let unexpected = FixedProductionV4ShareVerifier {
            evaluation: ProductionV4PoolShareEvaluation {
                work_digest: [0xff; 32],
                chain_proof: Some(test_proof([0xff; 32])),
                replay: None,
            },
        };
        assert!(matches!(
            evaluate_production_v4_pool_share(Some(&unexpected), &template, 7, [0xff; 32]),
            Err(PoolError::ProductionV4UnexpectedChainProof)
        ));

        let winning = FixedProductionV4ShareVerifier {
            evaluation: ProductionV4PoolShareEvaluation {
                work_digest: [0; 32],
                chain_proof: Some(test_proof([0; 32])),
                replay: Some(replay),
            },
        };
        let winning =
            evaluate_production_v4_pool_share(Some(&winning), &template, 7, [0xff; 32]).unwrap();
        assert_eq!(winning.work_digest, [0; 32]);
        assert_eq!(winning.replay, Some(replay));
        assert_eq!(winning.chain_proof.unwrap().work_digest(), [0; 32]);
    }

    #[test]
    fn pool_deadline_overflow_is_controlled() {
        assert!(matches!(
            checked_pool_deadline(Instant::now(), Duration::MAX),
            Err(PoolError::DeadlineOverflow)
        ));
    }

    #[test]
    fn source_admission_caps_connections_and_temporarily_bans_failures() {
        let admission = PoolSourceAdmission::new(2);
        let source: IpAddr = "192.168.50.20".parse().unwrap();
        let now = Instant::now();
        assert!(admission.admit(source, now).unwrap());
        assert!(admission.admit(source, now).unwrap());
        assert!(!admission.admit(source, now).unwrap());
        admission.release(source);
        admission.release(source);

        for _ in 0..POOL_SOURCE_FAILURE_LIMIT {
            admission.record_failure(source, now);
        }
        assert!(!admission.admit(source, now).unwrap());
        assert!(
            admission
                .admit(
                    source,
                    now + POOL_SOURCE_BAN_DURATION + Duration::from_millis(1)
                )
                .unwrap()
        );
    }

    #[test]
    fn share_verification_queue_is_bounded_and_releases_waiters() {
        let gate = Arc::new(ShareVerificationGate::new(1, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let active = gate.acquire(&stop).unwrap().unwrap();
        let waiting_gate = Arc::clone(&gate);
        let waiting_stop = Arc::clone(&stop);
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let waiter = thread::spawn(move || {
            let permit = waiting_gate.acquire(&waiting_stop).unwrap();
            result_tx.send(permit.is_some()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while gate.state.lock().unwrap().waiting != 1 && Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(gate.state.lock().unwrap().waiting, 1);
        assert!(gate.acquire(&stop).unwrap().is_none());
        drop(active);
        assert!(result_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        waiter.join().unwrap();
        let state = gate.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.waiting, 0);
    }

    #[test]
    fn per_session_share_rate_has_a_bounded_burst() {
        let now = Instant::now();
        let mut limiter = ShareRateLimiter::new(now);
        for _ in 0..POOL_SHARE_RATE_BURST {
            assert!(limiter.allow(now));
        }
        assert!(!limiter.allow(now));
        assert!(limiter.allow(now + POOL_SHARE_RATE_INTERVAL));
        assert!(!limiter.allow(now + POOL_SHARE_RATE_INTERVAL));
    }

    #[test]
    fn arbitrary_bounded_pool_frames_never_panic() {
        let mut state = 0x7a4d_3c2b_1908_7654_u64;
        for length in 0..=4_096 {
            let mut bytes = vec![0_u8; length];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let result = std::panic::catch_unwind(|| {
                let _ = read_frame::<_, ClientMessage>(&mut bytes.as_slice());
            });
            assert!(
                result.is_ok(),
                "pool frame parser panicked at {length} bytes"
            );
        }
    }

    use crate::{Node, default_miner_destination};

    #[derive(Debug)]
    struct TestRoot {
        path: PathBuf,
    }

    impl TestRoot {
        fn new(label: &str) -> Self {
            Self::new_with_ids(label, || {
                let mut id = [0_u8; 16];
                getrandom::fill(&mut id).expect("obtain random pool test-root identity");
                id
            })
        }

        fn new_with_ids(label: &str, mut next_id: impl FnMut() -> [u8; 16]) -> Self {
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
                "pool test-root label must be path-safe"
            );
            for _ in 0..128 {
                let path = Self::candidate_path(label, next_id());
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create isolated pool test root {path:?}: {error}"),
                }
            }
            panic!("could not allocate a unique pool test root after 128 random candidates")
        }

        fn candidate_path(label: &str, id: [u8; 16]) -> PathBuf {
            std::env::temp_dir().join(format!("cmfd-pool-{label}-{}", hex::encode(id)))
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            for _ in 0..100 {
                match fs::remove_dir_all(&self.path) {
                    Ok(()) => return,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return,
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
            eprintln!("could not remove isolated pool test root {:?}", self.path);
        }
    }

    fn certificate(root: &TestRoot) -> (PathBuf, PathBuf, [u8; 32]) {
        let certificate = root.path().join("pool.crt.der");
        let key = root.path().join("pool.key.der");
        let info = generate_pool_certificate(&certificate, &key).unwrap();
        (certificate, key, info.certificate_sha256)
    }

    fn server(label: &str) -> (TestRoot, PoolServerHandle, Arc<Mutex<Node>>, [u8; 32]) {
        server_with_address_only(label, false)
    }

    fn server_with_address_only(
        label: &str,
        allow_address_only_payouts: bool,
    ) -> (TestRoot, PoolServerHandle, Arc<Mutex<Node>>, [u8; 32]) {
        let root = TestRoot::new(label);
        let data = root.path().join("node");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(data, crate::DEVNET_PROFILE).unwrap(),
        ));
        let (certificate, key, pin) = certificate(&root);
        let mut config = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            fs::read(certificate).unwrap(),
            fs::read(key).unwrap(),
            default_miner_destination(),
        );
        config.allow_address_only_payouts = allow_address_only_payouts;
        let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
        (root, server, node, pin)
    }

    #[test]
    fn pool_test_root_skips_a_precreated_random_candidate() {
        let label = "precreated";
        let occupied_id = [0x11; 16];
        let selected_id = [0x22; 16];
        let occupied_path = TestRoot::candidate_path(label, occupied_id);
        fs::create_dir(&occupied_path).unwrap();
        let occupied = TestRoot {
            path: occupied_path.clone(),
        };
        let mut candidates = [occupied_id, selected_id].into_iter();
        let selected = TestRoot::new_with_ids(label, || candidates.next().unwrap());
        assert_eq!(
            selected.path(),
            TestRoot::candidate_path(label, selected_id)
        );
        assert!(occupied.path().exists());
        assert!(selected.path().exists());
        drop(selected);
        assert!(!TestRoot::candidate_path(label, selected_id).exists());
        drop(occupied);
        assert!(!occupied_path.exists());
    }

    #[test]
    fn pool_test_roots_do_not_reuse_pid_scoped_names() {
        let first = TestRoot::new("pid-reuse");
        let first_path = first.path().to_owned();
        let first_name = first_path.file_name().unwrap().to_string_lossy();
        let suffix = first_name.strip_prefix("cmfd-pool-pid-reuse-").unwrap();
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        drop(first);

        let second = TestRoot::new("pid-reuse");
        assert_ne!(second.path(), first_path);
    }

    #[test]
    fn parallel_pool_test_roots_are_unique_and_raii_cleaned() {
        const WORKERS: usize = 16;
        let held = Arc::new(std::sync::Barrier::new(WORKERS + 1));
        let (paths_tx, paths_rx) = std::sync::mpsc::channel();
        let mut workers = Vec::new();
        for _ in 0..WORKERS {
            let held = Arc::clone(&held);
            let paths_tx = paths_tx.clone();
            workers.push(thread::spawn(move || {
                let root = TestRoot::new("parallel");
                paths_tx.send(root.path().to_owned()).unwrap();
                drop(paths_tx);
                held.wait();
            }));
        }
        drop(paths_tx);
        let paths: Vec<_> = paths_rx.into_iter().collect();
        assert_eq!(paths.len(), WORKERS);
        assert!(paths.iter().all(|path| path.exists()));
        assert_eq!(paths.iter().collect::<HashSet<_>>().len(), WORKERS);
        held.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(paths.iter().all(|path| !path.exists()));
    }

    #[test]
    fn pool_test_root_is_removed_during_panic_unwind() {
        let observed = Arc::new(Mutex::new(None));
        let panic_observed = Arc::clone(&observed);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let root = TestRoot::new("forced-panic");
            *panic_observed.lock().unwrap() = Some(root.path().to_owned());
            panic!("forced pool fixture panic");
        }));
        assert!(result.is_err());
        let path = observed.lock().unwrap().clone().unwrap();
        assert!(!path.exists());
    }

    fn client(address: SocketAddr, pin: [u8; 32], worker: &str) -> PoolClient {
        PoolClient::connect(
            PoolClientConfig::devnet(address, pin, worker, test_payout_signer()).unwrap(),
        )
        .unwrap()
    }

    fn address_only_client_config(
        address: SocketAddr,
        pin: [u8; 32],
        worker: &str,
    ) -> PoolClientConfig {
        PoolClientConfig::devnet_address_only(address, pin, worker, default_miner_destination())
            .unwrap()
    }

    #[test]
    fn address_only_payout_requires_explicit_pool_opt_in() {
        let (_root, server, _node, pin) = server("address-only-disabled");
        let error = PoolClient::connect(address_only_client_config(
            server.local_addr(),
            pin,
            "address-only",
        ))
        .unwrap_err();
        assert!(matches!(error, PoolError::PayoutAuthentication));
        server.stop().unwrap();
    }

    #[test]
    fn address_only_payout_connects_when_pool_opts_in() {
        let (_root, server, _node, pin) = server_with_address_only("address-only-enabled", true);
        let address = server.local_addr();
        let address_only =
            PoolClient::connect(address_only_client_config(address, pin, "address-only")).unwrap();
        assert_eq!(address_only.current_job().challenge.height, 1);
        drop(address_only);

        let authenticated = client(address, pin, "authenticated");
        assert_eq!(authenticated.current_job().challenge.height, 1);
        drop(authenticated);
        server.stop().unwrap();
    }

    fn test_payout_signer() -> PoolPayoutSigner {
        let signer = PoolPayoutSigner::new(SigningKey::from_slice(&[0x13; 32]).unwrap());
        assert_eq!(signer.payout(), default_miner_destination());
        signer
    }

    fn share_result_fixture() -> PoolShareResult {
        PoolShareResult {
            job_id: [7; 32],
            nonce: 42,
            accepted: true,
            block_accepted: false,
            code: "share_accepted".to_owned(),
            session: PoolSessionStats {
                session_id: 3,
                connected: true,
                worker: "fixture".to_owned(),
                payout: hex::encode(default_miner_destination()),
                accepted_shares: 1,
                rejected_shares: 0,
                pool_blocks: 0,
                credited_devnet_atoms: 1,
            },
        }
    }

    fn find_share(work: &PoolMiningWork, chain_valid: bool) -> u64 {
        find_share_from(work, 0, chain_valid)
    }

    fn find_share_from(work: &PoolMiningWork, mut nonce: u64, chain_valid: bool) -> u64 {
        loop {
            match work.search_range(nonce, 1_000, || false).unwrap() {
                PoolWorkSearchResult::Found {
                    nonce: found,
                    meets_chain_target,
                    next_nonce,
                    ..
                } => {
                    if meets_chain_target == chain_valid {
                        return found;
                    }
                    nonce = next_nonce;
                }
                PoolWorkSearchResult::Exhausted { next_nonce, .. } => nonce = next_nonce,
                PoolWorkSearchResult::Cancelled { .. } => unreachable!(),
            }
        }
    }

    #[test]
    fn pool_handles_default_per_source_authenticated_load() {
        let (_root, server, _node, pin) = server("bounded-load");
        let (ready, all_ready) = std::sync::mpsc::sync_channel(DEFAULT_POOL_CONNECTIONS_PER_SOURCE);
        let mut workers = Vec::new();
        let mut starts = Vec::new();
        for index in 0..DEFAULT_POOL_CONNECTIONS_PER_SOURCE {
            let ready = ready.clone();
            let (start, wait) = std::sync::mpsc::sync_channel(1);
            starts.push(start);
            let address = server.local_addr();
            workers.push(thread::spawn(move || {
                let mut client = client(address, pin, &format!("load-{index}"));
                // Admission/load test, not a block race. A random nonce origin
                // occasionally wins a block and makes other workers' jobs stale.
                let work = client.current_work().unwrap();
                let nonce = find_share_from(&work, client.current_nonce_origin(), false);
                ready.send(()).unwrap();
                // A failed TLS/search setup in any worker must fail the test,
                // not strand the entire CI run on an unbounded barrier.
                wait.recv_timeout(Duration::from_secs(30)).unwrap();
                let job_id = client.current_job().job_id;
                client.submit_share(job_id, nonce).unwrap()
            }));
        }
        drop(ready);
        for _ in 0..DEFAULT_POOL_CONNECTIONS_PER_SOURCE {
            all_ready.recv_timeout(Duration::from_secs(30)).unwrap();
        }
        for start in starts {
            let _ = start.send(());
        }
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.len(), DEFAULT_POOL_CONNECTIONS_PER_SOURCE);
        assert!(
            results.iter().all(|result| {
                matches!(result.code.as_str(), "share_accepted" | "verifier_busy")
            })
        );
        let snapshot = server.ledger_snapshot().unwrap();
        assert_eq!(snapshot.sessions.len(), DEFAULT_POOL_CONNECTIONS_PER_SOURCE);
        server.stop().unwrap();
    }

    fn server_with_config(
        label: &str,
        configure: impl FnOnce(&mut PoolServerConfig),
    ) -> (TestRoot, PoolServerHandle, [u8; 32]) {
        let root = TestRoot::new(label);
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let (certificate, key, pin) = certificate(&root);
        let mut config = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            fs::read(certificate).unwrap(),
            fs::read(key).unwrap(),
            default_miner_destination(),
        );
        configure(&mut config);
        let server = spawn_pool_server(node, config).unwrap();
        (root, server, pin)
    }

    #[test]
    fn a_share_refused_while_the_checker_is_full_is_accepted_on_retry() {
        // One check at a time and no queue: a held permit fills the checker.
        let (_root, server, pin) = server_with_config("checker-full-retry", |config| {
            config.max_queued_share_verifications = 0;
        });
        let mut client = client(server.local_addr(), pin, "retry");
        let job_id = client.current_job().job_id;
        let work = client.current_work().unwrap();
        let nonce = find_share_from(&work, client.current_nonce_origin(), false);

        let permit = server
            .shared
            .share_verification
            .acquire(&server.shared.stop)
            .unwrap()
            .unwrap();
        let busy = client.submit_share(job_id, nonce).unwrap();
        assert_eq!(busy.code, "verifier_busy");
        assert!(!busy.accepted && !busy.block_accepted);
        // The refused share left no trace: not counted and not remembered.
        assert_eq!(busy.session.accepted_shares, 0);
        assert_eq!(busy.session.rejected_shares, 0);
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        assert!(!active.seen_nonces.lock().unwrap().contains(&nonce));

        drop(permit);
        let retried = client.submit_share(job_id, nonce).unwrap();
        assert_eq!(retried.code, "share_accepted");
        assert!(retried.accepted);
        assert_eq!(retried.session.accepted_shares, 1);
        assert_eq!(retried.session.rejected_shares, 0);
        server.stop().unwrap();
    }

    /// Holds every check until released (ten seconds at most, so a failed
    /// test still stops), then answers with a digest that exactly meets the
    /// share target.
    #[derive(Debug)]
    struct HeldShareVerifier {
        hold: AtomicBool,
        started: AtomicUsize,
    }

    impl ProductionV4PoolShareVerifier for HeldShareVerifier {
        fn evaluate(
            &self,
            _template: &crate::BlockTemplate,
            _nonce: u64,
            share_target: [u8; 32],
        ) -> Result<ProductionV4PoolShareEvaluation, PoolError> {
            self.started.fetch_add(1, Ordering::AcqRel);
            let deadline = Instant::now() + Duration::from_secs(10);
            while self.hold.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            Ok(ProductionV4PoolShareEvaluation {
                work_digest: share_target,
                chain_proof: None,
                replay: None,
            })
        }
    }

    #[test]
    fn a_share_refused_while_the_batch_queue_is_full_is_accepted_on_retry() {
        let verifier = Arc::new(HeldShareVerifier {
            hold: AtomicBool::new(true),
            started: AtomicUsize::new(0),
        });
        // Batches of two and no extra queue: room for two waiting shares.
        let (_root, server, pin) = server_with_config("batch-full-retry", |config| {
            config.production_v4_share_verifier = Some(Arc::clone(&verifier) as _);
            config.share_batch_size = 2;
            config.share_batch_wait = Duration::from_millis(10);
            config.max_queued_share_verifications = 0;
        });
        let mut client = client(server.local_addr(), pin, "retry");
        let job = client.current_job().clone();
        assert!(job.share_target > job.challenge.target);
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        let batcher = server.shared.share_batcher.as_ref().unwrap();
        let wait_for_started = |count| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while verifier.started.load(Ordering::Acquire) < count {
                assert!(Instant::now() < deadline, "share checks did not start");
                thread::sleep(Duration::from_millis(5));
            }
        };
        let queue_two = |first_nonce: u64| {
            let mut queue = batcher.queue.lock().unwrap();
            for nonce in [first_nonce, first_nonce + 1] {
                queue.push_back(BatchedShare {
                    payload: Arc::clone(&active),
                    nonce,
                    queued_at: Instant::now(),
                    reply: std::sync::mpsc::sync_channel(1).0,
                });
            }
            drop(queue);
            batcher.wake();
        };
        // The batch thread takes the first two shares and is held on them;
        // the next two then fill the queue.
        queue_two(1);
        wait_for_started(1);
        queue_two(3);

        let nonce = 5;
        let busy = client.submit_share(job.job_id, nonce).unwrap();
        assert_eq!(busy.code, "verifier_busy");
        assert!(!busy.accepted && !busy.block_accepted);
        assert_eq!(busy.session.rejected_shares, 0);
        assert!(!active.seen_nonces.lock().unwrap().contains(&nonce));

        // Once the four waiting shares are checked the queue has room again.
        verifier.hold.store(false, Ordering::Release);
        wait_for_started(4);
        let retried = client.submit_share(job.job_id, nonce).unwrap();
        assert_eq!(retried.code, "share_accepted");
        assert!(retried.accepted);
        assert_eq!(retried.session.accepted_shares, 1);
        server.stop().unwrap();
    }

    #[test]
    fn tls_pin_mismatch_is_rejected() {
        let (_root, server, _node, _pin) = server("pin-mismatch");
        let error = PoolClient::connect(
            PoolClientConfig::devnet(
                server.local_addr(),
                [0x55; 32],
                "worker",
                test_payout_signer(),
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(matches!(error, PoolError::CertificatePinMismatch));
        server.stop().unwrap();
    }

    #[test]
    fn stop_interrupts_a_client_stalled_before_tls_handshake() {
        let (_root, server, _node, _pin) = server("stalled-pre-tls");
        let address = server.local_addr();
        let stream = TcpStream::connect(address).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.shared.active_connections.load(Ordering::Acquire) == 0
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.shared.active_connections.load(Ordering::Acquire), 1);

        let started = std::time::Instant::now();
        server.stop().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "pool stop waited for the normal TLS handshake deadline"
        );
        drop(stream);
        TcpListener::bind(address).unwrap();
    }

    #[test]
    fn protocol_identity_frame_count_and_worker_bounds_are_enforced() {
        let (_root, server, _node, pin) = server("identity-bounds");
        let mut wrong_network =
            PoolClientConfig::devnet(server.local_addr(), pin, "worker", test_payout_signer())
                .unwrap();
        wrong_network.expected_network_id[0] ^= 1;
        assert!(matches!(
            PoolClient::connect(wrong_network).unwrap_err(),
            PoolError::NetworkMismatch
        ));

        let mut wrong_fingerprint =
            PoolClientConfig::devnet(server.local_addr(), pin, "worker", test_payout_signer())
                .unwrap();
        wrong_fingerprint.expected_consensus_fingerprint[0] ^= 1;
        assert!(matches!(
            PoolClient::connect(wrong_fingerprint).unwrap_err(),
            PoolError::FingerprintMismatch
        ));
        assert!(matches!(
            PoolClientConfig::devnet(
                server.local_addr(),
                pin,
                "x".repeat(POOL_MAX_WORKER_BYTES + 1),
                test_payout_signer(),
            )
            .and_then(PoolClient::connect)
            .unwrap_err(),
            PoolError::InvalidWorker
        ));
        let mut oversized = Vec::from(((POOL_MAX_FRAME_BYTES + 1) as u32).to_be_bytes());
        oversized.extend_from_slice(b"{}");
        assert!(matches!(
            read_frame::<_, ClientMessage>(&mut oversized.as_slice()).unwrap_err(),
            PoolError::FrameLimit
        ));
        assert!(validate_message_count(POOL_MAX_MESSAGES_PER_SESSION).is_ok());
        assert!(matches!(
            validate_message_count(POOL_MAX_MESSAGES_PER_SESSION + 1),
            Err(PoolError::MessageCountLimit)
        ));
        server.stop().unwrap();
    }

    #[test]
    fn payout_authentication_binds_key_network_challenge_and_worker() {
        let signer = test_payout_signer();
        let other = PoolPayoutSigner::new(SigningKey::from_slice(&[0x21; 32]).unwrap());
        let network = [0x31; 32];
        let fingerprint = [0x32; 32];
        let challenge = [0x33; 32];
        let digest =
            payout_auth_digest(network, fingerprint, challenge, "worker-a", signer.payout());
        let signature = signer.sign(digest);
        verify_payout_authentication(signer.payout(), digest, &signature).unwrap();

        for changed in [
            payout_auth_digest(
                network,
                fingerprint,
                [0x34; 32],
                "worker-a",
                signer.payout(),
            ),
            payout_auth_digest(network, fingerprint, challenge, "worker-b", signer.payout()),
            payout_auth_digest(network, fingerprint, challenge, "worker-a", other.payout()),
        ] {
            assert!(matches!(
                verify_payout_authentication(signer.payout(), changed, &signature),
                Err(PoolError::PayoutAuthentication)
            ));
        }
        assert!(matches!(
            verify_payout_authentication(other.payout(), digest, &signature),
            Err(PoolError::PayoutAuthentication)
        ));
        assert!(matches!(
            verify_payout_authentication(signer.payout(), digest, &[0_u8; 63]),
            Err(PoolError::PayoutAuthentication)
        ));
    }

    #[test]
    fn share_only_credit_duplicate_rejection_and_session_ledger_are_real() {
        let (_root, server, _node, pin) = server("share-ledger");
        let mut client = client(server.local_addr(), pin, "worker-a");
        assert_eq!(client.accounting_semantics(), POOL_ACCOUNTING_SEMANTICS);
        assert!(client.persistence().contains("memory-only"));
        let work = client.current_work().unwrap();
        assert!(work.job().share_target > work.job().challenge.target);
        let nonce = find_share(&work, false);
        let accepted = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.accepted);
        assert!(!accepted.block_accepted);
        assert_eq!(accepted.code, "share_accepted");
        assert_eq!(accepted.session.credited_devnet_atoms, 1);
        let duplicate = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(!duplicate.accepted);
        assert_eq!(duplicate.code, "duplicate_share");
        let non_share = (0_u64..)
            .find(|candidate| {
                matches!(
                    work.search_range(*candidate, 1, || false).unwrap(),
                    PoolWorkSearchResult::Exhausted { .. }
                )
            })
            .unwrap();
        let low_difficulty = client.submit_share(work.job().job_id, non_share).unwrap();
        assert!(!low_difficulty.accepted);
        assert_eq!(low_difficulty.code, "low_difficulty_share");
        let ledger = server.ledger_snapshot().unwrap();
        assert_eq!(ledger.accepted_shares, 1);
        assert_eq!(ledger.rejected_shares, 2);
        assert_eq!(ledger.stale_shares, 0);
        assert_eq!(ledger.pool_blocks, 0);
        assert_eq!(ledger.credited_devnet_atoms, 1);
        let dashboard = server.dashboard_source().snapshot().unwrap();
        assert_eq!(
            dashboard.network_id,
            hex::encode(work.job().challenge.network_id)
        );
        assert_eq!(
            dashboard.consensus_fingerprint,
            hex::encode(server.shared.consensus_fingerprint)
        );
        assert_eq!(
            dashboard.expected_target,
            hex::encode(work.job().challenge.target)
        );
        assert!(dashboard.storage_healthy);
        assert_eq!(dashboard.ledger.accepted_shares, 1);
        assert_eq!(dashboard.ledger.rejected_shares, 2);
        assert_eq!(dashboard.ledger.credited_devnet_atoms, 1);
        assert_eq!(dashboard.workers.len(), 1);
        assert_eq!(dashboard.workers[0].worker, "worker-a");
        assert_eq!(dashboard.workers[0].accepted_shares, 1);
        assert_eq!(dashboard.workers[0].rejected_shares, 2);
        assert_eq!(dashboard.workers[0].stale_shares, 0);
        assert_eq!(dashboard.workers[0].duplicate_shares, 1);
        assert_eq!(dashboard.workers[0].low_difficulty_shares, 1);
        assert_eq!(dashboard.workers[0].invalid_proof_shares, 0);
        assert_eq!(dashboard.workers[0].credited_devnet_atoms, 1);
        server.stop().unwrap();
    }

    /// Submits a share again until the answer is not the share rate limit.
    fn submit_share_past_rate_limit(
        client: &mut PoolClient,
        job_id: [u8; 32],
        nonce: u64,
    ) -> PoolShareResult {
        loop {
            let result = client.submit_share(job_id, nonce).unwrap();
            if result.code != "share_rate_limited" {
                return result;
            }
            thread::sleep(POOL_SHARE_RATE_INTERVAL);
        }
    }

    /// A nonce whose work does not meet the job's share target.
    fn low_difficulty_nonce(work: &PoolMiningWork) -> u64 {
        (0_u64..)
            .find(|candidate| {
                matches!(
                    work.search_range(*candidate, 1, || false).unwrap(),
                    PoolWorkSearchResult::Exhausted { .. }
                )
            })
            .unwrap()
    }

    fn submit_low_difficulty_shares(
        client: &mut PoolClient,
        job_id: [u8; 32],
        nonce: u64,
        count: u32,
    ) {
        for _ in 0..count {
            let result = submit_share_past_rate_limit(client, job_id, nonce);
            assert_eq!(result.code, "low_difficulty_share");
            assert!(!result.accepted);
        }
    }

    fn assert_session_closed_by_pool(client: &mut PoolClient, job_id: [u8; 32], nonce: u64) {
        assert!(matches!(
            client.submit_share(job_id, nonce).unwrap_err(),
            PoolError::ConnectionClosed | PoolError::Io(_)
        ));
    }

    #[test]
    fn a_session_is_closed_after_sixteen_consecutive_low_difficulty_shares() {
        let (_root, server, _node, pin) = server("rejected-run-close");
        let mut miner = client(server.local_addr(), pin, "worker-a");
        let job_id = miner.current_job().job_id;
        let nonce = low_difficulty_nonce(&miner.current_work().unwrap());

        // Fifteen in a row keep the session: the sixteenth is still answered.
        submit_low_difficulty_shares(
            &mut miner,
            job_id,
            nonce,
            POOL_MAX_CONSECUTIVE_REJECTED_SHARES - 1,
        );
        let last = submit_share_past_rate_limit(&mut miner, job_id, nonce);
        assert_eq!(last.code, "low_difficulty_share");
        assert!(!last.accepted && !last.block_accepted);
        assert_eq!(
            last.session.rejected_shares,
            u64::from(POOL_MAX_CONSECUTIVE_REJECTED_SHARES)
        );
        assert_session_closed_by_pool(&mut miner, job_id, nonce);

        // The close is not a failure of the source address.
        let deadline = Instant::now() + Duration::from_secs(10);
        while server.shared.active_connections.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline, "the session was not closed");
            thread::sleep(Duration::from_millis(10));
        }
        {
            let admission = server.shared.source_admission.state.lock().unwrap();
            let record = &admission.sources[&server.local_addr().ip()];
            assert_eq!(record.failures, 0);
            assert!(record.failure_window_started.is_none());
            assert!(record.banned_until.is_none());
        }

        // A new connection of the same worker starts a new count.
        let mut miner = client(server.local_addr(), pin, "worker-a");
        let job_id = miner.current_job().job_id;
        submit_low_difficulty_shares(&mut miner, job_id, nonce, 2);
        server.stop().unwrap();
    }

    #[test]
    fn an_accepted_share_restarts_the_count_of_rejected_shares() {
        let (_root, server, _node, pin) = server("rejected-run-reset");
        let mut miner = client(server.local_addr(), pin, "worker-a");
        let job_id = miner.current_job().job_id;
        let work = miner.current_work().unwrap();
        let low = low_difficulty_nonce(&work);
        let share = find_share_from(&work, miner.current_nonce_origin(), false);

        submit_low_difficulty_shares(
            &mut miner,
            job_id,
            low,
            POOL_MAX_CONSECUTIVE_REJECTED_SHARES - 1,
        );
        let accepted = submit_share_past_rate_limit(&mut miner, job_id, share);
        assert_eq!(accepted.code, "share_accepted");
        // Without the accepted share the first of these would be the sixteenth.
        submit_low_difficulty_shares(
            &mut miner,
            job_id,
            low,
            POOL_MAX_CONSECUTIVE_REJECTED_SHARES - 1,
        );
        let last = submit_share_past_rate_limit(&mut miner, job_id, low);
        assert_eq!(last.code, "low_difficulty_share");
        assert_session_closed_by_pool(&mut miner, job_id, low);
        server.stop().unwrap();
    }

    #[test]
    fn other_share_answers_neither_count_nor_restart_the_rejected_share_count() {
        // One check at a time and no queue: a held permit fills the checker.
        let (_root, server, pin) = server_with_config("rejected-run-other-codes", |config| {
            config.max_queued_share_verifications = 0;
        });
        let mut miner = client(server.local_addr(), pin, "worker-a");
        let job_id = miner.current_job().job_id;
        let work = miner.current_work().unwrap();
        let low = low_difficulty_nonce(&work);
        let share = find_share_from(&work, miner.current_nonce_origin(), false);

        let accepted = submit_share_past_rate_limit(&mut miner, job_id, share);
        assert_eq!(accepted.code, "share_accepted");
        submit_low_difficulty_shares(
            &mut miner,
            job_id,
            low,
            POOL_MAX_CONSECUTIVE_REJECTED_SHARES - 1,
        );

        let duplicate = submit_share_past_rate_limit(&mut miner, job_id, share);
        assert_eq!(duplicate.code, "duplicate_share");
        let stale = submit_share_past_rate_limit(&mut miner, [0xee; 32], low);
        assert_eq!(stale.code, "stale_job");
        let permit = server
            .shared
            .share_verification
            .acquire(&server.shared.stop)
            .unwrap()
            .unwrap();
        let busy = submit_share_past_rate_limit(&mut miner, job_id, low);
        assert_eq!(busy.code, "verifier_busy");
        drop(permit);
        let mut rate_limited = false;
        for _ in 0..4 * POOL_SHARE_RATE_BURST {
            let result = miner.submit_share([0xee; 32], low).unwrap();
            if result.code == "share_rate_limited" {
                rate_limited = true;
                break;
            }
            assert_eq!(result.code, "stale_job");
        }
        assert!(rate_limited);

        // None of those answers counted or restarted the count: the session
        // is still open, and the next low-difficulty share is the sixteenth.
        let last = submit_share_past_rate_limit(&mut miner, job_id, low);
        assert_eq!(last.code, "low_difficulty_share");
        assert_session_closed_by_pool(&mut miner, job_id, low);
        server.stop().unwrap();
    }

    #[test]
    fn dashboard_reports_worker_rate_stales_and_rolling_earnings() {
        let (_root, server, _node, pin) = server("dashboard-miner-telemetry");
        let mut client = client(server.local_addr(), pin, "forge-5090");
        let work = client.current_work().unwrap();
        let nonce = find_share(&work, false);
        client.report_work_progress(100, 50_000_000).unwrap();
        client.report_work_progress(300, 100_000_000).unwrap();
        assert!(
            client
                .submit_share(work.job().job_id, nonce)
                .unwrap()
                .accepted
        );

        credit_rejected_share(&server.shared.ledger, client.session_id(), true).unwrap();
        let now = unix_time_seconds().unwrap();
        server
            .shared
            .ledger
            .transaction(|ledger| {
                ledger.earning_history_started_at_unix_seconds = now.saturating_sub(3_600);
                Ok(())
            })
            .unwrap();

        let dashboard = server.dashboard_source().snapshot().unwrap();
        assert_eq!(dashboard.ledger.stale_shares, 1);
        assert_eq!(dashboard.credited_atoms_last_24h, 1);
        assert_eq!(dashboard.reported_work_rate_fw_per_second, 4.0);
        assert_eq!(dashboard.reported_average_work_rate_fw_per_second, 3.0);
        assert!(dashboard.estimated_24h_credited_atoms.is_some());
        assert_eq!(dashboard.workers.len(), 1);
        assert_eq!(dashboard.workers[0].stale_shares, 1);
        assert_eq!(dashboard.workers[0].earned_atoms_last_24h, 1);
        assert_eq!(dashboard.workers[0].reported_work_rate_fw_per_second, 4.0);
        assert_eq!(
            dashboard.workers[0].reported_average_work_rate_fw_per_second,
            3.0
        );
        assert!(dashboard.workers[0].estimated_24h_earnings_atoms.is_some());
        server.stop().unwrap();
    }

    #[test]
    fn dashboard_listener_serves_assets_and_live_state_and_refuses_an_occupied_port() {
        use crate::pool_dashboard::{PoolDashboardConfig, spawn_pool_dashboard};
        let (root, pool, _node, pin) = server("dashboard-listener");
        let assets = match std::env::var_os("CMFD_DASHBOARD_TEST_ASSETS") {
            Some(path) => PathBuf::from(path),
            None => {
                let path = root.path().join("dashboard");
                fs::create_dir(&path).unwrap();
                fs::write(path.join("index.html"), "<!doctype html><html>pool</html>").unwrap();
                path
            }
        };
        let mut config = PoolDashboardConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            assets_directory: assets,
            public_pool_url: format!("cmfd+tls://127.0.0.1:23445?pin={}", hex::encode(pin)),
            certificate_sha256: pin,
        };
        let dashboard = spawn_pool_dashboard(pool.dashboard_source(), config.clone()).unwrap();
        let address = dashboard.local_addr();
        let request = |target: &str| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                stream,
                "GET {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        assert!(request("/").starts_with("HTTP/1.1 200 OK"));
        let response = request("/api/v1/pool");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let document: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(document["public_pool_url"], config.public_pool_url);
        assert!(document["pool"].is_object());
        config.bind = address;
        assert!(spawn_pool_dashboard(pool.dashboard_source(), config).is_err());
        dashboard.stop().unwrap();
        pool.stop().unwrap();
    }

    #[test]
    fn reconnecting_worker_reuses_its_disconnected_session() {
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        let payout = test_payout_signer().payout();
        let other = PoolPayoutSigner::new(SigningKey::from_slice(&[0x52; 32]).unwrap()).payout();
        assert_eq!(
            register_session(&ledger, 1, "rig".to_owned(), payout).unwrap(),
            1
        );
        credit_accepted_share(&ledger, 1, 5).unwrap();
        // Still connected: a second connection of the same worker is a new session.
        assert_eq!(
            register_session(&ledger, 2, "rig".to_owned(), payout).unwrap(),
            2
        );
        for session in [1, 2] {
            ledger
                .transaction(|ledger| {
                    ledger.sessions.get_mut(&session).unwrap().connected = false;
                    Ok(())
                })
                .unwrap();
        }
        // Reconnecting reuses the newest disconnected session of that worker
        // and payout, with its counters, instead of adding a record.
        assert_eq!(
            register_session(&ledger, 3, "rig".to_owned(), payout).unwrap(),
            2
        );
        assert_eq!(
            register_session(&ledger, 4, "rig".to_owned(), payout).unwrap(),
            1
        );
        // A different worker name or payout never shares a session.
        assert_eq!(
            register_session(&ledger, 5, "rig2".to_owned(), payout).unwrap(),
            5
        );
        ledger
            .transaction(|ledger| {
                ledger.sessions.get_mut(&1).unwrap().connected = false;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            register_session(&ledger, 6, "rig".to_owned(), other).unwrap(),
            6
        );
        let state = ledger.state.lock().unwrap();
        assert_eq!(state.sessions.len(), 4);
        let reused = &state.sessions[&1];
        assert_eq!((reused.connected, reused.accepted_shares), (false, 1));
        assert!(state.sessions[&2].connected);
        // The payout's newest session is the "rig2" one registered last.
        assert_eq!(state.payouts[&payout].last_session_id, 5);
    }

    #[test]
    fn reconnecting_client_gets_its_previous_session_id() {
        let (_root, server, _node, pin) = server("session-reuse");
        let first = client(server.local_addr(), pin, "rig");
        let session = first.session_id();
        // Two connections of one worker at the same time stay separate.
        let second = client(server.local_addr(), pin, "rig");
        let newest = second.session_id();
        assert_ne!(newest, session);
        drop(second);
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let disconnected = server
                .shared
                .ledger
                .state
                .lock()
                .unwrap()
                .sessions
                .values()
                .all(|session| !session.connected);
            if disconnected {
                break;
            }
            assert!(Instant::now() < deadline, "sessions never disconnected");
            thread::sleep(Duration::from_millis(20));
        }
        // The newest disconnected session of that worker comes back.
        let again = client(server.local_addr(), pin, "rig");
        assert_eq!(again.session_id(), newest);
        assert_eq!(server.shared.ledger.state.lock().unwrap().sessions.len(), 2);
        drop(again);
        server.stop().unwrap();
    }

    #[test]
    fn pool_blocks_the_node_dropped_are_orphaned_once_deep_enough() {
        let deep = POOL_LEDGER_RETIRE_CONFIRMATIONS;
        assert_eq!(
            classify_pool_block(Some(3), false, None, 1_000, 997),
            (PoolBlockState::Canonical, 3)
        );
        assert_eq!(
            classify_pool_block(None, true, None, 1_000, 999),
            (PoolBlockState::Orphaned, 0)
        );
        assert_eq!(
            classify_pool_block(None, false, Some(900), 1_000, 900),
            (PoolBlockState::Orphaned, 0)
        );
        // Not held, above the prune point, but deeper than any settled record
        // could be reorganized: orphaned, so it retires instead of staying
        // unknown forever.
        assert_eq!(
            classify_pool_block(None, false, None, 1_000, 1_000 - deep),
            (PoolBlockState::Orphaned, 0)
        );
        assert_eq!(
            classify_pool_block(None, false, Some(300), 1_000, 1_000 - deep + 1),
            (PoolBlockState::Unknown, 0)
        );
        // A block above the tip (just submitted) is never deep.
        assert_eq!(
            classify_pool_block(None, false, None, 1_000, 1_001),
            (PoolBlockState::Unknown, 0)
        );
    }

    #[test]
    fn reconciliation_waits_for_a_node_behind_the_ledger() {
        let root = TestRoot::new("behind-ledger");
        let mut node =
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
        let miner = node.wallet_destination();
        let timestamp = |height: u64| crate::DEVNET_GENESIS_TIMESTAMP + height * 60;
        for height in 1..=10 {
            node.mine_once(miner, timestamp(height), crate::DEFAULT_MINING_ATTEMPTS)
                .unwrap();
        }
        let block_id = node.active_block_id_at_height(5).unwrap();
        let parent = node.active_block_id_at_height(4).unwrap();
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        register_session(
            &ledger,
            1,
            "miner".to_owned(),
            test_payout_signer().payout(),
        )
        .unwrap();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 4,
        };
        record_accepted_share(&ledger, 1, 1, Some(policy), [0xff; 32]).unwrap();
        reserve_pending_pool_block(
            &ledger,
            1,
            PoolBlockCredit {
                block_id,
                parent,
                height: 5,
                miner_reward_atoms: 1_000,
                share_target: [0xff; 32],
                block_target: [0x3f; 32],
                window_by_work: false,
            },
            1,
            Some(policy),
        )
        .unwrap();
        // The ledger last saw this block with 15 confirmations from a node at
        // height 20; this node has only reached height 10 so far.
        finalize_pending_pool_block(&ledger, block_id, PoolBlockState::Canonical, 15, 0).unwrap();
        ledger
            .transaction(|ledger| {
                ledger.observed_chain_height = 20;
                Ok(())
            })
            .unwrap();
        let generation = ledger.state.lock().unwrap().generation;
        reconcile_pool_blocks_for_node(&ledger, &node, true, 0).unwrap();
        {
            let state = ledger.state.lock().unwrap();
            assert_eq!(
                state.generation, generation,
                "nothing is written while behind"
            );
            assert_eq!(state.blocks[&block_id].confirmations, 15);
            assert!(state.payout_protection.is_empty());
            assert_eq!(state.observed_chain_height, 20);
        }
        // Once the node passes the ledger's height, reconciliation resumes and
        // records how far it has now seen.
        for height in 11..=21 {
            node.mine_once(miner, timestamp(height), crate::DEFAULT_MINING_ATTEMPTS)
                .unwrap();
        }
        reconcile_pool_blocks_for_node(&ledger, &node, true, 0).unwrap();
        let state = ledger.state.lock().unwrap();
        assert_eq!(
            state.blocks[&block_id].confirmations,
            node.active_chain_confirmations(block_id).unwrap()
        );
        assert_eq!(state.observed_chain_height, 21);
        assert!(state.payout_protection.is_empty());
    }

    #[test]
    fn durable_ledger_size_limit_is_configurable() {
        let root = TestRoot::new("durable-ledger-size-limit");
        let directory = root.path().join("ledger");
        let network_id = [0x33; 32];
        let fingerprint = [0x34; 32];
        let payout = default_miner_destination();
        {
            let ledger =
                DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
            credit_accepted_share(&ledger, 1, 7).unwrap();
        }
        let snapshot_bytes = (0..=1)
            .filter_map(|slot| {
                fs::metadata(directory.join(format!("{POOL_LEDGER_FILE_PREFIX}.{slot}.json"))).ok()
            })
            .map(|metadata| metadata.len() as usize)
            .max()
            .unwrap();
        assert!(snapshot_bytes > 0);

        // A durable snapshot above the limit is refused, and the message names
        // the flag that raises it rather than only the guard mismatch.
        match DurableLedger::open_with_limit(
            Some(directory.clone()),
            network_id,
            fingerprint,
            snapshot_bytes - 1,
        ) {
            Err(PoolError::LedgerCorrupt(message)) => {
                assert!(message.contains("pool-ledger-max-bytes"), "{message}");
            }
            other => panic!("unexpected result: {:?}", other.map(|_| ())),
        }

        // The same snapshot loads once the limit covers it. The first write
        // that would exceed the limit is refused and faults the ledger instead
        // of persisting a truncated snapshot.
        let ledger = DurableLedger::open_with_limit(
            Some(directory.clone()),
            network_id,
            fingerprint,
            snapshot_bytes + 64,
        )
        .unwrap();
        assert_eq!(ledger.next_session_id().unwrap(), 2);
        let mut refused = None;
        for session in 2_u64..64 {
            if let Err(error) =
                register_session(&ledger, session, format!("worker-{session}"), payout)
            {
                refused = Some(error);
                break;
            }
        }
        match refused {
            Some(PoolError::LedgerSizeLimit { bytes, limit }) => {
                assert!(bytes > limit, "{bytes} <= {limit}");
                assert_eq!(limit, snapshot_bytes + 64);
            }
            other => panic!("expected a ledger size limit error, got {other:?}"),
        }
        assert!(matches!(
            register_session(&ledger, 99, "late".to_owned(), payout),
            Err(PoolError::LedgerFaulted)
        ));
        drop(ledger);

        // Reopening with the default limit recovers the last durable snapshot.
        let recovered = DurableLedger::open(Some(directory), network_id, fingerprint).unwrap();
        assert_eq!(recovered.next_session_id().unwrap(), 2);
        let snapshot = snapshot_ledger(&recovered).unwrap();
        assert_eq!(snapshot.accepted_shares, 1);
    }

    #[test]
    fn pool_server_rejects_ledger_size_limit_outside_range() {
        assert!(validate_ledger_size_limit(POOL_MIN_LEDGER_MAX_BYTES - 1).is_err());
        assert!(validate_ledger_size_limit(POOL_MIN_LEDGER_MAX_BYTES).is_ok());
        assert!(validate_ledger_size_limit(DEFAULT_POOL_LEDGER_MAX_BYTES).is_ok());
        assert!(validate_ledger_size_limit(POOL_MAX_LEDGER_MAX_BYTES).is_ok());
        assert!(matches!(
            validate_ledger_size_limit(POOL_MAX_LEDGER_MAX_BYTES + 1),
            Err(PoolError::InvalidLedgerSizeLimit)
        ));
    }

    #[test]
    fn durable_ledger_refuses_rollback_when_latest_network_bound_slot_is_corrupt() {
        let root = TestRoot::new("durable-ledger");
        let directory = root.path().join("ledger");
        let network_id = [0x31; 32];
        let fingerprint = [0x32; 32];
        let payout = default_miner_destination();
        {
            let ledger =
                DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
            credit_accepted_share(&ledger, 1, 7).unwrap();
            let snapshot = snapshot_ledger(&ledger).unwrap();
            assert_eq!(snapshot.accepted_shares, 1);
            assert_eq!(snapshot.credited_devnet_atoms, 7);
            assert!(snapshot.persistence.contains("durable"));
        }

        let recovered =
            DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
        assert_eq!(recovered.next_session_id().unwrap(), 2);
        let snapshot = snapshot_ledger(&recovered).unwrap();
        assert_eq!(snapshot.accepted_shares, 1);
        assert!(!snapshot.sessions[0].connected);
        drop(recovered);

        fs::write(directory.join("pool-ledger-v2.0.json"), b"corrupt").unwrap();
        assert!(matches!(
            DurableLedger::open(Some(directory.clone()), network_id, fingerprint),
            Err(PoolError::LedgerCorrupt(_))
        ));

        fs::write(directory.join("pool-ledger-v2.1.json"), b"also-corrupt").unwrap();
        assert!(matches!(
            DurableLedger::open(Some(directory), network_id, fingerprint),
            Err(PoolError::LedgerCorrupt(_))
        ));
    }

    #[test]
    fn durable_ledger_migrates_authenticated_v1_accounting() {
        let root = TestRoot::new("ledger-v1-migration");
        let directory = root.path().join("ledger");
        fs::create_dir_all(&directory).unwrap();
        let network_id = [0x41; 32];
        let fingerprint = [0x42; 32];
        let payout = default_miner_destination();
        let ledger = DurableLedger::open(None, network_id, fingerprint).unwrap();
        register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
        credit_accepted_share(&ledger, 1, 9).unwrap();
        let generation = ledger.state.lock().unwrap().generation;
        let current = ledger_payload(&ledger.state.lock().unwrap());
        let payload = LegacyStoredLedgerPayloadV1 {
            accepted_shares: current.accepted_shares,
            rejected_shares: current.rejected_shares,
            pool_blocks: current.pool_blocks,
            credited_devnet_atoms: current.credited_devnet_atoms,
            sessions: current.sessions,
            payouts: current.payouts,
            blocks: current.blocks,
        };
        let stored = LegacyStoredLedgerV1 {
            format_version: LEGACY_POOL_LEDGER_FORMAT_VERSION,
            generation,
            network_id,
            consensus_fingerprint: fingerprint,
            payload_blake3: legacy_ledger_payload_checksum(
                generation,
                network_id,
                fingerprint,
                &payload,
            )
            .unwrap(),
            payload,
        };
        fs::write(
            directory.join(format!(
                "{LEGACY_POOL_LEDGER_FILE_PREFIX}.{}.json",
                generation & 1
            )),
            serde_json::to_vec(&stored).unwrap(),
        )
        .unwrap();

        let migrated =
            DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
        let snapshot = snapshot_ledger(&migrated).unwrap();
        assert_eq!(snapshot.accepted_shares, 1);
        assert_eq!(snapshot.credited_devnet_atoms, 9);
        assert!(snapshot.payout_transactions.is_empty());
        assert!(
            directory
                .join(format!("{POOL_LEDGER_FILE_PREFIX}.{}.json", generation & 1))
                .is_file()
        );
    }

    #[test]
    fn guarded_v2_rebind_preserves_payload_and_archive_without_writing_source() {
        let root = TestRoot::new("ledger-fingerprint-rebind");
        let source = root.path().join("source");
        let output = root.path().join("output");
        let network = [0x41; 32];
        let old = [0x42; 32];
        let new = [0x43; 32];
        let payout = default_miner_destination();
        let generation;
        {
            let ledger = DurableLedger::open(Some(source.clone()), network, old).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
            credit_accepted_share(&ledger, 1, 9).unwrap();
            let payment = Transaction {
                network_id: network,
                version: 1,
                inputs: Vec::new(),
                outputs: vec![crate::TxOutput {
                    value: 5,
                    lock: OutputLock::Key(payout),
                    spendable_height: 0,
                }],
            };
            ledger
                .transaction(|state| {
                    state.payout_transactions.insert(
                        payment.txid(),
                        PayoutTransactionRecord {
                            payout,
                            amount_atoms: 5,
                            fee_atoms: 1,
                            transaction: payment,
                            state: PoolPayoutTransactionState::Broadcast,
                            confirmations: 0,
                            created_at: None,
                            confirmed_at: None,
                            absent_through: None,
                        },
                    );
                    Ok(())
                })
                .unwrap();
            generation = ledger.state.lock().unwrap().generation;
            assert!(matches!(
                rebind_pool_ledger_fingerprint(
                    &source,
                    &output,
                    network,
                    old,
                    new,
                    generation,
                    DEFAULT_POOL_LEDGER_MAX_BYTES,
                ),
                Err(PoolError::LedgerInUse)
            ));
        }
        let archive_bytes = b"{\"kind\":\"payout_transaction\",\"txid\":\"audit\"}\n";
        fs::write(source.join(POOL_LEDGER_ARCHIVE_FILE), archive_bytes).unwrap();
        let slot = generation as u8 & 1;
        let source_snapshot = fs::read(source.join(format!("pool-ledger-v2.{slot}.json"))).unwrap();
        let source_guard = fs::read(source.join(POOL_LEDGER_GUARD_FILE)).unwrap();

        let report = rebind_pool_ledger_fingerprint(
            &source,
            &output,
            network,
            old,
            new,
            generation,
            DEFAULT_POOL_LEDGER_MAX_BYTES,
        )
        .unwrap();
        assert_eq!(report.archive_bytes, Some(archive_bytes.len() as u64));
        assert_eq!(
            fs::read(source.join(POOL_LEDGER_GUARD_FILE)).unwrap(),
            source_guard
        );
        assert_eq!(
            fs::read(source.join(format!("pool-ledger-v2.{slot}.json"))).unwrap(),
            source_snapshot
        );
        assert_eq!(
            fs::read(output.join(POOL_LEDGER_ARCHIVE_FILE)).unwrap(),
            archive_bytes
        );
        let before: serde_json::Value = serde_json::from_slice(&source_snapshot).unwrap();
        let after: serde_json::Value = serde_json::from_slice(
            &fs::read(output.join(format!("pool-ledger-v2.{slot}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(before["payload"], after["payload"]);
        assert_ne!(before["payload_blake3"], after["payload_blake3"]);
        let reopened = DurableLedger::open(Some(output), network, new).unwrap();
        let snapshot = snapshot_ledger(&reopened).unwrap();
        assert_eq!(snapshot.credited_devnet_atoms, 9);
        assert_eq!(snapshot.payout_transactions.len(), 1);
        assert_eq!(snapshot.payout_transactions[0].amount_atoms, 5);
    }

    #[test]
    fn guarded_v2_rebind_rejects_wrong_identity_generation_and_missing_guard() {
        let root = TestRoot::new("ledger-rebind-reject");
        let source = root.path().join("source");
        let output = root.path().join("output");
        let network = [0x51; 32];
        let old = [0x52; 32];
        let new = [0x53; 32];
        let generation;
        {
            let ledger = DurableLedger::open(Some(source.clone()), network, old).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), default_miner_destination()).unwrap();
            generation = ledger.state.lock().unwrap().generation;
        }
        for (fingerprint, expected) in [(old, generation + 1), ([0x54; 32], generation)] {
            assert!(
                rebind_pool_ledger_fingerprint(
                    &source,
                    &output,
                    network,
                    fingerprint,
                    new,
                    expected,
                    DEFAULT_POOL_LEDGER_MAX_BYTES,
                )
                .is_err()
            );
            assert!(!output.exists());
        }
        fs::remove_file(source.join(POOL_LEDGER_GUARD_FILE)).unwrap();
        assert!(
            rebind_pool_ledger_fingerprint(
                &source,
                &output,
                network,
                old,
                new,
                generation,
                DEFAULT_POOL_LEDGER_MAX_BYTES,
            )
            .is_err()
        );
        assert!(!output.exists());
    }

    #[test]
    fn payout_policy_requires_nonzero_values_and_the_pool_wallet() {
        let root = TestRoot::new("payout-policy");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let pool_wallet = node.lock().unwrap().wallet_destination();
        let (certificate, key, _) = certificate(&root);
        let certificate = fs::read(certificate).unwrap();
        let key = fs::read(key).unwrap();
        let mut invalid = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            certificate.clone(),
            key.clone(),
            pool_wallet,
        );
        invalid.payout_policy = Some(PoolPayoutPolicy {
            minimum_payout_atoms: 0,
            fee_atoms: 1,
        });
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), invalid),
            Err(PoolError::InvalidPayoutPolicy)
        ));

        let other_destination: [u8; 32] = SigningKey::from_slice(&[0x62; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into();
        let mut mismatched = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            certificate,
            key,
            other_destination,
        );
        mismatched.payout_policy = Some(PoolPayoutPolicy::default());
        assert!(matches!(
            spawn_pool_server(node, mismatched),
            Err(PoolError::PayoutWalletMismatch)
        ));
    }

    #[test]
    fn pool_rejects_unbounded_abuse_limits() {
        let root = TestRoot::new("pool-abuse-limits");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let destination = node.lock().unwrap().wallet_destination();
        let (certificate, key, _) = certificate(&root);
        let certificate = fs::read(certificate).unwrap();
        let key = fs::read(key).unwrap();
        let config = || {
            PoolServerConfig::devnet(
                "127.0.0.1:0".parse().unwrap(),
                certificate.clone(),
                key.clone(),
                destination,
            )
        };

        let mut source = config();
        source.max_connections_per_source = 0;
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), source),
            Err(PoolError::InvalidSourceConnectionLimit)
        ));

        let mut active = config();
        active.max_concurrent_share_verifications = 0;
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), active),
            Err(PoolError::InvalidShareVerificationLimit)
        ));

        let mut fee = config();
        fee.pplns_policy = Some(PoolPplnsPolicy {
            operator_fee_bps: 10_001,
            window_shares: 0,
        });
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), fee),
            Err(PoolError::InvalidOperatorFee)
        ));

        let mut window = config();
        window.pplns_policy = Some(PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: POOL_MAX_PPLNS_WINDOW_SHARES + 1,
        });
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), window),
            Err(PoolError::InvalidPplnsWindow)
        ));

        let sponsor: [u8; 32] = SigningKey::from_slice(&[0x5b; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into();
        // x = 5 is not the x-coordinate of any secp256k1 point.
        let mut not_a_point = [0; 32];
        not_a_point[31] = 5;
        for (rate_bps, sponsor, rate_error) in [
            (0, sponsor, true),
            (MAX_POOL_BONUS_RATE_BPS + 1, sponsor, true),
            (1_000, destination, false),
            (1_000, not_a_point, false),
        ] {
            let mut bonus = config();
            bonus.bonus_policy = Some(PoolBonusPolicy {
                rate_bps,
                sponsor,
                scan_from_height: None,
            });
            let error = spawn_pool_server(Arc::clone(&node), bonus)
                .err()
                .unwrap_or_else(|| panic!("{rate_bps} {} accepted", hex::encode(sponsor)));
            assert!(
                match error {
                    PoolError::InvalidBonusRate => rate_error,
                    PoolError::InvalidBonusSponsor => !rate_error,
                    _ => false,
                },
                "{rate_bps} {error}"
            );
        }

        for (size, wait) in [
            (0, DEFAULT_POOL_SHARE_BATCH_WAIT_MS),
            (
                POOL_MAX_SHARE_BATCH_SIZE + 1,
                DEFAULT_POOL_SHARE_BATCH_WAIT_MS,
            ),
        ] {
            let mut batch = config();
            batch.share_batch_size = size;
            batch.share_batch_wait = Duration::from_millis(wait);
            assert!(matches!(
                spawn_pool_server(Arc::clone(&node), batch),
                Err(PoolError::InvalidShareBatchSize)
            ));
        }
        for wait in [0, POOL_MAX_SHARE_BATCH_WAIT_MS + 1] {
            let mut batch = config();
            batch.share_batch_size = 8;
            batch.share_batch_wait = Duration::from_millis(wait);
            assert!(matches!(
                spawn_pool_server(Arc::clone(&node), batch),
                Err(PoolError::InvalidShareBatchWait)
            ));
        }
        // The devnet reference profile replays shares without a ProductionV4
        // verifier, so there is nothing to batch.
        let mut batch = config();
        batch.share_batch_size = 8;
        assert!(matches!(
            spawn_pool_server(Arc::clone(&node), batch),
            Err(PoolError::ShareBatchingUnsupported)
        ));

        // Batching is off by default: no queue and no batch thread.
        let server = spawn_pool_server(Arc::clone(&node), config()).unwrap();
        assert!(server.shared.share_batcher.is_none());
        assert!(server.share_batch_threads.is_empty());
        server.stop().unwrap();

        let mut queued = config();
        queued.max_queued_share_verifications = POOL_MAX_QUEUED_SHARE_VERIFICATIONS + 1;
        assert!(matches!(
            spawn_pool_server(node, queued),
            Err(PoolError::InvalidShareVerificationQueueLimit)
        ));
    }

    #[test]
    fn pool_checks_vardiff_share_seconds() {
        let root = TestRoot::new("pool-vardiff-share-seconds");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let destination = node.lock().unwrap().wallet_destination();
        let (certificate, key, _) = certificate(&root);
        let certificate = fs::read(certificate).unwrap();
        let key = fs::read(key).unwrap();
        let config = |seconds: u64, pplns: bool| {
            let mut config = PoolServerConfig::devnet(
                "127.0.0.1:0".parse().unwrap(),
                certificate.clone(),
                key.clone(),
                destination,
            );
            config.vardiff_share_seconds = seconds;
            config.pplns_policy = pplns.then(PoolPplnsPolicy::default);
            config
        };
        assert_eq!(config(0, false).vardiff_share_seconds, 0);

        for seconds in [1, 4, 301, u64::MAX] {
            for pplns in [true, false] {
                assert!(
                    matches!(
                        spawn_pool_server(Arc::clone(&node), config(seconds, pplns)),
                        Err(PoolError::InvalidVardiffShareSeconds)
                    ),
                    "{seconds} {pplns}"
                );
            }
        }

        // Without PPLNS every share is credited alike whatever its difficulty.
        for seconds in [5, 30, 300] {
            assert!(
                matches!(
                    spawn_pool_server(Arc::clone(&node), config(seconds, false)),
                    Err(PoolError::VardiffRequiresPplns)
                ),
                "{seconds}"
            );
        }

        for (seconds, pplns) in [(0, false), (0, true), (5, true), (300, true)] {
            let server = spawn_pool_server(Arc::clone(&node), config(seconds, pplns)).unwrap();
            assert_eq!(server.shared.vardiff_share_seconds, seconds);
            server.stop().unwrap();
        }
    }

    const VARDIFF_SECONDS: u64 = 30;
    const VARDIFF_FLOOR_WORK: u64 = 128;

    /// A session at level `k` whose window started at `start` and holds
    /// `shares` accepted shares of that level's work.
    fn vardiff_session(start: Instant, k: u32, shares: u32) -> SessionVardiff {
        let mut session = SessionVardiff::new(start, [0; 32]);
        session.k = k;
        for _ in 0..shares {
            session.record_share(start, U512::from(VARDIFF_FLOOR_WORK) << k, true);
        }
        session
    }

    /// Decides the level `seconds` after `start`.
    fn vardiff_retarget(
        session: &mut SessionVardiff,
        start: Instant,
        seconds: u64,
        k_max: u32,
        eligible: bool,
    ) -> u32 {
        let k = session.retarget(
            start + Duration::from_secs(seconds),
            VARDIFF_SECONDS,
            U512::from(VARDIFF_FLOOR_WORK),
            k_max,
            eligible,
        );
        assert_eq!(k, session.k);
        k
    }

    /// Whether the session's window started again `seconds` after `start`.
    fn vardiff_window_restarted(session: &SessionVardiff, start: Instant, seconds: u64) -> bool {
        session.window_started == start + Duration::from_secs(seconds)
            && session.window_shares == 0
            && session.window_work == 0.0
            && !session.window_busy
    }

    #[test]
    fn vardiff_session_counts_accepted_shares() {
        let start = Instant::now();
        let mut session = SessionVardiff::new(start, [7; 32]);
        assert_eq!(session.k, 0);
        assert_eq!(session.decided_for, [7; 32]);
        assert!(session.connected);
        assert_eq!(session.last_seen, start);
        assert!(!session.eligible());

        for share in 1..=15_u32 {
            let now = start + Duration::from_secs(u64::from(share));
            session.record_share(now, U512::from(128_u64), true);
            assert_eq!(session.window_shares, share);
            assert_eq!(session.in_range_run, share);
            assert_eq!(session.last_seen, now);
            assert!(!session.eligible());
        }
        assert_eq!(session.window_work, 15.0 * 128.0);
        assert_eq!(session.window_started, start);
        session.record_share(start, U512::from(128_u64), true);
        assert!(session.eligible());

        // A share outside the session's own nonce range restarts the run.
        session.record_share(start, U512::from(128_u64), false);
        assert_eq!(session.in_range_run, 0);
        assert_eq!(session.window_shares, 17);
        assert!(!session.eligible());

        session.in_range_run = u32::MAX;
        session.window_shares = u32::MAX;
        session.record_share(start, U512::from(128_u64), true);
        assert_eq!(session.in_range_run, u32::MAX);
        assert_eq!(session.window_shares, u32::MAX);

        assert!(!session.window_busy);
        session.note_busy();
        assert!(session.window_busy);

        assert_eq!(work_as_f64(U512::zero()), 0.0);
        assert_eq!(work_as_f64(U512::from(73_000_u64)), 73_000.0);
        assert_eq!(work_as_f64(U512::one() << 255), 2_f64.powi(255));
    }

    #[test]
    fn vardiff_raises_a_fast_session_by_at_most_two_levels() {
        let start = Instant::now();
        // 13 shares in 61 s is more than six times the aim of one per 30 s.
        let mut session = vardiff_session(start, 0, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, true), 2);
        assert!(vardiff_window_restarted(&session, start, 61));

        // Between two and 2.8 times the aim is one level.
        let mut session = vardiff_session(start, 1, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 100, 4, true), 2);
        assert!(vardiff_window_restarted(&session, start, 100));

        // Exactly twice the aim is one level.
        let mut session = vardiff_session(start, 0, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 120, 4, true), 1);
    }

    #[test]
    fn vardiff_keeps_a_session_near_its_share_rate() {
        let start = Instant::now();
        for k in [0, 2] {
            // Just under twice the aim, and just over half of it.
            for seconds in [121, 240, 479] {
                let mut session = vardiff_session(start, k, 8);
                assert_eq!(vardiff_retarget(&mut session, start, seconds, 4, true), k);
                assert_eq!(session.window_shares, 8);
                assert_eq!(session.window_started, start);
            }
        }

        // One share every 30 s, with a new block every 60 s.
        let mut session = SessionVardiff::new(start, [0; 32]);
        session.k = 1;
        let mut window_shares = 0;
        for block in 1..=120_u64 {
            for share in 0..2 {
                session.record_share(
                    start + Duration::from_secs(block * 60 - 45 + share * 30),
                    U512::from(2 * VARDIFF_FLOOR_WORK),
                    true,
                );
            }
            assert_eq!(
                vardiff_retarget(&mut session, start, block * 60, 4, true),
                1
            );
            window_shares = window_shares.max(session.window_shares);
        }
        // The window starts again every 30 intervals.
        assert_eq!(window_shares, 28);
    }

    #[test]
    fn vardiff_waits_for_enough_shares() {
        let start = Instant::now();
        // Seven shares are too few to raise a session, however fast.
        let mut session = vardiff_session(start, 0, 7);
        for seconds in [1, 31, 61] {
            assert_eq!(vardiff_retarget(&mut session, start, seconds, 4, true), 0);
            assert_eq!(session.window_shares, 7);
            assert_eq!(session.window_started, start);
        }
        // Eight are too few before one interval has passed.
        let mut session = vardiff_session(start, 0, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 29, 4, true), 0);
        assert_eq!(vardiff_retarget(&mut session, start, 30, 4, true), 2);

        // Seven shares are too few to lower one before sixteen intervals.
        let mut session = vardiff_session(start, 2, 7);
        assert_eq!(vardiff_retarget(&mut session, start, 479, 4, true), 2);
        assert_eq!(session.window_shares, 7);
        assert_eq!(vardiff_retarget(&mut session, start, 480, 4, true), 1);
        assert!(vardiff_window_restarted(&session, start, 480));
    }

    #[test]
    fn vardiff_lowers_a_session_without_shares() {
        let start = Instant::now();
        let mut session = vardiff_session(start, 3, 0);
        assert_eq!(vardiff_retarget(&mut session, start, 479, 4, true), 3);
        assert_eq!(session.window_started, start);
        assert_eq!(vardiff_retarget(&mut session, start, 480, 4, true), 1);
        assert!(vardiff_window_restarted(&session, start, 480));
        assert_eq!(vardiff_retarget(&mut session, start, 959, 4, true), 1);
        // Never below the pool's minimum share difficulty.
        assert_eq!(vardiff_retarget(&mut session, start, 960, 4, true), 0);
        assert_eq!(vardiff_retarget(&mut session, start, 1_440, 4, true), 0);
        assert_eq!(vardiff_retarget(&mut session, start, 1_920, 4, true), 0);

        // A slow session is lowered by at most two levels at a time.
        let mut session = vardiff_session(start, 4, 1);
        assert_eq!(vardiff_retarget(&mut session, start, 4_000, 4, true), 2);
        let mut session = vardiff_session(start, 4, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 480, 4, true), 3);
        let mut session = vardiff_session(start, 1, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 4_000, 4, true), 0);
    }

    #[test]
    fn vardiff_level_never_exceeds_the_block_limit() {
        let start = Instant::now();
        let mut session = vardiff_session(start, 3, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, true), 4);
        let mut session = vardiff_session(start, 4, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, true), 4);
        let mut session = vardiff_session(start, 0, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 1, true), 1);
        let mut session = vardiff_session(start, 0, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 0, true), 0);
        assert_eq!(session.window_shares, 13);

        // A block that allows less brings the level down whatever the window
        // holds.
        let mut session = vardiff_session(start, 3, 2);
        assert_eq!(vardiff_retarget(&mut session, start, 10, 1, true), 1);
        assert!(vardiff_window_restarted(&session, start, 10));
        let mut session = vardiff_session(start, 3, 8);
        assert_eq!(vardiff_retarget(&mut session, start, 240, 0, true), 0);
        let mut session = vardiff_session(start, 3, 8);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 240, 2, true), 2);
        let mut session = vardiff_session(start, 3, 8);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 240, 0, false), 0);
    }

    #[test]
    fn vardiff_busy_window_raises_only_an_eligible_session() {
        let start = Instant::now();
        // The window alone would lower the session by two levels.
        let mut session = vardiff_session(start, 2, 0);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 480, 4, true), 3);
        assert!(vardiff_window_restarted(&session, start, 480));

        // It would raise the session by two levels.
        let mut session = vardiff_session(start, 1, 13);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, true), 2);

        // A window too short to decide anything still counts a busy answer.
        let mut session = vardiff_session(start, 0, 1);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 2, 4, true), 1);
        assert!(vardiff_window_restarted(&session, start, 2));

        let mut session = vardiff_session(start, 4, 0);
        session.note_busy();
        assert_eq!(vardiff_retarget(&mut session, start, 480, 4, true), 4);

        // Not eligible: unchanged, neither raised nor lowered.
        for (shares, seconds) in [(0, 480), (13, 61), (1, 2)] {
            let mut session = vardiff_session(start, 2, shares);
            session.note_busy();
            assert_eq!(vardiff_retarget(&mut session, start, seconds, 4, false), 2);
            assert!(vardiff_window_restarted(&session, start, seconds));
        }
    }

    #[test]
    fn vardiff_session_that_is_not_eligible_returns_to_the_minimum() {
        let start = Instant::now();
        // Fast, steady and slow windows alike.
        for (shares, seconds) in [(13, 61), (8, 240), (8, 480), (0, 480)] {
            let mut session = vardiff_session(start, 2, shares);
            assert_eq!(vardiff_retarget(&mut session, start, seconds, 4, false), 0);
            assert!(vardiff_window_restarted(&session, start, seconds));
        }
        // A fast session at the minimum is not raised.
        let mut session = vardiff_session(start, 0, 13);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, false), 0);
        assert_eq!(session.window_shares, 13);
        // Nothing is decided on a window that is too short.
        let mut session = vardiff_session(start, 2, 7);
        assert_eq!(vardiff_retarget(&mut session, start, 61, 4, false), 2);
    }

    #[test]
    fn vardiff_window_restarts_after_thirty_intervals() {
        let start = Instant::now();
        let mut session = vardiff_session(start, 1, 30);
        assert_eq!(vardiff_retarget(&mut session, start, 899, 4, true), 1);
        assert_eq!(session.window_shares, 30);
        assert_eq!(session.window_started, start);
        assert_eq!(vardiff_retarget(&mut session, start, 900, 4, true), 1);
        assert!(vardiff_window_restarted(&session, start, 900));
        // The run of shares inside the session's nonce range is kept.
        assert_eq!(session.in_range_run, 30);
    }

    #[test]
    fn vardiff_k_max_keeps_32_shares_in_a_block() {
        let floor = target_with_leading_zero_bits(7);
        assert_eq!(target_work(floor).unwrap(), U512::from(128_u64));
        // A block of 73,000 work: 73,000 / 32 allows 2,048 and not 4,096.
        let mut chain = [0_u8; 32];
        chain.copy_from_slice(
            &((U512::one() << 256) / U512::from(73_000_u64) - U512::one()).to_big_endian()[32..],
        );
        assert_eq!(target_work(chain).unwrap(), U512::from(73_000_u64));
        assert_eq!(vardiff_k_max(floor, chain).unwrap(), 4);
        assert_eq!(
            target_work(vardiff_target(floor, 4)).unwrap(),
            U512::from(2_048_u64)
        );

        for (chain_bits, k_max) in [(7, 0), (8, 0), (12, 0), (13, 1), (14, 2), (20, 8)] {
            let chain = target_with_leading_zero_bits(chain_bits);
            assert_eq!(vardiff_k_max(floor, chain).unwrap(), k_max, "{chain_bits}");
            assert!(vardiff_target(floor, k_max) >= chain);
            let share_work = target_work(vardiff_target(floor, k_max)).unwrap();
            assert_eq!(share_work, U512::from(128_u64 << k_max));
            if k_max > 0 {
                assert!(share_work * U512::from(32_u64) <= target_work(chain).unwrap());
            }
        }
        // The hardest and the easiest chain targets.
        let mut hardest = [0_u8; 32];
        hardest[31] = 1;
        assert_eq!(vardiff_k_max(floor, hardest).unwrap(), 243);
        assert_eq!(vardiff_k_max([0xff; 32], [0xff; 32]).unwrap(), 0);

        assert_eq!(vardiff_target(floor, 0), floor);
        assert_eq!(vardiff_target([0xff; 32], 8)[..2], [0x00, 0xff]);
        assert_eq!(vardiff_target([0xff; 32], 256), [0; 32]);
    }

    /// A devnet pool that sets share difficulty per connection. Its minimum
    /// share target leaves two levels below a devnet block.
    fn vardiff_server(
        label: &str,
        configure: impl FnOnce(&mut PoolServerConfig),
    ) -> (TestRoot, PoolServerHandle, [u8; 32]) {
        let (root, server, pin) = server_with_config(label, |config| {
            config.share_target = target_with_leading_zero_bits(1);
            config.pplns_policy = Some(PoolPplnsPolicy::default());
            config.vardiff_share_seconds = VARDIFF_SECONDS;
            configure(config);
        });
        let job = current_job(&server.shared).unwrap();
        assert_eq!(job.share_target, target_with_leading_zero_bits(1));
        assert_eq!(
            vardiff_k_max(job.share_target, job.challenge.target).unwrap(),
            2
        );
        (root, server, pin)
    }

    /// The bytes of the job message that carries `job`.
    fn job_message(job: &PoolJob) -> Vec<u8> {
        serde_json::to_vec(&ServerMessage::Job { job: job.clone() }).unwrap()
    }

    /// The first nonce from `start` on, wrapping, whose work digest for
    /// `job`'s block passes `wanted`.
    fn find_nonce(job: &PoolJob, start: u64, wanted: impl Fn([u8; 32]) -> bool) -> u64 {
        let mut every_nonce = job.clone();
        every_nonce.share_target = [0xff; 32];
        let work = PoolMiningWork::from_job(every_nonce).unwrap();
        let mut nonce = start;
        loop {
            match work.search_range(nonce, 1, || false).unwrap() {
                PoolWorkSearchResult::Found { work_digest, .. } if wanted(work_digest) => {
                    return nonce;
                }
                _ => nonce = nonce.wrapping_add(1),
            }
        }
    }

    /// A nonce from `start` on that is a share at `target` and not a block.
    fn find_share_at(job: &PoolJob, start: u64, target: [u8; 32]) -> u64 {
        find_nonce(job, start, |digest| {
            digest <= target && digest > job.challenge.target
        })
    }

    /// A nonce from `start` on that is a share at `easy` and not at `hard`.
    fn find_share_between(job: &PoolJob, start: u64, easy: [u8; 32], hard: [u8; 32]) -> u64 {
        find_nonce(job, start, |digest| digest <= easy && digest > hard)
    }

    /// Mines a block on the pool's node, which changes the tip.
    fn change_tip(server: &PoolServerHandle) {
        server
            .shared
            .node
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                10_000,
            )
            .unwrap();
    }

    /// Waits for the next job the pool pushes to `client`.
    fn pushed_job(client: &mut PoolClient) -> PoolJob {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "no job was pushed");
            match client.receive() {
                Ok(PoolClientEvent::Job(job)) => return job,
                Ok(PoolClientEvent::ShareResult(_)) => panic!("unsolicited share result"),
                Err(PoolError::Io(error)) if is_timeout(&error) => {}
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// Asserts that the pool sends nothing to an idle `client`.
    fn assert_nothing_is_pushed(client: &mut PoolClient) {
        let until = Instant::now() + 4 * POOL_READ_TIMEOUT;
        while Instant::now() < until {
            match client.receive() {
                Err(PoolError::Io(error)) if is_timeout(&error) => {}
                Ok(event) => panic!("unexpected {event:?}"),
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// Submits a share and returns the first message the pool answers with.
    fn submit_share_for_first_message(
        client: &mut PoolClient,
        job_id: [u8; 32],
        nonce: u64,
    ) -> PoolClientEvent {
        write_frame(
            &mut client.stream,
            &ClientMessage::SubmitShare { job_id, nonce },
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "the share was not answered");
            match client.receive() {
                Ok(event) => return event,
                Err(PoolError::Io(error)) if is_timeout(&error) => {}
                Err(error) => panic!("{error}"),
            }
        }
    }

    fn submit_for_code(client: &mut PoolClient, job_id: [u8; 32], nonce: u64) -> String {
        submit_share_past_rate_limit(client, job_id, nonce).code
    }

    fn measured_session<T>(
        server: &PoolServerHandle,
        session_id: u64,
        read: impl FnOnce(&mut SessionVardiff) -> T,
    ) -> T {
        read(
            server
                .shared
                .state
                .lock()
                .unwrap()
                .vardiff
                .get_mut(&session_id)
                .expect("the session is measured"),
        )
    }

    fn session_job_of(server: &PoolServerHandle, session_id: u64) -> Option<SessionJob> {
        server
            .shared
            .state
            .lock()
            .unwrap()
            .session_jobs
            .get(&session_id)
            .copied()
    }

    /// The work of each PPLNS share record of `session_id`, oldest first.
    fn pplns_share_work(server: &PoolServerHandle, session_id: u64) -> Vec<U512> {
        server
            .shared
            .ledger
            .state
            .lock()
            .unwrap()
            .pplns_shares
            .iter()
            .filter(|share| share.session_id == session_id)
            .map(|share| decode_work(&share.work, "PPLNS share work").unwrap())
            .collect()
    }

    /// Raises `client`'s session to level `k`: it has a share accepted at the
    /// minimum, its level is set, and the tip changes. Returns the session's
    /// job for the new block. Other clients are pushed the pool's new job.
    fn raise_session(server: &PoolServerHandle, client: &mut PoolClient, k: u32) -> PoolJob {
        let floor = client.current_job().clone();
        assert_eq!(floor, current_job(&server.shared).unwrap());
        let mut nonce = client.current_nonce_origin();
        loop {
            nonce = find_share_at(&floor, nonce, floor.share_target);
            match submit_for_code(client, floor.job_id, nonce).as_str() {
                "share_accepted" => break,
                "duplicate_share" => nonce += 1,
                code => panic!("{code}"),
            }
        }
        measured_session(server, client.session_id(), |session| {
            session.k = k;
            session.in_range_run = POOL_VARDIFF_ELIGIBLE_RUN;
        });
        change_tip(server);
        let job = pushed_job(client);
        let pool_job = current_job(&server.shared).unwrap();
        assert_eq!(job.challenge, pool_job.challenge);
        assert_eq!(job.share_target, vardiff_target(pool_job.share_target, k));
        assert_ne!(job.job_id, pool_job.job_id);
        let own = session_job_of(server, client.session_id()).unwrap();
        assert_eq!(
            (own.job_id, own.share_target, own.k),
            (job.job_id, job.share_target, k)
        );
        assert_eq!(own.origin, client.current_nonce_origin());
        job
    }

    fn wait_for_connections(server: &PoolServerHandle, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while server.shared.active_connections.load(Ordering::Acquire) != count {
            assert!(Instant::now() < deadline, "connections did not settle");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn session_nonce_ranges_wrap_past_the_largest_nonce() {
        let origin = 77_u64;
        assert!(nonce_in_session_range(origin, origin));
        assert!(nonce_in_session_range(
            origin,
            origin + POOL_SESSION_NONCE_RANGE - 1
        ));
        assert!(!nonce_in_session_range(
            origin,
            origin + POOL_SESSION_NONCE_RANGE
        ));
        assert!(!nonce_in_session_range(origin, origin - 1));
        assert!(!nonce_in_session_range(origin, u64::MAX));

        let origin = u64::MAX - 5;
        for nonce in [origin, u64::MAX, 0, POOL_SESSION_NONCE_RANGE - 7] {
            assert!(nonce_in_session_range(origin, nonce), "{nonce}");
        }
        for nonce in [origin - 1, POOL_SESSION_NONCE_RANGE - 6, u64::MAX / 2] {
            assert!(!nonce_in_session_range(origin, nonce), "{nonce}");
        }
    }

    #[test]
    fn session_nonce_ranges_overlap_in_either_order_and_past_the_largest_nonce() {
        let last = POOL_SESSION_NONCE_RANGE - 1;
        for first in [0, 77, u64::MAX - last, u64::MAX - 5, u64::MAX] {
            // A range shares a nonce with every range that starts inside it,
            // whichever of the two is named first.
            for distance in [0, 5, last] {
                let second = first.wrapping_add(distance);
                assert!(
                    session_nonce_ranges_overlap(first, second),
                    "{first} {distance}"
                );
                assert!(
                    session_nonce_ranges_overlap(second, first),
                    "{first} {distance}"
                );
            }
            // Ranges that start a whole range or more apart share none.
            for distance in [POOL_SESSION_NONCE_RANGE, 1 << 40, 1 << 63] {
                let second = first.wrapping_add(distance);
                assert!(
                    !session_nonce_ranges_overlap(first, second),
                    "{first} {distance}"
                );
                assert!(
                    !session_nonce_ranges_overlap(second, first),
                    "{first} {distance}"
                );
            }
        }
    }

    #[test]
    fn every_session_gets_the_pool_job_while_share_difficulty_is_not_per_connection() {
        for pplns in [false, true] {
            let (_root, server, pin) = server_with_config("vardiff-off", |config| {
                config.share_target = target_with_leading_zero_bits(1);
                config.pplns_policy = pplns.then(PoolPplnsPolicy::default);
            });
            assert_eq!(server.shared.vardiff_share_seconds, 0);
            let floor_work = U512::from(2_u64);
            let mut first = client(server.local_addr(), pin, "worker-1");
            let mut second = client(server.local_addr(), pin, "worker-2");
            let assert_no_session_state = || {
                let state = server.shared.state.lock().unwrap();
                assert!(state.vardiff.is_empty());
                assert!(state.session_jobs.is_empty());
            };

            let mut accepted = 0;
            for block in 0..2 {
                // Both sessions get the same bytes: the pool's job.
                let job = current_job(&server.shared).unwrap();
                assert_eq!(job_message(first.current_job()), job_message(&job));
                assert_eq!(job_message(second.current_job()), job_message(&job));

                // A share is accepted wherever its nonce is, a nonce is
                // accepted once, and the target is the pool's.
                let own = find_share_at(&job, first.current_nonce_origin(), job.share_target);
                let other = find_share_at(&job, second.current_nonce_origin(), job.share_target);
                let low = find_nonce(&job, own, |digest| digest > job.share_target);
                assert_eq!(
                    submit_for_code(&mut first, job.job_id, own),
                    "share_accepted"
                );
                assert_eq!(
                    submit_for_code(&mut first, job.job_id, other),
                    "share_accepted"
                );
                assert_eq!(
                    submit_for_code(&mut second, job.job_id, other),
                    "duplicate_share"
                );
                assert_eq!(
                    submit_for_code(&mut second, job.job_id, low),
                    "low_difficulty_share"
                );
                accepted += 2;
                assert_eq!(
                    server.shared.round_accepted_shares.load(Ordering::Acquire),
                    accepted
                );
                assert_no_session_state();

                if block == 0 {
                    change_tip(&server);
                    assert_ne!(pushed_job(&mut first).job_id, job.job_id);
                    pushed_job(&mut second);
                    assert_no_session_state();
                }
            }
            if pplns {
                assert_eq!(
                    pplns_share_work(&server, first.session_id()),
                    vec![floor_work; 4]
                );
            }

            // Reconnecting changes nothing either.
            let session_id = first.session_id();
            drop(first);
            wait_for_connections(&server, 1);
            let first = client(server.local_addr(), pin, "worker-1");
            assert_eq!(first.session_id(), session_id);
            assert_eq!(
                job_message(first.current_job()),
                job_message(&current_job(&server.shared).unwrap())
            );
            assert_no_session_state();
            server.stop().unwrap();
        }
    }

    #[test]
    fn share_difficulty_is_measured_from_a_sessions_first_accepted_share() {
        let (_root, server, pin) = vardiff_server("vardiff-measured-sessions", |_| {});
        let job = current_job(&server.shared).unwrap();
        let measured = || server.shared.state.lock().unwrap().vardiff.len();

        // Connecting, disconnecting and rejected shares measure nothing.
        let mut idle = client(server.local_addr(), pin, "idle");
        assert_eq!(job_message(idle.current_job()), job_message(&job));
        let low = find_nonce(&job, idle.current_nonce_origin(), |digest| {
            digest > job.share_target
        });
        assert_eq!(
            submit_for_code(&mut idle, job.job_id, low),
            "low_difficulty_share"
        );
        assert_eq!(submit_for_code(&mut idle, [0xee; 32], low), "stale_job");
        drop(idle);
        wait_for_connections(&server, 0);
        assert_eq!(measured(), 0);

        // The first accepted share starts a session's measurement at the
        // minimum share difficulty.
        let mut first = client(server.local_addr(), pin, "worker-1");
        let nonce = find_share_at(&job, first.current_nonce_origin(), job.share_target);
        assert_eq!(
            submit_for_code(&mut first, job.job_id, nonce),
            "share_accepted"
        );
        assert_eq!(measured(), 1);
        measured_session(&server, first.session_id(), |session| {
            assert_eq!(session.k, 0);
            assert_eq!(session.decided_for, job.job_id);
            assert!(session.connected);
            assert_eq!(session.window_shares, 1);
            assert_eq!(session.window_work, 2.0);
            assert_eq!(session.in_range_run, 1);
        });
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());

        // Another session starts from nothing, whatever the first one has.
        raise_session(&server, &mut first, 2);
        let mut second = client(server.local_addr(), pin, "worker-2");
        assert_ne!(second.session_id(), first.session_id());
        let job = current_job(&server.shared).unwrap();
        assert_eq!(job_message(second.current_job()), job_message(&job));
        assert_eq!(measured(), 1);

        // With every place taken by a connected session a new session is not
        // measured and stays at the minimum.
        let now = Instant::now();
        {
            let mut state = server.shared.state.lock().unwrap();
            for id in 0..POOL_MAX_VARDIFF_SESSIONS as u64 - 1 {
                state
                    .vardiff
                    .insert(1_000_000 + id, SessionVardiff::new(now, [0; 32]));
            }
            assert_eq!(state.vardiff.len(), POOL_MAX_VARDIFF_SESSIONS);
        }
        let nonce = find_share_at(&job, second.current_nonce_origin(), job.share_target);
        assert_eq!(
            submit_for_code(&mut second, job.job_id, nonce),
            "share_accepted"
        );
        {
            let state = server.shared.state.lock().unwrap();
            assert_eq!(state.vardiff.len(), POOL_MAX_VARDIFF_SESSIONS);
            assert!(!state.vardiff.contains_key(&second.session_id()));
        }

        // Only the session that has been disconnected the longest makes room.
        {
            let mut state = server.shared.state.lock().unwrap();
            for (id, away_seconds) in [(1_000_007, 5), (1_000_008, 9), (1_000_009, 7)] {
                let session = state.vardiff.get_mut(&id).unwrap();
                session.connected = false;
                session.last_seen = now - Duration::from_secs(away_seconds);
            }
        }
        let nonce = find_share_at(&job, nonce + 1, job.share_target);
        assert_eq!(
            submit_for_code(&mut second, job.job_id, nonce),
            "share_accepted"
        );
        {
            let state = server.shared.state.lock().unwrap();
            assert_eq!(state.vardiff.len(), POOL_MAX_VARDIFF_SESSIONS);
            assert!(state.vardiff.contains_key(&second.session_id()));
            assert!(!state.vardiff.contains_key(&1_000_008));
            assert!(state.vardiff.contains_key(&1_000_007));
            assert!(state.vardiff.contains_key(&1_000_009));
            assert!(state.vardiff.contains_key(&first.session_id()));
            assert_eq!(
                state
                    .vardiff
                    .values()
                    .filter(|session| !session.connected)
                    .count(),
                2
            );
        }
        server.stop().unwrap();
    }

    #[test]
    fn a_sessions_share_difficulty_changes_only_with_the_tip() {
        let (_root, server, pin) = vardiff_server("vardiff-tip-change-only", |_| {});
        let mut miner = client(server.local_addr(), pin, "worker-1");
        let job = miner.current_job().clone();
        // Without a higher level a session's job message is the pool's.
        assert_eq!(
            job_message(&job),
            job_message(&current_job(&server.shared).unwrap())
        );

        // Sixteen shares in the session's own nonce range.
        let mut nonce = miner.current_nonce_origin();
        for _ in 0..POOL_VARDIFF_ELIGIBLE_RUN {
            nonce = find_share_at(&job, nonce, job.share_target);
            assert_eq!(
                submit_for_code(&mut miner, job.job_id, nonce),
                "share_accepted"
            );
            nonce += 1;
        }
        // Make them the shares of the last 31 seconds: many times the aim of
        // one share every 30 seconds.
        measured_session(&server, miner.session_id(), |session| {
            assert!(session.eligible());
            session.window_started -= Duration::from_secs(31);
        });

        // Nothing changes inside the block, however long it lasts: no job is
        // pushed, and a share is answered without a new job before it.
        assert_nothing_is_pushed(&mut miner);
        nonce = find_share_at(&job, nonce, job.share_target);
        match submit_share_for_first_message(&mut miner, job.job_id, nonce) {
            PoolClientEvent::ShareResult(result) => assert_eq!(result.code, "share_accepted"),
            PoolClientEvent::Job(_) => panic!("a job was sent inside the block"),
        }
        assert!(session_job_of(&server, miner.session_id()).is_none());
        assert_eq!(measured_session(&server, miner.session_id(), |s| s.k), 0);

        // The next block comes with a harder target and the session's own job.
        change_tip(&server);
        let raised = pushed_job(&mut miner);
        let pool_job = current_job(&server.shared).unwrap();
        assert_eq!(raised.challenge, pool_job.challenge);
        assert_ne!(raised.job_id, pool_job.job_id);
        assert_eq!(
            raised.share_target,
            vardiff_target(pool_job.share_target, 2)
        );
        let own = session_job_of(&server, miner.session_id()).unwrap();
        assert_eq!(own.job_id, raised.job_id);
        assert_eq!(
            own.origin,
            pool_nonce_origin(raised.job_id, miner.session_id())
        );
        measured_session(&server, miner.session_id(), |session| {
            assert_eq!(session.k, 2);
            assert_eq!(session.decided_for, pool_job.job_id);
            assert_eq!(session.window_shares, 0);
        });

        // That job stays for the whole block too.
        assert_nothing_is_pushed(&mut miner);
        let nonce = find_share_at(&raised, miner.current_nonce_origin(), raised.share_target);
        match submit_share_for_first_message(&mut miner, raised.job_id, nonce) {
            PoolClientEvent::ShareResult(result) => assert_eq!(result.code, "share_accepted"),
            PoolClientEvent::Job(_) => panic!("a job was sent inside the block"),
        }
        assert_eq!(miner.current_job(), &raised);
        server.stop().unwrap();
    }

    #[test]
    fn a_nonce_is_credited_at_one_share_difficulty_only() {
        let (_root, server, pin) = vardiff_server("vardiff-one-credit", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let mut floor = client(server.local_addr(), pin, "floor");
        let own_job = raise_session(&server, &mut raised, 2);
        let pool_job = pushed_job(&mut floor);
        assert_eq!(pool_job, current_job(&server.shared).unwrap());
        let (hard, easy) = (own_job.share_target, pool_job.share_target);
        let origin = raised.current_nonce_origin();
        let floor_work = target_work(easy).unwrap();
        let credited = |session_id| pplns_share_work(&server, session_id);
        // The share that started the raised session's measurement.
        assert_eq!(credited(raised.session_id()), vec![floor_work]);

        // In the raised session's range and a share at its target: credited
        // there, at its work, whichever session submits it first.
        let first = find_share_at(&pool_job, origin, hard);
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, first),
            "nonce_out_of_range"
        );
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, first),
            "share_accepted"
        );
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, first),
            "nonce_out_of_range"
        );
        let second = find_share_at(&pool_job, first + 1, hard);
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, second),
            "share_accepted"
        );
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, second),
            "nonce_out_of_range"
        );
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, second),
            "duplicate_share"
        );
        // Neither session may use the other's job id for it.
        assert_eq!(
            submit_for_code(&mut floor, own_job.job_id, second),
            "stale_job"
        );
        assert_eq!(
            submit_for_code(&mut raised, pool_job.job_id, second),
            "stale_job"
        );

        // In that range and a share at the minimum only: credited nowhere.
        let easy_only = find_share_between(&pool_job, second + 1, easy, hard);
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, easy_only),
            "low_difficulty_share"
        );
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, easy_only),
            "nonce_out_of_range"
        );
        assert_eq!(
            credited(raised.session_id()),
            vec![floor_work, floor_work << 2_u32, floor_work << 2_u32]
        );
        assert!(credited(floor.session_id()).is_empty());

        // Outside every session range and a share at the harder target:
        // credited at the minimum only, whichever session submits it first.
        let outside = floor.current_nonce_origin();
        let third = find_share_at(&pool_job, outside, hard);
        let fourth = find_share_at(&pool_job, third + 1, hard);
        assert!(!nonce_in_session_range(origin, third));
        assert!(!nonce_in_session_range(origin, fourth));
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, third),
            "share_accepted"
        );
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, third),
            "nonce_out_of_range"
        );
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, fourth),
            "nonce_out_of_range"
        );
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, fourth),
            "share_accepted"
        );
        assert_eq!(
            credited(raised.session_id()),
            vec![floor_work, floor_work << 2_u32, floor_work << 2_u32]
        );
        assert_eq!(credited(floor.session_id()), vec![floor_work; 2]);
        assert_eq!(
            server
                .shared
                .ledger
                .state
                .lock()
                .unwrap()
                .pplns_shares
                .len(),
            5
        );
        server.stop().unwrap();
    }

    #[test]
    fn a_share_outside_the_session_nonce_range_is_refused_before_it_is_checked() {
        // One check at a time and no queue: a held permit fills the checker.
        let (_root, server, pin) = vardiff_server("vardiff-range-before-check", |config| {
            config.max_queued_share_verifications = 0;
        });
        let mut raised = client(server.local_addr(), pin, "raised");
        let mut floor = client(server.local_addr(), pin, "floor");
        let pool_job = current_job(&server.shared).unwrap();
        let nonce = find_share_at(
            &pool_job,
            raised.current_nonce_origin(),
            pool_job.share_target,
        );
        assert_eq!(
            submit_for_code(&mut raised, pool_job.job_id, nonce),
            "share_accepted"
        );

        // Give the session a job whose nonce range wraps past the largest
        // nonce.
        let origin = u64::MAX - 5;
        let own = SessionJob {
            job_id: random_nonce().unwrap(),
            share_target: vardiff_target(pool_job.share_target, 1),
            k: 1,
            origin,
        };
        {
            let mut state = server.shared.state.lock().unwrap();
            state.session_jobs.insert(raised.session_id(), own);
            let session = state.vardiff.get_mut(&raised.session_id()).unwrap();
            session.k = 1;
            session.in_range_run = POOL_VARDIFF_ELIGIBLE_RUN;
        }
        let own_job = pushed_job(&mut raised);
        assert_eq!(
            (own_job.job_id, own_job.share_target),
            (own.job_id, own.share_target)
        );
        let last_in_range = POOL_SESSION_NONCE_RANGE - 7;

        let permit = server
            .shared
            .share_verification
            .acquire(&server.shared.stop)
            .unwrap()
            .unwrap();
        // With the checker full, a share that reaches it is answered as busy.
        // A share outside the session's range never reaches it, and neither
        // does another session's share inside that range.
        for nonce in [origin, u64::MAX, 0, last_in_range] {
            assert_eq!(
                submit_for_code(&mut raised, own.job_id, nonce),
                "verifier_busy",
                "{nonce}"
            );
            assert_eq!(
                submit_for_code(&mut floor, pool_job.job_id, nonce),
                "nonce_out_of_range",
                "{nonce}"
            );
        }
        // The busy answers are noted for the session they went to.
        assert!(measured_session(&server, raised.session_id(), |s| s.window_busy));
        assert_eq!(measured_session(&server, raised.session_id(), |s| s.k), 1);
        for nonce in [origin - 1, last_in_range + 1] {
            assert_eq!(
                submit_for_code(&mut floor, pool_job.job_id, nonce),
                "verifier_busy",
                "{nonce}"
            );
        }
        for nonce in [origin - 1, last_in_range + 1] {
            assert_eq!(
                submit_for_code(&mut raised, own.job_id, nonce),
                "nonce_out_of_range",
                "{nonce}"
            );
        }
        drop(permit);

        // The session returns to the minimum with the next block; its job
        // for this block stays, and a share in its range is still accepted.
        measured_session(&server, raised.session_id(), |session| {
            assert_eq!(session.k, 0);
            assert_eq!(session.in_range_run, 0);
        });
        assert_eq!(raised.current_job(), &own_job);
        let wrapped = find_share_at(&pool_job, 0, own.share_target);
        assert!(wrapped < last_in_range);
        assert_eq!(
            submit_for_code(&mut raised, own.job_id, wrapped),
            "share_accepted"
        );
        assert_eq!(
            pplns_share_work(&server, raised.session_id()),
            vec![U512::from(2_u64), U512::from(4_u64)]
        );
        // None of the refused shares was remembered as submitted.
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        assert_eq!(active.seen_nonces.lock().unwrap().len(), 2);

        change_tip(&server);
        let next = pushed_job(&mut raised);
        assert_eq!(next, current_job(&server.shared).unwrap());
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());
        server.stop().unwrap();
    }

    #[test]
    fn a_session_is_closed_after_sixteen_shares_outside_its_nonce_range() {
        let (_root, server, pin) = vardiff_server("vardiff-range-close", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let mut floor = client(server.local_addr(), pin, "floor");
        let own_job = raise_session(&server, &mut raised, 1);
        let pool_job = pushed_job(&mut floor);
        let origin = raised.current_nonce_origin();
        let low = find_nonce(&pool_job, floor.current_nonce_origin(), |digest| {
            digest > pool_job.share_target
        });

        // Low-difficulty shares and shares outside the range count together.
        for nonce in 0..8 {
            assert_eq!(
                submit_for_code(&mut floor, pool_job.job_id, origin + nonce),
                "nonce_out_of_range"
            );
        }
        for _ in 0..7 {
            assert_eq!(
                submit_for_code(&mut floor, pool_job.job_id, low),
                "low_difficulty_share"
            );
        }
        let last = submit_share_past_rate_limit(&mut floor, pool_job.job_id, origin);
        assert_eq!(last.code, "nonce_out_of_range");
        assert!(!last.accepted && !last.block_accepted);
        assert_eq!(last.session.rejected_shares, 16);
        assert_session_closed_by_pool(&mut floor, pool_job.job_id, origin);

        // The raised session is closed the same way.
        for nonce in 1..=POOL_MAX_CONSECUTIVE_REJECTED_SHARES {
            assert_eq!(
                submit_for_code(
                    &mut raised,
                    own_job.job_id,
                    origin.wrapping_sub(u64::from(nonce))
                ),
                "nonce_out_of_range"
            );
        }
        assert_session_closed_by_pool(&mut raised, own_job.job_id, origin);
        server.stop().unwrap();
    }

    #[test]
    fn a_raised_session_is_credited_with_the_work_of_its_share_difficulty() {
        let (_root, server, pin) = vardiff_server("vardiff-session-credit", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let own_job = raise_session(&server, &mut raised, 2);
        let pool_job = current_job(&server.shared).unwrap();
        let (hard, easy) = (own_job.share_target, pool_job.share_target);
        let origin = raised.current_nonce_origin();
        let floor_work = target_work(easy).unwrap();
        let session_id = raised.session_id();
        let round = || server.shared.round_accepted_shares.load(Ordering::Acquire);
        assert_eq!(round(), 1);

        // A share at the minimum only is not a share of this session.
        let easy_only = find_share_between(&pool_job, origin, easy, hard);
        let result = submit_share_past_rate_limit(&mut raised, own_job.job_id, easy_only);
        assert_eq!(result.code, "low_difficulty_share");
        assert_eq!(result.session.accepted_shares, 1);
        assert_eq!(round(), 1);

        // A share at the session's target counts with four times the work.
        let share = find_share_at(&pool_job, origin, hard);
        let result = submit_share_past_rate_limit(&mut raised, own_job.job_id, share);
        assert_eq!(result.code, "share_accepted");
        assert_eq!(result.session.accepted_shares, 2);
        assert_eq!(
            pplns_share_work(&server, session_id),
            vec![floor_work, floor_work << 2_u32]
        );
        assert_eq!(round(), 1 + 4);
        measured_session(&server, session_id, |session| {
            assert_eq!(session.window_shares, 2);
            assert_eq!(session.window_work, 2.0 + 8.0);
            assert_eq!(session.in_range_run, POOL_VARDIFF_ELIGIBLE_RUN + 1);
        });

        // A block found by the session is accepted, and the session is
        // credited for it with the same work.
        let block = find_nonce(&pool_job, origin, |digest| {
            digest <= pool_job.challenge.target
        });
        let result = submit_share_past_rate_limit(&mut raised, own_job.job_id, block);
        assert_eq!(result.code, "block_accepted");
        assert!(result.accepted && result.block_accepted);
        assert_eq!(
            pplns_share_work(&server, session_id),
            vec![floor_work, floor_work << 2_u32, floor_work << 2_u32]
        );
        {
            let ledger = server.shared.ledger.state.lock().unwrap();
            assert_eq!(ledger.pplns_blocks.len(), 1);
            let block = ledger.pplns_blocks.values().next().unwrap();
            assert_eq!(
                decode_work(&block.share_work, "block share work").unwrap(),
                floor_work << 2_u32
            );
        }
        assert_eq!(round(), 0);
        assert_eq!(
            measured_session(&server, session_id, |session| session.window_shares),
            3
        );

        // The next block's job, sent ahead of the share's answer, is again
        // the session's own.
        let next = raised.current_job().clone();
        let pool_job = current_job(&server.shared).unwrap();
        assert_eq!(next.challenge, pool_job.challenge);
        assert_eq!(next.share_target, vardiff_target(pool_job.share_target, 2));
        assert_ne!(next.job_id, own_job.job_id);
        assert_ne!(next.job_id, pool_job.job_id);
        assert_eq!(server.shared.state.lock().unwrap().session_jobs.len(), 1);
        server.stop().unwrap();
    }

    #[test]
    fn dashboard_omits_share_difficulty_while_it_is_not_set_per_connection() {
        let (_root, server, pin) = server_with_config("dashboard-vardiff-off", |config| {
            config.share_target = target_with_leading_zero_bits(1);
            config.pplns_policy = Some(PoolPplnsPolicy::default());
        });
        let mut connected = client(server.local_addr(), pin, "connected");
        let job = connected.current_job().clone();
        let nonce = find_share_at(&job, connected.current_nonce_origin(), job.share_target);
        assert_eq!(
            submit_for_code(&mut connected, job.job_id, nonce),
            "share_accepted"
        );

        let snapshot = server.dashboard_source().snapshot().unwrap();
        assert_eq!(snapshot.vardiff_share_seconds, None);
        assert_eq!(snapshot.workers.len(), 1);
        assert!(snapshot.workers[0].connected);
        assert_eq!(snapshot.workers[0].accepted_shares, 1);
        assert_eq!(snapshot.workers[0].share_difficulty, 0);

        // Neither value is written, and a document without them is read.
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains("vardiff_share_seconds"));
        assert!(!json.contains("share_difficulty"));
        assert_eq!(
            serde_json::from_str::<PoolDashboardSnapshot>(&json).unwrap(),
            snapshot
        );
        server.stop().unwrap();
    }

    #[test]
    fn dashboard_reports_share_difficulty_when_it_is_set_per_connection() {
        let (_root, server, pin) = vardiff_server("dashboard-vardiff-on", |_| {});
        let mut raised = client(server.local_addr(), pin, "two-connections");
        let _second = client(server.local_addr(), pin, "two-connections");
        let _minimum = client(server.local_addr(), pin, "minimum");
        let away = client(server.local_addr(), pin, "away");
        let wait_for_disconnect = |session_id: u64| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while server.shared.ledger.state.lock().unwrap().sessions[&session_id].connected {
                assert!(Instant::now() < deadline, "the session stayed connected");
                thread::sleep(Duration::from_millis(10));
            }
        };
        let away_session = away.session_id();
        drop(away);
        wait_for_disconnect(away_session);
        let worker = |snapshot: &PoolDashboardSnapshot, name: &str| {
            snapshot
                .workers
                .iter()
                .find(|worker| worker.worker == name)
                .unwrap()
                .clone()
        };

        let raised_session = raised.session_id();
        let own_job = raise_session(&server, &mut raised, 2);
        let pool_job = current_job(&server.shared).unwrap();
        let work = |target| target_work(target).unwrap().low_u64();
        let minimum_work = work(pool_job.share_target);
        let raised_work = work(own_job.share_target);
        assert_eq!((minimum_work, raised_work), (2, 8));

        // A worker shows the highest share work among its connected
        // sessions; a worker that is not connected shows none.
        let snapshot = server.dashboard_source().snapshot().unwrap();
        assert_eq!(snapshot.vardiff_share_seconds, Some(VARDIFF_SECONDS));
        assert_eq!(snapshot.share_target, hex::encode(pool_job.share_target));
        assert_eq!(
            worker(&snapshot, "two-connections").share_difficulty,
            raised_work
        );
        assert_eq!(worker(&snapshot, "minimum").share_difficulty, minimum_work);
        assert!(!worker(&snapshot, "away").connected);
        assert_eq!(worker(&snapshot, "away").share_difficulty, 0);

        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["vardiff_share_seconds"], VARDIFF_SECONDS);
        let workers = json["workers"].as_array().unwrap();
        assert_eq!(workers.len(), 3);
        for worker in workers {
            assert_eq!(
                worker.get("share_difficulty").is_some(),
                worker["connected"] == true,
                "{worker}"
            );
        }
        assert_eq!(
            serde_json::from_value::<PoolDashboardSnapshot>(json).unwrap(),
            snapshot
        );

        // The session above the minimum leaves. Its job stays for the block,
        // and the worker's other connection is at the minimum.
        drop(raised);
        wait_for_disconnect(raised_session);
        assert!(session_job_of(&server, raised_session).is_some());
        let snapshot = server.dashboard_source().snapshot().unwrap();
        assert!(worker(&snapshot, "two-connections").connected);
        assert_eq!(
            worker(&snapshot, "two-connections").share_difficulty,
            minimum_work
        );
        server.stop().unwrap();
    }

    #[test]
    fn a_raised_session_keeps_its_job_and_nonce_range_for_the_block_when_it_reconnects() {
        let (_root, server, pin) = vardiff_server("vardiff-reconnect", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let mut floor = client(server.local_addr(), pin, "floor");
        let session_id = raised.session_id();
        let own_job = raise_session(&server, &mut raised, 2);
        let pool_job = pushed_job(&mut floor);
        let origin = raised.current_nonce_origin();
        let first = find_share_at(&pool_job, origin, own_job.share_target);
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, first),
            "share_accepted"
        );

        // While the session is away no other session may use its range.
        drop(raised);
        wait_for_connections(&server, 1);
        measured_session(&server, session_id, |session| {
            assert!(!session.connected);
            assert_eq!(session.k, 2);
        });
        let second = find_share_at(&pool_job, first + 1, own_job.share_target);
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, second),
            "nonce_out_of_range"
        );

        // It comes back to the same job, target and measurement.
        let mut raised = client(server.local_addr(), pin, "raised");
        assert_eq!(raised.session_id(), session_id);
        assert_eq!(raised.current_job(), &own_job);
        assert_eq!(raised.current_nonce_origin(), origin);
        measured_session(&server, session_id, |session| {
            assert!(session.connected);
            assert_eq!(session.k, 2);
            assert_eq!(session.window_shares, 2);
        });
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, second),
            "share_accepted"
        );
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, first),
            "duplicate_share"
        );

        // So does a session that was away for nearly the share interval.
        drop(raised);
        wait_for_connections(&server, 1);
        let (window_started, in_range_run) = measured_session(&server, session_id, |session| {
            assert_eq!(session.window_shares, 3);
            session.last_seen -= Duration::from_secs(VARDIFF_SECONDS - 5);
            (session.window_started, session.in_range_run)
        });
        assert_eq!(in_range_run, POOL_VARDIFF_ELIGIBLE_RUN + 2);
        let raised = client(server.local_addr(), pin, "raised");
        assert_eq!(raised.current_job(), &own_job);
        measured_session(&server, session_id, |session| {
            assert!(session.connected);
            assert_eq!(session.k, 2);
            assert_eq!(session.window_shares, 3);
            assert_eq!(session.window_started, window_started);
            assert_eq!(session.in_range_run, in_range_run);
        });

        // A session that was away for longer than the share interval is at
        // the minimum again and is measured anew; the count of shares in its
        // own range stays, and so does its job for this block.
        drop(raised);
        wait_for_connections(&server, 1);
        measured_session(&server, session_id, |session| {
            session.last_seen -= Duration::from_secs(VARDIFF_SECONDS + 1);
        });
        let reconnected_from = Instant::now();
        let mut raised = client(server.local_addr(), pin, "raised");
        assert_eq!(raised.current_job(), &own_job);
        assert_eq!(session_job_of(&server, session_id).unwrap().k, 2);
        measured_session(&server, session_id, |session| {
            assert!(session.connected);
            assert_eq!(session.k, 0);
            assert_eq!(session.window_shares, 0);
            assert_eq!(session.window_work, 0.0);
            assert!(session.window_started >= reconnected_from);
            assert_eq!(session.in_range_run, in_range_run);
        });

        // The ranges of a block end with it, and the returned session gets
        // the pool's job for the next block.
        change_tip(&server);
        assert_eq!(
            pushed_job(&mut raised),
            current_job(&server.shared).unwrap()
        );
        let pool_job = pushed_job(&mut floor);
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());
        let in_old_range = find_share_at(&pool_job, origin, pool_job.share_target);
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, in_old_range),
            "share_accepted"
        );
        server.stop().unwrap();
    }

    #[test]
    fn a_returning_sessions_job_for_a_new_block_is_decided_when_it_connects() {
        let (_root, server, pin) = vardiff_server("vardiff-connect-decision", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let session_id = raised.session_id();
        let old_job = raise_session(&server, &mut raised, 2);
        let old_pool_job = current_job(&server.shared).unwrap();

        // The tip changes while the session is away. Its job ends with the
        // block, and no job is built for it while it is not connected.
        drop(raised);
        wait_for_connections(&server, 0);
        change_tip(&server);
        let deadline = Instant::now() + Duration::from_secs(10);
        while current_job(&server.shared).unwrap().job_id == old_pool_job.job_id {
            assert!(Instant::now() < deadline, "the pool job did not change");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());
        measured_session(&server, session_id, |session| {
            assert!(!session.connected);
            assert_eq!(session.k, 2);
            assert_eq!(session.decided_for, old_pool_job.job_id);
        });

        // Back within the share interval, its first job is its own job for
        // the new block, at the level it had.
        let raised = client(server.local_addr(), pin, "raised");
        assert_eq!(raised.session_id(), session_id);
        let pool_job = current_job(&server.shared).unwrap();
        let job = raised.current_job().clone();
        assert_eq!(job.challenge, pool_job.challenge);
        assert_eq!(job.share_target, vardiff_target(pool_job.share_target, 2));
        assert_ne!(job.job_id, pool_job.job_id);
        assert_ne!(job.job_id, old_job.job_id);
        let own = session_job_of(&server, session_id).unwrap();
        assert_eq!(
            (own.job_id, own.share_target, own.k),
            (job.job_id, job.share_target, 2)
        );
        assert_eq!(own.origin, pool_nonce_origin(job.job_id, session_id));
        assert_eq!(own.origin, raised.current_nonce_origin());
        measured_session(&server, session_id, |session| {
            assert!(session.connected);
            assert_eq!(session.k, 2);
            assert_eq!(session.decided_for, pool_job.job_id);
        });
        server.stop().unwrap();
    }

    #[test]
    fn a_raised_sessions_share_for_another_job_is_stale_and_leaves_its_level() {
        let (_root, server, pin) = vardiff_server("vardiff-stale-other-job", |_| {});
        let mut raised = client(server.local_addr(), pin, "raised");
        let session_id = raised.session_id();
        let previous_job = raised.current_job().clone();
        let own_job = raise_session(&server, &mut raised, 2);
        let pool_job = current_job(&server.shared).unwrap();
        let outside = raised.current_nonce_origin().wrapping_sub(1);
        let level = || {
            measured_session(&server, session_id, |session| {
                (session.k, session.in_range_run)
            })
        };
        assert_eq!(level(), (2, POOL_VARDIFF_ELIGIBLE_RUN));

        // A share for the pool's job of this block, or for the job of the
        // block before, is stale whatever its nonce.
        for job_id in [pool_job.job_id, previous_job.job_id] {
            let result = submit_share_past_rate_limit(&mut raised, job_id, outside);
            assert_eq!(result.code, "stale_job");
            assert!(!result.accepted);
            assert_eq!(level(), (2, POOL_VARDIFF_ELIGIBLE_RUN));
        }
        assert_eq!(raised.current_job(), &own_job);

        // The same nonce for the session's own job is outside its range.
        assert_eq!(
            submit_for_code(&mut raised, own_job.job_id, outside),
            "nonce_out_of_range"
        );
        assert_eq!(level(), (0, 0));
        server.stop().unwrap();
    }

    #[test]
    fn a_session_is_raised_only_after_sixteen_shares_in_its_own_nonce_range() {
        let (_root, server, pin) = vardiff_server("vardiff-eligibility", |_| {});
        let mut miner = client(server.local_addr(), pin, "worker-1");
        let session_id = miner.session_id();
        let run = || measured_session(&server, session_id, |session| session.in_range_run);
        // Makes the session's shares those of the last 31 seconds, changes
        // the tip and returns the session's job for the new block.
        let next_block = |miner: &mut PoolClient| {
            measured_session(&server, session_id, |session| {
                session.window_started = Instant::now() - Duration::from_secs(31);
            });
            change_tip(&server);
            pushed_job(miner)
        };

        let job = miner.current_job().clone();
        let origin = miner.current_nonce_origin();
        let mut nonce = origin;
        for share in 1..=POOL_VARDIFF_ELIGIBLE_RUN {
            nonce = find_share_at(&job, nonce, job.share_target);
            assert_eq!(
                submit_for_code(&mut miner, job.job_id, nonce),
                "share_accepted"
            );
            assert_eq!(run(), share);
            nonce += 1;
        }
        // A share outside the session's own range is accepted at the
        // minimum, and the count of shares inside it starts again.
        let outside = find_share_at(&job, origin.wrapping_sub(1 << 40), job.share_target);
        assert!(!nonce_in_session_range(origin, outside));
        assert_eq!(
            submit_for_code(&mut miner, job.job_id, outside),
            "share_accepted"
        );
        assert_eq!(run(), 0);
        assert_eq!(
            pplns_share_work(&server, session_id),
            vec![U512::from(2_u64); 17]
        );

        // Seventeen shares in 31 seconds do not raise it now.
        let job = next_block(&mut miner);
        assert_eq!(job, current_job(&server.shared).unwrap());
        assert_eq!(measured_session(&server, session_id, |s| s.k), 0);

        // Nor do fifteen shares in its range of the new job.
        let origin = miner.current_nonce_origin();
        let mut nonce = origin;
        for share in 1..POOL_VARDIFF_ELIGIBLE_RUN {
            nonce = find_share_at(&job, nonce, job.share_target);
            assert_eq!(
                submit_for_code(&mut miner, job.job_id, nonce),
                "share_accepted"
            );
            assert_eq!(run(), share);
            nonce += 1;
        }
        let job = next_block(&mut miner);
        assert_eq!(job, current_job(&server.shared).unwrap());
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());

        // The sixteenth does, with the next block.
        let nonce = find_share_at(&job, miner.current_nonce_origin(), job.share_target);
        assert_eq!(
            submit_for_code(&mut miner, job.job_id, nonce),
            "share_accepted"
        );
        assert_eq!(run(), POOL_VARDIFF_ELIGIBLE_RUN);
        let raised = next_block(&mut miner);
        let pool_job = current_job(&server.shared).unwrap();
        assert_eq!(
            raised.share_target,
            vardiff_target(pool_job.share_target, 2)
        );
        assert_ne!(raised.job_id, pool_job.job_id);

        // A share outside its range returns the session to the minimum with
        // the block after.
        let origin = miner.current_nonce_origin();
        assert_eq!(
            submit_for_code(&mut miner, raised.job_id, origin.wrapping_sub(1)),
            "nonce_out_of_range"
        );
        assert_eq!(run(), 0);
        assert_eq!(measured_session(&server, session_id, |s| s.k), 0);
        assert_eq!(miner.current_job(), &raised);
        let nonce = find_share_at(&pool_job, origin, raised.share_target);
        assert_eq!(
            submit_for_code(&mut miner, raised.job_id, nonce),
            "share_accepted"
        );
        assert_eq!(
            pplns_share_work(&server, session_id).last(),
            Some(&U512::from(8_u64))
        );
        change_tip(&server);
        assert_eq!(pushed_job(&mut miner), current_job(&server.shared).unwrap());
        assert!(server.shared.state.lock().unwrap().session_jobs.is_empty());
        server.stop().unwrap();
    }

    #[test]
    fn a_nonce_is_accepted_once_in_a_block_whichever_job_it_is_submitted_for() {
        let (_root, server, pin) = vardiff_server("vardiff-duplicate-across-jobs", |_| {});
        let mut first = client(server.local_addr(), pin, "worker-1");
        let mut second = client(server.local_addr(), pin, "worker-2");
        let pool_job = current_job(&server.shared).unwrap();
        let hard = vardiff_target(pool_job.share_target, 1);
        let nonce = find_share_at(&pool_job, first.current_nonce_origin(), hard);
        assert_eq!(
            submit_for_code(&mut first, pool_job.job_id, nonce),
            "share_accepted"
        );

        // A job of the same block whose nonce range holds that nonce.
        let own = SessionJob {
            job_id: random_nonce().unwrap(),
            share_target: hard,
            k: 1,
            origin: nonce - 3,
        };
        server
            .shared
            .state
            .lock()
            .unwrap()
            .session_jobs
            .insert(second.session_id(), own);
        assert_eq!(pushed_job(&mut second).job_id, own.job_id);
        let result = submit_share_past_rate_limit(&mut second, own.job_id, nonce);
        assert_eq!(result.code, "duplicate_share");
        assert!(!result.accepted);
        assert_eq!(
            server
                .shared
                .ledger
                .state
                .lock()
                .unwrap()
                .pplns_shares
                .len(),
            1
        );
        assert_eq!(
            pplns_share_work(&server, first.session_id()),
            vec![U512::from(2_u64)]
        );
        server.stop().unwrap();
    }

    #[test]
    fn a_raised_sessions_share_is_checked_with_the_pool_target() {
        // Answers every check with a digest that exactly meets the target the
        // check was asked about, and counts the checks.
        let verifier = Arc::new(HeldShareVerifier {
            hold: AtomicBool::new(false),
            started: AtomicUsize::new(0),
        });
        let (_root, server, pin) = vardiff_server("vardiff-batched-check", |config| {
            config.production_v4_share_verifier = Some(Arc::clone(&verifier) as _);
            config.share_batch_size = 2;
            config.share_batch_wait = Duration::from_millis(10);
        });
        let checks = || verifier.started.load(Ordering::Acquire);
        let mut raised = client(server.local_addr(), pin, "raised");
        let mut floor = client(server.local_addr(), pin, "floor");
        let pool_job = current_job(&server.shared).unwrap();
        let origin = 1_000_u64;
        let own = SessionJob {
            job_id: random_nonce().unwrap(),
            share_target: vardiff_target(pool_job.share_target, 1),
            k: 1,
            origin,
        };
        server
            .shared
            .state
            .lock()
            .unwrap()
            .session_jobs
            .insert(raised.session_id(), own);
        assert_eq!(pushed_job(&mut raised).job_id, own.job_id);

        // Shares outside a session's range are refused without a check.
        assert_eq!(
            submit_for_code(&mut floor, pool_job.job_id, origin),
            "nonce_out_of_range"
        );
        assert_eq!(
            submit_for_code(&mut raised, own.job_id, origin - 1),
            "nonce_out_of_range"
        );
        assert_eq!(checks(), 0);

        // The raised session's share is checked with the pool's target, as
        // every share is. A digest that only just meets that target is a
        // share for the other session and not for the raised one.
        assert_eq!(
            submit_for_code(&mut raised, own.job_id, origin),
            "low_difficulty_share"
        );
        assert_eq!(checks(), 1);
        assert_eq!(
            submit_for_code(
                &mut floor,
                pool_job.job_id,
                origin + POOL_SESSION_NONCE_RANGE
            ),
            "share_accepted"
        );
        assert_eq!(checks(), 2);
        server.stop().unwrap();
    }

    #[test]
    fn a_busy_answer_from_the_batch_queue_is_noted_for_the_session() {
        let verifier = Arc::new(HeldShareVerifier {
            hold: AtomicBool::new(false),
            started: AtomicUsize::new(0),
        });
        // Batches of two and no extra queue: room for two waiting shares.
        let (_root, server, pin) = vardiff_server("vardiff-batch-busy", |config| {
            config.production_v4_share_verifier = Some(Arc::clone(&verifier) as _);
            config.share_batch_size = 2;
            config.share_batch_wait = Duration::from_millis(10);
            config.max_queued_share_verifications = 0;
        });
        let mut miner = client(server.local_addr(), pin, "worker-1");
        let session_id = miner.session_id();
        let job = miner.current_job().clone();
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        let batcher = server.shared.share_batcher.as_ref().unwrap();
        let wait_for_started = |count| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while verifier.started.load(Ordering::Acquire) < count {
                assert!(Instant::now() < deadline, "share checks did not start");
                thread::sleep(Duration::from_millis(5));
            }
        };
        let queue_two = |first_nonce: u64| {
            let mut queue = batcher.queue.lock().unwrap();
            for nonce in [first_nonce, first_nonce + 1] {
                queue.push_back(BatchedShare {
                    payload: Arc::clone(&active),
                    nonce,
                    queued_at: Instant::now(),
                    reply: std::sync::mpsc::sync_channel(1).0,
                });
            }
            drop(queue);
            batcher.wake();
        };

        // The session's first accepted share starts its measurement.
        assert_eq!(submit_for_code(&mut miner, job.job_id, 1), "share_accepted");
        assert_eq!(verifier.started.load(Ordering::Acquire), 1);
        assert!(!measured_session(&server, session_id, |s| s.window_busy));

        // The batch thread takes two shares and is held on them; the next
        // two then fill the queue.
        verifier.hold.store(true, Ordering::Release);
        queue_two(2);
        wait_for_started(2);
        queue_two(4);
        let busy = submit_share_past_rate_limit(&mut miner, job.job_id, 6);
        assert_eq!(busy.code, "verifier_busy");
        assert!(!busy.accepted);
        assert!(measured_session(&server, session_id, |s| s.window_busy));

        verifier.hold.store(false, Ordering::Release);
        server.stop().unwrap();
    }

    #[test]
    fn session_jobs_of_a_block_have_separate_nonce_ranges() {
        let (_root, server, pin) = vardiff_server("vardiff-separate-ranges", |_| {});
        let mut miners = ["worker-1", "worker-2", "worker-3"]
            .map(|worker| client(server.local_addr(), pin, worker));
        let job = current_job(&server.shared).unwrap();
        for (miner, k) in miners.iter_mut().zip([1, 2, 2]) {
            let nonce = find_share_at(&job, miner.current_nonce_origin(), job.share_target);
            assert_eq!(submit_for_code(miner, job.job_id, nonce), "share_accepted");
            measured_session(&server, miner.session_id(), |session| {
                session.k = k;
                session.in_range_run = POOL_VARDIFF_ELIGIBLE_RUN;
            });
        }
        change_tip(&server);
        let pool_job = current_job(&server.shared).unwrap();
        let jobs = miners.each_mut().map(pushed_job);
        for (index, (miner, job)) in miners.iter().zip(&jobs).enumerate() {
            let own = session_job_of(&server, miner.session_id()).unwrap();
            assert_eq!(own.job_id, job.job_id);
            assert_eq!(
                own.origin,
                pool_nonce_origin(job.job_id, miner.session_id())
            );
            assert_eq!(
                job.share_target,
                vardiff_target(pool_job.share_target, own.k)
            );
            for (other_miner, other_job) in miners.iter().zip(&jobs).skip(index + 1) {
                let other = session_job_of(&server, other_miner.session_id()).unwrap();
                assert_ne!(job.job_id, other_job.job_id);
                assert!(!nonce_in_session_range(own.origin, other.origin));
                assert!(!nonce_in_session_range(other.origin, own.origin));
            }
        }
        server.stop().unwrap();
    }

    #[test]
    fn a_sessions_level_is_limited_to_what_the_block_allows() {
        let (_root, server, pin) = vardiff_server("vardiff-block-limit", |_| {});
        let mut miner = client(server.local_addr(), pin, "worker-1");
        let session_id = miner.session_id();
        let job = miner.current_job().clone();
        let nonce = find_share_at(&job, miner.current_nonce_origin(), job.share_target);
        assert_eq!(
            submit_for_code(&mut miner, job.job_id, nonce),
            "share_accepted"
        );

        // One level above the two that this pool's blocks allow.
        measured_session(&server, session_id, |session| {
            session.k = 3;
            session.in_range_run = POOL_VARDIFF_ELIGIBLE_RUN;
        });
        change_tip(&server);
        let raised = pushed_job(&mut miner);
        let pool_job = current_job(&server.shared).unwrap();
        assert_eq!(
            vardiff_k_max(pool_job.share_target, pool_job.challenge.target).unwrap(),
            2
        );
        assert_eq!(raised.challenge, pool_job.challenge);
        assert_eq!(
            raised.share_target,
            vardiff_target(pool_job.share_target, 2)
        );
        assert_ne!(raised.job_id, pool_job.job_id);
        assert_eq!(session_job_of(&server, session_id).unwrap().k, 2);
        assert_eq!(measured_session(&server, session_id, |s| s.k), 2);
        server.stop().unwrap();
    }

    fn batch_result(nonce: u64) -> Result<ProductionV4PoolShareEvaluation, PoolError> {
        Ok(ProductionV4PoolShareEvaluation {
            work_digest: [nonce as u8; 32],
            chain_proof: None,
            replay: None,
        })
    }

    /// A verifier with two replay workers; worker 1 always fails with the
    /// replay-worker error, worker 0 answers.
    #[derive(Debug)]
    struct FlakyWorkerVerifier {
        calls: Mutex<Vec<(usize, usize)>>,
        failure: fn() -> PoolError,
    }

    impl ProductionV4PoolShareVerifier for FlakyWorkerVerifier {
        fn evaluate(
            &self,
            _template: &crate::BlockTemplate,
            nonce: u64,
            _share_target: [u8; 32],
        ) -> Result<ProductionV4PoolShareEvaluation, PoolError> {
            batch_result(nonce)
        }

        fn replay_workers(&self) -> usize {
            2
        }

        fn evaluate_batch_on(
            &self,
            worker: usize,
            shares: &[ProductionV4PoolShareRequest<'_>],
        ) -> Vec<Result<ProductionV4PoolShareEvaluation, PoolError>> {
            self.calls.lock().unwrap().push((worker, shares.len()));
            shares
                .iter()
                .map(|share| {
                    if worker == 1 {
                        Err((self.failure)())
                    } else {
                        batch_result(share.nonce)
                    }
                })
                .collect()
        }
    }

    #[test]
    fn a_batch_whose_worker_failed_is_retried_once_on_the_next_worker() {
        let template = production_v4_share_template();
        let requests = [1_u64, 2, 3].map(|nonce| ProductionV4PoolShareRequest {
            template: &template,
            nonce,
            share_target: [0xff; 32],
        });
        let verifier = FlakyWorkerVerifier {
            calls: Mutex::new(Vec::new()),
            failure: || PoolError::ProductionV4Replay("worker crashed".to_owned()),
        };
        let results = evaluate_batch_with_retry(&verifier, 1, &requests);
        let digests = results
            .into_iter()
            .map(|result| result.unwrap().work_digest)
            .collect::<Vec<_>>();
        assert_eq!(digests, vec![[1; 32], [2; 32], [3; 32]]);
        // The failed batch went to worker 1, then once to worker 0.
        assert_eq!(*verifier.calls.lock().unwrap(), vec![(1, 3), (0, 3)]);

        // A healthy worker is not retried, and a failure that is not the
        // replay worker's (here: no verifier for the profile) is final.
        verifier.calls.lock().unwrap().clear();
        assert!(
            evaluate_batch_with_retry(&verifier, 0, &requests)
                .into_iter()
                .all(|result| result.is_ok())
        );
        assert_eq!(*verifier.calls.lock().unwrap(), vec![(0, 3)]);
        let final_failure = FlakyWorkerVerifier {
            calls: Mutex::new(Vec::new()),
            failure: || PoolError::ProductionV4Unsupported,
        };
        assert!(
            evaluate_batch_with_retry(&final_failure, 1, &requests)
                .into_iter()
                .all(|result| matches!(result, Err(PoolError::ProductionV4Unsupported)))
        );
        assert_eq!(*final_failure.calls.lock().unwrap(), vec![(1, 3)]);
    }

    #[test]
    fn share_batcher_spreads_batches_over_several_runners() {
        // Two runners; each batch takes long enough that both must work at once.
        let batcher = Arc::new(ShareBatcher::<u64>::new(2, Duration::from_millis(20), 0, 2));
        let stop = Arc::new(AtomicBool::new(false));
        assert_eq!(batcher.capacity, 4, "room for one batch per runner");
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let runners = (0..2)
            .map(|_| {
                let (batcher, stop, active, peak) = (
                    Arc::clone(&batcher),
                    Arc::clone(&stop),
                    Arc::clone(&active),
                    Arc::clone(&peak),
                );
                thread::spawn(move || {
                    batcher.run(&stop, |batch| {
                        let now = active.fetch_add(1, Ordering::AcqRel) + 1;
                        peak.fetch_max(now, Ordering::AcqRel);
                        thread::sleep(Duration::from_millis(300));
                        active.fetch_sub(1, Ordering::AcqRel);
                        batch
                            .iter()
                            .map(|share| batch_result(share.nonce))
                            .collect()
                    })
                })
            })
            .collect::<Vec<_>>();
        let started = Instant::now();
        let submitters = (1..=4_u64)
            .map(|nonce| {
                let (batcher, stop) = (Arc::clone(&batcher), Arc::clone(&stop));
                thread::spawn(move || batcher.submit(&stop, 0, nonce).unwrap())
            })
            .collect::<Vec<_>>();
        for (nonce, submitter) in (1..=4_u64).zip(submitters) {
            let evaluation = submitter.join().unwrap().expect("share was checked");
            assert_eq!(evaluation.work_digest, [nonce as u8; 32]);
        }
        // Two batches of two, checked side by side: well under two batch times.
        assert!(
            started.elapsed() < Duration::from_millis(550),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(peak.load(Ordering::Acquire), 2);
        stop.store(true, Ordering::Release);
        batcher.wake();
        for runner in runners {
            runner.join().unwrap().unwrap();
        }
    }

    #[test]
    fn share_batcher_checks_concurrent_shares_together() {
        let batcher = Arc::new(ShareBatcher::<u64>::new(4, Duration::from_secs(1), 8, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let runner = {
            let (batcher, stop, sizes) =
                (Arc::clone(&batcher), Arc::clone(&stop), Arc::clone(&sizes));
            thread::spawn(move || {
                batcher.run(&stop, |batch| {
                    sizes.lock().unwrap().push(batch.len());
                    batch
                        .iter()
                        .map(|share| batch_result(share.nonce + share.payload))
                        .collect()
                })
            })
        };
        let submitters = (1..=4_u64)
            .map(|nonce| {
                let (batcher, stop) = (Arc::clone(&batcher), Arc::clone(&stop));
                thread::spawn(move || batcher.submit(&stop, 100, nonce).unwrap())
            })
            .collect::<Vec<_>>();
        for (nonce, submitter) in (1..=4_u64).zip(submitters) {
            let evaluation = submitter.join().unwrap().expect("share was checked");
            assert_eq!(evaluation.work_digest, [(nonce + 100) as u8; 32]);
        }
        assert_eq!(*sizes.lock().unwrap(), vec![4]);
        stop.store(true, Ordering::Release);
        batcher.wake();
        runner.join().unwrap().unwrap();
    }

    #[test]
    fn share_batcher_runs_a_partial_batch_after_the_wait() {
        let batcher = Arc::new(ShareBatcher::<u64>::new(8, Duration::from_millis(50), 8, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let runner = {
            let (batcher, stop, sizes) =
                (Arc::clone(&batcher), Arc::clone(&stop), Arc::clone(&sizes));
            thread::spawn(move || {
                batcher.run(&stop, |batch| {
                    sizes.lock().unwrap().push(batch.len());
                    batch
                        .iter()
                        .map(|share| batch_result(share.nonce))
                        .collect()
                })
            })
        };
        let started = Instant::now();
        let evaluation = batcher
            .submit(&stop, 0, 7)
            .unwrap()
            .expect("share was checked");
        assert_eq!(evaluation.work_digest, [7; 32]);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(*sizes.lock().unwrap(), vec![1]);
        stop.store(true, Ordering::Release);
        batcher.wake();
        runner.join().unwrap().unwrap();
    }

    #[test]
    fn share_batcher_reports_busy_when_full_or_stopping() {
        // Room for one batch of two and no extra queue; nothing is running it.
        let batcher = Arc::new(ShareBatcher::<u64>::new(2, Duration::from_secs(1), 0, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let waiting = (1..=2_u64)
            .map(|nonce| {
                let (batcher, stop) = (Arc::clone(&batcher), Arc::clone(&stop));
                thread::spawn(move || batcher.submit(&stop, 0, nonce).unwrap())
            })
            .collect::<Vec<_>>();
        while batcher.queue.lock().unwrap().len() < 2 {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(batcher.submit(&stop, 0, 3).unwrap().is_none());
        stop.store(true, Ordering::Release);
        for submitter in waiting {
            assert!(submitter.join().unwrap().is_none());
        }
        assert!(batcher.next_batch(&stop).unwrap().is_none());
        assert!(batcher.queue.lock().unwrap().is_empty());
    }

    #[test]
    fn share_batcher_fails_only_the_batch_that_panicked() {
        let batcher = Arc::new(ShareBatcher::<u64>::new(1, Duration::from_millis(1), 4, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let runner = {
            let (batcher, stop) = (Arc::clone(&batcher), Arc::clone(&stop));
            thread::spawn(move || {
                batcher.run(&stop, |batch| {
                    if batch[0].nonce == 1 {
                        panic!("broken batch");
                    }
                    batch
                        .iter()
                        .map(|share| batch_result(share.nonce))
                        .collect()
                })
            })
        };
        let error = batcher.submit(&stop, 0, 1).unwrap_err();
        assert!(error.to_string().contains("panicked"), "{error}");
        let evaluation = batcher
            .submit(&stop, 0, 2)
            .unwrap()
            .expect("share was checked");
        assert_eq!(evaluation.work_digest, [2; 32]);
        stop.store(true, Ordering::Release);
        batcher.wake();
        runner.join().unwrap().unwrap();
    }

    #[test]
    fn share_batcher_rejects_a_wrong_result_count() {
        let batcher = Arc::new(ShareBatcher::<u64>::new(1, Duration::from_millis(1), 4, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let runner = {
            let (batcher, stop) = (Arc::clone(&batcher), Arc::clone(&stop));
            thread::spawn(move || batcher.run(&stop, |_| Vec::new()))
        };
        let error = batcher.submit(&stop, 0, 1).unwrap_err();
        assert!(error.to_string().contains("wrong number"), "{error}");
        stop.store(true, Ordering::Release);
        batcher.wake();
        runner.join().unwrap().unwrap();
    }

    #[test]
    fn default_batch_evaluation_checks_each_share_in_order() {
        #[derive(Debug)]
        struct NonceVerifier;
        impl ProductionV4PoolShareVerifier for NonceVerifier {
            fn evaluate(
                &self,
                _template: &crate::BlockTemplate,
                nonce: u64,
                _share_target: [u8; 32],
            ) -> Result<ProductionV4PoolShareEvaluation, PoolError> {
                batch_result(nonce)
            }
        }
        let template = production_v4_share_template();
        let requests = [5_u64, 6, 7].map(|nonce| ProductionV4PoolShareRequest {
            template: &template,
            nonce,
            share_target: [0xff; 32],
        });
        let digests = NonceVerifier
            .evaluate_batch(&requests)
            .into_iter()
            .map(|result| result.unwrap().work_digest)
            .collect::<Vec<_>>();
        assert_eq!(digests, vec![[5; 32], [6; 32], [7; 32]]);
    }

    #[test]
    fn pplns_waits_for_maturity_and_deducts_the_frozen_operator_fee() {
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        let first = PoolPayoutSigner::new(SigningKey::from_slice(&[0x51; 32]).unwrap()).payout();
        let second = PoolPayoutSigner::new(SigningKey::from_slice(&[0x52; 32]).unwrap()).payout();
        let third = PoolPayoutSigner::new(SigningKey::from_slice(&[0x53; 32]).unwrap()).payout();
        register_session(&ledger, 1, "first".to_owned(), first).unwrap();
        register_session(&ledger, 2, "second".to_owned(), second).unwrap();
        register_session(&ledger, 3, "third".to_owned(), third).unwrap();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 4,
        };
        record_accepted_share(&ledger, 1, 1, Some(policy), [0xff; 32]).unwrap();
        record_accepted_share(&ledger, 1, 1, Some(policy), [0xff; 32]).unwrap();
        record_accepted_share(&ledger, 2, 1, Some(policy), [0xff; 32]).unwrap();
        let block = PoolBlockCredit {
            block_id: [0x61; 32],
            parent: [0x62; 32],
            height: 7,
            miner_reward_atoms: 101,
            share_target: [0xff; 32],
            block_target: [0x3f; 32],
            window_by_work: false,
        };
        reserve_pending_pool_block(&ledger, 3, block, 1, Some(policy)).unwrap();
        finalize_pending_pool_block(&ledger, block.block_id, PoolBlockState::Canonical, 1, 0)
            .unwrap();
        let immature = snapshot_ledger(&ledger).unwrap();
        assert_eq!(immature.credited_devnet_atoms, 0);
        assert_eq!(immature.operator_fee_atoms, 0);
        assert!(!immature.blocks[0].pplns_distributed);

        finalize_pending_pool_block(
            &ledger,
            block.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY - 1,
            0,
        )
        .unwrap();
        assert_eq!(snapshot_ledger(&ledger).unwrap().credited_devnet_atoms, 0);
        finalize_pending_pool_block(
            &ledger,
            block.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY,
            0,
        )
        .unwrap();
        let mature = snapshot_ledger(&ledger).unwrap();
        assert_eq!(mature.credited_devnet_atoms, 98);
        assert_eq!(mature.operator_fee_atoms, 3);
        assert_eq!(mature.pplns_distributed_blocks, 1);
        assert!(mature.blocks[0].pplns_distributed);
        assert_eq!(mature.blocks[0].operator_fee_bps, Some(300));
        assert_eq!(mature.blocks[0].pplns_window_shares, Some(4));
        let first_credit = mature
            .payouts
            .iter()
            .find(|payout| payout.payout == hex::encode(first))
            .unwrap()
            .credited_devnet_atoms;
        let second_credit = mature
            .payouts
            .iter()
            .find(|payout| payout.payout == hex::encode(second))
            .unwrap()
            .credited_devnet_atoms;
        let third_credit = mature
            .payouts
            .iter()
            .find(|payout| payout.payout == hex::encode(third))
            .unwrap()
            .credited_devnet_atoms;
        assert_eq!(first_credit, 49);
        assert_eq!(second_credit + third_credit, 49);
        assert!([24, 25].contains(&second_credit));
        assert!([24, 25].contains(&third_credit));

        finalize_pending_pool_block(
            &ledger,
            block.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY + 1,
            0,
        )
        .unwrap();
        assert_eq!(snapshot_ledger(&ledger).unwrap().credited_devnet_atoms, 98);
    }

    #[test]
    fn automatic_pplns_window_tracks_expected_share_work() {
        let policy = PoolPplnsPolicy::default();
        assert_eq!(
            effective_pplns_window_shares(policy, [0x3f; 32], [0xff; 32]).unwrap(),
            4
        );
        assert_eq!(operator_fee_atoms(101, policy.operator_fee_bps), 3);
    }

    #[test]
    fn pplns_payout_rounding_is_invariant_to_session_splitting() {
        let first_payout = [1_u8; 32];
        let second_payout = [2_u8; 32];
        let shares = VecDeque::from([
            PplnsShareRecord {
                session_id: 1,
                payout: first_payout,
                worker: "first-a".to_owned(),
                work: encode_work(U512::one()),
                pending_block_id: None,
            },
            PplnsShareRecord {
                session_id: 2,
                payout: first_payout,
                worker: "first-b".to_owned(),
                work: encode_work(U512::one()),
                pending_block_id: None,
            },
            PplnsShareRecord {
                session_id: 3,
                payout: second_payout,
                worker: "second".to_owned(),
                work: encode_work(U512::one()),
                pending_block_id: None,
            },
        ]);
        let (_, _, allocations) = pplns_allocations(&shares, 3, 5).unwrap();
        let first_atoms = allocations
            .iter()
            .filter(|allocation| allocation.payout == first_payout)
            .map(|allocation| allocation.atoms)
            .sum::<u64>();
        let second_atoms = allocations
            .iter()
            .filter(|allocation| allocation.payout == second_payout)
            .map(|allocation| allocation.atoms)
            .sum::<u64>();
        assert_eq!((first_atoms, second_atoms), (3, 2));
    }

    #[test]
    fn pplns_orphaned_before_maturity_never_credits_the_window() {
        let ledger = DurableLedger::open(None, [0x71; 32], [0x72; 32]).unwrap();
        let payout = default_miner_destination();
        register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        };
        let block = PoolBlockCredit {
            block_id: [0x73; 32],
            parent: [0x74; 32],
            height: 8,
            miner_reward_atoms: 1_000,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        reserve_pending_pool_block(&ledger, 1, block, 1, Some(policy)).unwrap();
        finalize_pending_pool_block(&ledger, block.block_id, PoolBlockState::Orphaned, 0, 0)
            .unwrap();

        let snapshot = snapshot_ledger(&ledger).unwrap();
        assert_eq!(snapshot.pool_blocks, 1);
        assert_eq!(snapshot.credited_devnet_atoms, 0);
        assert_eq!(snapshot.operator_fee_atoms, 0);
        assert_eq!(snapshot.pplns_distributed_blocks, 0);
        assert!(!snapshot.blocks[0].pplns_distributed);
    }

    #[test]
    fn durable_pplns_restart_distributes_a_mature_block_exactly_once() {
        let root = TestRoot::new("durable-pplns-restart");
        let directory = root.path().join("ledger");
        let network_id = [0x75; 32];
        let fingerprint = [0x76; 32];
        let payout = default_miner_destination();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        };
        let block = PoolBlockCredit {
            block_id: [0x77; 32],
            parent: [0x78; 32],
            height: 9,
            miner_reward_atoms: 1_000,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        {
            let ledger =
                DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
            reserve_pending_pool_block(&ledger, 1, block, 1, Some(policy)).unwrap();
            finalize_pending_pool_block(
                &ledger,
                block.block_id,
                PoolBlockState::Canonical,
                COINBASE_MATURITY - 1,
                0,
            )
            .unwrap();
            assert_eq!(snapshot_ledger(&ledger).unwrap().credited_devnet_atoms, 0);
        }

        {
            let ledger =
                DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
            finalize_pending_pool_block(
                &ledger,
                block.block_id,
                PoolBlockState::Canonical,
                COINBASE_MATURITY,
                0,
            )
            .unwrap();
            finalize_pending_pool_block(
                &ledger,
                block.block_id,
                PoolBlockState::Canonical,
                COINBASE_MATURITY + 1,
                0,
            )
            .unwrap();
        }

        let ledger = DurableLedger::open(Some(directory), network_id, fingerprint).unwrap();
        let snapshot = snapshot_ledger(&ledger).unwrap();
        assert_eq!(snapshot.credited_devnet_atoms, 970);
        assert_eq!(snapshot.operator_fee_atoms, 30);
        assert_eq!(snapshot.payouts[0].credited_devnet_atoms, 970);
        assert_eq!(snapshot.pplns_distributed_blocks, 1);
    }

    #[test]
    fn pplns_fee_changes_apply_only_to_blocks_found_after_the_change() {
        let ledger = DurableLedger::open(None, [0x79; 32], [0x7a; 32]).unwrap();
        let payout = default_miner_destination();
        register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
        let first_policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        };
        let second_policy = PoolPplnsPolicy {
            operator_fee_bps: 500,
            window_shares: 1,
        };
        let first = PoolBlockCredit {
            block_id: [0x7b; 32],
            parent: [0x7c; 32],
            height: 10,
            miner_reward_atoms: 300,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        let second = PoolBlockCredit {
            block_id: [0x7d; 32],
            parent: first.block_id,
            height: 11,
            miner_reward_atoms: 500,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        reserve_pending_pool_block(&ledger, 1, first, 1, Some(first_policy)).unwrap();
        finalize_pending_pool_block(
            &ledger,
            first.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY,
            0,
        )
        .unwrap();
        reserve_pending_pool_block(&ledger, 1, second, 1, Some(second_policy)).unwrap();
        finalize_pending_pool_block(
            &ledger,
            second.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY,
            0,
        )
        .unwrap();

        let snapshot = snapshot_ledger(&ledger).unwrap();
        assert_eq!(snapshot.operator_fee_atoms, 34);
        assert_eq!(snapshot.credited_devnet_atoms, 766);
        assert_eq!(snapshot.blocks[0].operator_fee_bps, Some(300));
        assert_eq!(snapshot.blocks[1].operator_fee_bps, Some(500));
    }

    #[test]
    fn pplns_window_is_frozen_before_later_shares_arrive() {
        let ledger = DurableLedger::open(None, [0x81; 32], [0x82; 32]).unwrap();
        let finder = PoolPayoutSigner::new(SigningKey::from_slice(&[0x83; 32]).unwrap()).payout();
        let later = PoolPayoutSigner::new(SigningKey::from_slice(&[0x84; 32]).unwrap()).payout();
        register_session(&ledger, 1, "finder".to_owned(), finder).unwrap();
        register_session(&ledger, 2, "later".to_owned(), later).unwrap();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        };
        let block = PoolBlockCredit {
            block_id: [0x85; 32],
            parent: [0x86; 32],
            height: 12,
            miner_reward_atoms: 100,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        reserve_pending_pool_block(&ledger, 1, block, 1, Some(policy)).unwrap();
        record_accepted_share(&ledger, 2, 1, Some(policy), [0xff; 32]).unwrap();
        finalize_pending_pool_block(
            &ledger,
            block.block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY,
            0,
        )
        .unwrap();

        let snapshot = snapshot_ledger(&ledger).unwrap();
        let finder_credit = snapshot
            .payouts
            .iter()
            .find(|record| record.payout == hex::encode(finder))
            .unwrap()
            .credited_devnet_atoms;
        let later_credit = snapshot
            .payouts
            .iter()
            .find(|record| record.payout == hex::encode(later))
            .unwrap()
            .credited_devnet_atoms;
        assert_eq!(finder_credit, 97);
        assert_eq!(later_credit, 0);
    }

    const AUTOMATIC_PPLNS_WINDOW: PoolPplnsPolicy = PoolPplnsPolicy {
        operator_fee_bps: 0,
        window_shares: 0,
    };

    fn pplns_test_payout(session_id: u64) -> [u8; 32] {
        PoolPayoutSigner::new(SigningKey::from_slice(&[0x50 + session_id as u8; 32]).unwrap())
            .payout()
    }

    /// A ledger with sessions 1, 2 and 3 on separate payouts and one accepted
    /// share for each `(session, share target)` of `shares`, oldest first.
    fn pplns_ledger(directory: Option<PathBuf>, shares: &[(u64, [u8; 32])]) -> DurableLedger {
        let ledger = DurableLedger::open(directory, [0x91; 32], [0x92; 32]).unwrap();
        for session_id in 1..=3 {
            register_session(
                &ledger,
                session_id,
                format!("worker-{session_id}"),
                pplns_test_payout(session_id),
            )
            .unwrap();
        }
        for (session_id, share_target) in shares {
            record_accepted_share(
                &ledger,
                *session_id,
                1,
                Some(AUTOMATIC_PPLNS_WINDOW),
                *share_target,
            )
            .unwrap();
        }
        ledger
    }

    /// Reserves `block` for `session_id` and returns its stored PPLNS record.
    fn reserve_pplns_block(
        ledger: &DurableLedger,
        session_id: u64,
        block: PoolBlockCredit,
        policy: PoolPplnsPolicy,
    ) -> PplnsBlockRecord {
        reserve_pending_pool_block(ledger, session_id, block, 1, Some(policy)).unwrap();
        ledger.state.lock().unwrap().pplns_blocks[&block.block_id].clone()
    }

    /// What reserving a block does with the recorded shares when the window
    /// is measured by work: the window is counted, the finder's share is
    /// recorded, and the newest shares of that count are paid.
    fn work_window_allocations(
        shares: &mut VecDeque<PplnsShareRecord>,
        finder: PplnsShareRecord,
        block_work: U512,
        distributable_atoms: u64,
    ) -> (usize, Vec<PplnsAllocationRecord>) {
        let window_shares = pplns_window_shares_by_work(shares, block_work).unwrap();
        shares.push_back(finder);
        let (_, _, allocations) =
            pplns_allocations(shares, window_shares, distributable_atoms).unwrap();
        (window_shares, allocations)
    }

    fn pplns_json(value: &impl Serialize) -> String {
        serde_json::to_string(value).unwrap()
    }

    #[test]
    fn work_based_pplns_window_matches_the_share_count_window_for_equal_shares() {
        let share = target_with_leading_zero_bits(7);
        let block_target = target_with_leading_zero_bits(10);
        let expected =
            effective_pplns_window_shares(AUTOMATIC_PPLNS_WINDOW, block_target, share).unwrap();
        assert_eq!(expected, 8);
        let reserve = |earlier_shares: usize, window_by_work: bool| {
            let shares = (0..earlier_shares)
                .map(|index| (1 + (index as u64 * 5 % 7) % 2, share))
                .collect::<Vec<_>>();
            reserve_pplns_block(
                &pplns_ledger(None, &shares),
                3,
                PoolBlockCredit {
                    block_id: [0x93; 32],
                    parent: [0x94; 32],
                    height: 5,
                    miner_reward_atoms: 1_000_003,
                    share_target: share,
                    block_target,
                    window_by_work,
                },
                AUTOMATIC_PPLNS_WINDOW,
            )
        };

        // With at least a block of earlier shares, or one share less, the
        // stored record is the same to the byte.
        for earlier_shares in [7, 8, 12] {
            let by_count = reserve(earlier_shares, false);
            let by_work = reserve(earlier_shares, true);
            assert_eq!(by_work.configured_window_shares, expected);
            assert_eq!(by_work.window_share_count, expected);
            assert_eq!(pplns_json(&by_work), pplns_json(&by_count));
        }

        // With fewer, both pay every recorded share; the stored count is the
        // number of shares there are.
        for earlier_shares in [0, 3] {
            let by_count = reserve(earlier_shares, false);
            let by_work = reserve(earlier_shares, true);
            assert_eq!(by_count.configured_window_shares, expected);
            assert_eq!(by_work.configured_window_shares, earlier_shares + 1);
            assert_eq!(by_work.window_share_count, earlier_shares + 1);
            assert_eq!(by_work.window_share_count, by_count.window_share_count);
            assert_eq!(by_work.window_work, by_count.window_work);
            assert_eq!(
                pplns_json(&by_work.allocations),
                pplns_json(&by_count.allocations)
            );
        }
    }

    #[test]
    fn work_based_pplns_window_does_not_depend_on_the_finders_share_difficulty() {
        let floor = target_with_leading_zero_bits(7);
        let hard = target_with_leading_zero_bits(9);
        let block_target = target_with_leading_zero_bits(11);
        // Work, oldest first: 128 512 128 128 512 128 512 128 128 128. The
        // newest nine hold 2,304, the first sum to reach the block's 2,048.
        let shares = [
            (1, floor),
            (2, hard),
            (1, floor),
            (1, floor),
            (2, hard),
            (1, floor),
            (2, hard),
            (1, floor),
            (1, floor),
            (1, floor),
        ];
        let reserve = |share_target: [u8; 32], policy: PoolPplnsPolicy, window_by_work: bool| {
            let ledger = pplns_ledger(None, &shares);
            let mut recorded = ledger.state.lock().unwrap().pplns_shares.clone();
            let block = PoolBlockCredit {
                block_id: [0x93; 32],
                parent: [0x94; 32],
                height: 5,
                miner_reward_atoms: 11_520,
                share_target,
                block_target,
                window_by_work,
            };
            let record = reserve_pplns_block(&ledger, 3, block, policy);
            let finder = ledger
                .state
                .lock()
                .unwrap()
                .pplns_shares
                .back()
                .unwrap()
                .clone();
            assert_eq!(finder.pending_block_id, Some(block.block_id));
            let by_work = work_window_allocations(
                &mut recorded,
                finder,
                target_work(block_target).unwrap(),
                record.distributable_atoms,
            );
            (record, by_work)
        };
        let atoms = |record: &PplnsBlockRecord| {
            (1..=3)
                .map(|session_id| {
                    record
                        .allocations
                        .iter()
                        .filter(|allocation| allocation.session_id == session_id)
                        .map(|allocation| allocation.atoms)
                        .sum::<u64>()
                })
                .collect::<Vec<_>>()
        };

        // The finder and the newest eight earlier shares are paid, whatever
        // the finder's share difficulty: 768 and 1,024 of earlier work.
        for (share_target, window_work, paid) in [
            (floor, 1_920_u64, [4_608, 6_144, 768]),
            (hard, 2_304, [3_840, 5_120, 2_560]),
        ] {
            let (record, by_work) = reserve(share_target, AUTOMATIC_PPLNS_WINDOW, true);
            assert_eq!(record.configured_window_shares, 9);
            assert_eq!(record.window_share_count, 9);
            assert_eq!(record.window_work, encode_work(U512::from(window_work)));
            assert_eq!(atoms(&record), paid);
            assert_eq!(by_work.0, 9);
            assert_eq!(pplns_json(&by_work.1), pplns_json(&record.allocations));
        }

        // Otherwise the count follows the finder's share difficulty.
        for (share_target, window_shares, paid_shares) in [(floor, 16, 11), (hard, 4, 4)] {
            let (record, _) = reserve(share_target, AUTOMATIC_PPLNS_WINDOW, false);
            assert_eq!(
                record.configured_window_shares,
                effective_pplns_window_shares(AUTOMATIC_PPLNS_WINDOW, block_target, share_target)
                    .unwrap()
            );
            assert_eq!(record.configured_window_shares, window_shares);
            assert_eq!(record.window_share_count, paid_shares);
        }

        // A share count set by the operator is kept.
        let fixed = PoolPplnsPolicy {
            operator_fee_bps: 0,
            window_shares: 3,
        };
        for window_by_work in [false, true] {
            let (record, _) = reserve(hard, fixed, window_by_work);
            assert_eq!(record.configured_window_shares, 3);
            assert_eq!(record.window_share_count, 3);
        }
    }

    #[test]
    fn work_based_pplns_window_is_bounded_by_the_recorded_shares() {
        let record = |session_id: u64, work: u64| PplnsShareRecord {
            session_id,
            payout: [session_id as u8; 32],
            worker: String::new(),
            work: encode_work(U512::from(work)),
            pending_block_id: None,
        };
        let block_work = U512::from(2_048_u64);
        let mut shares = VecDeque::new();
        assert_eq!(pplns_window_shares_by_work(&shares, block_work).unwrap(), 1);
        for index in 0..64_u64 {
            shares.push_back(record(1, if index % 5 == 0 { 512 } else { 128 }));
            let window_shares = pplns_window_shares_by_work(&shares, block_work).unwrap();
            let newest = |count: usize| {
                shares
                    .iter()
                    .rev()
                    .take(count)
                    .map(|share| decode_work(&share.work, "share work").unwrap())
                    .fold(U512::zero(), |total, work| total + work)
            };
            if newest(shares.len()) < block_work {
                assert_eq!(window_shares, shares.len() + 1);
            } else {
                assert!((1..=shares.len()).contains(&window_shares));
                assert!(newest(window_shares) >= block_work);
                assert!(newest(window_shares - 1) < block_work);
            }
        }

        // One share with a block's work is a window by itself.
        shares.push_back(record(1, 2_048));
        assert_eq!(pplns_window_shares_by_work(&shares, block_work).unwrap(), 1);

        // The window never holds more shares than the pool keeps.
        let shares = (0..POOL_MAX_PPLNS_WINDOW_SHARES)
            .map(|_| record(1, 1))
            .collect::<VecDeque<_>>();
        for block_work in [
            POOL_MAX_PPLNS_WINDOW_SHARES - 1,
            POOL_MAX_PPLNS_WINDOW_SHARES,
            POOL_MAX_PPLNS_WINDOW_SHARES + 1,
            1 << 20,
        ] {
            assert_eq!(
                pplns_window_shares_by_work(&shares, U512::from(block_work)).unwrap(),
                block_work.min(POOL_MAX_PPLNS_WINDOW_SHARES)
            );
        }
    }

    /// One miner sends shares with sixteen times the work of the other
    /// miners' shares and holds about a quarter of the pool's work. Every
    /// share of a long stream is taken in turn as the share that finds a
    /// block, weighted by its work, which is its chance to find one. The
    /// stream repeats: it is preceded by its own last shares, so the shares
    /// at its end are paid by the blocks at its start.
    #[test]
    fn work_based_pplns_window_pays_each_miner_for_its_share_of_the_work() {
        const FLOOR_WORK: u64 = 128;
        const HEAVY_WORK: u64 = FLOOR_WORK << 4;
        const BLOCK_WORK: u64 = HEAVY_WORK * POOL_VARDIFF_MIN_SHARES_PER_BLOCK as u64;
        const STREAM_SHARES: usize = 4_000;
        // More than a block of work, whatever the shares.
        const EARLIER_SHARES: usize = (BLOCK_WORK / FLOOR_WORK) as usize + 1;
        const REWARD_ATOMS: u64 = 1_000_000_000;
        const HEAVY_SESSION: u64 = 1;

        let mut state = 20_261_202_u64;
        let mut draw = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        let stream = (0..STREAM_SHARES)
            .map(|_| {
                let draw = draw();
                let (session_id, work) = if draw % 49 == 0 {
                    (HEAVY_SESSION, HEAVY_WORK)
                } else {
                    (2 + draw % 3, FLOOR_WORK)
                };
                PplnsShareRecord {
                    session_id,
                    payout: [session_id as u8; 32],
                    worker: String::new(),
                    work: encode_work(U512::from(work)),
                    pending_block_id: None,
                }
            })
            .collect::<Vec<_>>();

        let mut shares = stream[STREAM_SHARES - EARLIER_SHARES..]
            .iter()
            .cloned()
            .collect::<VecDeque<_>>();
        let (mut heavy_work, mut work) = (0_u128, 0_u128);
        let (mut heavy_reward, mut reward) = (0_u128, 0_u128);
        let mut finders = [0_u32; 2];
        for finder in &stream {
            let heavy = finder.session_id == HEAVY_SESSION;
            let share_work = u128::from(if heavy { HEAVY_WORK } else { FLOOR_WORK });
            let (_, allocations) = work_window_allocations(
                &mut shares,
                finder.clone(),
                U512::from(BLOCK_WORK),
                REWARD_ATOMS,
            );
            let heavy_atoms = allocations
                .iter()
                .filter(|allocation| allocation.session_id == HEAVY_SESSION)
                .map(|allocation| allocation.atoms)
                .sum::<u64>();
            heavy_reward += share_work * u128::from(heavy_atoms);
            reward += share_work * u128::from(REWARD_ATOMS);
            heavy_work += if heavy { share_work } else { 0 };
            work += share_work;
            finders[usize::from(heavy)] += 1;
        }

        // Both kinds of share find blocks, and the miner holds between a
        // fifth and a third of the work.
        assert!(finders[0] > 1_000 && finders[1] > 50, "{finders:?}");
        assert!(heavy_work * 5 > work && heavy_work * 3 < work);
        // Its part of the rewards is within 1% of its part of the work.
        let (paid, earned) = (heavy_reward * work, heavy_work * reward);
        assert!(
            paid.abs_diff(earned) * 100 <= earned,
            "reward {heavy_reward} of {reward}, work {heavy_work} of {work}"
        );
    }

    #[test]
    fn a_ledger_with_work_based_pplns_windows_is_stored_in_the_same_format() {
        let floor = target_with_leading_zero_bits(7);
        let hard = target_with_leading_zero_bits(9);
        let block_target = target_with_leading_zero_bits(11);
        // One block that matured and was paid out, shares after it, and one
        // block that is still pending.
        let write = |directory: Option<PathBuf>, window_by_work: bool| {
            let ledger = pplns_ledger(
                directory,
                &[
                    (1, floor),
                    (2, hard),
                    (1, floor),
                    (1, floor),
                    (2, hard),
                    (2, hard),
                    (1, floor),
                    (2, hard),
                    (1, floor),
                ],
            );
            let block = |id: u8, share_target: [u8; 32]| PoolBlockCredit {
                block_id: [id; 32],
                parent: [id + 1; 32],
                height: u64::from(id),
                miner_reward_atoms: 10_007,
                share_target,
                block_target,
                window_by_work,
            };
            let policy = PoolPplnsPolicy {
                operator_fee_bps: 300,
                window_shares: 0,
            };
            let paid = reserve_pplns_block(&ledger, 2, block(0xa1, hard), policy);
            finalize_pending_pool_block(
                &ledger,
                [0xa1; 32],
                PoolBlockState::Canonical,
                COINBASE_MATURITY,
                0,
            )
            .unwrap();
            record_accepted_share(&ledger, 1, 1, Some(policy), floor).unwrap();
            record_accepted_share(&ledger, 2, 1, Some(policy), hard).unwrap();
            let pending = reserve_pplns_block(&ledger, 1, block(0xa3, floor), policy);
            (
                ledger,
                [
                    paid.configured_window_shares,
                    pending.configured_window_shares,
                ],
            )
        };
        let keys = |ledger: &DurableLedger| {
            fn collect(value: &serde_json::Value, keys: &mut HashSet<String>) {
                match value {
                    serde_json::Value::Object(fields) => {
                        for (key, value) in fields {
                            keys.insert(key.clone());
                            collect(value, keys);
                        }
                    }
                    serde_json::Value::Array(items) => {
                        items.iter().for_each(|item| collect(item, keys));
                    }
                    _ => {}
                }
            }
            let mut keys = HashSet::new();
            collect(
                &serde_json::to_value(ledger_payload(&ledger.state.lock().unwrap())).unwrap(),
                &mut keys,
            );
            keys
        };

        let root = TestRoot::new("pplns-work-window-ledger");
        let directory = root.path().join("by-work");
        let (by_work, window_shares) = write(Some(directory.clone()), true);
        assert_eq!(window_shares, [7, 7]);
        let pplns = |ledger: &Ledger| {
            let payload = ledger_payload(ledger);
            pplns_json(&(payload.pplns_shares, payload.pplns_blocks))
        };
        let stored = pplns(&by_work.state.lock().unwrap());
        let by_work_keys = keys(&by_work);
        drop(by_work);

        // Opening the stored ledger reads it with the stored types, which
        // refuse a key they do not know, and runs every ledger check.
        let reopened = DurableLedger::open(Some(directory), [0x91; 32], [0x92; 32]).unwrap();
        {
            let ledger = reopened.state.lock().unwrap();
            validate_ledger(&ledger).unwrap();
            assert_eq!(pplns(&ledger), stored);
            assert_eq!(ledger.pplns_blocks.len(), 2);
            assert!(ledger.pplns_blocks[&[0xa1; 32]].distributed);
            assert!(!ledger.pplns_blocks[&[0xa3; 32]].distributed);
            assert!(ledger.blocks[&[0xa3; 32]].state == PoolBlockState::Pending);
            let work = ledger
                .pplns_shares
                .iter()
                .map(|share| share.work.clone())
                .collect::<HashSet<_>>();
            assert_eq!(work.len(), 2);
        }

        // It has the keys of a ledger whose windows were counted in shares,
        // and no other.
        let (by_count, window_shares) = write(Some(root.path().join("by-count")), false);
        assert_eq!(window_shares, [4, 16]);
        assert_eq!(by_work_keys, keys(&by_count));
        // Those are the key names this ledger is stored with, written out
        // here so that a new or renamed one among them cannot go unnoticed.
        let format_keys = [
            "accepted_shares",
            "allocations",
            "atoms",
            "block_id",
            "blocks",
            "configured_window_shares",
            "confirmations",
            "connected",
            "credited_at_unix_seconds",
            "credited_devnet_atoms",
            "distributable_atoms",
            "distributed",
            "earning_events",
            "earning_history_started_at_unix_seconds",
            "guard_version",
            "height",
            "last_session_id",
            "miner_reward_atoms",
            "operator_fee_atoms",
            "operator_fee_bps",
            "parent",
            "payout",
            "payout_transactions",
            "payouts",
            "pending_block_id",
            "pool_blocks",
            "pplns_blocks",
            "pplns_shares",
            "record",
            "rejected_shares",
            "session_id",
            "sessions",
            "share_work",
            "state",
            "window_share_count",
            "window_target_work",
            "window_work",
            "work",
            "worker",
        ];
        assert_eq!(
            by_work_keys,
            format_keys.into_iter().map(String::from).collect()
        );
    }

    #[test]
    fn a_pools_first_accepted_share_can_be_a_block() {
        for seconds in [0, VARDIFF_SECONDS] {
            let (_root, server, pin) = vardiff_server("pplns-first-share-block", |config| {
                config.vardiff_share_seconds = seconds;
            });
            let mut miner = client(server.local_addr(), pin, "miner");
            let job = miner.current_job().clone();
            let block = find_nonce(&job, miner.current_nonce_origin(), |digest| {
                digest <= job.challenge.target
            });
            let result = submit_share_past_rate_limit(&mut miner, job.job_id, block);
            assert_eq!(result.code, "block_accepted");
            assert!(result.accepted && result.block_accepted);

            // Per-connection share difficulty measures the window by work:
            // the block's share is the only one there is. Without it the
            // window is the expected number of shares in a block.
            let by_count = effective_pplns_window_shares(
                PoolPplnsPolicy::default(),
                job.challenge.target,
                job.share_target,
            )
            .unwrap();
            assert!(by_count > 1);
            {
                let ledger = server.shared.ledger.state.lock().unwrap();
                assert_eq!(ledger.pplns_blocks.len(), 1);
                let block = ledger.pplns_blocks.values().next().unwrap();
                assert_eq!(
                    block.configured_window_shares,
                    if seconds == 0 { by_count } else { 1 }
                );
                assert_eq!(block.window_share_count, 1);
            }
            server.stop().unwrap();
        }
    }

    #[test]
    fn adding_empty_pplns_fields_preserves_previous_v2_payload_bytes() {
        #[derive(Serialize)]
        struct PreviousStoredLedgerPayloadV2<'a> {
            accepted_shares: u64,
            rejected_shares: u64,
            pool_blocks: u64,
            credited_devnet_atoms: u64,
            sessions: &'a [StoredSessionRecordV1],
            payouts: &'a [StoredPayoutRecordV1],
            blocks: &'a [StoredBlockRecordV1],
            payout_transactions: &'a [StoredPayoutTransactionRecordV1],
        }

        let ledger = DurableLedger::open(None, [0x7e; 32], [0x7f; 32]).unwrap();
        let payout = default_miner_destination();
        register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
        credit_accepted_share(&ledger, 1, 7).unwrap();
        let mut current = ledger_payload(&ledger.state.lock().unwrap());
        current.earning_history_started_at_unix_seconds = 0;
        current.earning_events.clear();
        let previous = PreviousStoredLedgerPayloadV2 {
            accepted_shares: current.accepted_shares,
            rejected_shares: current.rejected_shares,
            pool_blocks: current.pool_blocks,
            credited_devnet_atoms: current.credited_devnet_atoms,
            sessions: &current.sessions,
            payouts: &current.payouts,
            blocks: &current.blocks,
            payout_transactions: &current.payout_transactions,
        };
        assert_eq!(
            serde_json::to_vec(&current).unwrap(),
            serde_json::to_vec(&previous).unwrap()
        );
    }

    #[test]
    fn pending_pool_block_journal_recovers_and_credits_exactly_once() {
        let root = TestRoot::new("pending-block-journal");
        let directory = root.path().join("ledger");
        let network_id = [0x51; 32];
        let fingerprint = [0x52; 32];
        let payout = default_miner_destination();
        let block = PoolBlockCredit {
            block_id: [0x53; 32],
            parent: [0x54; 32],
            height: 7,
            miner_reward_atoms: 11,
            share_target: [0xff; 32],
            block_target: [0x7f; 32],
            window_by_work: false,
        };
        {
            let ledger =
                DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
            register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
            reserve_pending_pool_block(&ledger, 1, block, 11, None).unwrap();
            let pending = snapshot_ledger(&ledger).unwrap();
            assert_eq!(pending.accepted_shares, 0);
            assert_eq!(pending.pool_blocks, 0);
            assert_eq!(pending.blocks[0].state, "pending");
        }

        let recovered =
            DurableLedger::open(Some(directory.clone()), network_id, fingerprint).unwrap();
        finalize_pending_pool_block(&recovered, block.block_id, PoolBlockState::Canonical, 1, 0)
            .unwrap();
        finalize_pending_pool_block(&recovered, block.block_id, PoolBlockState::Canonical, 1, 0)
            .unwrap();
        drop(recovered);

        let recovered = DurableLedger::open(Some(directory), network_id, fingerprint).unwrap();
        let snapshot = snapshot_ledger(&recovered).unwrap();
        assert_eq!(snapshot.accepted_shares, 1);
        assert_eq!(snapshot.pool_blocks, 1);
        assert_eq!(snapshot.credited_devnet_atoms, 11);
        assert_eq!(snapshot.payouts[0].accepted_shares, 1);
        assert_eq!(snapshot.blocks[0].state, "canonical");
    }

    #[test]
    fn authenticated_credits_settle_on_chain_and_confirm() {
        let root = TestRoot::new("on-chain-payout");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let pool_wallet = node.lock().unwrap().wallet_destination();
        let now = unix_time_seconds().unwrap();
        for offset in 0..100 {
            node.lock()
                .unwrap()
                .mine_once(pool_wallet, now + offset, 10_000)
                .unwrap();
        }
        let (certificate, key, _pin) = certificate(&root);
        let mut config = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            fs::read(certificate).unwrap(),
            fs::read(key).unwrap(),
            pool_wallet,
        );
        config.ledger_directory = Some(root.path().join("ledger"));
        config.payout_policy = Some(PoolPayoutPolicy {
            minimum_payout_atoms: 100,
            fee_atoms: 1,
        });
        let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
        let recipient =
            PoolPayoutSigner::new(SigningKey::from_slice(&[0x61; 32]).unwrap()).payout();
        register_session(&server.shared.ledger, 1, "worker".to_owned(), recipient).unwrap();
        credit_accepted_share(&server.shared.ledger, 1, 120).unwrap();

        reconcile_pool_payouts(&server.shared, true).unwrap();
        let broadcast = server.ledger_snapshot().unwrap();
        assert_eq!(broadcast.payout_transactions.len(), 1);
        assert_eq!(broadcast.payout_transactions[0].state, "broadcast");
        assert_eq!(broadcast.payout_transactions[0].amount_atoms, 120);
        assert_eq!(broadcast.payouts[0].reserved_payout_atoms, 120);
        assert_eq!(broadcast.payouts[0].available_payout_atoms, 0);
        let txid: [u8; 32] = hex::decode(&broadcast.payout_transactions[0].txid)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(node.lock().unwrap().mempool_contains_transaction(txid));

        node.lock()
            .unwrap()
            .mine_once(pool_wallet, now + 100, 10_000)
            .unwrap();
        reconcile_pool_payouts(&server.shared, false).unwrap();
        let confirmed = server.ledger_snapshot().unwrap();
        assert_eq!(confirmed.payout_transactions.len(), 1);
        assert_eq!(confirmed.payout_transactions[0].state, "confirmed");
        assert_eq!(confirmed.payout_transactions[0].confirmations, 1);
        assert_eq!(confirmed.payouts[0].confirmed_payout_atoms, 120);

        let mut fork =
            Node::open_with_profile(root.path().join("fork"), crate::DEVNET_PROFILE).unwrap();
        let alternate_destination: [u8; 32] = SigningKey::from_slice(&[0x63; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into();
        let mut alternate = Vec::new();
        for offset in 0..102 {
            alternate.push(
                fork.mine_once(alternate_destination, now + offset, 10_000)
                    .unwrap(),
            );
        }
        {
            let mut node = node.lock().unwrap();
            for (offset, block) in alternate.into_iter().enumerate() {
                node.submit_block(block, now + offset as u64).unwrap();
            }
        }
        reconcile_pool_payouts(&server.shared, false).unwrap();
        let reorganized = server.ledger_snapshot().unwrap();
        assert_eq!(reorganized.payout_transactions[0].state, "prepared");
        assert_eq!(reorganized.payout_transactions[0].confirmations, 0);
        assert_eq!(reorganized.payouts[0].confirmed_payout_atoms, 0);
        assert_eq!(reorganized.payouts[0].available_payout_atoms, 0);
        assert_eq!(reorganized.payouts[0].reserved_payout_atoms, 120);
        assert!(reorganized.payouts[0].payout_on_hold);
        assert!(reorganized.payout_protection.requires_reconciliation);
        for _ in 0..3 {
            reconcile_pool_payouts(&server.shared, true).unwrap();
            assert_eq!(
                snapshot_ledger(&server.shared.ledger)
                    .unwrap()
                    .payout_transactions
                    .len(),
                1
            );
        }

        server.stop().unwrap();
        let params = devnet_pool_params().unwrap();
        let recovered = {
            let ledger = DurableLedger::open(
                Some(root.path().join("ledger")),
                params.network_id,
                params.fingerprint().unwrap(),
            )
            .unwrap();
            snapshot_ledger(&ledger).unwrap()
        };
        assert_eq!(recovered.payout_transactions.len(), 1);
        assert_eq!(recovered.payout_transactions[0].state, "prepared");
        assert_eq!(recovered.payouts[0].confirmed_payout_atoms, 0);
        assert_eq!(recovered.payouts[0].available_payout_atoms, 0);
        assert_eq!(recovered.payouts[0].reserved_payout_atoms, 120);
        assert!(recovered.payouts[0].payout_on_hold);

        let source = root.path().join("ledger");
        let output = root.path().join("rebound-ledger");
        let generation = {
            let source_guard: LedgerGuard =
                serde_json::from_slice(&fs::read(source.join(POOL_LEDGER_GUARD_FILE)).unwrap())
                    .unwrap();
            source_guard.generation
        };
        let new_fingerprint = [0xa5; 32];
        rebind_pool_ledger_fingerprint(
            &source,
            &output,
            params.network_id,
            params.fingerprint().unwrap(),
            new_fingerprint,
            generation,
            DEFAULT_POOL_LEDGER_MAX_BYTES,
        )
        .unwrap();
        let rebound =
            DurableLedger::open(Some(output), params.network_id, new_fingerprint).unwrap();
        let rebound = snapshot_ledger(&rebound).unwrap();
        assert_eq!(rebound.payout_transactions, recovered.payout_transactions);
        assert_eq!(rebound.payouts, recovered.payouts);
        assert_eq!(rebound.payout_protection, recovered.payout_protection);
    }

    #[test]
    fn payouts_spend_checked_coins_while_the_pools_newest_block_waits_for_its_check() {
        use crate::work_gate::test_support::{ScriptedEngine, install};
        use cmfd_consensus::ForgeMatrixV4WorkRule;

        let root = TestRoot::new("payout-unchecked-tip");
        let node = Arc::new(Mutex::new(
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap(),
        ));
        let pool_wallet = node.lock().unwrap().wallet_destination();
        let now = unix_time_seconds().unwrap();
        for offset in 0..100 {
            node.lock()
                .unwrap()
                .mine_once(pool_wallet, now + offset, 10_000)
                .unwrap();
        }
        {
            // Every block up to 99 is checked; block 100, like a stored block
            // not checked yet after a restart or a catch-up, or while no
            // engine is ready, waits for the background check.
            let mut node = node.lock().unwrap();
            let checkpoint = node.index.active_chain[99];
            let rule = ForgeMatrixV4WorkRule::with_pinned_heights(99, checkpoint, []).unwrap();
            install(
                &mut node,
                Some(rule),
                Some(ScriptedEngine::new(crate::honest_work::WorkEngineKind::Cpu)),
                None,
            );
            assert_eq!(node.work_validated_height(), Some(99));
            assert!(node.wallet_history_cache.is_none());
        }
        let (certificate, key, _pin) = certificate(&root);
        let mut config = PoolServerConfig::devnet(
            "127.0.0.1:0".parse().unwrap(),
            fs::read(certificate).unwrap(),
            fs::read(key).unwrap(),
            pool_wallet,
        );
        config.ledger_directory = Some(root.path().join("ledger"));
        config.payout_policy = Some(PoolPayoutPolicy {
            minimum_payout_atoms: 100,
            fee_atoms: 1,
        });
        let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
        let recipient =
            PoolPayoutSigner::new(SigningKey::from_slice(&[0x62; 32]).unwrap()).payout();
        register_session(&server.shared.ledger, 1, "worker".to_owned(), recipient).unwrap();
        credit_accepted_share(&server.shared.ledger, 1, 120).unwrap();

        // Block 1's coin, the mature one, is below the validated height, so
        // the payout spends it although no wallet snapshot was taken.
        reconcile_pool_payouts(&server.shared, true).unwrap();
        let broadcast = server.ledger_snapshot().unwrap();
        assert_eq!(broadcast.payout_transactions.len(), 1);
        assert_eq!(broadcast.payout_transactions[0].state, "broadcast");
        assert_eq!(broadcast.payout_transactions[0].amount_atoms, 120);
        server.stop().unwrap();
    }

    #[test]
    fn stale_jobs_are_rejected_and_chain_valid_shares_submit_blocks() {
        let (_root, server, node, pin) = server("stale-and-block");
        let mut stale_client = client(server.local_addr(), pin, "stale-worker");
        let stale_job = stale_client.current_job().clone();
        {
            let mut node = node.lock().unwrap();
            node.mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                10_000,
            )
            .unwrap();
        }
        let stale = stale_client.submit_share(stale_job.job_id, 0).unwrap();
        assert!(!stale.accepted);
        assert_eq!(stale.code, "stale_job");

        let work = stale_client.current_work().unwrap();
        let height = work.job().challenge.height;
        let nonce = find_share(&work, true);
        let accepted = stale_client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.accepted);
        assert!(accepted.block_accepted);
        assert_eq!(accepted.code, "block_accepted");
        assert_eq!(
            node.lock().unwrap().status().unwrap().accepted_height,
            height
        );
        assert_eq!(server.ledger_snapshot().unwrap().pool_blocks, 1);
        let address = server.local_addr();
        server.stop().unwrap();
        assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    }

    /// Run in a separate process so this exercises the real global subscriber
    /// without racing other tests' tracing configuration.
    #[test]
    fn pool_timings_reach_the_file_before_shutdown_without_diagnostic_flags() {
        use std::process::{Command, Stdio};
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let root = TestRoot::new("live-timing-logs");
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pool::tests::timing_log_writer_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("CMFD_POOL_TIMING_LOG_TEST_DIR", root.path())
                .env_remove("CMFD_DROPOUT_REHEARSAL_TELEMETRY")
                // Even a silent console must not suppress the rotating file.
                .env("CMFD_LOG", "off")
                .env("RUST_LOG", "off")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        let contents = loop {
            let contents = fs::read_dir(root.path().join("logs"))
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read_to_string(entry.path()).ok())
                .collect::<Vec<_>>()
                .join("\n");
            if contents.contains("pool proof timing")
                && contents.contains("pool block accepted timing")
            {
                break contents;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "timing child exited before its logs appeared"
            );
            assert!(
                Instant::now() < deadline,
                "timing records did not reach the live log file: {contents}"
            );
            thread::sleep(Duration::from_millis(20));
        };
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "the process must still be running when its logs are read"
        );
        assert_eq!(contents.matches("pool block accepted timing").count(), 1);
        let proof = contents
            .lines()
            .find(|line| line.contains("pool proof timing"))
            .unwrap();
        for field in [
            "height=",
            "nonce=",
            "full_replay_seconds=",
            "proof_seconds=",
            "pool_evaluation_wall_seconds=",
            "proof_bytes=",
        ] {
            assert!(proof.contains(field), "missing {field}: {proof}");
        }
        let accepted = contents
            .lines()
            .find(|line| line.contains("pool block accepted timing"))
            .unwrap();
        let number = |name: &str| -> f64 {
            accepted
                .split_whitespace()
                .find_map(|word| word.strip_prefix(name))
                .unwrap()
                .parse()
                .unwrap()
        };
        let total = number("total_acceptance_seconds=");
        assert!(total.is_finite() && total >= 0.0);
        assert!(total >= number("node_submission_seconds=") + number("share_evaluation_seconds="));
        writeln!(child.0.stdin.as_mut().unwrap(), "release").unwrap();
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                Instant::now() < exit_deadline,
                "timing child failed to shut down"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[ignore = "subprocess helper for the live timing-log regression"]
    fn timing_log_writer_child() {
        let Some(root) = std::env::var_os("CMFD_POOL_TIMING_LOG_TEST_DIR") else {
            return;
        };
        assert!(std::env::var_os("CMFD_DROPOUT_REHEARSAL_TELEMETRY").is_none());
        let _log_guard = crate::logging::init_tracing(Path::new(&root), 0);
        let (_root, server, _node, pin) = server("timing-log-child");
        let mut client = client(server.local_addr(), pin, "timing-worker");
        let work = client.current_work().unwrap();
        let partial_nonce = find_share(&work, false);
        let partial = client
            .submit_share(work.job().job_id, partial_nonce)
            .unwrap();
        assert!(partial.accepted && !partial.block_accepted);
        let nonce = find_share(&work, true);
        crate::pool_timing::ProofTiming {
            network_id: work.job().challenge.network_id,
            height: work.job().challenge.height,
            parent: work.job().challenge.previous_block,
            nonce,
            search_replay_seconds: 0.01,
            full_replay_seconds: 0.02,
            replay_handoff_seconds: 0.003,
            proof_seconds: 0.04,
            pool_evaluation_wall_seconds: 0.08,
            proof_bytes: 5_700_000,
        }
        .record();
        let accepted = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.accepted && accepted.block_accepted);
        // Hold the pool and the writer guard alive until the parent has read
        // the file. A shutdown-only flush cannot make this test pass.
        let mut release = String::new();
        assert!(std::io::stdin().read_line(&mut release).unwrap() > 0);
        server.stop().unwrap();
    }

    #[test]
    fn a_found_block_is_checked_against_the_pools_own_replay_of_it() {
        use crate::honest_work::WorkEngineKind;
        use crate::work_gate::test_support::{ScriptedEngine, install, provisional, recorded};

        let (_root, server, node, pin) = server("work-check-own-replay");
        let cpu = ScriptedEngine::new(WorkEngineKind::Cpu);
        let gpu = ScriptedEngine::new(WorkEngineKind::Gpu);
        install(
            &mut node.lock().unwrap(),
            None,
            Some(cpu.clone()),
            Some(gpu.clone()),
        );
        let known_answers = gpu.known_answer_calls();
        let mut client = client(server.local_addr(), pin, "own-replay-worker");
        let work = client.current_work().unwrap();
        let height = work.job().challenge.height;
        let nonce = find_share(&work, true);
        let cmfd_consensus::BlockProof::V2Reference(proof) =
            work.verifier.mine(&work.job().challenge, nonce, 1).unwrap()
        else {
            panic!("Devnet pool work carries a reference proof");
        };
        // Either engine would also find the block's work matches.
        cpu.answer_challenge(proof.challenge_digest, proof.final_activation_digest);
        gpu.answer_challenge(proof.challenge_digest, proof.final_activation_digest);
        let accepted = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.block_accepted);
        // The pool's own result for its block is used: no engine runs the
        // block, only one known answer on the replay worker that produced it.
        assert_eq!((cpu.block_calls(), gpu.block_calls()), (0, 0));
        assert_eq!(gpu.known_answer_calls(), known_answers + 1);
        let node = node.lock().unwrap();
        assert_eq!(recorded(&node), (1, 0));
        // Provisional until this node's own engines run it.
        assert_eq!(provisional(&node), vec![(height, node.state.tip())]);
        drop(node);
        server.stop().unwrap();
    }

    #[test]
    fn a_found_block_is_kept_while_its_work_check_is_unavailable() {
        use crate::honest_work::{WorkEngineError, WorkEngineKind};
        use crate::work_gate::test_support::{ScriptedEngine, install, recorded};

        let (_root, server, node, pin) = server("work-check-retry");
        let engine = ScriptedEngine::new(WorkEngineKind::Cpu);
        install(&mut node.lock().unwrap(), None, Some(engine.clone()), None);
        let mut client = client(server.local_addr(), pin, "work-check-worker");
        let work = client.current_work().unwrap();
        let nonce = find_share(&work, true);
        let cmfd_consensus::BlockProof::V2Reference(proof) =
            work.verifier.mine(&work.job().challenge, nonce, 1).unwrap()
        else {
            panic!("Devnet pool work carries a reference proof");
        };
        assert_eq!(proof.nonce, nonce);
        engine.answer_challenge(proof.challenge_digest, proof.final_activation_digest);
        // The first two checks cannot run; the pool retries while the block
        // still extends the tip instead of discarding it.
        engine.fail_next(WorkEngineError::Busy);
        engine.fail_next(WorkEngineError::Busy);
        let accepted = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.accepted);
        assert!(accepted.block_accepted);
        assert_eq!(accepted.code, "block_accepted");
        assert_eq!(engine.block_calls(), 3);
        assert_eq!(recorded(&node.lock().unwrap()), (1, 0));
        assert_eq!(server.ledger_snapshot().unwrap().pool_blocks, 1);
        server.stop().unwrap();
    }

    #[test]
    fn a_found_block_is_kept_while_admission_is_halted() {
        use crate::honest_work::WorkEngineKind;
        use crate::work_gate::test_support::{ScriptedEngine, install, recorded, set_halted};

        let (_root, server, node, pin) = server("work-check-halted");
        let engine = ScriptedEngine::new(WorkEngineKind::Cpu);
        {
            let mut node = node.lock().unwrap();
            install(&mut node, None, Some(engine.clone()), None);
            set_halted(&node, true);
        }
        let mut client = client(server.local_addr(), pin, "work-check-halted-worker");
        let work = client.current_work().unwrap();
        let nonce = find_share(&work, true);
        let cmfd_consensus::BlockProof::V2Reference(proof) =
            work.verifier.mine(&work.job().challenge, nonce, 1).unwrap()
        else {
            panic!("Devnet pool work carries a reference proof");
        };
        engine.answer_challenge(proof.challenge_digest, proof.final_activation_digest);
        let job_id = work.job().job_id;
        let submission = thread::spawn(move || client.submit_share(job_id, nonce).unwrap());
        thread::sleep(Duration::from_secs(1));
        assert!(
            !submission.is_finished(),
            "the found block is still retried"
        );
        assert_eq!(engine.block_calls(), 0);

        set_halted(&node.lock().unwrap(), false);
        let accepted = submission.join().unwrap();
        assert!(accepted.accepted);
        assert!(accepted.block_accepted);
        assert_eq!(engine.block_calls(), 1);
        assert_eq!(recorded(&node.lock().unwrap()), (1, 0));
        assert_eq!(server.ledger_snapshot().unwrap().pool_blocks, 1);
        server.stop().unwrap();
    }

    #[test]
    fn new_tip_job_is_pushed_without_waiting_for_a_share() {
        let (_root, server, node, pin) = server("push-new-tip-job");
        let mut client = client(server.local_addr(), pin, "push-worker");
        let first = client.current_job().clone();
        let tip = {
            let mut node = node.lock().unwrap();
            node.mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                10_000,
            )
            .unwrap();
            node.state.tip()
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let pushed = loop {
            assert!(Instant::now() < deadline, "new-tip job was not pushed");
            match client.receive() {
                Ok(PoolClientEvent::Job(job)) => break job,
                Ok(PoolClientEvent::ShareResult(_)) => panic!("unsolicited share result"),
                Err(PoolError::Io(error)) if is_timeout(&error) => {}
                Err(error) => panic!("{error}"),
            }
        };
        assert_ne!(pushed.job_id, first.job_id);
        assert_eq!(pushed.challenge.previous_block, tip);
        assert_eq!(client.current_job().job_id, pushed.job_id);

        let work = client.current_work().unwrap();
        let nonce = find_share(&work, false);
        let accepted = client.submit_share(pushed.job_id, nonce).unwrap();
        assert!(accepted.accepted);
        server.stop().unwrap();
    }

    #[test]
    fn public_addresses_and_destructive_certificate_overwrite_are_refused() {
        assert!(matches!(
            validate_private_address("8.8.8.8:18445".parse().unwrap()),
            Err(PoolError::PublicAddress(_))
        ));
        let root = TestRoot::new("certificate-overwrite");
        let certificate = root.path().join("pool.crt.der");
        let key = root.path().join("pool.key.der");
        generate_pool_certificate(&certificate, &key).unwrap();
        assert!(matches!(
            generate_pool_certificate(&certificate, &key),
            Err(PoolError::CertificateExists(_))
        ));
    }

    #[test]
    fn worker_job_share_and_ledger_caps_are_exact_and_bounded() {
        for worker in [
            "a",
            "Rig-01.main_pool",
            "Z".repeat(POOL_MAX_WORKER_BYTES).as_str(),
        ] {
            assert!(validate_worker(worker).is_ok());
        }
        for worker in ["", "bad worker", "slash/name", "colon:name", "unicode-é"] {
            assert!(matches!(
                validate_worker(worker),
                Err(PoolError::InvalidWorker)
            ));
        }
        assert!(matches!(
            validate_worker(&"x".repeat(POOL_MAX_WORKER_BYTES + 1)),
            Err(PoolError::InvalidWorker)
        ));

        let (_root, server, _node, _pin) = server("bounded-state");
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        {
            let mut seen = active.seen_nonces.lock().unwrap();
            seen.extend(0..POOL_MAX_SHARES_PER_JOB as u64);
        }
        assert_eq!(
            reserve_valid_share(&active, 0).unwrap(),
            NonceReservation::Duplicate
        );
        assert_eq!(
            reserve_valid_share(&active, POOL_MAX_SHARES_PER_JOB as u64).unwrap(),
            NonceReservation::Full
        );
        release_valid_share(&active, 0).unwrap();
        assert_eq!(
            reserve_valid_share(&active, 0).unwrap(),
            NonceReservation::Reserved,
            "a transient verifier result must make the exact nonce retryable"
        );

        let challenge = active.wire.challenge;
        let startup = [1; 32];
        let job_nonce = [2; 32];
        let easy = target_with_leading_zero_bits(4);
        let easier = target_with_leading_zero_bits(3);
        assert_ne!(
            make_job_id(startup, job_nonce, 7, &challenge, easy),
            make_job_id(startup, job_nonce, 7, &challenge, easier)
        );

        let ledger = DurableLedger::open(None, [0; 32], [0; 32]).unwrap();
        for session_id in 1..=(POOL_MAX_LEDGER_SESSIONS as u64 + 1) {
            register_session(&ledger, session_id, format!("w{session_id}"), [0x22; 32]).unwrap();
            ledger
                .state
                .lock()
                .unwrap()
                .sessions
                .get_mut(&session_id)
                .unwrap()
                .connected = false;
        }
        assert_eq!(
            ledger.state.lock().unwrap().sessions.len(),
            POOL_MAX_LEDGER_SESSIONS
        );

        let payout_ledger = DurableLedger::open(None, [0; 32], [0; 32]).unwrap();
        {
            let mut ledger = payout_ledger.state.lock().unwrap();
            for index in 0..POOL_MAX_LEDGER_PAYOUTS {
                let mut secret = [0_u8; 32];
                secret[24..].copy_from_slice(&(index as u64 + 1).to_be_bytes());
                let payout: [u8; 32] = k256::schnorr::SigningKey::from_slice(&secret)
                    .unwrap()
                    .verifying_key()
                    .to_bytes()
                    .into();
                ledger.payouts.insert(
                    payout,
                    PayoutRecord {
                        last_session_id: index as u64,
                        ..PayoutRecord::default()
                    },
                );
            }
        }
        assert!(matches!(
            register_session(&payout_ledger, 9_999, "new".to_owned(), [0x22; 32]),
            Err(PoolError::LedgerCapacity)
        ));
        assert_eq!(
            payout_ledger.state.lock().unwrap().payouts.len(),
            POOL_MAX_LEDGER_PAYOUTS
        );
        server.stop().unwrap();
    }

    #[test]
    fn concurrent_ledger_updates_share_durable_writes_and_reload_exactly() {
        const SESSIONS: u64 = 8;
        const CREDITS: u64 = 10;
        let root = TestRoot::new("ledger-group-commit");
        let directory = root.path().join("ledger");
        let ledger =
            Arc::new(DurableLedger::open(Some(directory.clone()), [1; 32], [2; 32]).unwrap());
        let payout = test_payout_signer().payout();
        for session_id in 1..=SESSIONS {
            register_session(&ledger, session_id, format!("w{session_id}"), payout).unwrap();
        }
        let generation_before = ledger.state.lock().unwrap().generation;
        let writes_before = ledger.persist_count.load(Ordering::Relaxed);
        ledger.persist_delay_millis.store(100, Ordering::Relaxed);
        let workers = (1..=SESSIONS)
            .map(|session_id| {
                let ledger = Arc::clone(&ledger);
                thread::spawn(move || {
                    for credit in 1..=CREDITS {
                        let stats = credit_accepted_share(&ledger, session_id, 7).unwrap();
                        // Returned only once durable, so the caller reads its own write.
                        assert_eq!(stats.accepted_shares, credit);
                        assert_eq!(
                            ledger.state.lock().unwrap().sessions[&session_id].accepted_shares,
                            credit
                        );
                    }
                })
            })
            .collect::<Vec<_>>();
        // Readers see only durable snapshots and never wait for a write.
        for _ in 0..20 {
            let started = Instant::now();
            snapshot_ledger(&ledger).unwrap();
            assert!(started.elapsed() < Duration::from_millis(50));
            thread::sleep(Duration::from_millis(25));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let writes = ledger.persist_count.load(Ordering::Relaxed) - writes_before;
        assert!(
            writes < SESSIONS * CREDITS / 2,
            "{writes} writes for {} updates",
            SESSIONS * CREDITS
        );
        let generation = ledger.state.lock().unwrap().generation;
        assert_eq!(generation, generation_before + SESSIONS * CREDITS);
        drop(ledger);

        let reopened = DurableLedger::open(Some(directory.clone()), [1; 32], [2; 32]).unwrap();
        {
            let state = reopened.state.lock().unwrap();
            assert_eq!(state.generation, generation);
            for session_id in 1..=SESSIONS {
                assert_eq!(state.sessions[&session_id].accepted_shares, CREDITS);
            }
        }
        // Writes after a grouped run keep alternating slots and reload exactly.
        credit_accepted_share(&reopened, 1, 7).unwrap();
        credit_accepted_share(&reopened, 2, 7).unwrap();
        drop(reopened);
        let reopened = DurableLedger::open(Some(directory), [1; 32], [2; 32]).unwrap();
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.generation, generation + 2);
        assert_eq!(state.sessions[&1].accepted_shares, CREDITS + 1);
        assert_eq!(state.sessions[&2].accepted_shares, CREDITS + 1);
    }

    #[test]
    #[ignore = "profiles a real pool ledger copy; set CMFD_LEDGER_BENCH_DIR"]
    fn real_ledger_transaction_cost_breakdown() {
        let Ok(source) = std::env::var("CMFD_LEDGER_BENCH_DIR") else {
            return;
        };
        let root = TestRoot::new("real-ledger-bench");
        let directory = root.path().join("ledger");
        fs::create_dir_all(&directory).unwrap();
        for name in [
            "pool-ledger-v2.0.json",
            "pool-ledger-v2.1.json",
            POOL_LEDGER_GUARD_FILE,
        ] {
            fs::copy(Path::new(&source).join(name), directory.join(name)).unwrap();
        }
        let network: [u8; 32] =
            hex::decode("88296bc39c10e8bc1dd4818d4d42412fe5f08210651110377f495da299812f62")
                .unwrap()
                .try_into()
                .unwrap();
        let fingerprint: [u8; 32] =
            hex::decode("e9d81f15c580031302656609eb24fa8351efe0a34135ad894c793f3dd9044079")
                .unwrap()
                .try_into()
                .unwrap();
        let started = Instant::now();
        let ledger = DurableLedger::open(Some(directory), network, fingerprint).unwrap();
        eprintln!("open {:?}", started.elapsed());
        let payout = {
            let state = ledger.state.lock().unwrap();
            let payout = *state.payouts.keys().next().unwrap();
            eprintln!(
                "sessions {} payouts {} pplns_shares {} pplns_blocks {} earning_events {} blocks {} payout_txs {}",
                state.sessions.len(),
                state.payouts.len(),
                state.pplns_shares.len(),
                state.pplns_blocks.len(),
                state.earning_events.len(),
                state.blocks.len(),
                state.payout_transactions.len()
            );
            let t = Instant::now();
            let cloned = state.clone();
            eprintln!("clone {:?}", t.elapsed());
            let t = Instant::now();
            validate_ledger(&cloned).unwrap();
            eprintln!("validate {:?}", t.elapsed());
            let t = Instant::now();
            let bytes = serde_json::to_vec(&ledger_payload(&cloned)).unwrap();
            eprintln!("serialize {:?} bytes {}", t.elapsed(), bytes.len());
            payout
        };
        let next_id = ledger.next_session_id().unwrap();
        for i in 0..5_u64 {
            let t = Instant::now();
            register_session(&ledger, next_id + i, format!("bench{i}"), payout).unwrap();
            eprintln!("register_session {:?}", t.elapsed());
        }
        for _ in 0..5 {
            let t = Instant::now();
            credit_accepted_share(&ledger, next_id, 7).unwrap();
            eprintln!("credit_accepted_share {:?}", t.elapsed());
        }
        for _ in 0..3 {
            let t = Instant::now();
            credit_rejected_share(&ledger, next_id, true).unwrap();
            eprintln!("credit_rejected_share {:?}", t.elapsed());
        }
        let t = Instant::now();
        ledger
            .transaction(|state| {
                if let Some(session) = state.sessions.get_mut(&next_id) {
                    session.connected = false;
                }
                Ok(())
            })
            .unwrap();
        eprintln!("disconnect {:?}", t.elapsed());
        eprintln!("persists {}", ledger.persist_count.load(Ordering::Relaxed));
    }

    #[test]
    #[ignore = "profiles a real pool ledger copy under a handshake burst; set CMFD_LEDGER_BENCH_DIR"]
    fn real_ledger_handshake_burst_is_batched() {
        let Ok(source) = std::env::var("CMFD_LEDGER_BENCH_DIR") else {
            return;
        };
        let root = TestRoot::new("real-ledger-burst");
        let directory = root.path().join("ledger");
        fs::create_dir_all(&directory).unwrap();
        for name in [
            "pool-ledger-v2.0.json",
            "pool-ledger-v2.1.json",
            POOL_LEDGER_GUARD_FILE,
        ] {
            fs::copy(Path::new(&source).join(name), directory.join(name)).unwrap();
        }
        let network: [u8; 32] =
            hex::decode("88296bc39c10e8bc1dd4818d4d42412fe5f08210651110377f495da299812f62")
                .unwrap()
                .try_into()
                .unwrap();
        let fingerprint: [u8; 32] =
            hex::decode("e9d81f15c580031302656609eb24fa8351efe0a34135ad894c793f3dd9044079")
                .unwrap()
                .try_into()
                .unwrap();
        let ledger = Arc::new(DurableLedger::open(Some(directory), network, fingerprint).unwrap());
        let payout = *ledger.state.lock().unwrap().payouts.keys().next().unwrap();
        let next_id = ledger.next_session_id().unwrap();
        const BURST: u64 = 48;
        let persists_before = ledger.persist_count.load(Ordering::Relaxed);
        let started = Instant::now();
        let workers = (0..BURST)
            .map(|i| {
                let ledger = Arc::clone(&ledger);
                thread::spawn(move || {
                    let t = Instant::now();
                    register_session(&ledger, next_id + i, format!("burst{i}"), payout).unwrap();
                    credit_accepted_share(&ledger, next_id + i, 7).unwrap();
                    t.elapsed()
                })
            })
            .collect::<Vec<_>>();
        let mut latencies = workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>();
        latencies.sort();
        let wall = started.elapsed();
        let persists = ledger.persist_count.load(Ordering::Relaxed) - persists_before;
        eprintln!(
            "burst of {BURST} register+credit: wall {:?}, persists {persists}, median latency {:?}, max latency {:?}",
            wall,
            latencies[latencies.len() / 2],
            latencies[latencies.len() - 1]
        );
        let state = ledger.state.lock().unwrap();
        for i in 0..BURST {
            assert_eq!(state.sessions[&(next_id + i)].accepted_shares, 1);
        }
        assert!(wall < Duration::from_secs(8), "burst took {wall:?}");
    }

    #[test]
    fn pool_block_ledger_marks_a_reorganized_block_orphaned() {
        let (root, server, node, pin) = server("pool-block-reorg");
        let mut client = client(server.local_addr(), pin, "pool-worker");
        let work = client.current_work().unwrap();
        let nonce = find_share(&work, true);
        let accepted = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(accepted.block_accepted);
        let initial = server.ledger_snapshot().unwrap();
        assert_eq!(initial.canonical_pool_blocks, 1);
        assert_eq!(initial.orphaned_pool_blocks, 0);

        let mut fork =
            Node::open_with_profile(root.path().join("fork"), crate::DEVNET_PROFILE).unwrap();
        let alternate_destination: [u8; 32] = k256::schnorr::SigningKey::from_slice(&[0x41; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into();
        let now = unix_time_seconds().unwrap();
        let first = fork
            .mine_once(alternate_destination, now, crate::DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        let second = fork
            .mine_once(
                alternate_destination,
                now + 1,
                crate::DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        {
            let mut node = node.lock().unwrap();
            node.submit_block(first, now).unwrap();
            node.submit_block(second, now + 1).unwrap();
        }

        let reorganized = server.ledger_snapshot().unwrap();
        assert_eq!(reorganized.canonical_pool_blocks, 0);
        assert_eq!(reorganized.orphaned_pool_blocks, 1);
        assert_eq!(reorganized.blocks[0].state, "orphaned");
        assert_eq!(reorganized.blocks[0].confirmations, 0);
        server.stop().unwrap();
    }

    #[test]
    fn session_nonce_origins_partition_two_honest_workers() {
        let (_root, server, _node, pin) = server("nonce-origins");
        let mut first = client(server.local_addr(), pin, "worker-1");
        let mut second = client(server.local_addr(), pin, "worker-2");
        assert_eq!(first.current_job().job_id, second.current_job().job_id);
        let first_origin = first.current_nonce_origin();
        let second_origin = second.current_nonce_origin();
        assert_ne!(first_origin, second_origin);
        assert_eq!(
            first_origin,
            first.initial_nonce_for_job(first.current_job())
        );

        let first_work = first.current_work().unwrap();
        let second_work = second.current_work().unwrap();
        let first_nonce = find_share_from(&first_work, first_origin, false);
        let second_nonce = find_share_from(&second_work, second_origin, false);
        assert_ne!(first_nonce, second_nonce);
        assert!(
            first
                .submit_share(first_work.job().job_id, first_nonce)
                .unwrap()
                .accepted
        );
        assert!(
            second
                .submit_share(second_work.job().job_id, second_nonce)
                .unwrap()
                .accepted
        );
        server.stop().unwrap();
    }

    #[test]
    fn full_share_ledger_cannot_block_a_chain_valid_nonce() {
        let (_root, server, _node, pin) = server("full-ledger-block");
        let mut client = client(server.local_addr(), pin, "block-worker");
        let work = client.current_work().unwrap();
        let nonce = find_share_from(&work, client.current_nonce_origin(), true);
        let active = Arc::clone(&server.shared.state.lock().unwrap().current);
        {
            let mut seen = active.seen_nonces.lock().unwrap();
            for offset in 1..=POOL_MAX_SHARES_PER_JOB as u64 {
                seen.insert(nonce.wrapping_add(offset));
            }
            assert_eq!(seen.len(), POOL_MAX_SHARES_PER_JOB);
        }
        let result = client.submit_share(work.job().job_id, nonce).unwrap();
        assert!(result.accepted);
        assert!(result.block_accepted);
        assert_eq!(result.code, "block_accepted");
        server.stop().unwrap();
    }

    #[test]
    fn fragmented_frame_survives_a_timeout_without_losing_offsets() {
        struct FragmentedReader {
            bytes: Vec<u8>,
            offset: usize,
            calls: usize,
        }

        impl Read for FragmentedReader {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 2 {
                    thread::sleep(POOL_READ_TIMEOUT + Duration::from_millis(25));
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "fragment pause"));
                }
                if self.offset == self.bytes.len() {
                    return Ok(0);
                }
                let count = output.len().min(2).min(self.bytes.len() - self.offset);
                output[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
                self.offset += count;
                Ok(count)
            }
        }

        let message = ClientMessage::SubmitShare {
            job_id: [7; 32],
            nonce: 42,
        };
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &message).unwrap();
        let mut fragmented = FragmentedReader {
            bytes: encoded.clone(),
            offset: 0,
            calls: 0,
        };
        let decoded: ClientMessage =
            read_frame_interruptible_inner(&mut fragmented, &AtomicBool::new(false), None).unwrap();
        assert!(matches!(
            decoded,
            ClientMessage::SubmitShare {
                job_id,
                nonce: 42
            } if job_id == [7; 32]
        ));

        let mut client_fragmented = FragmentedReader {
            bytes: encoded,
            offset: 0,
            calls: 0,
        };
        let mut state = FrameReadState::default();
        assert!(matches!(
            read_frame_stateful::<_, ClientMessage>(&mut client_fragmented, &mut state),
            Err(PoolError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
        ));
        let decoded: ClientMessage =
            read_frame_stateful(&mut client_fragmented, &mut state).unwrap();
        assert!(matches!(
            decoded,
            ClientMessage::SubmitShare {
                job_id,
                nonce: 42
            } if job_id == [7; 32]
        ));
    }

    #[test]
    fn share_response_wait_tolerates_poll_timeouts() {
        let expected = share_result_fixture();
        let mut calls = 0;
        let result = wait_for_share_result(
            Instant::now() + Duration::from_secs(1),
            || false,
            || {
                calls += 1;
                match calls {
                    1 => Err(PoolError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "poll timeout",
                    ))),
                    2 => Err(PoolError::Io(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "poll would block",
                    ))),
                    _ => Ok(PoolClientEvent::ShareResult(expected.clone())),
                }
            },
        )
        .unwrap();
        assert_eq!(result, Some(expected));
        assert_eq!(calls, 3);
    }

    #[test]
    fn share_response_wait_honors_cancellation_and_deadline() {
        let cancelled = wait_for_share_result(
            Instant::now() + Duration::from_secs(1),
            || true,
            || panic!("cancelled wait must not read from the socket"),
        )
        .unwrap();
        assert_eq!(cancelled, None);

        let timeout = wait_for_share_result(
            Instant::now(),
            || false,
            || panic!("expired wait must not read from the socket"),
        )
        .unwrap_err();
        assert!(matches!(
            timeout,
            PoolError::Io(error) if error.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn tls_handshake_transport_errors_remain_retryable_io_errors() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(matches!(
                map_tls_io_error(io::Error::new(kind, "transient transport")),
                PoolError::Io(error) if error.kind() == kind
            ));
        }
        assert!(matches!(
            map_tls_io_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer certificate",
            )),
            PoolError::Tls(message) if message == "invalid peer certificate"
        ));
        assert!(matches!(
            map_tls_io_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "pool certificate SHA-256 pin mismatch",
            )),
            PoolError::CertificatePinMismatch
        ));
    }

    // Exercise the production TLS builders without creating a Node, PoolServer,
    // wallet, job, GPU worker, or public listener. Both endpoints are loopback.
    fn identity_tls_round_trip(server_config: ServerConfig, pin: [u8; 32]) -> Result<(), String> {
        const MESSAGE: &[u8] = b"CMFD isolated TLS identity check";
        const TIMEOUT: Duration = Duration::from_secs(5);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| error.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        let (client_done, wait_for_client) = std::sync::mpsc::sync_channel(1);
        let server = thread::spawn(move || -> Result<(), String> {
            let deadline = Instant::now() + TIMEOUT;
            let stream = loop {
                match listener.accept() {
                    Ok((stream, peer)) if peer.ip().is_loopback() => break stream,
                    Ok(_) => return Err("non-loopback peer refused".to_owned()),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return Err("isolated TLS accept deadline expired".to_owned());
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(error.to_string()),
                }
            };
            // Winsock accepts inherit the listener's nonblocking mode. Match
            // handle_connection's explicit reset before using blocking TLS I/O.
            stream
                .set_nonblocking(false)
                .map_err(|error| error.to_string())?;
            stream
                .set_read_timeout(Some(TIMEOUT))
                .map_err(|error| error.to_string())?;
            stream
                .set_write_timeout(Some(TIMEOUT))
                .map_err(|error| error.to_string())?;
            let connection = ServerConnection::new(Arc::new(server_config))
                .map_err(|error| error.to_string())?;
            let mut tls = StreamOwned::new(connection, stream);
            let mut received = [0_u8; MESSAGE.len()];
            tls.read_exact(&mut received)
                .map_err(|error| error.to_string())?;
            if received != MESSAGE
                || tls.conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            {
                return Err("isolated server did not receive the TLS 1.3 probe".to_owned());
            }
            tls.write_all(MESSAGE).map_err(|error| error.to_string())?;
            tls.flush().map_err(|error| error.to_string())?;
            tls.conn.send_close_notify();
            tls.flush().map_err(|error| error.to_string())?;
            // Do not close the TCP socket while the Windows client is still
            // reading the response. A reset during teardown is not a pin test.
            wait_for_client
                .recv_timeout(TIMEOUT)
                .map_err(|error| error.to_string())?;
            Ok(())
        });
        let client_result = (|| -> Result<(), String> {
            let stream =
                TcpStream::connect_timeout(&address, TIMEOUT).map_err(|error| error.to_string())?;
            stream
                .set_read_timeout(Some(TIMEOUT))
                .map_err(|error| error.to_string())?;
            stream
                .set_write_timeout(Some(TIMEOUT))
                .map_err(|error| error.to_string())?;
            let config = client_tls_config(pin).map_err(|error| error.to_string())?;
            let connection = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("cmfd-pool.local").map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            let mut tls = StreamOwned::new(connection, stream);
            tls.write_all(MESSAGE).map_err(|error| error.to_string())?;
            tls.flush().map_err(|error| error.to_string())?;
            let mut received = [0_u8; MESSAGE.len()];
            tls.read_exact(&mut received)
                .map_err(|error| error.to_string())?;
            if received != MESSAGE
                || tls.conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            {
                return Err("isolated client did not receive the TLS 1.3 probe".to_owned());
            }
            Ok(())
        })();
        let _ = client_done.send(());
        let server_result = server
            .join()
            .map_err(|_| "isolated TLS thread panicked".to_owned())?;
        // Preserve the client's explicit pin error rather than replacing it
        // with the peer's secondary close/alert error. Always join the thread.
        client_result?;
        server_result
    }

    fn exercise_pool_tls_identity(certificate: Vec<u8>, key: Vec<u8>, pin: [u8; 32]) {
        let key = zeroize::Zeroizing::new(key);
        assert_eq!(
            certificate_sha256(&certificate),
            pin,
            "certificate does not match the supplied public pin"
        );
        let server = server_tls_config(certificate.clone(), key.to_vec())
            .expect("native TLS loader rejected the certificate/key pair");
        identity_tls_round_trip(server, pin).expect("correct pin failed the TLS 1.3 round trip");

        let mut wrong_pin = pin;
        wrong_pin[0] ^= 1;
        let server = server_tls_config(certificate.clone(), key.to_vec()).unwrap();
        let error = identity_tls_round_trip(server, wrong_pin).unwrap_err();
        assert!(
            error.contains("pool certificate SHA-256 pin mismatch"),
            "unexpected rejection: {error}"
        );

        let unrelated = generate_simple_self_signed(vec!["cmfd-pool.local".to_owned()]).unwrap();
        assert!(
            server_tls_config(certificate.clone(), unrelated.signing_key.serialize_der()).is_err(),
            "native TLS loader accepted a mismatched private key"
        );
        assert!(server_tls_config(vec![0], key.to_vec()).is_err());
        assert!(server_tls_config(certificate, vec![0]).is_err());
    }

    #[test]
    fn isolated_pool_tls_identity_accepts_correct_pin_and_rejects_mutations() {
        let identity = generate_simple_self_signed(vec!["cmfd-pool.local".to_owned()]).unwrap();
        let certificate = identity.cert.der().to_vec();
        let pin = certificate_sha256(&certificate);
        exercise_pool_tls_identity(certificate, identity.signing_key.serialize_der(), pin);
    }

    #[test]
    #[ignore = "operator-only: requires explicit certificate/key credential paths and expected public pin"]
    fn operator_pool_tls_identity_uses_supplied_credentials_without_starting_a_node() {
        fn read_bounded_credential(variable: &str) -> Vec<u8> {
            let path = PathBuf::from(
                std::env::var_os(variable).expect("explicit credential path is required"),
            );
            assert!(path.is_absolute(), "credential path must be absolute");
            let metadata = fs::symlink_metadata(&path).expect("credential metadata unavailable");
            assert!(
                metadata.file_type().is_file(),
                "credential must be a regular file, not a symlink"
            );
            assert!(
                metadata.len() > 0 && metadata.len() <= 64 * 1024,
                "unexpected credential size"
            );
            let file = fs::File::open(path).expect("credential is not readable");
            let mut bytes = Vec::new();
            file.take(64 * 1024 + 1)
                .read_to_end(&mut bytes)
                .expect("credential read failed");
            assert!(
                bytes.len() <= 64 * 1024,
                "credential grew beyond its size limit"
            );
            bytes
        }
        let expected =
            std::env::var("CMFD_POOL_TLS_EXPECTED_PIN").expect("explicit public pin is required");
        assert!(
            expected.len() == 64
                && expected
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "public pin must be 64 lowercase hexadecimal characters"
        );
        let pin: [u8; 32] = hex::decode(&expected).unwrap().try_into().unwrap();
        exercise_pool_tls_identity(
            read_bounded_credential("CMFD_POOL_TLS_CERT_PATH"),
            read_bounded_credential("CMFD_POOL_TLS_KEY_PATH"),
            pin,
        );
        println!(
            "CMFD_POOL_TLS_IDENTITY_OK tls=1.3 correct_pin=accepted wrong_pin=rejected mismatched_key=rejected malformed_der=rejected no_node=true no_gpu=true"
        );
    }

    #[test]
    fn bonus_split_is_exact_proportional_with_largest_remainders_and_empty_safe() {
        // The reserve covers every bonus: each allocation earns its floor.
        assert_eq!(
            bonus_split(&[1_000, 2_000, 3_005], 1_000, 10_000),
            vec![100, 200, 300]
        );
        assert_eq!(
            bonus_split(&[1_000, 2_000, 3_005], 1_000, 600),
            vec![100, 200, 300]
        );
        // One atom short: 99.83, 199.67 and 299.5 floor to 597, and the two
        // largest remainders (the first, then the second) take one more each.
        assert_eq!(
            bonus_split(&[1_000, 2_000, 3_005], 1_000, 599),
            vec![100, 200, 299]
        );
        // Equal remainders are broken in allocation order.
        assert_eq!(bonus_split(&[10, 10, 10], 10_000, 2), vec![1, 1, 0]);
        for reserve in [0, 1, 7, 599, 600] {
            let bonuses = bonus_split(&[1_000, 2_000, 3_005], 1_000, reserve);
            assert_eq!(bonuses.iter().sum::<u64>(), reserve.min(600), "{reserve}");
        }
        // Nothing to pay: an empty reserve, a zero rate or no allocations.
        assert_eq!(bonus_split(&[1_000, 2_000], 1_000, 0), vec![0, 0]);
        assert_eq!(bonus_split(&[1_000, 2_000], 0, u64::MAX), vec![0, 0]);
        assert!(bonus_split(&[], 1_000, u64::MAX).is_empty());
        // Sub-atom bonuses floor to zero.
        assert_eq!(bonus_split(&[9, 10], 1_000, u64::MAX), vec![0, 1]);
        // The arithmetic is u128: a full-rate bonus on the largest allocations.
        assert_eq!(
            bonus_split(&[u64::MAX, u64::MAX], 10_000, u64::MAX),
            vec![u64::MAX / 2 + 1, u64::MAX / 2]
        );
    }

    /// Distributes one mature PPLNS block (reward 1000, 3% operator fee) on
    /// clones of the same ledger under different bonus rates and reserves.
    #[test]
    fn mature_block_bonus_distribution_pays_from_the_reserve_or_nothing() {
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        let payout = test_payout_signer().payout();
        register_session(&ledger, 1, "miner".to_owned(), payout).unwrap();
        let policy = PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 4,
        };
        record_accepted_share(&ledger, 1, 1, Some(policy), [0xff; 32]).unwrap();
        let block_id = [0x5d; 32];
        reserve_pending_pool_block(
            &ledger,
            1,
            PoolBlockCredit {
                block_id,
                parent: [0x62; 32],
                height: 7,
                miner_reward_atoms: 1_000,
                share_target: [0xff; 32],
                block_target: [0x3f; 32],
                window_by_work: false,
            },
            1,
            Some(policy),
        )
        .unwrap();
        finalize_pending_pool_block(
            &ledger,
            block_id,
            PoolBlockState::Canonical,
            COINBASE_MATURITY - 1,
            1_000,
        )
        .unwrap();
        let immature = ledger.state.lock().unwrap().clone();
        assert_eq!(immature.bonus_reserve_atoms, 0);
        let credited = |ledger: &Ledger| {
            (
                ledger.credited_devnet_atoms,
                ledger.operator_fee_atoms,
                ledger.sessions[&1].credited_devnet_atoms,
                ledger
                    .payouts
                    .get(&payout)
                    .map_or(0, |record| record.credited_devnet_atoms),
            )
        };
        let before = credited(&immature);
        let bytes = |ledger: &Ledger| serde_json::to_vec(&ledger_payload(ledger)).unwrap();

        // No policy, and a policy with an empty reserve: the same bytes.
        let mut plain = immature.clone();
        distribute_mature_pplns_block(&mut plain, block_id, 0).unwrap();
        let mut empty_reserve = immature.clone();
        distribute_mature_pplns_block(&mut empty_reserve, block_id, 1_000).unwrap();
        // Only the earning clock may differ between the two calls.
        empty_reserve.earning_history_started_at_unix_seconds =
            plain.earning_history_started_at_unix_seconds;
        for (event, reference) in empty_reserve
            .earning_events
            .iter_mut()
            .zip(&plain.earning_events)
        {
            event.credited_at_unix_seconds = reference.credited_at_unix_seconds;
        }
        assert_eq!(bytes(&empty_reserve), bytes(&plain));
        assert!(!String::from_utf8(bytes(&plain)).unwrap().contains("bonus"));
        let after = credited(&plain);
        assert_eq!(after.0 - before.0, 970);
        assert_eq!(after.1 - before.1, 30);
        assert_eq!(after.2 - before.2, 970);
        assert_eq!(after.3 - before.3, 970);
        validate_ledger(&plain).unwrap();

        // A reserve short of the 97-atom bonus pays what is left, and the
        // operator fee stays at 3% of the reward.
        let fund = |ledger: &mut Ledger, amount_atoms: u64| {
            ledger.bonus_funded_atoms = amount_atoms;
            ledger.bonus_reserve_atoms = amount_atoms;
            ledger.bonus_funding.insert(
                [0x71; 32],
                BonusFundingRecord {
                    height: 1,
                    amount_atoms,
                },
            );
        };
        let mut short = immature.clone();
        fund(&mut short, 50);
        distribute_mature_pplns_block(&mut short, block_id, 1_000).unwrap();
        let after = credited(&short);
        assert_eq!(after.0 - before.0, 1_020);
        assert_eq!(after.1 - before.1, 30);
        assert_eq!(after.2 - before.2, 1_020);
        assert_eq!(after.3 - before.3, 1_020);
        assert_eq!(short.bonus_credited_atoms, 50);
        assert_eq!(short.bonus_reserve_atoms, 0);
        assert_eq!(short.payouts[&payout].bonus_atoms, 50);
        let pplns = &short.pplns_blocks[&block_id];
        assert_eq!((pplns.bonus_rate_bps, pplns.bonus_atoms), (1_000, 50));
        assert_eq!(short.earning_events.back().unwrap().atoms, 1_020);
        validate_ledger(&short).unwrap();

        // A reserve that covers it pays the full rate, once.
        let mut covered = immature.clone();
        fund(&mut covered, 1_000);
        distribute_mature_pplns_block(&mut covered, block_id, 1_000).unwrap();
        distribute_mature_pplns_block(&mut covered, block_id, 1_000).unwrap();
        assert_eq!(credited(&covered).0 - before.0, 1_067);
        assert_eq!(covered.bonus_credited_atoms, 97);
        assert_eq!(covered.bonus_reserve_atoms, 903);
        assert_eq!(covered.pplns_blocks[&block_id].bonus_atoms, 97);
        validate_ledger(&covered).unwrap();
    }

    #[test]
    fn ledger_bonus_fields_round_trip_and_default_when_absent() {
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        let payout = test_payout_signer().payout();
        register_session(&ledger, 1, "miner".to_owned(), payout).unwrap();
        credit_accepted_share(&ledger, 1, 60).unwrap();
        ledger
            .transaction(|ledger| {
                ledger.bonus_funded_atoms = 150;
                ledger.bonus_credited_atoms = 50;
                ledger.bonus_reserve_atoms = 100;
                ledger.bonus_funding.insert(
                    [0x71; 32],
                    BonusFundingRecord {
                        height: 10,
                        amount_atoms: 100,
                    },
                );
                ledger.bonus_funding.insert(
                    [0x72; 32],
                    BonusFundingRecord {
                        height: 12,
                        amount_atoms: 50,
                    },
                );
                ledger.bonus_scan = Some(BonusScanMark {
                    height: 12,
                    block_id: [0x73; 32],
                });
                ledger.payouts.get_mut(&payout).unwrap().bonus_atoms = 50;
                Ok(())
            })
            .unwrap();
        let state = ledger.state.lock().unwrap().clone();
        let json = serde_json::to_vec(&ledger_payload(&state)).unwrap();
        let restored =
            ledger_from_payload(state.generation, serde_json::from_slice(&json).unwrap()).unwrap();
        assert_eq!(
            (
                restored.bonus_funded_atoms,
                restored.bonus_credited_atoms,
                restored.bonus_reserve_atoms
            ),
            (150, 50, 100)
        );
        assert_eq!(restored.bonus_funding, state.bonus_funding);
        assert_eq!(restored.bonus_scan, state.bonus_scan);
        assert_eq!(restored.payouts[&payout].bonus_atoms, 50);
        let snapshot = snapshot_ledger(&ledger).unwrap();
        assert_eq!(
            (
                snapshot.bonus_funded_atoms,
                snapshot.bonus_credited_atoms,
                snapshot.bonus_reserve_atoms,
                snapshot.bonus_scanned_height
            ),
            (150, 50, 100, Some(12))
        );
        assert_eq!(
            snapshot.bonus_funding,
            vec![
                PoolBonusFundingStats {
                    txid: hex::encode([0x71; 32]),
                    height: 10,
                    amount_atoms: 100,
                },
                PoolBonusFundingStats {
                    txid: hex::encode([0x72; 32]),
                    height: 12,
                    amount_atoms: 50,
                },
            ]
        );
        assert_eq!(snapshot.payouts[0].bonus_atoms, 50);

        // A snapshot written before the bonus reserve existed has none of
        // its keys and loads with an empty reserve.
        let mut value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        for key in [
            "bonus_funded_atoms",
            "bonus_credited_atoms",
            "bonus_reserve_atoms",
            "bonus_funding",
            "bonus_scan",
        ] {
            assert!(
                value.as_object_mut().unwrap().remove(key).is_some(),
                "{key}"
            );
        }
        assert!(
            value["payouts"][0]["record"]
                .as_object_mut()
                .unwrap()
                .remove("bonus_atoms")
                .is_some()
        );
        let legacy = ledger_from_payload(1, serde_json::from_value(value).unwrap()).unwrap();
        assert_eq!(
            (
                legacy.bonus_funded_atoms,
                legacy.bonus_credited_atoms,
                legacy.bonus_reserve_atoms
            ),
            (0, 0, 0)
        );
        assert!(legacy.bonus_funding.is_empty());
        assert!(legacy.bonus_scan.is_none());
        assert_eq!(legacy.payouts[&payout].bonus_atoms, 0);

        // A ledger that never had a bonus still writes no bonus key.
        let plain = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        register_session(&plain, 1, "miner".to_owned(), payout).unwrap();
        credit_accepted_share(&plain, 1, 60).unwrap();
        let plain_json =
            serde_json::to_string(&ledger_payload(&plain.state.lock().unwrap())).unwrap();
        assert!(!plain_json.contains("bonus"));
    }

    #[test]
    fn ledger_rejects_an_inconsistent_bonus_reserve_and_duplicate_funding() {
        let ledger = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
        let payout = test_payout_signer().payout();
        register_session(&ledger, 1, "miner".to_owned(), payout).unwrap();
        credit_accepted_share(&ledger, 1, 60).unwrap();
        let funding = BonusFundingRecord {
            height: 10,
            amount_atoms: 100,
        };
        ledger
            .transaction(|ledger| {
                ledger.bonus_funded_atoms = 100;
                ledger.bonus_reserve_atoms = 100;
                ledger.bonus_funding.insert([0x71; 32], funding);
                Ok(())
            })
            .unwrap();
        let base = ledger.state.lock().unwrap().clone();
        validate_ledger(&base).unwrap();
        let corrupt =
            |broken: &Ledger| matches!(validate_ledger(broken), Err(PoolError::LedgerCorrupt(_)));

        let mut reserve = base.clone();
        reserve.bonus_reserve_atoms = 99;
        assert!(corrupt(&reserve));
        let mut credited = base.clone();
        credited.bonus_credited_atoms = 1;
        assert!(corrupt(&credited));
        let mut unfunded = base.clone();
        unfunded.bonus_funding.insert(
            [0x72; 32],
            BonusFundingRecord {
                height: 11,
                amount_atoms: 1,
            },
        );
        assert!(corrupt(&unfunded));
        let mut zero = base.clone();
        zero.bonus_funding
            .get_mut(&[0x71; 32])
            .unwrap()
            .amount_atoms = 0;
        zero.bonus_funded_atoms = 0;
        zero.bonus_reserve_atoms = 0;
        assert!(corrupt(&zero));
        let mut payout_bonus = base.clone();
        payout_bonus.payouts.get_mut(&payout).unwrap().bonus_atoms = 1;
        assert!(corrupt(&payout_bonus));

        let mut duplicate = ledger_payload(&base);
        duplicate.bonus_funding.push(StoredBonusFundingRecordV1 {
            txid: [0x71; 32],
            record: funding,
        });
        assert!(matches!(
            ledger_from_payload(base.generation, duplicate),
            Err(PoolError::LedgerCorrupt(message)) if message.contains("duplicate stored bonus funding")
        ));

        let mut full = base.clone();
        for index in 0..POOL_MAX_BONUS_FUNDING_RECORDS as u64 {
            let mut txid = [0x74; 32];
            txid[..8].copy_from_slice(&index.to_le_bytes());
            full.bonus_funding.insert(txid, funding);
        }
        assert!(matches!(
            validate_ledger(&full),
            Err(PoolError::LedgerCapacity)
        ));
    }
}
