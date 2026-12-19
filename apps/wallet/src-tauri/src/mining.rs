use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(feature = "production-v4")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cmfd_node::pool::{PoolClient, PoolClientConfig, PoolError, PoolWorkSearchResult};
#[cfg(feature = "production-v4")]
use cmfd_node::production_v4_pool::{
    ProductionV4PersistentPoolSearcher, production_v4_pool_searcher_config,
};
use cmfd_node::work_gate::WalletCatchUpStatus;
use cmfd_node::{
    COMPILED_NETWORK_PROFILE, MiningSearchResult, MiningShareSearchResult, Node, NodeClientError,
    NodeError, NodeStatus, ProofProfile, submit_shared_tip_block,
};
use serde::{Deserialize, Serialize};

use crate::address::read_address;
use crate::cuda::CudaMiner;

#[cfg(feature = "production-v4")]
mod production_solo;

const SEARCH_BATCH_ATTEMPTS: u64 = 4_096;
const POOL_RECONNECT_INITIAL: Duration = Duration::from_millis(250);
const POOL_RECONNECT_MAX: Duration = Duration::from_secs(4);
const POOL_RECONNECT_POLL: Duration = Duration::from_millis(25);
/// A multiple of 3: the replay worker's 192-row search kernel takes the
/// nonces of a batch three at a time.
#[cfg(feature = "production-v4")]
const PRODUCTION_V4_POOL_SEARCH_BATCH_SIZE: u32 = 33;
/// How often a held Solo miner reads the node status again.
#[cfg(not(test))]
const SOLO_HOLD_RECHECK: Duration = Duration::from_secs(5);
#[cfg(test)]
const SOLO_HOLD_RECHECK: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MiningMode {
    Solo,
    Pool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MiningLifecycle {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MiningEngine {
    Cpu,
    Cuda,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MiningStartRequest {
    pub mode: MiningMode,
    pub payout: String,
    pub pool_url: Option<String>,
    pub worker_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MinedBlockSummary {
    pub height: u64,
    pub block_id: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MiningStatus {
    pub lifecycle: MiningLifecycle,
    pub mode: Option<MiningMode>,
    pub payout: Option<String>,
    pub pool_url: Option<String>,
    pub worker_name: Option<String>,
    pub engine: MiningEngine,
    pub device: Option<String>,
    pub matrix_attempts_per_second: f64,
    pub session_attempts: u64,
    pub blocks_found: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub credited_atoms: String,
    pub pool_connected: bool,
    pub current_height: u64,
    pub last_block: Option<MinedBlockSummary>,
    pub last_error: Option<String>,
    pub production_solo_available: bool,
    pub production_solo_setup: Option<String>,
    pub stage: Option<String>,
}

struct ActiveMiner {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

struct MinerControl {
    worker: Option<ActiveMiner>,
    shutting_down: bool,
}

pub struct MiningManager {
    node: Arc<Mutex<Node>>,
    status: Arc<Mutex<MiningStatus>>,
    control: Mutex<MinerControl>,
    solo_hold: SoloHold,
    #[cfg(feature = "production-v4")]
    production_v4_pool_search: Option<ProductionV4PoolSearchAssets>,
}

#[cfg(feature = "production-v4")]
#[derive(Clone)]
pub(crate) struct ProductionV4PoolSearchAssets {
    pub replay_worker: PathBuf,
    pub model_bank: PathBuf,
    pub scratch_directory: PathBuf,
    pub wsl_distribution: Option<String>,
}

#[cfg(feature = "production-v4")]
fn start_production_v4_pool_searcher(
    assets: ProductionV4PoolSearchAssets,
) -> Result<ProductionV4PersistentPoolSearcher, PoolError> {
    let config = production_v4_pool_searcher_config(
        &assets.replay_worker,
        &assets.model_bank,
        &assets.scratch_directory,
        PRODUCTION_V4_POOL_SEARCH_BATCH_SIZE,
        assets.wsl_distribution.as_deref(),
        None,
    )?;
    ProductionV4PersistentPoolSearcher::start(config)
}

impl MiningManager {
    pub fn new(node: Arc<Mutex<Node>>) -> Self {
        let current_height = node
            .lock()
            .ok()
            .and_then(|node| node.status().ok())
            .map_or(0, |status| status.accepted_height);
        Self {
            node,
            status: Arc::new(Mutex::new(MiningStatus {
                lifecycle: MiningLifecycle::Stopped,
                mode: None,
                payout: None,
                pool_url: None,
                worker_name: None,
                engine: MiningEngine::Cpu,
                device: None,
                matrix_attempts_per_second: 0.0,
                session_attempts: 0,
                blocks_found: 0,
                shares_accepted: 0,
                shares_rejected: 0,
                credited_atoms: "0".to_owned(),
                pool_connected: false,
                current_height,
                last_block: None,
                last_error: None,
                production_solo_available: false,
                production_solo_setup: None,
                stage: None,
            })),
            control: Mutex::new(MinerControl {
                worker: None,
                shutting_down: false,
            }),
            solo_hold: SoloHold::default(),
            #[cfg(feature = "production-v4")]
            production_v4_pool_search: None,
        }
    }

    #[cfg(feature = "production-v4")]
    pub(crate) fn new_with_production_v4_pool_search(
        node: Arc<Mutex<Node>>,
        assets: ProductionV4PoolSearchAssets,
    ) -> Self {
        let mut manager = Self::new(node);
        manager.production_v4_pool_search = Some(assets);
        manager
    }

    pub fn status(&self) -> Result<MiningStatus, NodeClientError> {
        // Checked before the status lock: the check may link prepared files
        // in from other folders, which must not hold up the workers' updates.
        #[cfg(feature = "production-v4")]
        let setup = (COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4).then(|| {
            self.production_v4_pool_search.as_ref().map_or_else(
                || Some("ProductionV4 mining runtime is missing.".to_owned()),
                |assets| production_solo::check_assets(assets).err(),
            )
        });
        self.status
            .lock()
            .map(|status| {
                let snapshot = status.clone();
                if COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4Direct {
                    return MiningStatus {
                        production_solo_available: false,
                        production_solo_setup: Some("Use the compact testnet miner package to mine through a participating pool.".to_owned()),
                        ..snapshot
                    };
                }
                #[cfg(feature = "production-v4")]
                if let Some(setup) = setup {
                    return MiningStatus {
                        production_solo_available: setup.is_none(),
                        production_solo_setup: setup,
                        ..snapshot
                    };
                }
                snapshot
            })
            .map_err(|_| {
                manager_error(
                    "mining_state_unavailable",
                    "Miner state is unavailable.",
                    true,
                )
            })
    }

    pub fn start(&self, request: MiningStartRequest) -> Result<MiningStatus, NodeClientError> {
        if COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4Direct {
            return Err(manager_error(
                "testnet_external_miner_required",
                "Use the compact testnet miner package to mine through a participating pool.",
                false,
            ));
        }
        let node_status = self
            .node
            .lock()
            .map_err(|_| {
                manager_error(
                    "mining_node_unavailable",
                    "The embedded node is unavailable.",
                    true,
                )
            })?
            .status()
            .map_err(|error| error.client_error())?;
        if request.mode == MiningMode::Solo
            && node_status
                .work_rule
                .as_ref()
                .is_some_and(|rule| rule.halted)
        {
            return Err(manager_error(
                "mining_chain_halted",
                "Solo mining is unavailable while block checks are stopped. Resync the chain first.",
                false,
            ));
        }
        let production_v4_pool = request.mode == MiningMode::Pool
            && COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4;
        let production_v4_solo = request.mode == MiningMode::Solo
            && COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4;
        #[cfg(feature = "production-v4")]
        if production_v4_solo {
            let assets = self.production_v4_pool_search.as_ref().ok_or_else(|| {
                manager_error(
                    "mining_runtime_missing",
                    "ProductionV4 mining runtime is missing.",
                    false,
                )
            })?;
            production_solo::check_assets(assets)
                .map_err(|message| manager_error("mining_runtime_missing", message, false))?;
        }
        if !node_status.bounded_reference_mining && !production_v4_pool && !production_v4_solo {
            return Err(manager_error(
                "production_mining_unavailable",
                format!(
                    "{} is selected for {}; wallet mining will not fall back to DevnetV2.",
                    node_status.proof_profile, node_status.network_short_name
                ),
                false,
            ));
        }
        let payout = decode_payout(&request.payout)?;
        let pool_config = match request.mode {
            MiningMode::Solo => {
                if request
                    .pool_url
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
                    || request
                        .worker_name
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                {
                    return Err(manager_error(
                        "invalid_solo_mining_request",
                        "Solo mining does not accept pool configuration.",
                        false,
                    ));
                }
                None
            }
            MiningMode::Pool => {
                let pool_url = request.pool_url.as_deref().ok_or_else(|| {
                    manager_error("invalid_pool_url", pool_url_requirement(), false)
                })?;
                let worker = request.worker_name.as_deref().ok_or_else(|| {
                    manager_error("invalid_pool_worker", worker_name_requirement(), false)
                })?;
                let endpoint = parse_pool_url(pool_url)?;
                validate_worker_name(worker)?;
                let payout_signer = self
                    .node
                    .lock()
                    .map_err(|_| {
                        manager_error(
                            "mining_node_unavailable",
                            "The embedded node is unavailable.",
                            true,
                        )
                    })?
                    .pool_payout_signer();
                if payout_signer.payout() != payout {
                    return Err(manager_error(
                        "pool_payout_key_unavailable",
                        "Pool mining requires this wallet's receive address so the payout identity can be authenticated.",
                        false,
                    ));
                }
                Some(
                    PoolClientConfig::compiled_network(
                        endpoint.address,
                        endpoint.certificate_pin,
                        worker,
                        payout_signer,
                    )
                    .map_err(|error| {
                        pool_client_error("invalid_pool_configuration", error, false)
                    })?,
                )
            }
        };

        let mut control = self.control.lock().map_err(|_| {
            manager_error(
                "mining_worker_unavailable",
                "Miner control is unavailable.",
                true,
            )
        })?;
        if control.shutting_down {
            return Err(manager_error(
                "mining_shutting_down",
                "The miner is shutting down.",
                false,
            ));
        }
        if control
            .worker
            .as_ref()
            .is_some_and(|active| active.handle.is_finished())
            && let Some(finished) = control.worker.take()
        {
            let _ = finished.handle.join();
        }
        if control.worker.is_some() {
            return Err(manager_error(
                "mining_already_running",
                "The miner is already running.",
                false,
            ));
        }

        let starting = {
            let mut status = self.status.lock().map_err(|_| {
                manager_error(
                    "mining_state_unavailable",
                    "Miner state is unavailable.",
                    true,
                )
            })?;
            let current_height = status.current_height;
            *status = MiningStatus {
                lifecycle: MiningLifecycle::Starting,
                mode: Some(request.mode),
                payout: Some(hex::encode(payout)),
                pool_url: request.pool_url.clone(),
                worker_name: request.worker_name.clone(),
                engine: MiningEngine::Cpu,
                device: None,
                matrix_attempts_per_second: 0.0,
                session_attempts: 0,
                blocks_found: 0,
                shares_accepted: 0,
                shares_rejected: 0,
                credited_atoms: "0".to_owned(),
                pool_connected: false,
                current_height,
                last_block: None,
                last_error: None,
                production_solo_available: production_v4_solo,
                production_solo_setup: None,
                stage: None,
            };
            status.clone()
        };

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let node = Arc::clone(&self.node);
        let status = Arc::clone(&self.status);
        let solo_hold = self.solo_hold.clone();
        #[cfg(feature = "production-v4")]
        let production_v4_pool_search = self.production_v4_pool_search.clone();
        let worker_name = match request.mode {
            MiningMode::Solo => "cmfd-solo-miner",
            MiningMode::Pool => "cmfd-pool-miner",
        };
        let handle = thread::Builder::new()
            .name(worker_name.to_owned())
            .spawn(move || match pool_config {
                Some(config) => pool_mining_loop(
                    status,
                    thread_stop,
                    config,
                    #[cfg(feature = "production-v4")]
                    production_v4_pool_search,
                ),
                None => {
                    #[cfg(feature = "production-v4")]
                    if production_v4_solo {
                        if let Some(assets) = production_v4_pool_search {
                            production_solo::run(
                                node,
                                status,
                                thread_stop,
                                payout,
                                assets,
                                solo_hold,
                            );
                        }
                        return;
                    }
                    mining_loop(node, status, thread_stop, payout, solo_hold);
                }
            })
            .map_err(|_| {
                if let Ok(mut status) = self.status.lock() {
                    status.lifecycle = MiningLifecycle::Error;
                    status.last_error = Some("The mining worker could not start.".to_owned());
                }
                manager_error(
                    "mining_worker_start_failed",
                    "The mining worker could not start.",
                    true,
                )
            })?;
        control.worker = Some(ActiveMiner { stop, handle });
        Ok(starting)
    }

    pub fn stop(&self) -> Result<MiningStatus, NodeClientError> {
        self.stop_inner(false)
    }

    fn stop_inner(&self, shutting_down: bool) -> Result<MiningStatus, NodeClientError> {
        let mut control = self.control.lock().map_err(|_| {
            manager_error(
                "mining_worker_unavailable",
                "Miner control is unavailable.",
                true,
            )
        })?;
        control.shutting_down |= shutting_down;

        let Some(active) = control.worker.take() else {
            let mut status = self.status.lock().map_err(|_| {
                manager_error(
                    "mining_state_unavailable",
                    "Miner state is unavailable.",
                    true,
                )
            })?;
            status.lifecycle = MiningLifecycle::Stopped;
            status.mode = None;
            status.payout = None;
            status.matrix_attempts_per_second = 0.0;
            status.pool_connected = false;
            status.last_error = None;
            return Ok(status.clone());
        };

        if let Ok(mut status) = self.status.lock() {
            status.lifecycle = MiningLifecycle::Stopping;
        }
        active.stop.store(true, Ordering::Release);
        if active.handle.join().is_err() {
            if let Ok(mut status) = self.status.lock() {
                status.lifecycle = MiningLifecycle::Error;
                status.pool_connected = false;
                status.last_error = Some("The mining worker stopped unexpectedly.".to_owned());
            }
            return Err(manager_error(
                "mining_worker_failed",
                "The mining worker stopped unexpectedly.",
                true,
            ));
        }

        let mut status = self.status.lock().map_err(|_| {
            manager_error(
                "mining_state_unavailable",
                "Miner state is unavailable.",
                true,
            )
        })?;
        status.lifecycle = MiningLifecycle::Stopped;
        status.mode = None;
        status.payout = None;
        status.matrix_attempts_per_second = 0.0;
        status.pool_connected = false;
        Ok(status.clone())
    }

    pub fn stop_for_shutdown(&self) {
        let _ = self.stop_inner(true);
    }
}

/// Whether Solo mining waits: a block the wallet took without checking its
/// work here lies above the height its coins are available at. Blocks the
/// wallet mines on top of it would count toward the checked blocks that make
/// it available, so Solo adds none until the newest blocks are checked.
fn solo_waits(catch_up: Option<&WalletCatchUpStatus>) -> bool {
    catch_up.is_some_and(|catch_up| catch_up.granted_above_available)
}

/// Where the Solo miner reads [`solo_waits`]: the node status, or under test a
/// catch-up status the test sets.
#[derive(Clone, Default)]
struct SoloHold {
    #[cfg(test)]
    forced: Option<Arc<Mutex<Option<WalletCatchUpStatus>>>>,
    #[cfg(test)]
    reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl SoloHold {
    fn waits_in(&self, node_status: &NodeStatus) -> bool {
        #[cfg(test)]
        if let Some(forced) = &self.forced {
            self.reads.fetch_add(1, Ordering::AcqRel);
            return solo_waits(forced.lock().unwrap().as_ref());
        }
        solo_waits(
            node_status
                .work_rule
                .as_ref()
                .and_then(|rule| rule.wallet_catch_up.as_ref()),
        ) || node_status
            .block_locks
            .as_ref()
            .is_some_and(|locks| locks.target.is_some())
    }

    /// Returns the node status once Solo may request a template, reading it
    /// every [`SOLO_HOLD_RECHECK`] meanwhile; `None` once stopped. While it
    /// waits the miner requests no template, runs no search and submits
    /// nothing; the wallet says why.
    fn wait(
        &self,
        node: &Mutex<Node>,
        status: &Mutex<MiningStatus>,
        stop: &AtomicBool,
    ) -> Result<Option<NodeStatus>, NodeError> {
        let mut shown = false;
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(None);
            }
            let node_status = node
                .lock()
                .map_err(|_| NodeError::SharedNodePoisoned)?
                .status()?;
            if !self.waits_in(&node_status) {
                return Ok(Some(node_status));
            }
            if !shown {
                shown = true;
                if let Ok(mut current) = status.lock() {
                    current.lifecycle = MiningLifecycle::Running;
                    current.matrix_attempts_per_second = 0.0;
                    current.stage = None;
                }
            }
            if !interruptible_backoff(stop, SOLO_HOLD_RECHECK) {
                return Ok(None);
            }
        }
    }
}

fn mining_loop(
    node: Arc<Mutex<Node>>,
    status: Arc<Mutex<MiningStatus>>,
    stop: Arc<AtomicBool>,
    payout: [u8; 32],
    solo_hold: SoloHold,
) {
    let mut next_nonce = 0_u64;
    let mut cuda = None;
    let mut cuda_initialized = false;

    'jobs: while !stop.load(Ordering::Acquire) {
        match solo_hold.wait(&node, &status, &stop) {
            Ok(Some(_)) => {}
            Ok(None) => break 'jobs,
            Err(error) => {
                fail_worker(&status, solo_error_message(&error));
                return;
            }
        }
        let job = match node
            .lock()
            .map_err(|_| NodeError::SharedNodePoisoned)
            .and_then(|node| node.build_mining_job(payout, unix_time_seconds()))
        {
            Ok(job) => job,
            // The node began switching to a locked block after the hold let
            // go; the hold waits for it.
            Err(NodeError::LockTargetPending) => continue 'jobs,
            Err(error) => {
                fail_worker(&status, solo_error_message(&error));
                return;
            }
        };
        if let Ok(mut current) = status.lock() {
            current.lifecycle = MiningLifecycle::Running;
            current.current_height = job.challenge().height.saturating_sub(1);
            current.last_error = None;
        }
        if !cuda_initialized {
            cuda = initialize_solo_cuda(&job, &status);
            cuda_initialized = true;
        }

        loop {
            let started = Instant::now();
            let accelerated = cuda
                .as_mut()
                .map(|backend| search_solo_cuda(&job, backend, next_nonce, &stop));
            let result = match accelerated {
                Some(Ok(result)) => Ok(result),
                Some(Err(error)) => {
                    cuda = None;
                    mark_cuda_fallback(&status, &error);
                    job.search_range(next_nonce, SEARCH_BATCH_ATTEMPTS, || {
                        stop.load(Ordering::Acquire)
                    })
                }
                None => job.search_range(next_nonce, SEARCH_BATCH_ATTEMPTS, || {
                    stop.load(Ordering::Acquire)
                }),
            };
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    fail_worker(&status, solo_error_message(&error));
                    return;
                }
            };
            let elapsed = started.elapsed().as_secs_f64();
            let (attempts_completed, following_nonce) = match &result {
                MiningSearchResult::Found {
                    attempts_completed,
                    next_nonce,
                    ..
                }
                | MiningSearchResult::Exhausted {
                    attempts_completed,
                    next_nonce,
                }
                | MiningSearchResult::Cancelled {
                    attempts_completed,
                    next_nonce,
                } => (*attempts_completed, *next_nonce),
            };
            next_nonce = following_nonce;
            if let Ok(mut current) = status.lock() {
                current.session_attempts =
                    current.session_attempts.saturating_add(attempts_completed);
                current.matrix_attempts_per_second = if attempts_completed == 0 {
                    0.0
                } else {
                    attempts_completed as f64 / elapsed.max(f64::EPSILON)
                };
            }

            match result {
                MiningSearchResult::Cancelled { .. } => break 'jobs,
                MiningSearchResult::Exhausted { .. } => {
                    let expected_parent = hex::encode(job.challenge().previous_block);
                    let still_current = node
                        .lock()
                        .ok()
                        .and_then(|node| node.status().ok())
                        .is_some_and(|node_status| {
                            node_status.tip == expected_parent && !solo_hold.waits_in(&node_status)
                        });
                    if !still_current {
                        next_nonce = 0;
                        continue 'jobs;
                    }
                }
                MiningSearchResult::Found { block, .. } => {
                    let block_id = block.block_id();
                    let block_id_hex = hex::encode(block_id);
                    let block_height = block.challenge.height;
                    let expected_parent = hex::encode(job.challenge().previous_block);
                    let parent_is_current = node
                        .lock()
                        .map_err(|_| NodeError::SharedNodePoisoned)
                        .and_then(|node| {
                            let node_status = node.status()?;
                            Ok(node_status.tip == expected_parent
                                && !solo_hold.waits_in(&node_status))
                        });
                    let submission = parent_is_current.and_then(|parent_is_current| {
                        if !parent_is_current {
                            return Ok(None);
                        }
                        submit_solo_candidate(&node, block.as_ref(), stop.as_ref(), &solo_hold)
                    });
                    match submission {
                        Ok(Some(node_status)) => {
                            if let Ok(mut current) = status.lock() {
                                current.blocks_found = current.blocks_found.saturating_add(1);
                                current.current_height = node_status.accepted_height;
                                current.last_block = Some(MinedBlockSummary {
                                    height: block_height,
                                    block_id: block_id_hex,
                                });
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            fail_worker(&status, solo_error_message(&error));
                            return;
                        }
                    }
                    next_nonce = 0;
                    continue 'jobs;
                }
            }
        }
    }

    if let Ok(mut current) = status.lock() {
        current.lifecycle = MiningLifecycle::Stopped;
        current.mode = None;
        current.payout = None;
        current.matrix_attempts_per_second = 0.0;
        current.pool_connected = false;
    }
}

/// Submits a Solo block, retrying while the error is retryable. Each attempt,
/// retries included, first re-reads the node status and gives up while Solo
/// waits for the newest blocks to be checked.
fn submit_solo_candidate(
    node: &Arc<Mutex<Node>>,
    block: &cmfd_consensus::Block,
    stop: &AtomicBool,
    solo_hold: &SoloHold,
) -> Result<Option<cmfd_node::NodeStatus>, NodeError> {
    while !stop.load(Ordering::Acquire) {
        let node_status = node
            .lock()
            .map_err(|_| NodeError::SharedNodePoisoned)?
            .status()?;
        let parent = hex::encode(block.challenge.previous_block);
        let block_id = hex::encode(block.block_id());
        if node_status.tip != parent {
            return Ok((node_status.tip == block_id).then_some(node_status));
        }
        if solo_hold.waits_in(&node_status) {
            return Ok(None);
        }
        match submit_shared_tip_block(node, block.clone(), unix_time_seconds()) {
            Ok(_) | Err(NodeError::DuplicateBlock(_)) => {
                let node_status = node
                    .lock()
                    .map_err(|_| NodeError::SharedNodePoisoned)?
                    .status()?;
                return Ok((node_status.tip == block_id).then_some(node_status));
            }
            Err(NodeError::StaleBlockAdmission | NodeError::UnknownParent(_)) => return Ok(None),
            Err(NodeError::ProofVerifierShuttingDown) => return Ok(None),
            // The tip cannot move while admission is halted, so waiting
            // would never end: stop and say why.
            Err(error @ NodeError::WorkRuleHalted) => return Err(error),
            Err(error) if error.client_error().retryable => {
                if !interruptible_backoff(stop, Duration::from_millis(100)) {
                    return Ok(None);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn initialize_solo_cuda(
    job: &cmfd_node::MiningJob,
    status: &Mutex<MiningStatus>,
) -> Option<CudaMiner> {
    let model = match job.accelerator_model() {
        Ok(model) => model,
        Err(error) => {
            mark_cuda_fallback(status, &error.client_error().message);
            return None;
        }
    };
    let mut backend = match CudaMiner::load(&model) {
        Ok(Some(backend)) => backend,
        Ok(None) => return None,
        Err(error) => {
            mark_cuda_fallback(status, &error);
            return None;
        }
    };
    let validation = job
        .prepare_accelerator_batch(0, 1)
        .map_err(|error| error.client_error().message)
        .and_then(|batch| {
            let outputs = backend.evaluate(&batch)?;
            job.verify_accelerator_output(&batch, 0, &outputs)
                .map_err(|error| error.client_error().message)?;
            Ok(())
        });
    if let Err(error) = validation {
        mark_cuda_fallback(status, &format!("CUDA differential check failed: {error}"));
        return None;
    }
    mark_cuda_active(status, backend.device().label());
    Some(backend)
}

fn search_solo_cuda(
    job: &cmfd_node::MiningJob,
    backend: &mut CudaMiner,
    start_nonce: u64,
    stop: &AtomicBool,
) -> Result<MiningSearchResult, String> {
    if stop.load(Ordering::Acquire) {
        return Ok(MiningSearchResult::Cancelled {
            attempts_completed: 0,
            next_nonce: start_nonce,
        });
    }
    let batch = job
        .prepare_accelerator_batch(start_nonce, SEARCH_BATCH_ATTEMPTS as u32)
        .map_err(|error| error.client_error().message)?;
    let outputs = backend.evaluate(&batch)?;
    let result = job
        .complete_accelerator_batch(&batch, &outputs, job.challenge().target)
        .map_err(|error| error.client_error().message)?;
    match result {
        MiningShareSearchResult::Found {
            proof,
            attempts_completed,
            next_nonce,
            ..
        } => {
            let block = job
                .build_block_if_chain_valid(&proof)
                .map_err(|error| error.client_error().message)?
                .ok_or_else(|| {
                    "CUDA candidate did not meet the immutable chain target".to_owned()
                })?;
            Ok(MiningSearchResult::Found {
                block,
                attempts_completed,
                next_nonce,
            })
        }
        MiningShareSearchResult::Exhausted {
            attempts_completed,
            next_nonce,
        } => Ok(MiningSearchResult::Exhausted {
            attempts_completed,
            next_nonce,
        }),
        MiningShareSearchResult::Cancelled {
            attempts_completed,
            next_nonce,
        } => Ok(MiningSearchResult::Cancelled {
            attempts_completed,
            next_nonce,
        }),
    }
}

fn mark_cuda_active(status: &Mutex<MiningStatus>, device: String) {
    if let Ok(mut current) = status.lock() {
        current.engine = MiningEngine::Cuda;
        current.device = Some(device);
        current.last_error = None;
    }
}

fn mark_cuda_fallback(status: &Mutex<MiningStatus>, error: &str) {
    if let Ok(mut current) = status.lock() {
        current.engine = MiningEngine::Cpu;
        current.device = None;
        current.last_error = Some(format!("CUDA unavailable; CPU fallback active. {error}"));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolEndpoint {
    address: SocketAddr,
    certificate_pin: [u8; 32],
}

#[derive(Debug, Default)]
struct PoolNonceCursor {
    job_id: Option<[u8; 32]>,
    next_nonce: u64,
}

fn pool_mining_loop(
    status: Arc<Mutex<MiningStatus>>,
    stop: Arc<AtomicBool>,
    config: PoolClientConfig,
    #[cfg(feature = "production-v4")] production_v4_pool_search: Option<
        ProductionV4PoolSearchAssets,
    >,
) {
    #[cfg(feature = "production-v4")]
    let production_v4_pool_searcher =
        if COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4 {
            match production_v4_pool_search {
                Some(assets) => match start_production_v4_pool_searcher(assets) {
                    Ok(searcher) => Some(searcher),
                    Err(error) => {
                        fail_worker(&status, format!("ProductionV4 CUDA search failed: {error}"));
                        return;
                    }
                },
                None if cfg!(test) => None,
                None => {
                    fail_worker(
                        &status,
                        "ProductionV4 CUDA search worker is missing from this wallet package."
                            .to_owned(),
                    );
                    return;
                }
            }
        } else {
            None
        };
    let mut reconnect_delay = POOL_RECONNECT_INITIAL;
    let mut credited_atoms = 0_u64;
    let mut cuda = None;
    let mut cuda_initialized = false;

    while !stop.load(Ordering::Acquire) {
        let mut client = match PoolClient::connect(config.clone()) {
            Ok(client) => client,
            Err(error) if pool_error_is_reconnectable(&error) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                mark_pool_reconnecting(&status, &error);
                if !interruptible_backoff(&stop, reconnect_delay) {
                    break;
                }
                reconnect_delay =
                    std::cmp::min(reconnect_delay.saturating_mul(2), POOL_RECONNECT_MAX);
                continue;
            }
            Err(error) => {
                fail_worker(&status, format!("Pool connection rejected: {error}"));
                return;
            }
        };
        if stop.load(Ordering::Acquire) {
            break;
        }

        reconnect_delay = POOL_RECONNECT_INITIAL;
        let current_height = client.current_job().challenge.height.saturating_sub(1);
        if let Ok(mut current) = status.lock() {
            current.lifecycle = MiningLifecycle::Running;
            current.pool_connected = true;
            current.current_height = current_height;
            current.last_error = None;
        }

        match mine_pool_connection(
            &mut client,
            &status,
            &stop,
            &mut credited_atoms,
            &mut cuda,
            &mut cuda_initialized,
            #[cfg(feature = "production-v4")]
            production_v4_pool_searcher.as_ref(),
        ) {
            Ok(()) => break,
            Err(error) if pool_error_is_reconnectable(&error) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                mark_pool_reconnecting(&status, &error);
                if !interruptible_backoff(&stop, reconnect_delay) {
                    break;
                }
                reconnect_delay =
                    std::cmp::min(reconnect_delay.saturating_mul(2), POOL_RECONNECT_MAX);
            }
            Err(error) => {
                fail_worker(&status, format!("Pool mining failed: {error}"));
                return;
            }
        }
    }

    if let Ok(mut current) = status.lock() {
        current.lifecycle = MiningLifecycle::Stopped;
        current.mode = None;
        current.payout = None;
        current.matrix_attempts_per_second = 0.0;
        current.pool_connected = false;
    }
}

fn mine_pool_connection(
    client: &mut PoolClient,
    status: &Mutex<MiningStatus>,
    stop: &AtomicBool,
    credited_atoms: &mut u64,
    cuda: &mut Option<CudaMiner>,
    cuda_initialized: &mut bool,
    #[cfg(feature = "production-v4")] production_v4_pool_searcher: Option<
        &ProductionV4PersistentPoolSearcher,
    >,
) -> Result<(), PoolError> {
    if COMPILED_NETWORK_PROFILE.proof == ProofProfile::ProductionV4 {
        return mine_production_v4_pool_connection(
            client,
            status,
            stop,
            credited_atoms,
            #[cfg(feature = "production-v4")]
            production_v4_pool_searcher,
        );
    }

    let mut remote_credited_atoms = 0_u64;
    let mut cursor = PoolNonceCursor::default();

    while !stop.load(Ordering::Acquire) {
        let work = client.current_work()?;
        let job = work.job();
        if !*cuda_initialized {
            *cuda = initialize_pool_cuda(&work, status);
            *cuda_initialized = true;
        }
        if cursor.job_id != Some(job.job_id) {
            cursor.job_id = Some(job.job_id);
            cursor.next_nonce = client.current_nonce_origin();
        }
        if let Ok(mut current) = status.lock() {
            current.current_height = job.challenge.height.saturating_sub(1);
        }

        let started = Instant::now();
        let accelerated = cuda
            .as_mut()
            .map(|backend| search_pool_cuda(&work, backend, cursor.next_nonce, stop));
        let result = match accelerated {
            Some(Ok(result)) => result,
            Some(Err(error)) => {
                *cuda = None;
                mark_cuda_fallback(status, &error);
                work.search_range(cursor.next_nonce, SEARCH_BATCH_ATTEMPTS, || {
                    stop.load(Ordering::Acquire)
                })?
            }
            None => work.search_range(cursor.next_nonce, SEARCH_BATCH_ATTEMPTS, || {
                stop.load(Ordering::Acquire)
            })?,
        };
        let elapsed = started.elapsed().as_secs_f64();
        let (attempts_completed, next_nonce) = match &result {
            PoolWorkSearchResult::Found {
                attempts_completed,
                next_nonce,
                ..
            }
            | PoolWorkSearchResult::Exhausted {
                attempts_completed,
                next_nonce,
            }
            | PoolWorkSearchResult::Cancelled {
                attempts_completed,
                next_nonce,
            } => (*attempts_completed, *next_nonce),
        };
        cursor.next_nonce = next_nonce;
        if let Ok(mut current) = status.lock() {
            current.session_attempts = current.session_attempts.saturating_add(attempts_completed);
            current.matrix_attempts_per_second = if attempts_completed == 0 {
                0.0
            } else {
                attempts_completed as f64 / elapsed.max(f64::EPSILON)
            };
        }

        match result {
            PoolWorkSearchResult::Cancelled { .. } => return Ok(()),
            PoolWorkSearchResult::Exhausted { .. } => {}
            PoolWorkSearchResult::Found { nonce, .. } => {
                let Some(mut submitted) =
                    client.submit_share_interruptible(job.job_id, nonce, stop)?
                else {
                    return Ok(());
                };
                while submitted.code == "verifier_busy" && !stop.load(Ordering::Acquire) {
                    if !interruptible_backoff(stop, Duration::from_millis(100)) {
                        return Ok(());
                    }
                    let Some(result) =
                        client.submit_share_interruptible(job.job_id, nonce, stop)?
                    else {
                        return Ok(());
                    };
                    submitted = result;
                }
                let newly_credited = submitted
                    .session
                    .credited_devnet_atoms
                    .saturating_sub(remote_credited_atoms);
                remote_credited_atoms = submitted.session.credited_devnet_atoms;
                *credited_atoms = credited_atoms.saturating_add(newly_credited);

                if let Ok(mut current) = status.lock() {
                    if submitted.accepted {
                        current.shares_accepted = current.shares_accepted.saturating_add(1);
                    } else {
                        current.shares_rejected = current.shares_rejected.saturating_add(1);
                    }
                    if submitted.block_accepted {
                        current.blocks_found = current.blocks_found.saturating_add(1);
                    }
                    current.credited_atoms = credited_atoms.to_string();
                    current.current_height =
                        client.current_job().challenge.height.saturating_sub(1);
                    current.pool_connected = true;
                    current.last_error = None;
                }
            }
        }
    }
    Ok(())
}

fn mine_production_v4_pool_connection(
    client: &mut PoolClient,
    status: &Mutex<MiningStatus>,
    stop: &AtomicBool,
    credited_atoms: &mut u64,
    #[cfg(feature = "production-v4")] production_v4_pool_searcher: Option<
        &ProductionV4PersistentPoolSearcher,
    >,
) -> Result<(), PoolError> {
    let mut remote_credited_atoms = 0_u64;
    let mut cursor = PoolNonceCursor::default();

    while !stop.load(Ordering::Acquire) {
        let job = client.current_job().clone();
        if cursor.job_id != Some(job.job_id) {
            cursor.job_id = Some(job.job_id);
            cursor.next_nonce = client.current_nonce_origin();
        }
        if let Ok(mut current) = status.lock() {
            current.current_height = job.challenge.height.saturating_sub(1);
            #[cfg(feature = "production-v4")]
            if production_v4_pool_searcher.is_some() {
                current.engine = MiningEngine::Cuda;
                current.device = Some("Persistent ProductionV4 CUDA batch search".to_owned());
            } else {
                current.device = Some("Pool-owned ProductionV4 replay verifier".to_owned());
            }
            #[cfg(not(feature = "production-v4"))]
            {
                current.device = Some("Pool-owned ProductionV4 replay verifier".to_owned());
            }
        }

        let started = Instant::now();
        let search = production_v4_pool_search_batch(
            &job,
            cursor.next_nonce,
            stop,
            #[cfg(feature = "production-v4")]
            production_v4_pool_searcher,
        )?;
        let elapsed = started.elapsed().as_secs_f64().max(f64::EPSILON);
        let (attempts_completed, next_nonce) = match &search {
            PoolWorkSearchResult::Found {
                attempts_completed,
                next_nonce,
                ..
            }
            | PoolWorkSearchResult::Exhausted {
                attempts_completed,
                next_nonce,
            }
            | PoolWorkSearchResult::Cancelled {
                attempts_completed,
                next_nonce,
            } => (*attempts_completed, *next_nonce),
        };
        cursor.next_nonce = next_nonce;
        // A GPU batch that holds a share is read over several calls, and only
        // the first of them waits for the GPU: a call that returns a whole
        // batch is the one that times the search.
        #[cfg(feature = "production-v4")]
        let times_search = production_v4_pool_searcher.is_none()
            || attempts_completed == u64::from(PRODUCTION_V4_POOL_SEARCH_BATCH_SIZE);
        #[cfg(not(feature = "production-v4"))]
        let times_search = true;
        if let Ok(mut current) = status.lock() {
            current.session_attempts = current.session_attempts.saturating_add(attempts_completed);
            if times_search {
                current.matrix_attempts_per_second = attempts_completed as f64 / elapsed;
            }
        }

        let nonce = match search {
            PoolWorkSearchResult::Found { nonce, .. } => nonce,
            PoolWorkSearchResult::Cancelled { .. } => return Ok(()),
            PoolWorkSearchResult::Exhausted { .. } => {
                match client.receive() {
                    Ok(cmfd_node::pool::PoolClientEvent::Job(_)) => {}
                    Ok(cmfd_node::pool::PoolClientEvent::ShareResult(_)) => {
                        return Err(PoolError::InvalidMessage(
                            "pool sent an unsolicited share result".to_owned(),
                        ));
                    }
                    Err(PoolError::Io(error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(error) => return Err(error),
                }
                continue;
            }
        };
        let Some(mut submitted) = client.submit_share_interruptible(job.job_id, nonce, stop)?
        else {
            return Ok(());
        };
        while matches!(
            submitted.code.as_str(),
            "verifier_busy" | "share_rate_limited"
        ) && !stop.load(Ordering::Acquire)
        {
            if !interruptible_backoff(stop, Duration::from_millis(250)) {
                return Ok(());
            }
            let Some(result) = client.submit_share_interruptible(job.job_id, nonce, stop)? else {
                return Ok(());
            };
            submitted = result;
        }
        let newly_credited = submitted
            .session
            .credited_devnet_atoms
            .saturating_sub(remote_credited_atoms);
        remote_credited_atoms = submitted.session.credited_devnet_atoms;
        *credited_atoms = credited_atoms.saturating_add(newly_credited);

        if let Ok(mut current) = status.lock() {
            if submitted.accepted {
                current.shares_accepted = current.shares_accepted.saturating_add(1);
            } else {
                current.shares_rejected = current.shares_rejected.saturating_add(1);
            }
            if submitted.block_accepted {
                current.blocks_found = current.blocks_found.saturating_add(1);
            }
            current.credited_atoms = credited_atoms.to_string();
            current.current_height = client.current_job().challenge.height.saturating_sub(1);
            current.pool_connected = true;
            current.last_error = None;
        }
    }
    Ok(())
}

fn production_v4_pool_search_batch(
    job: &cmfd_node::pool::PoolJob,
    start_nonce: u64,
    stop: &AtomicBool,
    #[cfg(feature = "production-v4")] production_v4_pool_searcher: Option<
        &ProductionV4PersistentPoolSearcher,
    >,
) -> Result<PoolWorkSearchResult, PoolError> {
    #[cfg(feature = "production-v4")]
    if let Some(searcher) = production_v4_pool_searcher {
        return searcher.search(job, start_nonce, stop);
    }

    if job.share_target != [0xff; 32] {
        return Err(PoolError::InvalidMessage(
            "ProductionV4 CUDA pool search is unavailable".to_owned(),
        ));
    }
    if stop.load(Ordering::Acquire) {
        return Ok(PoolWorkSearchResult::Cancelled {
            attempts_completed: 0,
            next_nonce: start_nonce,
        });
    }
    Ok(PoolWorkSearchResult::Found {
        nonce: start_nonce,
        work_digest: [0; 32],
        meets_chain_target: false,
        attempts_completed: 1,
        next_nonce: start_nonce.wrapping_add(1),
    })
}

fn initialize_pool_cuda(
    work: &cmfd_node::pool::PoolMiningWork,
    status: &Mutex<MiningStatus>,
) -> Option<CudaMiner> {
    let model = match work.accelerator_model() {
        Ok(model) => model,
        Err(error) => {
            mark_cuda_fallback(status, &error.to_string());
            return None;
        }
    };
    let mut backend = match CudaMiner::load(&model) {
        Ok(Some(backend)) => backend,
        Ok(None) => return None,
        Err(error) => {
            mark_cuda_fallback(status, &error);
            return None;
        }
    };
    let validation = work
        .prepare_accelerator_batch(0, 1)
        .map_err(|error| error.to_string())
        .and_then(|batch| {
            let outputs = backend.evaluate(&batch)?;
            work.verify_accelerator_output(&batch, 0, &outputs)
                .map_err(|error| error.to_string())?;
            Ok(())
        });
    if let Err(error) = validation {
        mark_cuda_fallback(status, &format!("CUDA differential check failed: {error}"));
        return None;
    }
    mark_cuda_active(status, backend.device().label());
    Some(backend)
}

fn search_pool_cuda(
    work: &cmfd_node::pool::PoolMiningWork,
    backend: &mut CudaMiner,
    start_nonce: u64,
    stop: &AtomicBool,
) -> Result<PoolWorkSearchResult, String> {
    if stop.load(Ordering::Acquire) {
        return Ok(PoolWorkSearchResult::Cancelled {
            attempts_completed: 0,
            next_nonce: start_nonce,
        });
    }
    let batch = work
        .prepare_accelerator_batch(start_nonce, SEARCH_BATCH_ATTEMPTS as u32)
        .map_err(|error| error.to_string())?;
    let outputs = backend.evaluate(&batch)?;
    work.complete_accelerator_batch(&batch, &outputs)
        .map_err(|error| error.to_string())
}

fn interruptible_backoff(stop: &AtomicBool, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        thread::sleep(std::cmp::min(remaining, POOL_RECONNECT_POLL));
    }
}

fn pool_error_is_reconnectable(error: &PoolError) -> bool {
    matches!(
        error,
        PoolError::Io(_) | PoolError::ConnectionClosed | PoolError::MessageCountLimit
    )
}

fn mark_pool_reconnecting(status: &Mutex<MiningStatus>, error: &PoolError) {
    if let Ok(mut current) = status.lock() {
        current.pool_connected = false;
        current.matrix_attempts_per_second = 0.0;
        current.last_error = Some(format!("Pool connection lost; retrying: {error}"));
    }
}

fn parse_pool_url(value: &str) -> Result<PoolEndpoint, NodeClientError> {
    let Some(remainder) = value.strip_prefix("cmfd+tls://") else {
        return Err(manager_error(
            "invalid_pool_url",
            pool_url_requirement(),
            false,
        ));
    };
    let Some((authority, pin_text)) = remainder.split_once("?pin=") else {
        return Err(manager_error(
            "invalid_pool_url",
            pool_url_requirement(),
            false,
        ));
    };
    if pin_text.len() != 64 || !pin_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(manager_error(
            "invalid_pool_url",
            pool_url_requirement(),
            false,
        ));
    }
    let certificate_pin: [u8; 32] = hex::decode(pin_text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| manager_error("invalid_pool_url", pool_url_requirement(), false))?;

    let (ip, port_text) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, port)) = bracketed.split_once("]:") else {
            return Err(manager_error(
                "invalid_pool_url",
                pool_url_requirement(),
                false,
            ));
        };
        let ip = host
            .parse::<Ipv6Addr>()
            .map(IpAddr::V6)
            .map_err(|_| manager_error("invalid_pool_url", pool_url_requirement(), false))?;
        (ip, port)
    } else {
        let Some((host, port)) = authority.rsplit_once(':') else {
            return Err(manager_error(
                "invalid_pool_url",
                pool_url_requirement(),
                false,
            ));
        };
        if host.split('.').any(|octet| {
            octet.is_empty()
                || (octet.len() > 1 && octet.starts_with('0'))
                || !octet.bytes().all(|byte| byte.is_ascii_digit())
        }) {
            return Err(manager_error(
                "invalid_pool_url",
                pool_url_requirement(),
                false,
            ));
        }
        let ip = host
            .parse::<std::net::Ipv4Addr>()
            .map(IpAddr::V4)
            .map_err(|_| manager_error("invalid_pool_url", pool_url_requirement(), false))?;
        (ip, port)
    };

    if port_text.is_empty()
        || port_text.len() > 5
        || !port_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(manager_error(
            "invalid_pool_url",
            pool_url_requirement(),
            false,
        ));
    }
    let port = port_text
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| manager_error("invalid_pool_url", pool_url_requirement(), false))?;
    Ok(PoolEndpoint {
        address: SocketAddr::new(ip, port),
        certificate_pin,
    })
}

fn validate_worker_name(value: &str) -> Result<(), NodeClientError> {
    if value.is_empty()
        || value.len() > 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(manager_error(
            "invalid_pool_worker",
            worker_name_requirement(),
            false,
        ));
    }
    Ok(())
}

fn pool_url_requirement() -> &'static str {
    "Use cmfd+tls://NUMERIC_IP:PORT?pin=64_HEX with an IPv4 or bracketed IPv6 address."
}

fn worker_name_requirement() -> &'static str {
    "Use 1-32 letters, numbers, dots, underscores, or hyphens."
}

fn decode_payout(value: &str) -> Result<[u8; 32], NodeClientError> {
    read_address(value).map_err(|error| {
        manager_error(
            "invalid_mining_payout",
            format!("The mining payout destination is not a valid address: {error}."),
            false,
        )
    })
}

/// Why Solo mining stopped, in the words of a wallet user. A halted node
/// gives operator wording ("until an operator reviews this node's work
/// checks"); the wallet's way out is a resync, as at the start of Solo.
fn solo_error_message(error: &NodeError) -> String {
    match error {
        NodeError::WorkRuleHalted => {
            "Solo mining stopped because block checks are stopped. Resync the chain, then start Solo mining again."
                .to_owned()
        }
        error => error.client_error().message,
    }
}

fn fail_worker(status: &Mutex<MiningStatus>, message: String) {
    if let Ok(mut current) = status.lock() {
        current.lifecycle = MiningLifecycle::Error;
        current.matrix_attempts_per_second = 0.0;
        current.pool_connected = false;
        current.last_error = Some(message);
    }
}

fn unix_time_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn manager_error(
    code: &'static str,
    message: impl Into<String>,
    retryable: bool,
) -> NodeClientError {
    NodeClientError {
        code,
        status: 503,
        retryable,
        message: message.into(),
    }
}

fn pool_client_error(code: &'static str, error: PoolError, retryable: bool) -> NodeClientError {
    manager_error(code, error.to_string(), retryable)
}

#[cfg(test)]
mod tests {
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    use std::fs;
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    use std::path::PathBuf;
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    use std::sync::Barrier;
    use std::time::Duration;

    use cmfd_node::default_miner_destination;
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    use cmfd_node::pool::{PoolServerConfig, generate_pool_certificate, spawn_pool_server};

    use super::*;

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    fn test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "cmfd-desktop-mining-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    fn request(mode: MiningMode) -> MiningStartRequest {
        MiningStartRequest {
            mode,
            payout: hex::encode(default_miner_destination()),
            pool_url: None,
            worker_name: None,
        }
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    fn pool_request(pool_url: String, worker: &str, payout: [u8; 32]) -> MiningStartRequest {
        MiningStartRequest {
            mode: MiningMode::Pool,
            payout: hex::encode(payout),
            pool_url: Some(pool_url),
            worker_name: Some(worker.to_owned()),
        }
    }

    fn catch_up(state: &'static str, granted_above_available: bool) -> WalletCatchUpStatus {
        WalletCatchUpStatus {
            state,
            reason: (state == "waiting_for_check").then_some("earlier_blocks"),
            available_height: 10,
            target_height: Some(17),
            download_blocks_left: Some(7),
            blocks_left: 7,
            newest_checked: 0,
            newest_needed: 60,
            sources_answering: 2,
            granted_above_available,
        }
    }

    #[test]
    fn solo_waits_only_while_a_block_taken_without_a_check_lies_above_the_available_height() {
        assert!(!solo_waits(None));
        assert!(solo_waits(Some(&catch_up("catching_up", true))));
        assert!(solo_waits(Some(&catch_up("checking_newest", true))));
        assert!(solo_waits(Some(&catch_up("waiting_for_check", true))));
        // Blocks stored before the upgrade with nothing taken unchecked on
        // top: the wallet keeps mining.
        assert!(!solo_waits(Some(&catch_up("waiting_for_check", false))));
        assert!(!solo_waits(Some(&catch_up("caught_up", false))));
    }

    #[test]
    fn solo_stopping_on_a_halted_node_says_what_the_user_can_do() {
        let message = solo_error_message(&NodeError::WorkRuleHalted);
        assert!(message.contains("Resync the chain"), "{message}");
        assert!(!message.contains("operator"), "{message}");
        // Anything else keeps the node's own words.
        assert_eq!(
            solo_error_message(&NodeError::StaleBlockAdmission),
            NodeError::StaleBlockAdmission.client_error().message
        );
    }

    /// While a block taken without a check lies above the available height
    /// the Solo loop requests no template, searches nothing and submits
    /// nothing, and it resumes once that clears. A wallet whose
    /// stored blocks wait for the check with nothing taken unchecked keeps
    /// mining.
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn solo_waits_while_the_newest_blocks_are_checked_and_then_mines() {
        let path = test_dir("solo-hold");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let height = |node: &Mutex<Node>| node.lock().unwrap().status().unwrap().accepted_height;
        let start_height = height(&node);
        let forced = Arc::new(Mutex::new(Some(catch_up("catching_up", true))));
        let mut manager = MiningManager::new(Arc::clone(&node));
        manager.solo_hold.forced = Some(Arc::clone(&forced));
        let reads = Arc::clone(&manager.solo_hold.reads);

        manager.start(request(MiningMode::Solo)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while reads.load(Ordering::Acquire) < 10 {
            assert!(
                Instant::now() < deadline,
                "the held miner stopped reading the status"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let held = manager.status().unwrap();
        assert_eq!(held.lifecycle, MiningLifecycle::Running);
        assert_eq!(held.mode, Some(MiningMode::Solo));
        assert_eq!(held.session_attempts, 0, "a held miner searches nothing");
        assert_eq!(held.blocks_found, 0);
        assert_eq!(held.current_height, start_height);
        assert_eq!(held.stage, None);
        assert_eq!(height(&node), start_height, "a held miner submits nothing");

        // Only stored blocks wait for the check: Solo mines.
        *forced.lock().unwrap() = Some(catch_up("waiting_for_check", false));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let current = manager.status().unwrap();
            if current.blocks_found > 0 {
                assert!(current.session_attempts > 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the released miner did not find Devnet work"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(height(&node) > start_height);

        // Held again: no block is added while it holds.
        *forced.lock().unwrap() = Some(catch_up("checking_newest", true));
        let reads_before = reads.load(Ordering::Acquire);
        let deadline = Instant::now() + Duration::from_secs(5);
        while reads.load(Ordering::Acquire) < reads_before + 10 {
            assert!(
                Instant::now() < deadline,
                "the held miner stopped reading the status"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let held_height = height(&node);
        let held_found = manager.status().unwrap().blocks_found;
        let attempts = manager.status().unwrap().session_attempts;
        let reads_before = reads.load(Ordering::Acquire);
        while reads.load(Ordering::Acquire) < reads_before + 5 {
            assert!(
                Instant::now() < deadline,
                "the held miner stopped reading the status"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(height(&node), held_height);
        assert_eq!(manager.status().unwrap().blocks_found, held_found);
        assert_eq!(manager.status().unwrap().session_attempts, attempts);

        let stopped = manager.stop().unwrap();
        assert_eq!(stopped.lifecycle, MiningLifecycle::Stopped);
        drop((manager, node));
        fs::remove_dir_all(path).unwrap();
    }

    /// While the node is switching to a locked block it hands out no work.
    /// The Solo loop waits for it, without an error, and adds nothing.
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn solo_waits_while_the_node_switches_to_a_locked_block() {
        use cmfd_node::block_lock::{LOCK_WINDOW_SECS, LockRules, LockVote};
        use k256::schnorr::SigningKey;

        let path = test_dir("solo-lock-target");
        let mut node = Node::open(&path).unwrap();
        assert!(!SoloHold::default().waits_in(&node.status().unwrap()));
        // Two of three signers lock a block this node does not hold.
        let keys: Vec<SigningKey> = (1..=3_u8)
            .map(|seed| SigningKey::from_slice(&[seed; 32]).unwrap())
            .collect();
        let signers = keys
            .iter()
            .map(|key| key.verifying_key().to_bytes().into())
            .collect();
        let rules = LockRules::new(signers, 2, 1, 1_000, LOCK_WINDOW_SECS).unwrap();
        node.enable_block_locks(rules.clone()).unwrap();
        assert!(!SoloHold::default().waits_in(&node.status().unwrap()));
        let votes: Vec<LockVote> = keys[..2]
            .iter()
            .map(|key| {
                LockVote::sign(
                    key,
                    &cmfd_node::DEVNET_NETWORK_ID,
                    rules.id(),
                    1,
                    [0x77; 32],
                    1_800_000_000,
                )
            })
            .collect();
        node.submit_lock_votes(&votes).unwrap();
        assert!(SoloHold::default().waits_in(&node.status().unwrap()));
        let node = Arc::new(Mutex::new(node));

        // A hold that lets go, as when the node starts waiting just after
        // the hold read its status: the refused template is not an error.
        let mut manager = MiningManager::new(Arc::clone(&node));
        manager.solo_hold.forced = Some(Arc::new(Mutex::new(None)));
        let reads = Arc::clone(&manager.solo_hold.reads);
        manager.start(request(MiningMode::Solo)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while reads.load(Ordering::Acquire) < 10 {
            assert!(
                Instant::now() < deadline,
                "the waiting miner stopped asking"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let waiting = manager.status().unwrap();
        assert_ne!(waiting.lifecycle, MiningLifecycle::Error);
        assert_eq!(waiting.last_error, None);
        assert_eq!(waiting.blocks_found, 0);
        assert_eq!(node.lock().unwrap().status().unwrap().accepted_height, 0);

        let stopped = manager.stop().unwrap();
        assert_eq!(stopped.lifecycle, MiningLifecycle::Stopped);
        drop((manager, node));
        fs::remove_dir_all(path).unwrap();
    }

    /// The submit step, retries included, re-reads the hold before each
    /// attempt: a block found before the hold turned on is not added while
    /// it holds.
    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn solo_submit_adds_nothing_while_the_newest_blocks_are_checked() {
        let path = test_dir("solo-hold-submit");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let height = |node: &Mutex<Node>| node.lock().unwrap().status().unwrap().accepted_height;
        let start_height = height(&node);
        let job = node
            .lock()
            .unwrap()
            .build_mining_job(default_miner_destination(), unix_time_seconds())
            .unwrap();
        let mut nonce = 0;
        let block = loop {
            match job
                .search_range(nonce, SEARCH_BATCH_ATTEMPTS, || false)
                .unwrap()
            {
                MiningSearchResult::Found { block, .. } => break block,
                MiningSearchResult::Exhausted { next_nonce, .. } => nonce = next_nonce,
                MiningSearchResult::Cancelled { .. } => unreachable!(),
            }
        };
        let stop = AtomicBool::new(false);
        let forced = Arc::new(Mutex::new(Some(catch_up("checking_newest", true))));
        let hold = SoloHold {
            forced: Some(Arc::clone(&forced)),
            ..SoloHold::default()
        };

        assert!(
            submit_solo_candidate(&node, block.as_ref(), &stop, &hold)
                .unwrap()
                .is_none()
        );
        assert_eq!(height(&node), start_height, "a held miner submits nothing");

        *forced.lock().unwrap() = Some(catch_up("waiting_for_check", false));
        let accepted = submit_solo_candidate(&node, block.as_ref(), &stop, &hold)
            .unwrap()
            .expect("the released miner submits its block");
        assert_eq!(accepted.accepted_height, start_height + 1);
        assert_eq!(height(&node), start_height + 1);
        drop(node);
        fs::remove_dir_all(path).unwrap();
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn continuous_solo_mining_starts_finds_work_and_stops() {
        let path = test_dir("solo");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let manager = MiningManager::new(node);

        let starting = manager.start(request(MiningMode::Solo)).unwrap();
        assert_eq!(starting.lifecycle, MiningLifecycle::Starting);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let current = manager.status().unwrap();
            if current.blocks_found > 0 {
                assert_eq!(current.lifecycle, MiningLifecycle::Running);
                assert!(current.session_attempts > 0);
                assert!(current.matrix_attempts_per_second.is_finite());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "solo miner did not find Devnet work"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let stopped = manager.stop().unwrap();
        assert_eq!(stopped.lifecycle, MiningLifecycle::Stopped);
        assert_eq!(stopped.mode, None);
        assert!(stopped.blocks_found > 0);
        drop(manager);
        fs::remove_dir_all(path).unwrap();
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn invalid_pool_configuration_and_duplicate_start_are_rejected() {
        let path = test_dir("guards");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let manager = MiningManager::new(node);

        let pool = manager.start(request(MiningMode::Pool)).unwrap_err();
        assert_eq!(pool.code, "invalid_pool_url");
        manager.start(request(MiningMode::Solo)).unwrap();
        let duplicate = manager.start(request(MiningMode::Solo)).unwrap_err();
        assert_eq!(duplicate.code, "mining_already_running");
        manager.stop().unwrap();
        drop(manager);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn mining_payout_requires_a_valid_x_only_schnorr_key() {
        assert_eq!(
            decode_payout(&hex::encode(default_miner_destination())).unwrap(),
            default_miner_destination()
        );
        let checksummed = cmfd_node::address::encode(
            cmfd_node::address::hrp_for_network(COMPILED_NETWORK_PROFILE.short_name()),
            &default_miner_destination(),
        );
        assert_eq!(
            decode_payout(&checksummed).unwrap(),
            default_miner_destination()
        );
        for invalid in ["00".to_owned(), "ff".repeat(32), "gg".repeat(32)] {
            let error = decode_payout(&invalid).unwrap_err();
            assert_eq!(error.code, "invalid_mining_payout");
        }
    }

    #[test]
    fn pool_url_and_worker_validation_match_the_wallet_contract() {
        let pin = "ab".repeat(32);
        for valid in [
            format!("cmfd+tls://127.0.0.1:443?pin={pin}"),
            format!("cmfd+tls://10.24.1.9:18181?pin={pin}"),
            format!("cmfd+tls://172.16.0.2:65535?pin={pin}"),
            format!("cmfd+tls://192.168.50.12:1?pin={pin}"),
            format!("cmfd+tls://107.214.187.2:22445?pin={pin}"),
            format!("cmfd+tls://8.8.8.8:443?pin={pin}"),
            format!("cmfd+tls://[::1]:443?pin={pin}"),
            format!("cmfd+tls://[fd12:3456::9]:8443?pin={pin}"),
            format!("cmfd+tls://[2001:db8::20]:22445?pin={pin}"),
        ] {
            assert!(
                parse_pool_url(&valid).is_ok(),
                "valid URL rejected: {valid}"
            );
        }
        for invalid in [
            format!("cmfd+tls://pool.example:443?pin={pin}"),
            format!("cmfd+tls://192.168.1.2:0?pin={pin}"),
            format!("cmfd+tls://192.168.1.2:65536?pin={pin}"),
            "cmfd+tls://192.168.1.2:443?pin=abcd".to_owned(),
            format!("cmfd+tls://192.168.1.2:443/path?pin={pin}"),
            format!("cmfd+tls://192.168.1.2:443?pin={pin}&extra=1"),
            format!("cmfd+tls://[fd12:::1]:443?pin={pin}"),
            format!("cmfd+tls://127.00.0.1:443?pin={pin}"),
        ] {
            let error = parse_pool_url(&invalid).unwrap_err();
            assert_eq!(
                error.code, "invalid_pool_url",
                "invalid URL accepted: {invalid}"
            );
        }

        for valid in ["a", "worker.01", "WORKER_name-32"] {
            assert!(validate_worker_name(valid).is_ok());
        }
        for invalid in ["", "worker name", "worker/1", "node@home", &"x".repeat(33)] {
            let error = validate_worker_name(invalid).unwrap_err();
            assert_eq!(error.code, "invalid_pool_worker");
        }
    }

    #[cfg(feature = "production-v4")]
    #[test]
    fn production_v4_pool_search_requires_cuda_for_nontrivial_targets() {
        let mut job = cmfd_node::pool::PoolJob {
            job_id: [7; 32],
            challenge: cmfd_consensus::BlockChallenge {
                network_id: COMPILED_NETWORK_PROFILE.network_id,
                previous_block: [2; 32],
                transaction_root: [3; 32],
                height: 4,
                timestamp: 5,
                target: [0; 32],
            },
            share_target: [0xff; 32],
        };
        let stop = AtomicBool::new(false);
        assert!(matches!(
            production_v4_pool_search_batch(&job, 41, &stop, None).unwrap(),
            PoolWorkSearchResult::Found {
                nonce: 41,
                attempts_completed: 1,
                next_nonce: 42,
                ..
            }
        ));

        job.share_target = [0xfe; 32];
        assert!(matches!(
            production_v4_pool_search_batch(&job, 42, &stop, None),
            Err(PoolError::InvalidMessage(message))
                if message == "ProductionV4 CUDA pool search is unavailable"
        ));
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn pool_mining_uses_pinned_tls_tracks_real_shares_and_never_mines_local_node() {
        let wallet_path = test_dir("pool-wallet-node");
        let pool_path = test_dir("pool-server-node");
        let certificate_dir = test_dir("pool-certificate");
        fs::create_dir_all(&certificate_dir).unwrap();

        let wallet_node = Arc::new(Mutex::new(Node::open(&wallet_path).unwrap()));
        let wallet_payout = wallet_node.lock().unwrap().wallet_destination();
        let pool_node = Arc::new(Mutex::new(Node::open(&pool_path).unwrap()));
        let certificate = certificate_dir.join("pool.crt.der");
        let private_key = certificate_dir.join("pool.key.der");
        let certificate_info = generate_pool_certificate(&certificate, &private_key).unwrap();
        let server = spawn_pool_server(
            Arc::clone(&pool_node),
            PoolServerConfig::devnet(
                "127.0.0.1:0".parse().unwrap(),
                fs::read(&certificate).unwrap(),
                fs::read(&private_key).unwrap(),
                default_miner_destination(),
            ),
        )
        .unwrap();
        let pool_url = format!(
            "cmfd+tls://{}?pin={}",
            server.local_addr(),
            hex::encode(certificate_info.certificate_sha256)
        );
        let manager = MiningManager::new(Arc::clone(&wallet_node));

        let starting = manager
            .start(pool_request(
                pool_url.clone(),
                "wallet-worker",
                wallet_payout,
            ))
            .unwrap();
        assert_eq!(starting.lifecycle, MiningLifecycle::Starting);
        assert_eq!(starting.mode, Some(MiningMode::Pool));
        assert_eq!(starting.pool_url.as_deref(), Some(pool_url.as_str()));
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let current = manager.status().unwrap();
            if current.shares_accepted > 0 && current.blocks_found > 0 {
                assert_eq!(current.lifecycle, MiningLifecycle::Running);
                assert!(current.pool_connected);
                assert!(current.session_attempts > 0);
                assert!(current.matrix_attempts_per_second.is_finite());
                assert!(current.credited_atoms.parse::<u64>().unwrap() > 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pool miner did not confirm a Devnet share and block: {current:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let stopped = manager.stop().unwrap();
        assert_eq!(stopped.lifecycle, MiningLifecycle::Stopped);
        assert_eq!(stopped.mode, None);
        assert!(!stopped.pool_connected);
        assert_eq!(
            wallet_node
                .lock()
                .unwrap()
                .status()
                .unwrap()
                .accepted_height,
            0
        );
        assert!(pool_node.lock().unwrap().status().unwrap().accepted_height > 0);

        manager
            .start(pool_request(
                pool_url,
                "wallet-worker-restart",
                wallet_payout,
            ))
            .unwrap();
        let restart_deadline = Instant::now() + Duration::from_secs(5);
        while !manager.status().unwrap().pool_connected {
            assert!(
                Instant::now() < restart_deadline,
                "restarted pool miner did not reconnect"
            );
            thread::sleep(Duration::from_millis(10));
        }
        manager.stop_for_shutdown();
        assert_eq!(
            manager.start(request(MiningMode::Solo)).unwrap_err().code,
            "mining_shutting_down"
        );

        server.stop().unwrap();
        drop(manager);
        drop(wallet_node);
        drop(pool_node);
        fs::remove_dir_all(wallet_path).unwrap();
        fs::remove_dir_all(pool_path).unwrap();
        fs::remove_dir_all(certificate_dir).unwrap();
    }

    #[test]
    fn pool_reconnect_backoff_is_interruptible() {
        assert!(pool_error_is_reconnectable(&PoolError::MessageCountLimit));
        assert!(!pool_error_is_reconnectable(&PoolError::ProtocolMismatch));

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let interrupter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            thread_stop.store(true, Ordering::Release);
        });
        let started = Instant::now();
        assert!(!interruptible_backoff(&stop, Duration::from_secs(4)));
        assert!(started.elapsed() < Duration::from_secs(1));
        interrupter.join().unwrap();
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn concurrent_start_and_stop_leave_worker_and_status_consistent() {
        let path = test_dir("concurrent-control");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let manager = Arc::new(MiningManager::new(node));
        manager.start(request(MiningMode::Solo)).unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let stop_manager = Arc::clone(&manager);
        let stop_barrier = Arc::clone(&barrier);
        let stopper = thread::spawn(move || {
            stop_barrier.wait();
            stop_manager.stop()
        });
        let start_manager = Arc::clone(&manager);
        let start_barrier = Arc::clone(&barrier);
        let starter = thread::spawn(move || {
            start_barrier.wait();
            start_manager.start(request(MiningMode::Solo))
        });

        barrier.wait();
        let stopped = stopper.join().unwrap().unwrap();
        assert_eq!(stopped.lifecycle, MiningLifecycle::Stopped);
        match starter.join().unwrap() {
            Ok(_) => {
                let control = manager.control.lock().unwrap();
                assert!(control.worker.is_some());
                assert!(matches!(
                    manager.status().unwrap().lifecycle,
                    MiningLifecycle::Starting | MiningLifecycle::Running
                ));
                drop(control);
                manager.stop().unwrap();
            }
            Err(error) => {
                assert_eq!(error.code, "mining_already_running");
                let control = manager.control.lock().unwrap();
                assert!(control.worker.is_none());
                assert_eq!(
                    manager.status().unwrap().lifecycle,
                    MiningLifecycle::Stopped
                );
            }
        }

        drop(manager);
        fs::remove_dir_all(path).unwrap();
    }

    #[cfg(not(any(feature = "production-v3-testnet", feature = "production-v4")))]
    #[test]
    fn shutdown_permanently_rejects_starts_and_drains_the_worker() {
        let path = test_dir("shutdown-control");
        let node = Arc::new(Mutex::new(Node::open(&path).unwrap()));
        let manager = MiningManager::new(node);
        manager.start(request(MiningMode::Solo)).unwrap();

        manager.stop_for_shutdown();

        let control = manager.control.lock().unwrap();
        assert!(control.shutting_down);
        assert!(control.worker.is_none());
        drop(control);
        assert_eq!(
            manager.status().unwrap().lifecycle,
            MiningLifecycle::Stopped
        );
        let restart = manager.start(request(MiningMode::Solo)).unwrap_err();
        assert_eq!(restart.code, "mining_shutting_down");

        drop(manager);
        fs::remove_dir_all(path).unwrap();
    }
}
