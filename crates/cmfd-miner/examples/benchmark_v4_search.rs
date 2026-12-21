//! Offline throughput of the same persistent searcher used by `cmfd-miner pool`.
//! Start with a published block, then compare the checksum of all work digests
//! across workers. No network connection, submission or wallet is involved.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use cmfd_consensus::BlockChallenge;
use cmfd_node::pool::{PoolJob, PoolWorkSearchResult};
use cmfd_node::production_v4_pool::{
    ProductionV4PersistentPoolSearcher, production_v4_pool_searcher_config,
};
use serde_json::{Value, json};

#[path = "../src/batch_size.rs"]
mod batch_size;
use batch_size::BatchSize;

#[derive(Parser)]
struct Options {
    /// CUDA replay executable to benchmark.
    #[arg(long)]
    worker: PathBuf,
    /// Use the authenticated production MODEL-V2.bank.
    #[arg(long)]
    bank: PathBuf,
    /// Dedicated scratch directory for the miner and the worker.
    #[arg(long)]
    scratch: PathBuf,
    /// GPU index or UUID. Defaults to the inherited CUDA device selection.
    #[arg(long)]
    gpu: Option<String>,
    /// Nonces per batch, or `auto` for the miner's startup scan. Defaults to
    /// the fixed 33 the miner uses unless `auto` is requested.
    #[arg(long, default_value = "33")]
    batch_size: BatchSize,
    /// Measured batches, excluding one whole warm-up batch and startup checks.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    batches: u32,
}

fn hex32(value: &Value) -> Result<[u8; 32]> {
    let mut result = [0; 32];
    hex::decode_to_slice(value.as_str().context("expected hex string")?, &mut result)?;
    Ok(result)
}

fn main() -> Result<()> {
    let options = Options::parse();
    let vectors: Value = serde_json::from_str(include_str!(
        "../../cmfd-consensus/data/forgematrix_v4_execution_vectors_v1.json"
    ))?;
    let vector = &vectors["vectors"][0];
    let challenge = BlockChallenge {
        network_id: hex32(&vector["network_id"])?,
        previous_block: hex32(&vector["previous_block"])?,
        transaction_root: hex32(&vector["transaction_root"])?,
        height: vector["height"].as_u64().context("height")?,
        timestamp: vector["timestamp"].as_u64().context("timestamp")?,
        target: hex32(&vector["target"])?,
    };
    let mut nonce: u64 = vector["nonce"].as_str().context("nonce")?.parse()?;
    let expected = hex32(&vector["work_digest"])?;
    let job = PoolJob {
        job_id: [0; 32],
        challenge,
        // Return every lane to the caller, exercising the miner's resume
        // path and making the checksum sensitive to missed or reordered work.
        share_target: [0xff; 32],
    };
    let start = Instant::now();
    let config = production_v4_pool_searcher_config(
        &options.worker.canonicalize()?,
        &options.bank.canonicalize()?,
        &std::path::absolute(&options.scratch)?,
        options.batch_size.initial(),
        None,
        options.gpu.as_deref(),
    )?;
    let mut searcher =
        ProductionV4PersistentPoolSearcher::start_for_network(job.challenge.network_id, config)?;
    let ready = start.elapsed();
    let stop = AtomicBool::new(false);
    let Some(batch_size) = options.batch_size.configure(
        &mut searcher,
        &stop,
        options.gpu.as_deref().unwrap_or("default"),
    )?
    else {
        return Ok(());
    };
    let configured = start.elapsed();
    // Fixed sizes perform only the initial worker qualification.
    let startup = match options.batch_size {
        BatchSize::Auto => ready,
        BatchSize::Fixed(_) => configured,
    };
    let mut checksum = blake3::Hasher::new();
    let mut measured = Instant::now();
    for batch in 0..=options.batches {
        if batch == 1 {
            measured = Instant::now();
        }
        for lane in 0..batch_size {
            let PoolWorkSearchResult::Found {
                nonce: found,
                work_digest,
                meets_chain_target,
                attempts_completed,
                next_nonce,
            } = searcher.search(&job, nonce, &stop)?
            else {
                bail!("missing lane at nonce {nonce}");
            };
            ensure!(found == nonce && next_nonce == nonce + 1 && attempts_completed == 1);
            ensure!(searcher.has_unread_lanes()? == (lane + 1 < batch_size));
            if batch == 0 && lane == 0 {
                ensure!(
                    work_digest == expected && meets_chain_target,
                    "known answer mismatch"
                );
            }
            checksum.update(&work_digest);
            nonce = next_nonce;
        }
    }
    let elapsed = measured.elapsed().as_secs_f64();
    let forwards = u64::from(batch_size) * u64::from(options.batches);
    println!(
        "{}",
        json!({
            "worker": options.worker,
            "batch_size": batch_size,
            "batches": options.batches,
            "forwards": forwards,
            "startup_seconds": startup.as_secs_f64(),
            "scan_seconds": configured.saturating_sub(startup).as_secs_f64(),
            "warmup_seconds": measured.duration_since(start).saturating_sub(configured).as_secs_f64(),
            "seconds": elapsed,
            "fw_per_second": forwards as f64 / elapsed,
            "work_digests_blake3_including_warmup": checksum.finalize().to_hex().as_str(),
        })
    );
    Ok(())
}
