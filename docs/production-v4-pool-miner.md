# RCNet-1 pool miner

The RCNet-1 miner connects only to a certificate-pinned `cmfd+tls` pool. The
pool independently replays every submitted share and constructs the complete
ProductionV4 proof only for chain-winning work.

## Requirements

- NVIDIA GPU supported by the packaged `cmfd-v4-replay` worker
- current NVIDIA driver
- about 14 GB of free disk during first setup, when downloaded parts and the
  assembled authenticated model bank coexist; about 8 GB after setup
- Windows: WSL2 with Ubuntu 22.04 and NVIDIA CUDA support
- the pool operator's complete `cmfd+tls://IP:PORT?pin=...` URL
- an RCNet-1 wallet receive address (64 hex characters or `tcmfd1...`)

On Windows, double-click `START-MINER.bat`. On Linux, run `./start-miner.sh`.
The first run downloads four authenticated model-bank parts, reconstructs the
6.4 GB bank, verifies its SHA-256 digest, and then starts the persistent GPU
worker. Interrupted downloads resume automatically.

The TLS pin authenticates the pool endpoint. Keep the full URL intact and do
not substitute an unpinned address.

## One process per GPU (source template for a future package)

These launcher changes are not retroactive to already signed RC archives.
For a future package built from this source, run one launcher per physical GPU.
On Linux, set `CMFD_GPU=0` and `CMFD_GPU=1` in separate terminals. On Windows,
set `GPU=0` and `GPU=1` in separate copies of `START-MINER.bat`. A full GPU UUID
from `nvidia-smi --query-gpu=index,uuid --format=csv,noheader` can be used
instead of an index. The pool miner rejects malformed, unavailable, or multi-GPU
selectors; a missing selector defaults to GPU zero. It pins each replay worker
by the selected full UUID, which CUDA sees as ordinal zero. It logs the
selected physical card's telemetry,
appends `.gpuN` to the pool worker name, and gives each GPU its own scratch
directory and launcher log. With no selector, the existing single-GPU GPU-0
behavior and worker name remain unchanged.
An OS lock keyed by full UUID blocks a second miner on the same physical card,
even if one used its index and the other its UUID or a different package copy.

The shared model-bank setup is serialized by an OS file lock. Later launchers
wait with progress messages and then revalidate the first copy's authenticated
bank. The one-hour timeout fails closed; a crash releases the lock so setup can
be resumed. Do not copy partially assembled input files. This topology has
launcher and stub tests; physical multi-GPU mining and accepted pool shares
still require a separate rig qualification before release. A single-card WSL
CUDA smoke check observed the same full GPU UUID on Windows and WSL and one
visible CUDA device when selected by UUID; that does not prove two-card
assignment or end-to-end share acceptance.

## Automatic batch sizing in the source build

`cmfd-miner pool` defaults to a fixed `--batch-size 33`. Pass `--batch-size
auto` to opt in to startup calibration: each process then scans its selected
GPU once, after loading the model and before connecting. A reconnect keeps
that choice. Any fixed size from 1 through 64 nonces skips calibration.

The scan times complete replay requests and checks each lane against a
published answer. The first pass stops growing after a batch takes at least
1.5 seconds, the measured probes reach eight seconds, or the worker fails
to run a larger batch, for example when it runs out of memory.
The miner rechecks up to three candidates in opposite orders. It keeps the
fastest probe and favors the two shortest other sizes within 2% of it,
filling any remaining slots by speed. It then picks the smallest finalist
within 2% of the highest median rate. Warmup, rechecks and
final validation take additional time. Scan results never count as shares or
mined work. A wrong answer at any size stops startup. The first probe,
rechecks and final validation must all succeed.

On a Tesla T10 the native SM75 worker checks its fused kernel against the
classic replay at startup. Set `CMFD_FUSED=-1` to use the classic kernel.
The miner leaves GPU clocks and power settings alone.

### Job changes and share reporting

The miner reads pool updates while the GPU runs. A worker that supports
search checkpoints can stop a retired batch between groups of layers.
Older workers finish their current batch. The miner drops unsent hits for a
retired job and still matches replies for shares already submitted. It gives
block candidates priority over ordinary hits from the same batch.

The `POOL SHARES` line reports interrupted batches, obsolete unsent hits,
resubmissions, unanswered submissions lost on reconnect, and observed
reply times. An unanswered submission may already have earned credit.
The miner never resends it just because the connection closed. The
`MINER STATS` rate measures completed searches per second of search time.
Use the pool's accepted share counts and difficulty to assess credited work.

### Benchmark without a pool

Build the replay worker with `bash tools/production-v4-prover/build-replay.sh` and
use a verified model bank. With an idle GPU and dedicated scratch directory,
run the following from the checkout.

```sh
cargo run --locked --release -p cmfd-miner --features production-v4 \
  --example benchmark_v4_search -- \
  --worker "$REPLAY" --bank "$BANK" --scratch "$SCRATCH" \
  --gpu 0 --batch-size auto --batches 10
```

The example uses the miner's persistent searcher and a published block. It
reports startup, scan, warmup and measured throughput separately. Its default
matches the miner's fixed 33; pass `--batch-size auto` to scan instead. Compare
workers with the same fixed batch size and number of batches. The checksum
covers every returned work digest including the warmup batch.

## Miner 2 GPU update

The miner-only `v0.1.0-rc.5-miner.2` release improves GPU batching on RTX 40/50
series and hashes each final activation in one CPU operation. It preserves
RCNet-1, the model, proof rules, and pool protocol. Wallet and node RC5 remain
compatible. The miner does not change GPU clocks or power limits.

Native worker images cover CUDA SM 7.5, 8.6, 8.9 and 12.0, with compute-7.5
PTX fallback. Physical checks cover RTX 4070 Ti SUPER, RTX 5070 Ti and RTX 5090.
Physical RTX 20/30-series and 8 GB card qualification remain pending; an
embedded GPU image alone is not hardware qualification. Measurements and
their limits are in the included `PERFORMANCE-ADA.md` and
`PERFORMANCE-BLACKWELL.md`.

Extract updates into a new directory and stop the previous miner before
starting the new one. Preserve your wallet address, complete pinned pool URL,
and worker name. You may copy an existing authenticated `inputs/MODEL-V2.bank`
into the new package's `inputs` directory; setup verifies it before use.
Keep the previous package for rollback.

## Mainnet compatibility build

The current source restores native replay/search images for Volta (SM70),
Turing/RTX 20 (SM75), Ampere (SM80/86), Ada/RTX 40 (SM89), Hopper (SM90), and
RTX 50 (SM120), plus compute_70 PTX. Volta uses exact signed INT8 DP4A rather
than unavailable SM75 INT8 Tensor Core instructions. Newer native cards retain
their existing Tensor Core backends. Model, field arithmetic, work digest,
proof rules and pool protocol do not change.

These source changes do not update previously signed downloads. They need a
fresh build, native/PTX inspection, differential tests, full-model/proof checks,
and release signatures before distribution. Physical older-card qualification
must be reported separately from forced-PTX testing on a newer card.

The classic resident-model search at batch 33 allocates about 6.45 GiB before driver/display
overhead. A 6 GB GPU cannot fit this path; 8 GB is a capacity target, not a claim
that every 8 GB board/driver configuration has been tested. Pool clients need
only the replay/search worker. Full solo proving has separate GPU requirements.
