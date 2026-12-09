# Faster ProductionV4 search on NVIDIA GPUs (1.0.26)

Release 1.0.26 speeds up the GPU miner's search. Blocks, shares and proofs are unchanged: the search produces
the same values as before, only faster.

## Result

One RTX 4070 Ti SUPER on Linux, 230 W power limit, core clock locked at 2600 MHz, memory clock at stock, the
same pool for every run, two-minute runs, December 2026. "Reported" is the rate each miner prints.

| Miner | Reported FW/s | Nonces searched per second of wall time |
|---|---|---|
| CommonFoundry miner 1.0.25 | 30.8 | 23.5 (GPU busy 69-78% of the time) |
| **CommonFoundry miner 1.0.26** | **40.6** | **40.6** (GPU busy 100%) |
| Aria Energy CMFD 2.0.0 | 36.5 | not measured |

Against 1.0.25 that is +32% as reported and +73% in nonces actually searched. Against Aria Energy 2.0.0 it is
+11% as reported. Aria Energy was measured once, on the same card and settings, a few hours before the 1.0.26
runs.

Two more cards, 1.0.25 against 1.0.26 back to back, each at its own power limit with the core clock locked
near 2600 MHz and the memory clock at stock:

| Card | 1.0.25 reported / searched FW/s | 1.0.26 reported / searched FW/s |
|---|---|---|
| RTX 4090, 450 W | 59.4 / 36.9 | **85.4 / 85.4** (+44% / +131%) |
| RTX 5070 Ti, 250 W | 43.9 / 32.2 | **49.0 / 48.9** (+12% / +52%) |

Other cards were not measured.

## What changed

**The miner no longer lets the GPU wait.** 1.0.25 replayed part of a batch again after every share, waited for
the pool's answer before searching on, and paused between batches, so the GPU sat idle a quarter of the time.
Now the worker hashes its results on the GPU, a share is sent without stopping the search, and up to eight
shares can wait for the pool at once. The rate over wall time now equals the reported rate. This applies to the
`cmfd-miner` program; the wallet's built-in pool mining gets the new kernel and the GPU hashing, but still waits
for the pool's answer to each share.

**A newer one-pass kernel.** Since 1.0.25 the search does the int8 tensor-core multiply and the layer's
reduction in one pass, with a kernel from FreeForgeMiner (MIT licence), whose authors we thank. 1.0.26 takes
FreeForgeMiner's newer version, whose blocks stay resident and draw their work from a counter, and its setting
for each card's cache size, on every RTX 30, 40 and 50 card. Reported rate on the test card: 30.8 to 38.8 FW/s.

**A larger tile on the RTX 4070 Ti SUPER and the RTX 4090.** A new kernel works on 192 x 256 tiles instead of
128 x 256. It is the default on these two cards only: 38.8 to 40.6 FW/s on the 4070 Ti SUPER, and on the 4090
83.7 to 87.7 FW/s for the worker alone. The miner now searches 33 nonces per batch instead of 32, because this
kernel takes them three at a time.

## Findings

- **Under a power limit, speed is watts divided by energy per forward.** The card ran at its 230 W limit in
  every test, with the clock far below the lock. Saving cycles did nothing by itself: the card answered with a
  lower clock. Only changes that saved energy made it faster.
- **Copying data inside the GPU costs more energy than the arithmetic.** Each tensor-core instruction needs
  bytes copied from the L2 cache into shared memory. A larger tile copies fewer bytes per instruction: 37 for
  192 x 256 against 48 for 128 x 256, and the new kernel needs 4% less energy per forward. The tile cannot
  grow further on this architecture: its running sums already fill every register.
- **Ask the cache for whole lines.** The compiler emits the whole-128-byte-line form of the copy by itself for
  some kernels and not for others with the same source text. Asking for it explicitly was worth up to 1%.
- **The activations want whole lines more than the weights do.** The activations pass through GPU memory
  once per layer; copying each of their cache lines at once instead of in two halves was worth 1.4%.
- **Memory clock matters more than anything above.** With the memory clock locked low (810 MHz, a common
  setting for other coins) the same card does about 20 FW/s. Leave the memory clock at stock for CMFD.
- **Tried and not kept:** software prefetch (slower), other batch sizes and tile orders (no change), a 256 x 256
  tile (does not fit the registers), copying both inputs as whole lines with a three-slot ring (exact, slower).

## Correctness

On all three test cards the released worker gives byte-identical results to the 1.0.25 worker: single nonces,
batches of 1 to 64 nonces including the miner's 33 and every multiple of three, and a full proof-path replay. At start-up the worker replays three
fixed inputs through each fast kernel it may use and through the original path, and keeps the original path
if any result differs.

## Settings

The miner changes no clock or power setting. On Linux the environment variable `CMFD_FUSED=13` selects the
128 x 256 kernel where the larger tile is the default, and `CMFD_FUSED=-1` the original path. The Windows
package and the HiveOS flight sheet have no setting for it.

## GPU pools

The node checks block work on the GPU only through the replay worker shipped with its own release. A pool
that updates its node to 1.0.26 takes the `cmfd-v4-replay` file from the 1.0.26 package as well.

With that worker, shares checked in batches or on a second replay GPU, and the GPU block work check, run on
the new kernels. A single share checked on the first replay GPU still takes the original path. To keep every
check on the original path, set `CMFD_FUSED=-1` in the pool service's environment.

## Build and test record

- Replay worker `cmfd-v4-replay`: SHA-256 `5264ff4fd75543aff2253bf076dfa7e32b684da4833d2358598d8271b9aba91b`,
  built twice byte for byte with `build-replay.sh --reproducible`, CUDA 12.9.1 and CUTLASS 3.9.2 at commit
  `ad7b2f5e84fcfa124cb02b91d5bd26d238c0459e`.
- Test cards, all on Linux: RTX 4070 Ti SUPER (NVIDIA driver 580.173.02), RTX 4090 (580.142), RTX 5070 Ti
  (610.57.04).
- Worker alone, 33 nonces per batch, this file:
  - RTX 4070 Ti SUPER: 41.0 FW/s with the 192 x 256 kernel, 39.3 with the 128 x 256 kernel, 33.9 with the
    small-cache setting, 27.1 with the original path.
  - RTX 4090: 87.7 with the 192 x 256 kernel, 83.7 with the 128 x 256 kernel, 59.1 with the original path.
  - RTX 5070 Ti: 49.3 with its default 128 x 256 kernel, 49.2 with the small-cache setting, 38.0 with the
    original path.
  On each card every batch's results were the same with every kernel, as were batches of 32 nonces and single
  nonces.
- Compared with the 1.0.25 worker by `tools/production-v4-prover/check-replay.py` on each card: identical.
- Not run for this release: the Windows package (its worker runs inside WSL), the HiveOS package, the
  wallet's built-in GPU pool mining, a GPU pool with the new worker, and GPU models other than the three above.
