# Faster ProductionV4 search on NVIDIA GPUs (1.0.26)

Release 1.0.26 speeds up the GPU miner's search. Blocks, shares and proofs are unchanged: the search produces
the same values as before, only faster.

## Result

One RTX 4070 Ti SUPER on Linux, 230 W power limit, core clock locked at 2600 MHz, memory clock at stock, the
same pool for every run, two-minute runs, December 2026. "Reported" is the rate each miner prints.

| Miner | Reported FW/s | Nonces searched per second of wall time |
|---|---|---|
| CommonFoundry miner 1.0.25 | 30.8 | 23.5 (GPU busy 69-78% of the time) |
| **CommonFoundry miner 1.0.26** | **41.5** | **41.5** (GPU busy 100%) |
| Aria Energy CMFD 2.0.0 | 36.5 | not measured |

Against 1.0.25 that is +35% as reported and +77% in nonces actually searched. Against Aria Energy 2.0.0 it is
+14% as reported. Aria Energy was measured once, on the same card and settings, 13 hours before the 1.0.26
run.

Two more cards, 1.0.25 against 1.0.26, each at its own power limit with the core clock locked
near 2600 MHz and the memory clock at stock:

| Card | 1.0.25 reported / searched FW/s | 1.0.26 reported / searched FW/s |
|---|---|---|
| RTX 4090, 450 W, +200 MHz core offset | 58.1 / 35.8 | **92.7 / 92.7** (+60% / +159%) |
| RTX 5070 Ti, 250 W | 43.9 / 32.2 | **49.0 / 48.9** (+12% / +52%) |

Other cards were not measured. The RTX 4070 Ti SUPER and RTX 5070 Ti miner figures come from earlier builds of
the worker; the GPU code these two cards run is the same in the released one.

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
128 x 256. It is the default on these two cards only. The miner now searches 33 nonces per batch instead of 32,
because this kernel takes them three at a time. On the RTX 4090 it runs a batch in groups of 9 nonces, all 384
layers of a group in one launch: a tile starts as soon as the rows it reads from the layer before are done, so
the GPU no longer waits for the slowest tile at the end of every layer. Worker alone, 128 x 256 kernel against
the new one: 39.5 to 42.0 FW/s on the 4070 Ti SUPER, 83.1 to 95.3 FW/s on the 4090.

## Findings

- **Under a power limit, speed is watts divided by energy per forward.** The card ran at its 230 W limit in
  every test, with the clock far below the lock. Saving cycles did nothing by itself: the card answered with a
  lower clock. Only changes that saved energy made it faster.
- **Copying data inside the GPU costs more energy than the arithmetic.** Each tensor-core instruction needs
  bytes copied from the L2 cache into shared memory. A larger tile copies fewer bytes per instruction: 37 for
  192 x 256 against 48 for 128 x 256. With the copy placement below, the new kernel needs 6% less energy per
  forward (42.0 against 39.5 FW/s at 230 W). The tile cannot grow further on this architecture: its running
  sums already fill every register.
- **Issue copies where they hold nothing up.** A copy issued right after a barrier delayed the multiplies the
  barrier had just released. Issuing it a few rows of multiplies later, with the activations in a copy group of
  their own so that a barrier which needs only the weights does not wait for them, made the RTX 4090 6.6% faster.
- **On the RTX 4090 the limit is now power.** At 450 W the card holds its clock in a short run but averages about
  2560 MHz over two minutes of mining, and the miner reports 92.7 FW/s against 95.3 for the worker alone.
  With this file the 4090 does 95.3 FW/s with one launch for all layers and 92.2 with one launch per layer. On
  the 4070 Ti SUPER, held to 230 W, one launch for all layers is slower (41.7 against 42.0), so that card keeps
  one launch per layer.
- **Smaller groups help more under a lower power limit.** On the RTX 4090 the one-launch kernel takes a batch of
  33 nonces in groups of 9 rather than all at once. Worker alone, with the memory clock at stock, that is 0.4%
  faster at 450 W and 1.7% faster at a 360 W limit, with the same results. The miner at 360 W: 83.5 FW/s (82.2
  with the previous build on the whole batch, in an earlier run).
- **Ask the cache for whole lines.** The compiler emits the whole-128-byte-line form of the copy by itself for
  some kernels and not for others with the same source text. Asking for it explicitly was worth up to 1%.
- **The activations want whole lines more than the weights do.** The activations pass through GPU memory
  once per layer; copying each of their cache lines at once instead of in two halves was worth 1.4%.
- **Memory clock matters more than anything above.** With the memory clock locked low (810 MHz, a common
  setting for other coins) the same card does about 20 FW/s. Leave the memory clock at stock for CMFD.
- **Tried and not kept:** software prefetch (slower), other batch sizes and tile orders (no change), a 256 x 256
  tile (does not fit the registers), copying both inputs as whole lines with a three-slot ring (exact, slower),
  computing the next tile's mask terms during the epilogue (slower), issuing copies a whole k-step later (slower).

## Correctness

On the RTX 4090 and the RTX 4070 Ti SUPER the released worker, and on the RTX 5070 Ti the previous build with the
same GPU code, give byte-identical results to the 1.0.25 worker: single nonces,
batches of 1 to 64 nonces including the miner's 33 and every multiple of three, and a full proof-path replay. At start-up the worker replays three
fixed inputs through each fast kernel it may use and through the original path, and keeps the original path
if any result differs.

The one-launch kernel is launched cooperatively: the GPU either holds all of its blocks at once, which the waits
between layers need, or refuses the launch, and the worker then launches one layer at a time.

## Settings

The miner changes no clock or power setting. On Linux the environment variable `CMFD_FUSED=13` selects the
128 x 256 kernel where the larger tile is the default, `CMFD_FUSED=17` the larger tile with one launch per layer,
and `CMFD_FUSED=-1` the original path; `CMFD_SUBBATCH=0` runs the RTX 4090's one-launch kernel on the whole batch
instead of groups of 9. The Windows package and the HiveOS flight sheet have no setting for these.

## GPU pools

The node checks block work on the GPU only through the replay worker shipped with its own release. A pool
that updates its node to 1.0.26 takes the `cmfd-v4-replay` file from the 1.0.26 package as well.

With that worker, shares checked in batches or on a second replay GPU, and the GPU block work check, run on
the new kernels. A single share checked on the first replay GPU still takes the original path. To keep every
check on the original path, set `CMFD_FUSED=-1` in the pool service's environment.

## Build and test record

- Replay worker `cmfd-v4-replay`: SHA-256 `7c2016a4063e97bcaeb32360c5adf5ae4cce8f9c867fb3f1604b7d111cf306bd`,
  built twice byte for byte with `build-replay.sh --reproducible`, CUDA 12.9.1 and CUTLASS 3.9.2 at commit
  `ad7b2f5e84fcfa124cb02b91d5bd26d238c0459e`.
- Test cards, all on Linux: RTX 4070 Ti SUPER (NVIDIA driver 580.173.02), RTX 4090 (580.142), RTX 5070 Ti
  (610.57.04). The RTX 4090 ran with its core clock locked at 2610 MHz and a +200 MHz offset.
- Worker alone, 33 nonces per batch:
  - RTX 4090, this file: 95.3 FW/s with the 192 x 256 kernel in one launch for all layers in groups of 9,
    92.2 with one launch per layer, 83.1 with the 128 x 256 kernel, 59.5 with the original path.
  - RTX 4070 Ti SUPER: 42.0 FW/s with the 192 x 256 kernel, 41.7 with it in one launch for all layers, 39.5
    with the 128 x 256 kernel.
  - RTX 5070 Ti: 49.3 with its default 128 x 256 kernel, 37.8 with the original path.
  The 4070 Ti SUPER and 5070 Ti figures come from the previous build of this file, whose GPU code is
  byte-identical; it differs only in the RTX 4090's group size. On the 4070 Ti SUPER this file and the previous
  build ran 41.8 FW/s each, side by side. On each card every batch's results were the same with every kernel, as
  were batches of 32 nonces and single nonces.
- Compared with the 1.0.25 worker by `tools/production-v4-prover/check-replay.py`: identical, with this file on
  the RTX 4090 and the RTX 4070 Ti SUPER and with the previous build on the RTX 5070 Ti.
- Not run for this release: the Windows package (its worker runs inside WSL), the HiveOS package, the
  wallet's built-in GPU pool mining, a GPU pool with the new worker, and GPU models other than the three above.
  The one-launch kernel has not run under WSL; if WSL refuses its cooperative launch, an RTX 4090 runs one
  launch per layer in groups of 9, which has not been measured (on the whole batch the worker alone does 92.2
  FW/s with one launch per layer against 94.9 with one launch for all layers).
