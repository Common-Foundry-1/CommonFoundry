// Builds on fused_limb_layer.cuh from FreeForgeMiner
// (https://github.com/pepsykolya/freeforgeminer), MIT License,
// Copyright (c) 2026 FreeForgeMiner contributors. See THIRD_PARTY_NOTICES.md.
//
// One kernel per ForgeMatrix layer (int8 tensor-core GEMM + layer reduce), like
// fused_limb_layer.cuh, with a 192 x 256 block tile.
//
// Why: on a power-limited card the copies from L2 into shared memory cost more watts than the
// tensor work. A tile copies 4096 * (1/BM + 1/BN) bytes per MMA, so the larger the tile the
// fewer bytes move: 37.3 per MMA here against 48 for 128 x 256. The accumulators bound the
// tile: 8 warps x 32 lanes x 192 accumulator registers hold 192 x 256 sums, which leaves 24
// registers for the fragments.
//
// Differences from the 128 x 256 kernel:
// - Warps are 96 x 64 (6 x 8 MMAs per k-step), issued row by row. The A fragments of a row are
//   read one row ahead into two alternating register sets; each B fragment pair is re-read in
//   place for the next k-step right after its last use.
// - The two operands have their own k-tile length. Shared memory (99 KB) cannot hold two
//   128-byte k-tiles of 448 rows, so the limbs (192 rows) come in 128-byte k-tiles and the
//   weights (256 rows) in 64-byte ones. Measured, that split is faster than the opposite one.
// - Every copy asks L2 for the whole 128-byte line.
// - 192 limb rows do not divide a nonce's 512, so a tile can hold rows of two nonces. The
//   boundary always falls between 16-row MMA blocks (192 and 512 are multiples of 64), and the
//   epilogue keeps two sets of mask terms. A lane group must be a multiple of 3 nonces; any
//   other group runs the 128 x 256 kernel.
// - The epilogue reads A rows permuted so that each lane holds all four limbs of its cells.
// - Configuration 18 runs every layer of a lane group in one launch (CHAIN below): the GPU
//   starts the next layer's tiles while the last tiles of a layer finish.
#pragma once

// Included inside namespace cmfd_v4_replay, after fused_limb_layer.cuh.
namespace wide {

using fused::DIM;
using fused::LANE_CELLS;
using fused::ROW_BITS;
using fused::COLUMN_BITS;
using fused::LayerArgs;
using fused::smem_addr;
using fused::cp_async_16;
using fused::cp_async_commit;
using fused::cp_async_wait;
using fused::static_for;
using fused::ldmatrix_x4;
using fused::mma_s8;
using fused::swizzle;
using fused::canonical_dot;
using fused::mont_reduce;
using fused::mont_mul;
using fused::mad_wide;
using fused::LIMB_WEIGHT;
using fused::LIMB_KR;

constexpr int NONCE_ROWS = 4 * int(PRODUCTION_ROWS);  // limb rows of one nonce

// fused::LIMB_WEIGHT as compile-time constants
constexpr int32_t kLimbWeight0 = int32_t(fused::LIMB_K);
constexpr int32_t kLimbWeight1 = int32_t(uint64_t(fused::LIMB_K) * 256 % KOALA_BEAR_MODULUS);
constexpr int32_t kLimbWeight2 = int32_t(uint64_t(fused::LIMB_K) * 65536 % KOALA_BEAR_MODULUS);
constexpr int32_t kLimbWeight3 = int32_t(uint64_t(fused::LIMB_K) * 16777216 % KOALA_BEAR_MODULUS);

// x R^-1 mod p without the final subtraction: for x < p^2 the result is below 1.5 p, and a
// product of it with a canonical value stays below 1.5 p^2, which mont_reduce takes (the sum
// x + m p stays below 2^64 and the result below 2 p).
__device__ __forceinline__ uint32_t mont_reduce_lazy(uint64_t x) {
    const uint32_t m = static_cast<uint32_t>(x) * fused::MONT_NEG_INV;
    return static_cast<uint32_t>((x + uint64_t(m) * KOALA_BEAR_MODULUS) >> 32);
}

// A k-tile swizzle (128-byte rows): rows 4 apart, as the permuted fragment reads take them,
// land in 8 distinct 16-byte bank groups, and so do 8 consecutive rows.
__device__ __forceinline__ int swizzle_a(int row, int chunk) {
    return chunk ^ ((row ^ (row >> 2)) & 7);
}

// A k-tile copy of 16 bytes with compile-time offsets on both addresses. The copy asks L2 for
// the whole 128-byte line: the eight threads that copy a line's 16-byte pieces then share one
// fetch from memory. The compiler chooses that form by itself for the 128 x 256 kernel but not
// for this one.
template <int DestinationOffset, int SourceOffset>
__device__ __forceinline__ void copy_16_at(uint32_t destination, const void* source) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 800
    asm volatile("cp.async.cg.shared.global.L2::128B [%0+%2], [%1+%3], 16;\n" ::"r"(destination),
                 "l"(source), "n"(DestinationOffset), "n"(SourceOffset));
#endif
}

template <int BM, int BN, int BKA, int BKB, int WARPS_M, int WARPS_N, int GROUP_M>
struct Config {
    static constexpr int kThreads = WARPS_M * WARPS_N * 32;
    static constexpr int kWarpM = BM / WARPS_M;
    static constexpr int kWarpN = BN / WARPS_N;
    static constexpr int kMmaM = kWarpM / 16;
    static constexpr int kMmaN = kWarpN / 8;
    static constexpr int kSlotA = BM * BKA;
    static constexpr int kSlotB = BN * BKB;
    static constexpr int kSlot = kSlotA + kSlotB;  // a slot: A then B, contiguous
    static constexpr int kStepsA = BKA / 32;       // k-steps (32 bytes of K) per k-tile
    static constexpr int kStepsB = BKB / 32;
    static constexpr int kStepsSuper = kStepsA > kStepsB ? kStepsA : kStepsB;
    static constexpr int kSupers = int(DIM) / 32 / kStepsSuper;
    static constexpr int kRatioA = kStepsSuper / kStepsA;  // k-tiles per super-tile
    static constexpr int kRatioB = kStepsSuper / kStepsB;
    static constexpr int kTilesA = int(DIM) / BKA;
    static constexpr int kTilesB = int(DIM) / BKB;
    static constexpr int kChunksA = BKA / 16;
    static constexpr int kChunksB = BKB / 16;
    static constexpr int kLoadRowsA = kThreads / kChunksA;
    static constexpr int kLoadRowsB = kThreads / kChunksB;
    static constexpr int kPassesA = BM / kLoadRowsA;
    static constexpr int kPassesB = BN / kLoadRowsB;
    // Shared memory: [slot 0][slot 1][extension]. A tile reads its last k-tiles from slot 1
    // (both k-tile counts are even), so slot 1 and the extension are free for the epilogue:
    // output staging [BM limb rows][BN] bytes, then 2 x BN column terms and BM/4 row terms.
    static constexpr int kEpilogueBytes = BM * BN + 4 * (2 * BN + BM / 4);
    static constexpr int kExtension =
        kEpilogueBytes > kSlot ? ((kEpilogueBytes - kSlot + 15) / 16) * 16 : 0;
    static constexpr int kSmemBytes = 2 * kSlot + kExtension;
    static_assert(kWarpM % 16 == 0 && kWarpN % 16 == 0, "warp tile");
    static_assert(kMmaM % 2 == 0 && kMmaN % 2 == 0, "fragment register sets");
    static_assert(BKA == 64 || BKA == 128, "A k-tile");
    static_assert(BKB == 64 || BKB == 128, "B k-tile");
    static_assert(kTilesA % 2 == 0 && kTilesB % 2 == 0, "a tile ends on slot 1");
    static_assert(BM % kLoadRowsA == 0 && kLoadRowsA % 8 == 0, "A loader");
    static_assert(BN % kLoadRowsB == 0 && kLoadRowsB % 8 == 0, "B loader");
    static_assert(BM % 64 == 0 && BM <= NONCE_ROWS, "a nonce boundary falls between MMA blocks");
    static_assert(int(DIM) % BN == 0, "tile divides 4096");
    static_assert((BM * (BN / 16)) % kThreads == 0, "epilogue writer");
    static_assert((2 * BN) % kThreads == 0, "column term writer");
    static_assert(BM * BN >= kSlot, "the mask terms lie past both slots");
};

__device__ __forceinline__ uint32_t load_acquire(const uint32_t* address) {
    uint32_t value;
    asm volatile("ld.acquire.gpu.global.u32 %0, [%1];" : "=r"(value) : "l"(address) : "memory");
    return value;
}

// CHAIN: one launch runs every layer. Tickets run over all layers' tiles in layer order; a tile
// of layer L reads its limb rows only after all tiles of that row block in layer L - 1 have
// stored theirs (row_done). That also orders the overwrite of the buffer layer L - 1 read,
// because the two limb buffers alternate. Every block is resident (the launch is cooperative)
// and waits only on tiles with lower tickets, so the waits cannot deadlock.
template <int BM, int BN, int BKA, int BKB, int WARPS_M, int WARPS_N, int GROUP_M, bool CHAIN>
__global__ void __launch_bounds__(WARPS_M * WARPS_N * 32)
wide_layer_kernel(const LayerArgs args) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 800
    using C = Config<BM, BN, BKA, BKB, WARPS_M, WARPS_N, GROUP_M>;
    extern __shared__ __align__(128) int8_t shared[];

    const int thread = threadIdx.x;
    const int lane = thread & 31;
    const int warp = thread >> 5;
    const int warp_m = warp / WARPS_N;
    const int warp_n = warp % WARPS_N;

    // Grouped rasterization and tile tickets as in the 128 x 256 kernel.
    const int tiles_m = static_cast<int>(args.m_rows) / BM;
    constexpr int tiles_n = int(DIM) / BN;
    const int tiles_layer = tiles_m * tiles_n;
    const int tiles = CHAIN ? tiles_layer * int(PRODUCTION_LAYERS) : tiles_layer;
    const int nonces = static_cast<int>(args.m_rows) / NONCE_ROWS;
    auto tile_origin = [&](int tile, int& m0, int& n0) {
        if (CHAIN) tile %= tiles_layer;
        constexpr int per_group = GROUP_M * tiles_n;
        const int first_m = (tile / per_group) * GROUP_M;
        const int group_rows = min(tiles_m - first_m, GROUP_M);
        m0 = (first_m + (tile % per_group) % group_rows) * BM;
        n0 = ((tile % per_group) / group_rows) * BN;
    };
    auto layer_of = [&](int tile) { return CHAIN ? tile / tiles_layer : int(args.layer); };
    // per-layer operands (CHAIN: args holds layer 0's; the limb buffers alternate)
    auto limbs_in_of = [&](int layer) {
        return CHAIN && (layer & 1) ? static_cast<const int8_t*>(args.limbs_out) : args.limbs_in;
    };
    auto limbs_out_of = [&](int layer) {
        return CHAIN && (layer & 1) ? const_cast<int8_t*>(args.limbs_in) : args.limbs_out;
    };
    auto weights_of = [&](int layer) {
        return CHAIN ? args.weights + size_t(layer) * DIM * DIM : args.weights;
    };
    // whether the limb rows a tile reads are final (always, outside CHAIN)
    auto rows_ready = [&](int tile) {
        if (!CHAIN || tile < tiles_layer) return true;
        int m0, n0;
        tile_origin(tile, m0, n0);
        const int layer = layer_of(tile);
        return load_acquire(args.row_done + size_t(layer - 1) * tiles_m + m0 / BM) >=
               uint32_t(tiles_n);
    };

    // Epilogue inputs ride along with a tile's loads: the weight row sums of its columns and
    // the mask coefficients of its first nonce and of the one after it (a tile holds rows of
    // at most two nonces; past the last nonce the second set repeats the first).
    __shared__ __align__(16) uint32_t shared_coefficients[2][MASK_COEFFICIENTS];
    __shared__ __align__(16) int32_t shared_row_sums[BN];
    constexpr int kSetChunks = int(MASK_COEFFICIENTS) / 4;
    static_assert(BN / 4 + 2 * kSetChunks <= C::kThreads && MASK_COEFFICIENTS % 4 == 0,
                  "epilogue input loader");
    auto load_epilogue_inputs = [&](int m0, int n0, int layer) {
        if (thread < BN / 4) {
            cp_async_16(smem_addr(&shared_row_sums[thread * 4]),
                        args.row_sums + (CHAIN ? size_t(layer) * DIM : 0) + n0 + thread * 4);
        } else if (thread < BN / 4 + 2 * kSetChunks) {
            const int index = thread - BN / 4;
            const int set = index / kSetChunks;
            const int chunk = index % kSetChunks;
            const int nonce = min(m0 / NONCE_ROWS + set, nonces - 1);
            cp_async_16(smem_addr(&shared_coefficients[set][chunk * 4]),
                        args.coefficients +
                            (size_t(nonce) * (PRODUCTION_LAYERS + 1) + layer + 1) *
                                MASK_COEFFICIENTS + chunk * 4);
        }
    };

    // Loaders: per-thread offsets are computed once; a loader thread keeps its chunk and
    // swizzle phase on every pass (passes step by a multiple of 8 rows).
    const uint32_t smem = smem_addr(shared);
    const int load_row_a = thread / C::kChunksA;
    const int load_chunk_a = thread % C::kChunksA;
    // loader passes step by 32 rows, which keeps the swizzle phase of swizzle_a
    static_assert(BKA == 128 && C::kLoadRowsA % 32 == 0, "A swizzle");
    const uint32_t load_offset_a = load_row_a * BKA + swizzle_a(load_row_a, load_chunk_a) * 16;
    const int load_row_b = thread / C::kChunksB;
    const int load_chunk_b = thread % C::kChunksB;
    const uint32_t load_offset_b =
        C::kSlotA + load_row_b * BKB + swizzle<BKB>(load_row_b, load_chunk_b) * 16;
    auto aim_a = [&](int m0, int layer) {
        return limbs_in_of(layer) + size_t(m0 + load_row_a) * DIM + load_chunk_a * 16;
    };
    auto aim_b = [&](int n0, int layer) {
        return weights_of(layer) + size_t(n0 + load_row_b) * DIM + load_chunk_b * 16;
    };
    // K origin of k-tile `k_tile` of a tile. A tile walked backwards visits its super-tiles in
    // reverse and the k-tiles inside a super-tile forwards, so both operands cover the same K
    // range at every k-step (int32 sums are exact in any order: they wrap modulo 2^32).
    auto origin_a = [](int k_tile, bool backwards) {
        const int super = k_tile / C::kRatioA;
        return ((backwards ? C::kSupers - 1 - super : super) * C::kRatioA + k_tile % C::kRatioA) * BKA;
    };
    auto origin_b = [](int k_tile, bool backwards) {
        const int super = k_tile / C::kRatioB;
        return ((backwards ? C::kSupers - 1 - super : super) * C::kRatioB + k_tile % C::kRatioB) * BKB;
    };
    auto copy_a = [&](int slot, const int8_t* source, int k0) {
        const uint32_t base = smem + slot * C::kSlot + load_offset_a;
        const int8_t* from = source + k0;
        static_for<0, C::kPassesA>([&](auto it) {
            constexpr int pass = decltype(it)::value;
            copy_16_at<pass * C::kLoadRowsA * BKA, pass * C::kLoadRowsA * int(DIM)>(base, from);
        });
    };
    auto copy_b = [&](int slot, const int8_t* source, int k0) {
        const uint32_t base = smem + slot * C::kSlot + load_offset_b;
        const int8_t* from = source + k0;
        static_for<0, C::kPassesB>([&](auto it) {
            constexpr int pass = decltype(it)::value;
            copy_16_at<pass * C::kLoadRowsB * BKB, pass * C::kLoadRowsB * int(DIM)>(base, from);
        });
    };

    // Fragments. k-step s reads chunk 2s + h, whose swizzled offset is the k-step-0 offset
    // XOR (s << 5).
    // A rows are read permuted: MMA row r (= lane & 15 of the ldmatrix addresses) of block mi
    // is warp row 32 (mi >> 1) + 4 (r & 7) + (r >> 3) + 2 (mi & 1). Rows 4 cell + limb, so lane
    // (g, tig) of blocks 2p and 2p + 1 holds limbs 0..3 of warp cell 8p + g, and the epilogue
    // sums the limbs without exchanging values between lanes. 32-row steps keep the swizzle
    // phase; the two rows further of an odd block flip chunk bit 1 (offset XOR 32).
    static_assert(C::kWarpM % 32 == 0, "block pairs of 32 rows");
    uint32_t frag_a[2][4];
    uint32_t frag_b[C::kMmaN / 2][4];
    const int frag_row_a = warp_m * C::kWarpM + 4 * (lane & 7) + ((lane >> 3) & 1);
    const uint32_t frag_offset_a = frag_row_a * BKA + swizzle_a(frag_row_a, lane >> 4) * 16;
    const int frag_row_b = warp_n * C::kWarpN + ((lane >> 4) << 3) + (lane & 7);
    const uint32_t frag_offset_b =
        C::kSlotA + frag_row_b * BKB + swizzle<BKB>(frag_row_b, (lane >> 3) & 1) * 16;
    auto read_a = [&](int buffer, int slot, int k_step, int mi) {
        ldmatrix_x4(frag_a[buffer], smem + slot * C::kSlot +
                                        (frag_offset_a ^ uint32_t((k_step ^ (mi & 1)) << 5)) +
                                        ((mi >> 1) * 32 + (mi & 1) * 2) * BKA);
    };
    auto read_b = [&](int pair, int slot, int k_step) {
        ldmatrix_x4(frag_b[pair], smem + slot * C::kSlot +
                                      (frag_offset_b ^ uint32_t(k_step << 5)) + pair * 16 * BKB);
    };

    // Slot 1 and the extension hold the epilogue's output staging; the mask terms sit behind
    // it, past both slots.
    int8_t* const staged = shared + C::kSlot;  // [BM limb rows][BN columns], chunks swizzled per row
    uint32_t* const column_terms = reinterpret_cast<uint32_t*>(staged + BM * BN);  // [2 sets][BN]
    uint32_t* const row_terms = column_terms + 2 * BN;

    int tile = blockIdx.x;  // a layer-0 tile (the grid never exceeds one layer's tiles)
    int m0, n0;
    tile_origin(tile, m0, n0);
    int layer = layer_of(tile);
    const int8_t* load_a = aim_a(m0, layer);
    const int8_t* load_b = aim_b(n0, layer);
    load_epilogue_inputs(m0, n0, layer);  // joins the first copy group
    copy_a(0, load_a, origin_a(0, false));
    copy_b(0, load_b, origin_b(0, false));
    cp_async_commit();
    cp_async_wait<0>();
    __syncthreads();

    // A persistent block alternates the K direction over its consecutive tiles and draws its
    // next tile from a per-layer ticket counter (see the 128 x 256 kernel). CHAIN: one counter
    // for all layers, cleared by the host before the launch.
    bool backwards = false;
    bool rows_loaded = true;  // the tile's first limb k-tile is resident in slot 0
    __shared__ int shared_next_tile;
    __shared__ int shared_next_ready;
    uint32_t* const ticket_counter = args.tile_counters + (CHAIN ? 0 : args.layer);
    if (!CHAIN && blockIdx.x == 0 && thread == 0)
        args.tile_counters[(args.layer + 1) % PRODUCTION_LAYERS] = 0;
    while (true) {
        if (CHAIN && !rows_loaded) {
            // the prefetch skipped this tile's limb rows: wait for them, then load them
            if (thread == 0) {
                while (!rows_ready(tile)) __nanosleep(200);
            }
            __syncthreads();
            copy_a(0, load_a, origin_a(0, backwards));
            cp_async_commit();
            cp_async_wait<0>();
            __syncthreads();
        }
        if (thread == 0) {
            const int next = int(gridDim.x) + int(atomicAdd(ticket_counter, 1U));
            shared_next_tile = next;
            if (CHAIN) shared_next_ready = next < tiles && rows_ready(next);
        }

        // Per-tile additive terms in the K domain (mont_mul(v, K R) = v K), one thread per
        // column or row cell, for both nonces a tile can hold. They are computed here, where no
        // accumulator is live yet, into the part of the extension no k-tile touches; the
        // epilogue reads them many barriers later.
        {
            const int first_nonce = m0 / NONCE_ROWS;
            for (int i = thread; i < 2 * BN; i += C::kThreads) {
                const uint32_t* coefficients = shared_coefficients[i / BN];
                const int tile_column = i % BN;
                const uint32_t column = uint32_t(n0 + tile_column);
                uint32_t mask = 0;
#pragma unroll
                for (uint32_t bit = 0; bit < COLUMN_BITS; ++bit)
                    if ((column >> bit) & 1U) mask += coefficients[1 + ROW_BITS + bit];
                const int64_t offset = CENTER_OFFSET * int64_t(shared_row_sums[tile_column]) + mask;
                column_terms[i] = mont_mul(canonical_dot(offset), LIMB_KR);
            }
            if (thread < BM / 4) {
                const uint32_t cell = uint32_t(m0) / 4 + uint32_t(thread);
                const uint32_t row = cell % PRODUCTION_ROWS;
                const uint32_t* coefficients =
                    shared_coefficients[int(cell / PRODUCTION_ROWS) - first_nonce];
                uint32_t mask = coefficients[0];
#pragma unroll
                for (uint32_t bit = 0; bit < ROW_BITS; ++bit)
                    if ((row >> bit) & 1U) mask += coefficients[1 + bit];
                row_terms[thread] = mont_mul(mask, LIMB_KR);
            }
        }

        int32_t acc[C::kMmaM][C::kMmaN][4];
#pragma unroll
        for (int i = 0; i < C::kMmaM; ++i)
#pragma unroll
            for (int j = 0; j < C::kMmaN; ++j)
#pragma unroll
                for (int k = 0; k < 4; ++k) acc[i][j][k] = 0;

        // k-tile 0 of both operands is resident in slot 0
#pragma unroll
        for (int pair = 0; pair < C::kMmaN / 2; ++pair) read_b(pair, 0, 0);
        read_a(0, 0, 0, 0);

        bool has_next = false;
        bool next_ready = true;
        int next_m0 = 0, next_n0 = 0, next_layer = layer;
        const int8_t* next_load_a = load_a;
        const int8_t* next_load_b = load_b;

        // One super-tile. k-tile t of an operand lives in slot t & 1; the slot not being read
        // is refilled with the next k-tile at the start of each k-tile, and in a tile's last
        // k-tiles with the first k-tiles of the block's next tile.
        auto super_tile = [&](int super, auto final_tag) {
            constexpr bool final_super = decltype(final_tag)::value;
#pragma unroll
            for (int step = 0; step < C::kStepsSuper; ++step) {
                const int ka = super * C::kRatioA + step / C::kStepsA;
                const int kb = super * C::kRatioB + step / C::kStepsB;
                const int sa = step % C::kStepsA;
                const int sb = step % C::kStepsB;
                const bool last_a = sa == C::kStepsA - 1;
                const bool last_b = sb == C::kStepsB - 1;

                const bool tile_end = final_super && step == C::kStepsSuper - 1;
                // slots and k-steps of the k-step after this one
                const int next_slot_a = (last_a ? ka + 1 : ka) & 1;
                const int next_slot_b = (last_b ? kb + 1 : kb) & 1;
#pragma unroll
                for (int mi = 0; mi < C::kMmaM; ++mi) {
                    const bool last_row = mi == C::kMmaM - 1;
                    // Copies go late in a k-tile's first k-step, where they delay no fragment read
                    // that a barrier has just released: the weights at row 4, then the limbs at
                    // row 5 as the newest copy group, which a weights-only boundary leaves pending.
                    if (sb == 0 && mi == 4) {
                        if (!final_super || step / C::kStepsB + 1 < C::kRatioB) {
                            copy_b((kb + 1) & 1, load_b, origin_b(kb + 1, backwards));
                        } else if (has_next) {
                            copy_b(0, next_load_b, origin_b(0, !backwards));
                        }
                        cp_async_commit();
                    }
                    if (sa == 0 && mi == 5) {
                        if (!final_super || step / C::kStepsA + 1 < C::kRatioA) {
                            copy_a((ka + 1) & 1, load_a, origin_a(ka + 1, backwards));
                        } else if (has_next) {
                            if (next_ready) copy_a(0, next_load_a, origin_a(0, !backwards));
                            load_epilogue_inputs(next_m0, next_n0, next_layer);
                        }
                        cp_async_commit();
                    }
                    if (!last_row) {
                        read_a((mi + 1) & 1, ka & 1, sa, mi + 1);
                    } else {
                        if (last_a || last_b) {
                            // The next k-tile must be resident before its first fragments are
                            // read; this barrier also retires every read of the slot refilled
                            // next.
                            // a B-only boundary leaves the newest group (the A copies) pending
                            if (last_b && !last_a) cp_async_wait<1>();
                            else cp_async_wait<0>();
                            __syncthreads();
                        }
                        // the fragments of a tile's first k-step are read after its epilogue
                        if (!tile_end) read_a(0, next_slot_a, (sa + 1) % C::kStepsA, 0);
                    }
#pragma unroll
                    for (int ni = 0; ni < C::kMmaN; ++ni) {
                        mma_s8(acc[mi][ni], frag_a[mi & 1], frag_b[ni >> 1][(ni & 1) * 2],
                               frag_b[ni >> 1][(ni & 1) * 2 + 1]);
                        if (last_row && (ni & 1) && !tile_end)
                            read_b(ni >> 1, next_slot_b, (sb + 1) % C::kStepsB);
                    }
                }
            }
        };
        for (int super = 0; super < C::kSupers - 1; ++super) super_tile(super, std::false_type{});
        // the ticket was published barriers ago
        const int next_tile = shared_next_tile;
        has_next = next_tile < tiles;
        if (has_next) {
            tile_origin(next_tile, next_m0, next_n0);
            next_layer = layer_of(next_tile);
            next_ready = !CHAIN || shared_next_ready != 0;
            next_load_a = aim_a(next_m0, next_layer);
            next_load_b = aim_b(next_n0, next_layer);
        }
        super_tile(C::kSupers - 1, std::true_type{});

        // ---- epilogue ----
        // Slot 1 and the extension are free; slot 0 holds the next tile's first k-tiles.
        const int first_nonce = m0 / NONCE_ROWS;
        uint32_t* const activations_out =
            CHAIN ? (layer + 1 == int(PRODUCTION_LAYERS) ? args.activations_out : nullptr)
                  : args.activations_out;
        int8_t* const limbs_out = limbs_out_of(layer);

        // Limb recombination, mask, cube, next limbs. Accumulator element e of an m16n8 tile:
        // MMA rows g (e0, e1) and g + 8 (e2, e3), columns 2 tig + {0, 1}; with the permuted rows
        // acc[2p][ni] holds limbs 0 (e0, e1) and 1 (e2, e3) of warp cell 8p + g and acc[2p+1][ni]
        // limbs 2 and 3.
        const int g = lane >> 2;
        const int tig = lane & 3;
        constexpr uint64_t dot_bias = uint64_t(KOALA_BEAR_MODULUS) << 29;
        constexpr int chunks_per_row = BN / 16;
        // staging: 16-byte chunk q of limb row r at chunk q ^ ((r >> 2) & 15) of the row, so
        // the rows of 8 consecutive cells written together fall in distinct bank groups
        auto staged_offset = [](int row, int column) {
            return row * BN + ((((column >> 4) ^ (row >> 2)) & (chunks_per_row - 1)) << 4) + (column & 15);
        };
        static_assert(BN == 256 && C::kWarpN == 64 && (C::kWarpM / 4) % 8 == 0,
                      "staging chunk arithmetic");
        // block pair p, column block ni, limb j: limb row 4 (cell0 + 8p + g) + j, column
        // warp_n 64 + 8 ni + 2 tig; its chunk differs from the p = ni = 0 one by
        // (ni >> 1) ^ 8 (p & 1)
        const int store_base =
            staged_offset(4 * ((warp_m * C::kWarpM) / 4 + g), warp_n * C::kWarpN + 2 * tig);

#pragma unroll
        for (int p = 0; p < C::kMmaM / 2; ++p) {
            // the 32 limb rows of a block pair belong to one nonce
            const int set = (m0 + warp_m * C::kWarpM + 32 * p) / NONCE_ROWS - first_nonce;
            const uint32_t nonce = uint32_t(first_nonce + set);
            const int local_cell = (warp_m * C::kWarpM) / 4 + 8 * p + g;
            const uint32_t row = (uint32_t(m0) / 4 + uint32_t(local_cell)) % PRODUCTION_ROWS;
            const uint64_t row_bias = dot_bias + row_terms[local_cell];
            const uint32_t* terms = column_terms + set * BN + warp_n * C::kWarpN + 2 * tig;

            // two column blocks at a time: four independent value chains per lane
#pragma unroll
            for (int nj = 0; nj < C::kMmaN; nj += 2) {
                uint32_t value[4];
#pragma unroll
                for (int q = 0; q < 4; ++q) {
                    const int ni = nj + (q >> 1);
                    const int c = q & 1;
                    const int32_t* a = acc[2 * p][ni];
                    const int32_t* b = acc[2 * p + 1][ni];
                    const int64_t limbs = int64_t(a[c]) * kLimbWeight0 + int64_t(a[2 + c]) * kLimbWeight1 +
                                          int64_t(b[c]) * kLimbWeight2 + int64_t(b[2 + c]) * kLimbWeight3;
                    const uint64_t dot = uint64_t(limbs) + row_bias + terms[ni * 8 + c];
                    const uint32_t y = mont_reduce(dot);
                    value[q] = mont_reduce(uint64_t(mont_reduce_lazy(uint64_t(y) * y)) * y);
                }
#pragma unroll
                for (int h = 0; h < 2; ++h) {
                    const int ni = nj + h;
                    if (activations_out != nullptr) {
                        *reinterpret_cast<uint2*>(activations_out + size_t(nonce) * LANE_CELLS +
                                                  size_t(row) * DIM +
                                                  uint32_t(n0 + warp_n * C::kWarpN + ni * 8 + 2 * tig)) =
                            make_uint2(value[2 * h], value[2 * h + 1]);
                    }
                    // limb bytes are (byte - 128) as int8 == byte ^ 0x80; limb j of both columns
                    const uint32_t w0 = value[2 * h] ^ 0x80808080U;
                    const uint32_t w1 = value[2 * h + 1] ^ 0x80808080U;
                    int8_t* const out = staged + (store_base ^ (((ni >> 1) ^ (8 * (p & 1))) << 4)) +
                                        32 * p * BN + (ni & 1) * 8;
#pragma unroll
                    for (int j = 0; j < 4; ++j)
                        *reinterpret_cast<uint16_t*>(out + j * BN) =
                            uint16_t(__byte_perm(w0, w1, uint32_t(j | ((4 + j) << 4))));
                }
            }
        }
        __syncthreads();
        // limb row r of this tile is global row m0 + r of the (interleaved) next-layer limbs
#pragma unroll
        for (int it = 0; it < BM * chunks_per_row / C::kThreads; ++it) {
            const int index = thread + it * C::kThreads;
            const int r = index / chunks_per_row;
            const int chunk = index % chunks_per_row;
            *reinterpret_cast<int4*>(limbs_out + size_t(m0 + r) * DIM + n0 + chunk * 16) =
                *reinterpret_cast<const int4*>(staged + staged_offset(r, chunk * 16));
        }
        if (CHAIN) {
            // every thread's stores of this tile come before the count others wait on
            __syncthreads();
            if (thread == 0) {
                __threadfence();
                atomicAdd(args.row_done + size_t(layer) * tiles_m + m0 / BM, 1U);
            }
            if (!has_next) break;
        } else {
            if (!has_next) break;
            __syncthreads();  // the staging area is read out before the next tile refills slot 1
        }
        tile = next_tile;
        backwards = !backwards;
        m0 = next_m0;
        n0 = next_n0;
        layer = next_layer;
        rows_loaded = next_ready;
        load_a = next_load_a;
        load_b = next_load_b;
    }
#endif
}

// row blocks of 192 rows the all-layer launch takes at most: a group of 64 nonces
constexpr int CHAIN_ROW_BLOCKS = 64 * NONCE_ROWS / 192;

// false: the GPU refused the all-layer (cooperative) launch
template <int BM, int BN, int BKA, int BKB, int WARPS_M, int WARPS_N, int GROUP_M,
          bool CHAIN = false>
bool launch_config(const LayerArgs& args) {
    using C = Config<BM, BN, BKA, BKB, WARPS_M, WARPS_N, GROUP_M>;
    auto kernel =
        wide_layer_kernel<BM, BN, BKA, BKB, WARPS_M, WARPS_N, GROUP_M, CHAIN>;
    static int resident = 0;  // blocks the GPU holds at once (persistent grid)
    static uint32_t* counters = nullptr;
    if (resident == 0) {
        cuda_check(cudaMalloc(&counters, PRODUCTION_LAYERS * sizeof(uint32_t)),
                   "allocate wide tile counters");
        cuda_check(cudaMemset(counters, 0, PRODUCTION_LAYERS * sizeof(uint32_t)),
                   "clear wide tile counters");
        cuda_check(cudaFuncSetAttribute(kernel, cudaFuncAttributeMaxDynamicSharedMemorySize,
                                        C::kSmemBytes),
                   "configure wide layer shared memory");
        int device = 0, sms = 0, per_sm = 0;
        cuda_check(cudaGetDevice(&device), "wide layer device");
        cuda_check(cudaDeviceGetAttribute(&sms, cudaDevAttrMultiProcessorCount, device),
                   "wide layer SM count");
        cuda_check(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&per_sm, kernel, C::kThreads,
                                                                 C::kSmemBytes),
                   "wide layer occupancy");
        resident = std::max(1, sms * per_sm);
    }
    const int tiles_m = static_cast<int>(args.m_rows / BM);
    const int tiles = tiles_m * static_cast<int>(DIM / BN);
    LayerArgs launch = args;
    launch.tile_counters = counters;
    if (!CHAIN && args.layer == 0) {
        // As in the fused launcher: a CANCEL can skip layer 383, which is
        // what clears counter 0, so clear it before layer 0 itself.
        cuda_check(cudaMemsetAsync(counters, 0, sizeof(uint32_t)), "clear wide layer 0 counter");
    }
    if (CHAIN) {
        // finished-tile counts per [layer][row block] (launch_all_layers bounds the row blocks)
        constexpr int max_tiles_m = CHAIN_ROW_BLOCKS;
        static uint32_t* row_done = nullptr;
        if (row_done == nullptr)
            cuda_check(cudaMalloc(&row_done, size_t(PRODUCTION_LAYERS) * max_tiles_m * sizeof(uint32_t)),
                       "allocate wide row counters");
        if (tiles_m > max_tiles_m) throw std::runtime_error("wide chain batch too large");
        cuda_check(cudaMemsetAsync(counters, 0, sizeof(uint32_t)), "clear wide ticket counter");
        cuda_check(cudaMemsetAsync(row_done, 0, size_t(PRODUCTION_LAYERS) * tiles_m * sizeof(uint32_t)),
                   "clear wide row counters");
        launch.row_done = row_done;
        // A tile waits for tiles of the layer before it, so every block must be resident at
        // once: a cooperative launch guarantees that or is refused (for example under MPS).
        void* parameters[] = {&launch};
        const cudaError_t status = cudaLaunchCooperativeKernel(
            reinterpret_cast<const void*>(kernel), dim3(std::min(tiles, resident)),
            dim3(C::kThreads), parameters, C::kSmemBytes, 0);
        if (status != cudaSuccess) {
            (void)cudaGetLastError();  // a refused launch leaves no error behind
            return false;
        }
        return true;
    }
    // the first ticket of every block is a tile of the first layer
    kernel<<<std::min(tiles, resident), C::kThreads, C::kSmemBytes>>>(launch);
    return true;
}

// The wide configuration continues the numbering of FFM_FUSED_CONFIGS (CMFD_FUSED=<n>).
constexpr int WIDE_CONFIG = 17;
constexpr uint32_t WIDE_ROWS = 192;  // its BM
constexpr int NARROW_FALLBACK = 13;  // batches whose rows 192 does not divide
constexpr int CHAIN_CONFIG = 18;     // the wide kernel, every layer in one launch

inline bool config_exists(int config) { return config == WIDE_CONFIG || config == CHAIN_CONFIG; }

// All layers of a lane group in one launch; false when its rows do not fit the wide tile (the
// caller then launches layer by layer). args describes layer 0.
inline bool launch_all_layers(const LayerArgs& args) {
    if (args.m_rows % WIDE_ROWS != 0 || args.m_rows / WIDE_ROWS > uint32_t(CHAIN_ROW_BLOCKS))
        return false;
    //                         BM   BN  BKA BKB WM WN GROUP CHAIN
    if (wide::launch_config<192, 256, 128, 64, 2, 4, 8, true>(args)) return true;
    static bool reported = false;
    if (!reported) {
        reported = true;
        std::fprintf(stderr, "wide layer: the GPU refused the all-layer launch, launching layer by layer\n");
    }
    return false;
}

inline void launch_layer(const LayerArgs& args) {
    if (args.m_rows % WIDE_ROWS != 0) {
        static bool reported = false;
        if (!reported) {
            reported = true;
            std::fprintf(stderr, "wide layer: %u rows are not a multiple of %u, using configuration %d\n",
                         args.m_rows, WIDE_ROWS, NARROW_FALLBACK);
        }
        fused::launch_fused_layer(NARROW_FALLBACK, args);
        return;
    }
    //                  BM   BN  BKA BKB WM WN GROUP
    wide::launch_config<192, 256, 128, 64, 2, 4, 8>(args);
}

// Measured on two cards only, batch 33, outputs identical to the original path: on the RTX 4070
// Ti SUPER at a 230 W limit configuration 17 is the fastest, on the RTX 4090 at its 450 W limit
// configuration 18, then 17. Every other card keeps the default it had. The 4090 name is
// matched whole, so the RTX 4090 D and the laptop RTX 4090 (not measured) are not included.
inline int default_config(const cudaDeviceProp& properties, int narrow_default) {
    if (narrow_default != NARROW_FALLBACK) return narrow_default;
    if (std::strcmp(properties.name, "NVIDIA GeForce RTX 4090") == 0) return CHAIN_CONFIG;
    if (std::strstr(properties.name, "4070 Ti SUPER") != nullptr) return WIDE_CONFIG;
    return narrow_default;
}

// Configuration 18 on the RTX 4090 takes the lanes of a batch nine at a time (three groups of 9 and
// one of 6 for 33). Measured on one card, batch 33, outputs identical, against the whole batch in one
// group: +0.4% at its 450 W limit and +1.7% at a 360 W limit with the memory clock at stock, +1.2% at
// 360 W with the memory clock locked at 5001 MHz. Other cards and configurations keep their default.
inline uint32_t default_sub_batch(const cudaDeviceProp& properties, int config, uint32_t narrow_default) {
    if (config == CHAIN_CONFIG && std::strcmp(properties.name, "NVIDIA GeForce RTX 4090") == 0) return 9;
    return narrow_default;
}

}  // namespace wide
