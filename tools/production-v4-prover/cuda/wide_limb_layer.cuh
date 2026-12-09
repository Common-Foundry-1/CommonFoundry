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
//   epilogue keeps two sets of mask terms. The batch must be a multiple of 3 nonces; any other
//   batch runs the 128 x 256 kernel.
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

template <int BM, int BN, int BKA, int BKB, int WARPS_M, int WARPS_N, int GROUP_M>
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
    const int tiles = tiles_m * tiles_n;
    const int nonces = static_cast<int>(args.m_rows) / NONCE_ROWS;
    auto tile_origin = [&](int tile, int& m0, int& n0) {
        constexpr int per_group = GROUP_M * tiles_n;
        const int first_m = (tile / per_group) * GROUP_M;
        const int group_rows = min(tiles_m - first_m, GROUP_M);
        m0 = (first_m + (tile % per_group) % group_rows) * BM;
        n0 = ((tile % per_group) / group_rows) * BN;
    };

    // Epilogue inputs ride along with a tile's loads: the weight row sums of its columns and
    // the mask coefficients of its first nonce and of the one after it (a tile holds rows of
    // at most two nonces; past the last nonce the second set repeats the first).
    __shared__ __align__(16) uint32_t shared_coefficients[2][MASK_COEFFICIENTS];
    __shared__ __align__(16) int32_t shared_row_sums[BN];
    constexpr int kSetChunks = int(MASK_COEFFICIENTS) / 4;
    static_assert(BN / 4 + 2 * kSetChunks <= C::kThreads && MASK_COEFFICIENTS % 4 == 0,
                  "epilogue input loader");
    auto load_epilogue_inputs = [&](int m0, int n0) {
        if (thread < BN / 4) {
            cp_async_16(smem_addr(&shared_row_sums[thread * 4]), args.row_sums + n0 + thread * 4);
        } else if (thread < BN / 4 + 2 * kSetChunks) {
            const int index = thread - BN / 4;
            const int set = index / kSetChunks;
            const int chunk = index % kSetChunks;
            const int nonce = min(m0 / NONCE_ROWS + set, nonces - 1);
            cp_async_16(smem_addr(&shared_coefficients[set][chunk * 4]),
                        args.coefficients +
                            (size_t(nonce) * (PRODUCTION_LAYERS + 1) + args.layer + 1) *
                                MASK_COEFFICIENTS + chunk * 4);
        }
    };

    // Loaders: per-thread offsets are computed once; a loader thread keeps its chunk and
    // swizzle phase on every pass (passes step by a multiple of 8 rows).
    const uint32_t smem = smem_addr(shared);
    const int load_row_a = thread / C::kChunksA;
    const int load_chunk_a = thread % C::kChunksA;
    const uint32_t load_offset_a = load_row_a * BKA + swizzle<BKA>(load_row_a, load_chunk_a) * 16;
    const int load_row_b = thread / C::kChunksB;
    const int load_chunk_b = thread % C::kChunksB;
    const uint32_t load_offset_b =
        C::kSlotA + load_row_b * BKB + swizzle<BKB>(load_row_b, load_chunk_b) * 16;
    auto aim_a = [&](int m0) {
        return args.limbs_in + size_t(m0 + load_row_a) * DIM + load_chunk_a * 16;
    };
    auto aim_b = [&](int n0) {
        return args.weights + size_t(n0 + load_row_b) * DIM + load_chunk_b * 16;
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

    // Fragments. ldmatrix rows of a warp: 16-row steps keep the swizzle phase, and k-step s
    // reads chunk 2s + h, whose swizzled offset is the k-step-0 offset XOR (s << 5).
    uint32_t frag_a[2][4];
    uint32_t frag_b[C::kMmaN / 2][4];
    const int frag_row_a = warp_m * C::kWarpM + (lane & 15);
    const uint32_t frag_offset_a = frag_row_a * BKA + swizzle<BKA>(frag_row_a, lane >> 4) * 16;
    const int frag_row_b = warp_n * C::kWarpN + ((lane >> 4) << 3) + (lane & 7);
    const uint32_t frag_offset_b =
        C::kSlotA + frag_row_b * BKB + swizzle<BKB>(frag_row_b, (lane >> 3) & 1) * 16;
    auto read_a = [&](int buffer, int slot, int k_step, int mi) {
        ldmatrix_x4(frag_a[buffer], smem + slot * C::kSlot +
                                        (frag_offset_a ^ uint32_t(k_step << 5)) + mi * 16 * BKA);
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

    int tile = blockIdx.x;
    int m0, n0;
    tile_origin(tile, m0, n0);
    const int8_t* load_a = aim_a(m0);
    const int8_t* load_b = aim_b(n0);
    load_epilogue_inputs(m0, n0);  // joins the first copy group
    copy_a(0, load_a, origin_a(0, false));
    copy_b(0, load_b, origin_b(0, false));
    cp_async_commit();
    cp_async_wait<0>();
    __syncthreads();

    // A persistent block alternates the K direction over its consecutive tiles and draws its
    // next tile from a per-layer ticket counter (see the 128 x 256 kernel).
    bool backwards = false;
    __shared__ int shared_next_tile;
    if (blockIdx.x == 0 && thread == 0)
        args.tile_counters[(args.layer + 1) % PRODUCTION_LAYERS] = 0;
    while (true) {
        if (thread == 0)
            shared_next_tile = int(gridDim.x) + int(atomicAdd(args.tile_counters + args.layer, 1U));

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
        int next_m0 = 0, next_n0 = 0;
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
                if (sa == 0) {
                    if (!final_super || step / C::kStepsA + 1 < C::kRatioA) {
                        copy_a((ka + 1) & 1, load_a, origin_a(ka + 1, backwards));
                    } else if (has_next) {
                        // every thread used this tile's inputs for its terms barriers ago
                        copy_a(0, next_load_a, origin_a(0, !backwards));
                        load_epilogue_inputs(next_m0, next_n0);
                    }
                }
                if (sb == 0) {
                    if (!final_super || step / C::kStepsB + 1 < C::kRatioB) {
                        copy_b((kb + 1) & 1, load_b, origin_b(kb + 1, backwards));
                    } else if (has_next) {
                        copy_b(0, next_load_b, origin_b(0, !backwards));
                    }
                }
                if (sa == 0 || sb == 0) cp_async_commit();

                const bool tile_end = final_super && step == C::kStepsSuper - 1;
                // slots and k-steps of the k-step after this one
                const int next_slot_a = (last_a ? ka + 1 : ka) & 1;
                const int next_slot_b = (last_b ? kb + 1 : kb) & 1;
#pragma unroll
                for (int mi = 0; mi < C::kMmaM; ++mi) {
                    const bool last_row = mi == C::kMmaM - 1;
                    if (!last_row) {
                        read_a((mi + 1) & 1, ka & 1, sa, mi + 1);
                    } else {
                        if (last_a || last_b) {
                            // The next k-tile must be resident before its first fragments are
                            // read; this barrier also retires every read of the slot refilled
                            // next.
                            cp_async_wait<0>();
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
            next_load_a = aim_a(next_m0);
            next_load_b = aim_b(next_n0);
        }
        super_tile(C::kSupers - 1, std::true_type{});

        // ---- epilogue ----
        // Slot 1 and the extension are free; slot 0 holds the next tile's first k-tiles.
        const int first_nonce = m0 / NONCE_ROWS;

        // Limb recombination in registers, then mask, cube, next limbs (as the 128 x 256
        // kernel). Accumulator element e of an m16n8 tile: rows g (e0,e1) and g+8 (e2,e3),
        // columns 2*tig + {0,1}. Row g = 4*cell + limb, limb j = g & 3.
        const int limb = (lane >> 2) & 3;
        const int tig = lane & 3;
        const int high = (lane >> 3) & 1;  // limb bit 1 -> partner lane ^ 8
        const int low = (lane >> 2) & 1;   // limb bit 0 -> partner lane ^ 4
        const int32_t own_weight = LIMB_WEIGHT[limb];
        const int32_t pair_weight = LIMB_WEIGHT[limb ^ 2];
        constexpr uint32_t full = 0xffffffffU;
        constexpr uint64_t dot_bias = uint64_t(KOALA_BEAR_MODULUS) << 29;
        constexpr int chunks_per_row = BN / 16;
        auto staged_offset = [](int row, int column) {
            return row * BN + ((((column >> 4) ^ row) & (chunks_per_row - 1)) << 4) + (column & 15);
        };
        const uint32_t select_a = (lane & 1) ? 0x3276U : 0x5410U;
        const uint32_t select_b = low ? 0x3715U : 0x6240U;
        const int store_limb = 2 * (lane & 1) + low;
        const int store_column = warp_n * C::kWarpN + 4 * ((lane >> 1) & 1);  // + ni * 8
        static_assert(C::kWarpN % 16 == 0 && C::kWarpN <= 64 && chunks_per_row >= 4,
                      "staging chunk arithmetic");
        const int store_row = 4 * ((warp_m * C::kWarpM) / 4 + high * 2 + (lane >> 4)) + store_limb;
        const int store_base = staged_offset(store_row, store_column);

#pragma unroll
        for (int mi = 0; mi < C::kMmaM; ++mi) {
            // the 16 limb rows of an MMA block belong to one nonce
            const int set = (m0 + warp_m * C::kWarpM + mi * 16) / NONCE_ROWS - first_nonce;
            const uint32_t nonce = uint32_t(first_nonce + set);
            // after the reduce-scatter this lane owns cell (high ? 2 : 0) + (lane >> 4)
            const int local_cell = (warp_m * C::kWarpM + mi * 16) / 4 + high * 2 + (lane >> 4);
            const uint32_t row = (uint32_t(m0) / 4 + uint32_t(local_cell)) % PRODUCTION_ROWS;
            const uint32_t row_term = row_terms[local_cell];
            const uint32_t* terms = column_terms + set * BN + warp_n * C::kWarpN + 2 * tig + low;

#pragma unroll
            for (int ni = 0; ni < C::kMmaN; ++ni) {
                const int32_t* e = acc[mi][ni];
                const int32_t keep0 = high ? e[2] : e[0];
                const int32_t keep1 = high ? e[3] : e[1];
                const int32_t give0 = high ? e[0] : e[2];
                const int32_t give1 = high ? e[1] : e[3];
                const int32_t got0 = __shfl_xor_sync(full, give0, 8);
                const int32_t got1 = __shfl_xor_sync(full, give1, 8);
                // this lane finishes column 2 tig + low and hands the other column to lane ^ 4
                const int64_t keep = mad_wide(low ? keep1 : keep0, own_weight,
                                              mad_wide(low ? got1 : got0, pair_weight, 0));
                const int64_t give = mad_wide(low ? keep0 : keep1, own_weight,
                                              mad_wide(low ? got0 : got1, pair_weight, 0));
                const int64_t got = __shfl_xor_sync(full, give, 4);

                const int local_column = warp_n * C::kWarpN + ni * 8 + 2 * tig + low;
                const uint64_t dot = uint64_t(keep + got) + dot_bias + (row_term + terms[ni * 8]);
                const uint32_t y = mont_reduce(dot);
                const uint32_t value = mont_mul(mont_mul(y, y), y);
                if (args.activations_out != nullptr) {
                    args.activations_out[size_t(nonce) * LANE_CELLS + size_t(row) * DIM +
                                         uint32_t(n0 + local_column)] = value;
                }
                // limb bytes are (byte - 128) as int8 == byte ^ 0x80
                uint32_t word = value ^ 0x80808080U;
                word = __byte_perm(word, __shfl_xor_sync(full, word, 1), select_a);
                word = __byte_perm(word, __shfl_xor_sync(full, word, 4), select_b);
                *reinterpret_cast<uint32_t*>(staged + (store_base ^ ((ni >> 1) << 4)) +
                                             mi * 16 * BN + (ni & 1) * 8) = word;
            }
        }
        __syncthreads();
        // limb row r of this tile is global row m0 + r of the (interleaved) next-layer limbs
#pragma unroll
        for (int it = 0; it < BM * chunks_per_row / C::kThreads; ++it) {
            const int index = thread + it * C::kThreads;
            const int r = index / chunks_per_row;
            const int chunk = index % chunks_per_row;
            *reinterpret_cast<int4*>(args.limbs_out + size_t(m0 + r) * DIM + n0 + chunk * 16) =
                *reinterpret_cast<const int4*>(staged + staged_offset(r, chunk * 16));
        }
        if (!has_next) break;
        __syncthreads();  // the staging area is read out before the next tile refills slot 1
        tile = next_tile;
        backwards = !backwards;
        m0 = next_m0;
        n0 = next_n0;
        load_a = next_load_a;
        load_b = next_load_b;
    }
#endif
}

template <int BM, int BN, int BKA, int BKB, int WARPS_M, int WARPS_N, int GROUP_M>
void launch_config(const LayerArgs& args) {
    using C = Config<BM, BN, BKA, BKB, WARPS_M, WARPS_N, GROUP_M>;
    auto kernel =
        wide_layer_kernel<BM, BN, BKA, BKB, WARPS_M, WARPS_N, GROUP_M>;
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
    const int tiles = static_cast<int>(args.m_rows / BM) * static_cast<int>(DIM / BN);
    LayerArgs launch = args;
    launch.tile_counters = counters;
    kernel<<<std::min(tiles, resident), C::kThreads, C::kSmemBytes>>>(launch);
}

// The wide configuration continues the numbering of FFM_FUSED_CONFIGS (CMFD_FUSED=<n>).
constexpr int WIDE_CONFIG = 17;
constexpr uint32_t WIDE_ROWS = 192;  // its BM
constexpr int NARROW_FALLBACK = 13;  // batches whose rows 192 does not divide

inline bool config_exists(int config) { return config == WIDE_CONFIG; }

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

// Measured on two cards only, batch 33: RTX 4070 Ti SUPER at a 230 W limit, 40.8 FW/s with the
// wide configuration against 39.2 with configuration 13; RTX 4090 at its 450 W limit, 87.6
// against 83.9. Every other card keeps the default it had. The 4090 name is matched whole, so
// the RTX 4090 D and the laptop RTX 4090 (other chips) are not included.
inline int default_config(const cudaDeviceProp& properties, int narrow_default) {
    const bool measured_card = std::strstr(properties.name, "4070 Ti SUPER") != nullptr ||
                               std::strcmp(properties.name, "NVIDIA GeForce RTX 4090") == 0;
    return measured_card && narrow_default == NARROW_FALLBACK ? WIDE_CONFIG : narrow_default;
}

}  // namespace wide
