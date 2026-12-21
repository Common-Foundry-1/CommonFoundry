// Turing batch search. Uses the arithmetic and LayerArgs from the FreeForgeMiner
// kernels in fused_limb_layer.cuh and wide_limb_layer.cuh (MIT, Copyright (c)
// 2026 FreeForgeMiner contributors). See THIRD_PARTY_NOTICES.md.
#pragma once

// Included inside cmfd_v4_replay. One block computes 192 limb rows x 256
// columns using eight 96 x 64 warps. Each thread reduces and cubes its 192
// int32 sums in the same kernel, avoiding a global accumulator matrix.
namespace turing {

using fused::LayerArgs;
constexpr int CONFIG = 19;
constexpr int W = PRODUCTION_WIDTH;
constexpr int NONCE_ROWS = PRODUCTION_ROWS * 4;
constexpr int BM = 192, BN = 256, BK = 64;
constexpr int STAGE = (BM + BN) * BK;
constexpr int SHARED_BYTES = 2 * STAGE;
static_assert(W == 4096 && NONCE_ROWS == 512 && THREADS == 256);
static_assert(W / BK % 2 == 0 && 4 * (2 * BN + BM / 4) <= STAGE);

// A row of weights has 64 runs of 64 bytes. Within each group of 64
// rows, exchange the row and run indices, leaving each 64-byte run intact.
// Swapping the two 6-bit fields twice recovers the original CUTLASS layout.
// Each disjoint pair has just one writer, including across thread blocks.
__global__ void switch_weight_layout(uint4* weights) {
    const unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    const unsigned row = (i >> 8) & 63;
    const unsigned run = (i >> 2) & 63;
    if (row < run) {
        const unsigned j = i ^ ((row ^ run) << 8) ^ ((row ^ run) << 2);
        const uint4 a = weights[i], b = weights[j];
        weights[i] = b;
        weights[j] = a;
    }
}

inline void swap_weight_panels(int8_t* weights) {
    static_assert(PRODUCTION_WIDTH == 4096 && sizeof(uint4) == 16);
    constexpr size_t vectors = size_t(PRODUCTION_LAYERS) * PRODUCTION_WIDTH *
                               PRODUCTION_WIDTH / sizeof(uint4);
    static_assert(vectors % THREADS == 0 && vectors <= UINT32_MAX);
    switch_weight_layout<<<vectors / THREADS, THREADS>>>(reinterpret_cast<uint4*>(weights));
    cuda_check(cudaGetLastError(), "switch Turing weight layout");
}

// A is stored as [64-row group][16-column chunk][row in group][byte].
// Within each eight logical rows, put limb 0 of all eight rows first,
// then limb 1 of all eight rows, etc. Four adjacent MMA row fragments
// then hold the four partial sums of a cell in the same thread.
__device__ __forceinline__ int limb_offset(int row, int column) {
    return (row / 64) * (64 * W) + (column / 16) * (64 * 16) +
           (row % 64) * 16 + column % 16;
}

__global__ void initialize(const int8_t* base, int8_t* limbs, const uint32_t* coefficients) {
    const int i = blockIdx.x * blockDim.x + threadIdx.x;
    const int row = i / W, column = i % W;
    const int nonce = row / PRODUCTION_ROWS;
    const auto* c = coefficients + nonce * (PRODUCTION_LAYERS + 1) * MASK_COEFFICIENTS;
    const uint32_t mask = coordinate_mask(c, row % PRODUCTION_ROWS, column,
                                          fused::ROW_BITS, fused::COLUMN_BITS);
    const uint32_t value = fused::cube_of_dot(int64_t(base[i % fused::LANE_CELLS]) + mask);
    const int first = (row / 8) * 32 + row % 8;
#pragma unroll
    for (int j = 0; j < 4; ++j)
        limbs[limb_offset(first + 8 * j, column)] = int8_t(value >> (8 * j));
}

#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ == 750
__device__ __forceinline__ void read_four(uint32_t* d, uint32_t address) {
    asm volatile("ldmatrix.sync.aligned.m8n8.x4.shared.b16 {%0,%1,%2,%3}, [%4];"
                 : "=r"(d[0]), "=r"(d[1]), "=r"(d[2]), "=r"(d[3]) : "r"(address));
}

__device__ __forceinline__ void multiply(int32_t* sums, uint32_t a, uint32_t b) {
    // Unsigned A consumes the literal bytes. No centering or column-sum correction.
    asm volatile("mma.sync.aligned.m8n8k16.row.col.s32.u8.s8.s32 "
                 "{%0,%1}, {%2}, {%3}, {%0,%1};"
                 : "+r"(sums[0]), "+r"(sums[1]) : "r"(a), "r"(b));
}

__device__ __forceinline__ uint4 load_panel(const int8_t* p) {
    uint4 v;
    asm volatile("ld.global.cg.v4.u32 {%0,%1,%2,%3}, [%4];"
                 : "=r"(v.x), "=r"(v.y), "=r"(v.z), "=r"(v.w) : "l"(p));
    return v;
}

// Swizzle the four 16-byte chunks of a shared row. Eight rows of each
// ldmatrix instruction use distinct bank groups, even after permuting B.
__device__ __forceinline__ int offset_a(int row, int chunk) {
    return row * BK + 16 * (chunk ^ ((row >> 1) & 3));
}

__device__ __forceinline__ int offset_b(int row, int chunk) {
    return BM * BK + row * BK + 16 * (chunk ^ ((row >> 2) & 3));
}

// Include the coordinate mask in limb 0. Each partial sum, even with
// all 20 mask bytes, has magnitude <= 4096*255*128 + 20*255 < 2^27.
// Each limb weight is < 2^31, hence the weighted sum has magnitude
// < 2^60. Adding p*2^30 keeps the first reduction in [0,2^62).
// The existing limb weights include K with K^3 = R^5 (see fused::LIMB_K).
__device__ __forceinline__ uint32_t reduce_and_cube(int32_t x0, int32_t x1,
                                                    int32_t x2, int32_t x3) {
    constexpr int64_t bias = int64_t(KOALA_BEAR_MODULUS) << 30;
    int64_t dot = fused::mad_wide(x0, wide::kLimbWeight0, bias);
    dot = fused::mad_wide(x1, wide::kLimbWeight1, dot);
    dot = fused::mad_wide(x2, wide::kLimbWeight2, dot);
    dot = fused::mad_wide(x3, wide::kLimbWeight3, dot);
    const uint32_t y = fused::mont_reduce(uint64_t(dot));
    const uint32_t square = wide::mont_reduce_lazy(uint64_t(y) * y);
    return fused::mont_reduce(uint64_t(square) * y);
}

// Transpose four uint32s into four runs of four bytes. The 32 threads
// of a warp write a contiguous 128-byte span for each limb. The next
// limb is eight rows of 16 bytes away.
__device__ __forceinline__ void store_limbs(int8_t* dst, const uint32_t (&v)[4]) {
#pragma unroll
    for (int pair = 0; pair < 2; ++pair) {
        const unsigned select = pair == 0 ? 0x5140 : 0x7362;
        const uint32_t lo = __byte_perm(v[0], v[1], select);
        const uint32_t hi = __byte_perm(v[2], v[3], select);
        *reinterpret_cast<uint32_t*>(dst + pair * 256) = __byte_perm(lo, hi, 0x5410);
        *reinterpret_cast<uint32_t*>(dst + pair * 256 + 128) = __byte_perm(lo, hi, 0x7632);
    }
}
#endif

template <bool Final>
__global__ void __launch_bounds__(THREADS) layer(LayerArgs args) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ == 750
    extern __shared__ __align__(128) int8_t storage[];
    const int t = threadIdx.x, lane = t % 32, warp = t / 32;
    const int warp_m = (warp / 4) * 96, warp_n = (warp % 4) * 64;

    // Sweep the 16 column tiles with up to eight row tiles together for L2 reuse.
    // The last tile can overlap its predecessor. Move its start back into
    // bounds and discard the overlapping prefix on both output paths.
    constexpr int n_tiles = W / BN, group = 8;
    const int m_tiles = (int(args.m_rows) + BM - 1) / BM;
    const int first = int(blockIdx.x) / (n_tiles * group) * group;
    const int count = min(m_tiles - first, group);
    const int index = blockIdx.x % (n_tiles * group);
    const int start = (first + index % count) * BM;
    const int m0 = min(start, int(args.m_rows) - BM);
    const int n0 = (index / count) * BN;

    // A and B each move in contiguous 4 KiB panels. In A each vector
    // contains 16 columns for one of 64 rows. B has four vectors per row.
    const int8_t* ga = args.limbs_in + m0 * W + t * 16;
    const int8_t* gb = args.weights + n0 * W + t * 16;
    const int dst_a = offset_a(t % 64, t / 64);
    const int dst_b = offset_b(t / 4, t % 4);
    uint4 next_a[3], next_b[4];
    auto fetch_a = [&]() {
#pragma unroll
        for (int i = 0; i < 3; ++i) next_a[i] = load_panel(ga + i * 64 * W);
    };
    auto fetch_b = [&]() {
#pragma unroll
        for (int i = 0; i < 4; ++i) next_b[i] = load_panel(gb + i * 64 * W);
    };
    auto stage_a = [&](int slot) {
#pragma unroll
        for (int i = 0; i < 3; ++i)
            *reinterpret_cast<uint4*>(storage + slot + dst_a + i * 64 * BK) = next_a[i];
    };
    auto stage_b = [&](int slot) {
#pragma unroll
        for (int i = 0; i < 4; ++i)
            *reinterpret_cast<uint4*>(storage + slot + dst_b + i * 64 * BK) = next_b[i];
    };
    // Rotate bits 1..3 of each 32-column group so a pair of adjacent
    // MMA instructions gives each thread four adjacent output columns.
    const int b_row = warp_n + (lane & 17) + ((lane & 6) << 1) + ((lane & 8) >> 2);
    const uint32_t addr = fused::smem_addr(storage);
    const uint32_t src_a = offset_a(warp_m + lane, 0);
    const uint32_t src_b = offset_b(b_row, 0);
    uint32_t a[12], b[8];
    int32_t sums[12][8][2] = {};
    int slot = 0;
    fetch_a();
    fetch_b();
    stage_a(0);
    stage_b(0);
    __syncthreads();
#pragma unroll
    for (int m = 0; m < 12; m += 4) read_four(a + m, addr + src_a + m * 8 * BK);
#pragma unroll
    for (int n = 0; n < 8; n += 4) read_four(b + n, addr + src_b + n * 8 * BK);

    // Four K=16 steps per panel. On SM75 the next panel goes through
    // registers. Stagger its loads and stores across steps 0, 1 and 2.
    // Read the next four fragments as soon as their registers are free.
    auto compute = [&](bool last) {
#pragma unroll
        for (int k = 0; k < 4; ++k) {
            if (!last && k == 3) {
                // All warps have finished reading this slot, and filling the other.
                __syncthreads();
                slot = STAGE - slot;
            }
            if (!last && k == 0) fetch_a();
            if (!last && k == 1) {
                stage_a(STAGE - slot);
                fetch_b();
            }
            if (!last && k == 2) stage_b(STAGE - slot);
            const bool more = k != 3 || !last;
            const int next = ((k + 1) % 4) * 16;
#pragma unroll
            for (int m = 0; m < 12; ++m) {
#pragma unroll
                for (int j = 0; j < 8; ++j) {
                    const int n = (m & 1) ? 7 - j : j;
                    multiply(sums[m][n], a[m], b[n]);
                    if (more && m == 11 && j % 4 == 3)
                        read_four(b + (n & ~3), addr + slot + (src_b ^ next) + (n & ~3) * 8 * BK);
                }
                if (more && m % 4 == 3)
                    read_four(a + m - 3, addr + slot + (src_a ^ next) + (m - 3) * 8 * BK);
            }
        }
    };
#pragma unroll 1
    for (int k = 1; k < W / BK; ++k) {
        ga += 64 * BK;
        gb += 64 * BK;
        compute(false);
    }
    compute(true);

    // The final panel is in slot 1. The barrier before entering it freed
    // slot 0. A 192-row tile can span two nonces, each with its own mask.
    auto* columns = reinterpret_cast<uint32_t*>(storage);
    auto* rows = columns + 2 * BN;
    const int edge = min(NONCE_ROWS - m0 % NONCE_ROWS, BM);
    constexpr int stride = (PRODUCTION_LAYERS + 1) * MASK_COEFFICIENTS;
    const auto* c = args.coefficients + (m0 / NONCE_ROWS) * stride +
                    (args.layer + 1) * MASK_COEFFICIENTS;
#pragma unroll
    for (int i = t; i < 2 * BN; i += THREADS) {
        const auto* coeff = c + (i >= BN && edge < BM ? stride : 0);
        uint32_t value = 0;
#pragma unroll
        for (int bit = 0; bit < fused::COLUMN_BITS; ++bit)
            if (((n0 + i % BN) >> bit) & 1) value += coeff[1 + fused::ROW_BITS + bit];
        columns[i] = value;
    }
    if (t < BM / 4) {
        const auto* coeff = c + (4 * t >= edge ? stride : 0);
        uint32_t value = coeff[0];
#pragma unroll
        for (int bit = 0; bit < fused::ROW_BITS; ++bit)
            if (((m0 / 4 + t) >> bit) & 1) value += coeff[1 + bit];
        rows[t] = value;
    }
    __syncthreads();
#pragma unroll
    for (int m = 0; m < 12; m += 4) {
        const int row = warp_m / 4 + m * 2 + lane / 4;
        const uint32_t row_term = rows[row];
        const auto* column_terms = columns + (row * 4 >= edge ? BN : 0);
#pragma unroll
        for (int n = 0; n < 8; n += 2) {
            const int column = warp_n + (lane % 4) * 4 + n * 8;
            uint32_t values[4];
#pragma unroll
            for (int i = 0; i < 4; ++i) {
                const int j = n + i / 2, h = i % 2;
                const int32_t mask = int32_t(row_term + column_terms[column + i]);
                values[i] = reduce_and_cube(sums[m][j][h] + mask, sums[m + 1][j][h],
                                            sums[m + 2][j][h], sums[m + 3][j][h]);
            }
            if (row * 4 < start - m0) continue;
            if constexpr (Final) {
                auto* dst = args.activations_out + (m0 / 4 + row) * W + n0 + column;
                *reinterpret_cast<uint4*>(dst) = make_uint4(values[0], values[1], values[2], values[3]);
            } else {
                const int limb = warp_m + m * 8 + lane / 4;
                store_limbs(args.limbs_out + m0 * W + limb_offset(limb, n0 + column), values);
            }
        }
    }
#endif
}

inline bool available(const cudaDeviceProp& properties) {
    if (properties.major != 7 || properties.minor != 5 ||
        properties.sharedMemPerBlockOptin < SHARED_BYTES) return false;
    cudaFuncAttributes attributes{};
    return cudaFuncGetAttributes(&attributes, layer<false>) == cudaSuccess &&
           attributes.ptxVersion == 75;
}

inline void launch_layer(const LayerArgs& args) {
    static const bool configured = [] {
        for (auto kernel : {layer<false>, layer<true>}) {
            cuda_check(cudaFuncSetAttribute(kernel, cudaFuncAttributeMaxDynamicSharedMemorySize,
                                            SHARED_BYTES), "configure Turing shared memory");
        }
        return true;
    }();
    (void)configured;
    const int blocks = ((args.m_rows + BM - 1) / BM) * (W / BN);
    auto kernel = args.activations_out ? layer<true> : layer<false>;
    kernel<<<blocks, THREADS, SHARED_BYTES>>>(args);
}

}  // namespace turing
