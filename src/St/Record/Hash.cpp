/**
 * @file Hash.cpp
 * @brief High-performance standalone BLAKE3 hash and KDF implementation.
 */

#include "../../../include/St/Record/Hash.hpp"
#include <string.h>

namespace Record {

// ---------------------------------------------------------------------------
// BLAKE3 Constants and Enums
// ---------------------------------------------------------------------------

static const u32 BLAKE3_IV[8] = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

enum Blake3Flags : u32 {
    CHUNK_START         = 1 << 0,
    CHUNK_END           = 1 << 1,
    PARENT              = 1 << 2,
    ROOT                = 1 << 3,
    KEYED_HASH          = 1 << 4,
    DERIVE_KEY_CONTEXT  = 1 << 5,
    DERIVE_KEY_MATERIAL = 1 << 6
};

static const u8 MSG_PERMUTATION[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static inline void g(u32 &a, u32 &b, u32 &c, u32 &d, u32 x, u32 y) {
    a = a + b + x;
    d = ROTR32(d ^ a, 16);
    c = c + d;
    b = ROTR32(b ^ c, 12);
    a = a + b + y;
    d = ROTR32(d ^ a, 8);
    c = c + d;
    b = ROTR32(b ^ c, 7);
}

static inline void round_fn(u32 state[16], const u32 m[16]) {
    g(state[0], state[4], state[8],  state[12], m[0], m[1]);
    g(state[1], state[5], state[9],  state[13], m[2], m[3]);
    g(state[2], state[6], state[10], state[14], m[4], m[5]);
    g(state[3], state[7], state[11], state[15], m[6], m[7]);

    g(state[0], state[5], state[10], state[15], m[8],  m[9]);
    g(state[1], state[6], state[11], state[12], m[10], m[11]);
    g(state[2], state[7], state[8],  state[13], m[12], m[13]);
    g(state[3], state[4], state[9],  state[14], m[14], m[15]);
}

static inline void compress_pre(u32 state[16], const u32 cv[8], const u32 block[16],
                                u32 block_len, u64 counter, u32 flags) {
    for (int i = 0; i < 8; ++i) state[i] = cv[i];
    state[8]  = BLAKE3_IV[0];
    state[9]  = BLAKE3_IV[1];
    state[10] = BLAKE3_IV[2];
    state[11] = BLAKE3_IV[3];
    state[12] = (u32)(counter & 0xFFFFFFFF);
    state[13] = (u32)(counter >> 32);
    state[14] = block_len;
    state[15] = flags;

    u32 m[16];
    for (int i = 0; i < 16; ++i) m[i] = block[i];

    for (int r = 0; r < 7; ++r) {
        round_fn(state, m);
        if (r < 6) {
            u32 next_m[16];
            for (int i = 0; i < 16; ++i) {
                next_m[i] = m[MSG_PERMUTATION[i]];
            }
            for (int i = 0; i < 16; ++i) {
                m[i] = next_m[i];
            }
        }
    }
}

static inline void compress_in_place(u32 cv[8], const u32 block[16], u32 block_len,
                                     u64 counter, u32 flags) {
    u32 state[16];
    compress_pre(state, cv, block, block_len, counter, flags);
    for (int i = 0; i < 8; ++i) {
        cv[i] = state[i] ^ state[i + 8];
    }
}

static inline void compress_xof(const u32 cv[8], const u32 block[16], u32 block_len,
                                u64 counter, u32 flags, u8 out[64]) {
    u32 state[16];
    compress_pre(state, cv, block, block_len, counter, flags);
    for (int i = 0; i < 8; ++i) {
        u32 w = state[i] ^ state[i + 8];
        out[i * 4 + 0] = (u8)(w & 0xFF);
        out[i * 4 + 1] = (u8)((w >> 8) & 0xFF);
        out[i * 4 + 2] = (u8)((w >> 16) & 0xFF);
        out[i * 4 + 3] = (u8)((w >> 24) & 0xFF);
    }
    for (int i = 0; i < 8; ++i) {
        u32 w = state[i + 8] ^ cv[i];
        out[(i + 8) * 4 + 0] = (u8)(w & 0xFF);
        out[(i + 8) * 4 + 1] = (u8)((w >> 8) & 0xFF);
        out[(i + 8) * 4 + 2] = (u8)((w >> 16) & 0xFF);
        out[(i + 8) * 4 + 3] = (u8)((w >> 24) & 0xFF);
    }
}

static inline u32 load32_le(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void load_block(const u8 *input, usz len, u32 block[16]) {
    for (int i = 0; i < 16; ++i) block[i] = 0;
    usz words = len / 4;
    for (usz i = 0; i < words; ++i) {
        block[i] = load32_le(input + i * 4);
    }
    usz remainder = len % 4;
    if (remainder > 0) {
        u32 last_word = 0;
        const u8 *rem_p = input + words * 4;
        for (usz i = 0; i < remainder; ++i) {
            last_word |= ((u32)rem_p[i]) << (i * 8);
        }
        block[words] = last_word;
    }
}

static inline usz left_subtree_len(usz input_len) {
    usz full_chunks = (input_len - 1) / 1024;
    usz p = 1;
    while ((p << 1) <= full_chunks) {
        p <<= 1;
    }
    return p * 1024;
}

// ---------------------------------------------------------------------------
// Chunk and Subtree Hashing
// ---------------------------------------------------------------------------

static void hash_chunk(const u8 *input, usz len, const u32 key[8], u64 chunk_counter,
                       u32 flags, bool is_root, u8 *out, usz out_len) {
    u32 cv[8];
    for (int i = 0; i < 8; ++i) cv[i] = key[i];

    usz num_blocks = (len == 0) ? 1 : ((len + 63) / 64);
    for (usz b = 0; b < num_blocks; ++b) {
        u32 block[16];
        usz block_offset = b * 64;
        usz cur_block_len = (len == 0) ? 0 : ((b == num_blocks - 1) ? (len - block_offset) : 64);
        load_block(input + block_offset, cur_block_len, block);

        u32 block_flags = flags;
        if (b == 0) block_flags |= CHUNK_START;
        if (b == num_blocks - 1) {
            block_flags |= CHUNK_END;
            if (is_root) {
                block_flags |= ROOT;
                u64 output_counter = 0;
                usz written = 0;
                while (written < out_len) {
                    u8 xof[64];
                    compress_xof(cv, block, (u32)cur_block_len, output_counter, block_flags, xof);
                    usz to_copy = (out_len - written < 64) ? (out_len - written) : 64;
                    memcpy(out + written, xof, to_copy);
                    written += to_copy;
                    output_counter++;
                }
                return;
            }
        }
        compress_in_place(cv, block, (u32)cur_block_len, chunk_counter, block_flags);
    }

    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = (u8)(cv[i] & 0xFF);
        out[i * 4 + 1] = (u8)((cv[i] >> 8) & 0xFF);
        out[i * 4 + 2] = (u8)((cv[i] >> 16) & 0xFF);
        out[i * 4 + 3] = (u8)((cv[i] >> 24) & 0xFF);
    }
}

static void hash_subtree(const u8 *input, usz len, const u32 key[8], u64 chunk_counter,
                         u32 flags, bool is_root, u8 *out, usz out_len) {
    if (len <= 1024) {
        hash_chunk(input, len, key, chunk_counter, flags, is_root, out, out_len);
        return;
    }

    usz left_len = left_subtree_len(len);
    usz right_len = len - left_len;
    u64 right_chunk_counter = chunk_counter + (u64)(left_len / 1024);

    u8 left_cv[32];
    u8 right_cv[32];

    hash_subtree(input, left_len, key, chunk_counter, flags, false, left_cv, 32);
    hash_subtree(input + left_len, right_len, key, right_chunk_counter, flags, false, right_cv, 32);

    u32 parent_block[16];
    for (int i = 0; i < 8; ++i) parent_block[i] = load32_le(left_cv + i * 4);
    for (int i = 0; i < 8; ++i) parent_block[8 + i] = load32_le(right_cv + i * 4);

    u32 parent_flags = flags | PARENT;
    if (is_root) {
        parent_flags |= ROOT;
        u64 output_counter = 0;
        usz written = 0;
        while (written < out_len) {
            u8 xof[64];
            compress_xof(key, parent_block, 64, output_counter, parent_flags, xof);
            usz to_copy = (out_len - written < 64) ? (out_len - written) : 64;
            memcpy(out + written, xof, to_copy);
            written += to_copy;
            output_counter++;
        }
    } else {
        u32 cv[8];
        for (int i = 0; i < 8; ++i) cv[i] = key[i];
        compress_in_place(cv, parent_block, 64, 0, parent_flags);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = (u8)(cv[i] & 0xFF);
            out[i * 4 + 1] = (u8)((cv[i] >> 8) & 0xFF);
            out[i * 4 + 2] = (u8)((cv[i] >> 16) & 0xFF);
            out[i * 4 + 3] = (u8)((cv[i] >> 24) & 0xFF);
        }
    }
}

// Dynamic context used for tree calculation when payload > 1 KiB
struct Blake3TreeContext {
    u32 key[8];
    u32 flags;
    u64 chunk_counter;

    Blake3TreeContext(const u32 k[8], u32 f, u64 c) : flags(f), chunk_counter(c) {
        for (int i = 0; i < 8; ++i) key[i] = k[i];
    }
};

static void blake3_dispatch(const u8 *input, usz length, const u32 key[8], u32 flags,
                            u8 *out, usz out_len) {
    if (length <= 1024) {
        // Zero static slots, zero dynamic allocation for <= 1 KiB payloads
        hash_chunk(input, length, key, 0, flags, true, out, out_len);
    } else {
        // Dynamic auto-allocation for payloads > 1 KiB
        Blake3TreeContext *ctx = new Blake3TreeContext(key, flags, 0);
        hash_subtree(input, length, ctx->key, ctx->chunk_counter, ctx->flags, true, out, out_len);
        delete ctx;
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

void hash(const char *input, usz length, usz outputPtr, usz outputLength) {
    if (outputLength == 0 || outputPtr == 0) return;
    const u8 *in_p = (const u8 *)input;
    u8 *out_p = (u8 *)outputPtr;
    blake3_dispatch(in_p, length, BLAKE3_IV, 0, out_p, outputLength);
}

String hash(const String &input, usz outputLength) {
    if (outputLength == 0) return String();
    String res(outputLength, 0);
    hash((const char *)input.data(), input.size(), (usz)res.data(), outputLength);
    return res;
}

String kdf(const String &input, u64 salt, const String &domain, usz outputLength) {
    // Stage 1: Context key derivation
    u8 context_key_bytes[32];
    blake3_dispatch((const u8 *)domain.data(), domain.size(), BLAKE3_IV, DERIVE_KEY_CONTEXT,
                    context_key_bytes, 32);

    u32 context_key[8];
    for (int i = 0; i < 8; ++i) {
        context_key[i] = load32_le(context_key_bytes + i * 4);
    }

    // Stage 2: Key material derivation
    String material;
    if (salt != 0) {
        for (int i = 0; i < 8; ++i) {
            material.push((u8)((salt >> (i * 8)) & 0xFF));
        }
    }
    material += input;

    if (outputLength == 0) return String();
    String res(outputLength, 0);
    blake3_dispatch((const u8 *)material.data(), material.size(), context_key,
                    DERIVE_KEY_MATERIAL, (u8 *)res.data(), outputLength);
    return res;
}


#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define Ch(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define Maj(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define Sigma0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define Sigma1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define sigma0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define sigma1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

const u32 SHA256::K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

SHA256::SHA256() {
    state[0] = 0x6a09e667;
    state[1] = 0xbb67ae85;
    state[2] = 0x3c6ef372;
    state[3] = 0xa54ff53a;
    state[4] = 0x510e527f;
    state[5] = 0x9b05688c;
    state[6] = 0x1f83d9ab;
    state[7] = 0x5be0cd19;
    count = 0;
}

static inline u32 read32BE(const u8* p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static inline void write32BE(u8* p, u32 v) {
    p[0] = (u8)(v >> 24);
    p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);
    p[3] = (u8)v;
}

void SHA256::transform(const u8 block[64]) {
    u32 w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = read32BE(block + i * 4);
    }
    for (int i = 16; i < 64; i++) {
        w[i] = sigma1(w[i - 2]) + w[i - 7] + sigma0(w[i - 15]) + w[i - 16];
    }

    u32 a = state[0];
    u32 b = state[1];
    u32 c = state[2];
    u32 d = state[3];
    u32 e = state[4];
    u32 f = state[5];
    u32 g = state[6];
    u32 h = state[7];

    for (int i = 0; i < 64; i++) {
        u32 t1 = h + Sigma1(e) + Ch(e, f, g) + K[i] + w[i];
        u32 t2 = Sigma0(a) + Maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void SHA256::update(const void* data, usz len) {
    const u8* p = (const u8*)data;
    usz bufferIdx = (count / 8) % BlockSize;
    count += (u64)len * 8;

    usz partLen = BlockSize - bufferIdx;
    usz i = 0;

    if (len >= partLen) {
        for (usz j = 0; j < partLen; ++j) buffer[bufferIdx + j] = p[j];
        transform(buffer);
        for (i = partLen; i + BlockSize <= len; i += BlockSize) {
            transform(p + i);
        }
        bufferIdx = 0;
    }

    for (usz j = 0; j < len - i; ++j) buffer[bufferIdx + j] = p[i + j];
}

void SHA256::update(const String& str) {
    update(str.data(), str.length());
}

void SHA256::final(u8 digest[DigestSize]) {
    u8 finalCount[8];
    for (int i = 0; i < 8; i++) {
        finalCount[i] = (u8)((count >> ((7 - i) * 8)) & 0xff);
    }

    u8 pad[64];
    pad[0] = 0x80;
    for (int i = 1; i < 64; ++i) pad[i] = 0;

    usz bufferIdx = (count / 8) % BlockSize;
    usz padLen = (bufferIdx < 56) ? (56 - bufferIdx) : (120 - bufferIdx);
    update(pad, padLen);
    update(finalCount, 8);

    for (int i = 0; i < 8; i++) {
        write32BE(digest + i * 4, state[i]);
    }
}

String SHA256::final() {
    u8 digest[DigestSize];
    final(digest);
    String res;
    res.pushEach(digest, DigestSize);
    return res;
}

String SHA256::hash(const String& input) {
    SHA256 ctx;
    ctx.update(input);
    return ctx.final();
}

String SHA256::hash(const void* data, usz len) {
    SHA256 ctx;
    ctx.update(data, len);
    return ctx.final();
}

void SHA256::hash(const void* data, usz len, u8 digest[DigestSize]) {
    SHA256 ctx;
    ctx.update(data, len);
    ctx.final(digest);
}

/**
 * @file SHA512.cpp
 * @brief High-performance standalone implementation of SHA-512.
 */




const u64 SHA512::K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline u64 rotr64(u64 x, unsigned int n) {
    return (x >> n) | (x << (64 - n));
}

static inline u64 load64_be(const u8* p) {
    return ((u64)p[0] << 56) | ((u64)p[1] << 48) | ((u64)p[2] << 40) | ((u64)p[3] << 32) |
           ((u64)p[4] << 24) | ((u64)p[5] << 16) | ((u64)p[6] << 8)  | (u64)p[7];
}

static inline void store64_be(u8* p, u64 v) {
    p[0] = (u8)(v >> 56);
    p[1] = (u8)(v >> 48);
    p[2] = (u8)(v >> 40);
    p[3] = (u8)(v >> 32);
    p[4] = (u8)(v >> 24);
    p[5] = (u8)(v >> 16);
    p[6] = (u8)(v >> 8);
    p[7] = (u8)v;
}

static inline u64 Ch512(u64 x, u64 y, u64 z)  { return (x & y) ^ (~x & z); }
static inline u64 Maj512(u64 x, u64 y, u64 z) { return (x & y) ^ (x & z) ^ (y & z); }
static inline u64 Sigma0_512(u64 x)           { return rotr64(x, 28) ^ rotr64(x, 34) ^ rotr64(x, 39); }
static inline u64 Sigma1_512(u64 x)           { return rotr64(x, 14) ^ rotr64(x, 18) ^ rotr64(x, 41); }
static inline u64 sigma0_512(u64 x)           { return rotr64(x, 1) ^ rotr64(x, 8) ^ (x >> 7); }
static inline u64 sigma1_512(u64 x)           { return rotr64(x, 19) ^ rotr64(x, 61) ^ (x >> 6); }

SHA512::SHA512() {
    state[0] = 0x6a09e667f3bcc908ULL;
    state[1] = 0xbb67ae8584caa73bULL;
    state[2] = 0x3c6ef372fe94f82bULL;
    state[3] = 0xa54ff53a5f1d36f1ULL;
    state[4] = 0x510e527fade682d1ULL;
    state[5] = 0x9b05688c2b3e6c1fULL;
    state[6] = 0x1f83d9abfb41bd6bULL;
    state[7] = 0x5be0cd19137e2179ULL;
    count[0] = 0;
    count[1] = 0;
}

void SHA512::transform(const u8 block[128]) {
    u64 W[80];
    for (int i = 0; i < 16; ++i) {
        W[i] = load64_be(block + i * 8);
    }
    for (int i = 16; i < 80; ++i) {
        W[i] = sigma1_512(W[i - 2]) + W[i - 7] + sigma0_512(W[i - 15]) + W[i - 16];
    }

    u64 a = state[0], b = state[1], c = state[2], d = state[3];
    u64 e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 80; ++i) {
        u64 T1 = h + Sigma1_512(e) + Ch512(e, f, g) + K[i] + W[i];
        u64 T2 = Sigma0_512(a) + Maj512(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void SHA512::update(const void* data, usz len) {
    if (!data || len == 0) return;
    const u8* src = reinterpret_cast<const u8*>(data);

    u64 bitLen = static_cast<u64>(len) * 8;
    u64 oldLow = count[0];
    count[0] += bitLen;
    if (count[0] < oldLow) count[1]++;
    count[1] += (static_cast<u64>(len) >> 61);

    usz index = (oldLow >> 3) & 0x7f;
    usz partLen = 128 - index;

    usz i = 0;
    if (len >= partLen) {
        memcpy(&buffer[index], src, partLen);
        transform(buffer);
        for (i = partLen; i + 128 <= len; i += 128) {
            transform(src + i);
        }
        index = 0;
    }

    memcpy(&buffer[index], src + i, len - i);
}

void SHA512::update(const String& str) {
    update(str.data(), str.size());
}

void SHA512::final(u8 digest[64]) {
    u8 pad[128];
    memset(pad, 0, 128);
    pad[0] = 0x80;

    usz index = (count[0] >> 3) & 0x7f;
    usz padLen = (index < 112) ? (112 - index) : (240 - index);

    u64 bitsHigh = count[1];
    u64 bitsLow  = count[0];

    update(pad, padLen);

    u8 lenBytes[16];
    store64_be(lenBytes, bitsHigh);
    store64_be(lenBytes + 8, bitsLow);

    // Write final length directly to buffer and transform
    memcpy(&buffer[112], lenBytes, 16);
    transform(buffer);

    for (int i = 0; i < 8; ++i) {
        store64_be(digest + i * 8, state[i]);
    }
}

String SHA512::final() {
    u8 digest[64];
    final(digest);
    String out;
    for (int i = 0; i < 64; ++i) out.push(digest[i]);
    return out;
}

String SHA512::hash(const String& input) {
    return hash(input.data(), input.size());
}

String SHA512::hash(const void* data, usz len) {
    SHA512 ctx;
    ctx.update(data, len);
    return ctx.final();
}

void SHA512::hash(const void* data, usz len, u8 digest[64]) {
    SHA512 ctx;
    ctx.update(data, len);
    ctx.final(digest);
}




} // namespace Record
