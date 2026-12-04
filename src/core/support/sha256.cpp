#include "support/sha256.hpp"

#include <cstdio>
#include <cstring>

namespace ghostlock::support {
    namespace {
        constexpr std::array<uint32_t, 64> kRoundConstants = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
            0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
            0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
            0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
            0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
            0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
            0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
            0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
            0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
        };

        [[nodiscard]] constexpr uint32_t rotate_right(uint32_t value,
                                                      uint32_t bits) noexcept {
            return (value >> bits) | (value << (32U - bits));
        }

        void transform(Sha256State *state, const uint8_t *block) noexcept {
            uint32_t words[64];
            for (uint32_t index = 0; index < 16; ++index) {
                const uint8_t *p = block + index * 4U;
                words[index] = (static_cast<uint32_t>(p[0]) << 24U) |
                               (static_cast<uint32_t>(p[1]) << 16U) |
                               (static_cast<uint32_t>(p[2]) << 8U) |
                               static_cast<uint32_t>(p[3]);
            }
            for (uint32_t index = 16; index < 64; ++index) {
                const uint32_t s0 = rotate_right(words[index - 15], 7U) ^
                                    rotate_right(words[index - 15], 18U) ^
                                    (words[index - 15] >> 3U);
                const uint32_t s1 = rotate_right(words[index - 2], 17U) ^
                                    rotate_right(words[index - 2], 19U) ^
                                    (words[index - 2] >> 10U);
                words[index] = words[index - 16] + s0 + words[index - 7] + s1;
            }

            uint32_t a = state->state[0];
            uint32_t b = state->state[1];
            uint32_t c = state->state[2];
            uint32_t d = state->state[3];
            uint32_t e = state->state[4];
            uint32_t f = state->state[5];
            uint32_t g = state->state[6];
            uint32_t h = state->state[7];

            for (uint32_t index = 0; index < 64; ++index) {
                const uint32_t s1 = rotate_right(e, 6U) ^ rotate_right(e, 11U) ^
                                    rotate_right(e, 25U);
                const uint32_t choose = (e & f) ^ (~e & g);
                const uint32_t temp1 = h + s1 + choose + kRoundConstants[index] +
                                       words[index];
                const uint32_t s0 = rotate_right(a, 2U) ^ rotate_right(a, 13U) ^
                                    rotate_right(a, 22U);
                const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
                const uint32_t temp2 = s0 + majority;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state->state[0] += a;
            state->state[1] += b;
            state->state[2] += c;
            state->state[3] += d;
            state->state[4] += e;
            state->state[5] += f;
            state->state[6] += g;
            state->state[7] += h;
        }

        constexpr char kHexDigits[] = "0123456789abcdef";
    } // namespace

    void sha256_init(Sha256State *state) noexcept {
        static constexpr std::array<uint32_t, 8> kInitial = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
        };
        state->state = kInitial;
        state->block.fill(0);
        state->total_bytes = 0;
        state->block_used = 0;
    }

    void sha256_update(Sha256State *state, const void *data, size_t size) noexcept {
        const auto *bytes = static_cast<const uint8_t *>(data);
        state->total_bytes += size;
        while (size > 0) {
            const size_t room = state->block.size() - state->block_used;
            const size_t take = size < room ? size : room;
            std::memcpy(state->block.data() + state->block_used, bytes, take);
            state->block_used += static_cast<uint32_t>(take);
            bytes += take;
            size -= take;
            if (state->block_used == state->block.size()) {
                transform(state, state->block.data());
                state->block_used = 0;
            }
        }
    }

    std::array<uint8_t, 32> sha256_final(Sha256State *state) noexcept {
        const uint64_t bit_length = state->total_bytes * 8U;
        state->block[state->block_used++] = 0x80U;
        if (state->block_used > 56U) {
            while (state->block_used < state->block.size()) {
                state->block[state->block_used++] = 0;
            }
            transform(state, state->block.data());
            state->block_used = 0;
        }
        while (state->block_used < 56U) {
            state->block[state->block_used++] = 0;
        }
        for (uint32_t index = 0; index < 8; ++index) {
            state->block[56U + index] =
                    static_cast<uint8_t>((bit_length >> (56U - index * 8U)) & 0xffU);
        }
        transform(state, state->block.data());

        std::array<uint8_t, 32> digest{};
        for (uint32_t index = 0; index < 8; ++index) {
            digest[index * 4U] =
                    static_cast<uint8_t>((state->state[index] >> 24U) & 0xffU);
            digest[index * 4U + 1U] =
                    static_cast<uint8_t>((state->state[index] >> 16U) & 0xffU);
            digest[index * 4U + 2U] =
                    static_cast<uint8_t>((state->state[index] >> 8U) & 0xffU);
            digest[index * 4U + 3U] =
                    static_cast<uint8_t>(state->state[index] & 0xffU);
        }
        return digest;
    }

    std::array<uint8_t, 32> sha256_digest(const void *data, size_t size) noexcept {
        Sha256State state;
        sha256_init(&state);
        sha256_update(&state, data, size);
        return sha256_final(&state);
    }

    std::string sha256_hex(const std::array<uint8_t, 32> &digest) {
        std::string hex;
        hex.resize(digest.size() * 2U);
        for (size_t index = 0; index < digest.size(); ++index) {
            hex[index * 2U] = kHexDigits[digest[index] >> 4U];
            hex[index * 2U + 1U] = kHexDigits[digest[index] & 0x0fU];
        }
        return hex;
    }

    std::string sha256_hex(std::string_view data) {
        return sha256_hex(sha256_digest(data.data(), data.size()));
    }

    bool sha256_file_hex(const char *path, std::string *hex) {
        std::FILE *file = std::fopen(path, "re");
        if (file == nullptr) return false;
        Sha256State state;
        sha256_init(&state);
        std::array<uint8_t, 64 * 1024> buffer{};
        bool ok = true;
        for (;;) {
            const size_t count = std::fread(buffer.data(), 1, buffer.size(), file);
            if (count > 0) {
                sha256_update(&state, buffer.data(), count);
                continue;
            }
            if (std::ferror(file) != 0) ok = false;
            break;
        }
        std::fclose(file);
        if (!ok) return false;
        *hex = sha256_hex(sha256_final(&state));
        return true;
    }

    bool sha256_hex_is_valid(std::string_view hex) noexcept {
        if (hex.size() != 64U) return false;
        for (const char c : hex) {
            const bool digit = c >= '0' && c <= '9';
            const bool lower = c >= 'a' && c <= 'f';
            if (!digit && !lower) return false;
        }
        return true;
    }
} // namespace ghostlock::support
