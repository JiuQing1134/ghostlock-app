#ifndef GHOSTLOCK_SUPPORT_SHA256_HPP
#define GHOSTLOCK_SUPPORT_SHA256_HPP

/*
 * Small self-contained SHA-256 used by the CVE-2026-98260 preflight to verify
 * the staged asset tree against the fixed table also used by the app
 * (`app/src/main/kotlin/com/ghostlock/app/data/Cve98260Assets.kt` and
 * `app/src/main/assets/cve98260/ASSETS.md`).
 *
 * The exploit chain itself does not hash anything; this unit exists only so
 * the native launcher can fail fast on a corrupted or partially staged tree
 * before `run.sh` is entered. No external dependency and no allocation on the
 * hot path.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ghostlock::support {
    struct Sha256State final {
        std::array<uint32_t, 8> state{};
        std::array<uint8_t, 64> block{};
        uint64_t total_bytes = 0;
        uint32_t block_used = 0;
    };

    void sha256_init(Sha256State *state) noexcept;

    void sha256_update(Sha256State *state, const void *data, size_t size) noexcept;

    [[nodiscard]] std::array<uint8_t, 32> sha256_final(Sha256State *state) noexcept;

    [[nodiscard]] std::array<uint8_t, 32> sha256_digest(const void *data,
                                                        size_t size) noexcept;

    [[nodiscard]] std::string sha256_hex(std::string_view data);

    /* Reads the whole file in chunks; false only on an I/O error. */
    [[nodiscard]] bool sha256_file_hex(const char *path, std::string *hex);

    [[nodiscard]] std::string sha256_hex(const std::array<uint8_t, 32> &digest);

    [[nodiscard]] bool sha256_hex_is_valid(std::string_view hex) noexcept;
} // namespace ghostlock::support

#endif
