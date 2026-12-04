#ifndef GHOSTLOCK_CVE2026_98260_BACKEND_HPP
#define GHOSTLOCK_CVE2026_98260_BACKEND_HPP

#include "profile/model.h"
#include "route/backend_policy.hpp"
#include "route/component_catalog.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace ghostlock::session::backend {
    /* cve_2026_98260 whole-chain backend. The verified CVE-2026-98260 native
     * (magicroot / libmagicroot.so / run.sh / root_stage.sh + the release's
     * ko-syms table) is staged by the app into `<GHOSTLOCK_HOME>/cve98260/`;
     * this policy validates that tree, launches `run.sh` and reports its
     * DONE/FAIL outcome. The CVE C chain itself is never re-implemented here.
     *
     * Before `run.sh` is entered the policy runs a fail-fast preflight:
     *   - `uname -r` must be a release pinned by the app asset table
     *     (`6.12.58-*`; the bundle has no 6.12.38 symbol table),
     *   - aarch64 and 4 KiB pages,
     *   - the complete eight-file asset tree, verified by SHA-256 against the
     *     same fixed table the app uses (`Cve98260Assets.kt` / `ASSETS.md`),
     *   - the asset directory must be writable (run.sh writes PARKED/run.log/
     *     ksud/kernelsu.ko there),
     *   - `PARKED` must not carry this boot's id (a held stale-timer zombie
     *     forbids a second run in the same boot),
     *   - the stock KernelSU manager's `libksud.so` must be readable through
     *     `/system/bin/pm path` (the same probe `run.sh` performs),
     *   - tracefs must expose the kmem events and per-CPU raw pipe the chain
     *     needs.
     * A failed preflight emits one machine-readable
     * `[cve98260] issue=<code> detail=<...>` line and returns Failed without
     * starting a child.
     *
     * While `run.sh` runs, every line is forwarded as `[cve98260] <line>` and
     * the stage tracker reports the phases below through the existing
     * `support::run_state` step contract. After DONE the policy probes the
     * resulting temporary root (`su -c id`, module, ksud) and emits one
     * `[verify] ... ok=true|false` line before returning Continue.
     *
     * run.sh backgrounds magicroot and polls its own log, so this launcher
     * must never force-reap the chain: a held stale timer zombie is
     * intentional and reaping it can panic the kernel. On timeout the child is
     * left untouched; only the log reader stops.
     *
     * run.sh performs the KernelSU bootstrap and installs `ksud` before it
     * prints DONE, so the root_child handoff step must not run afterwards:
     * there is no VictimChain to hand over. `hands_off_to_frontend` makes
     * Pipeline return Completed at the backend stage instead.
     *
     * The middleware axis is the direct_98260 route tag (route::Direct98260Policy);
     * the backend has no per-write steps and does not call into the 43499
     * middleware registry or its session/race state. */
    struct Cve2026_98260Policy final {
        static constexpr runtime::BackendKind kind = runtime::BackendKind::Cve2026_98260;

        /* The backend owns the terminal KernelSU handoff; see above. */
        static constexpr bool hands_off_to_frontend = false;

        template <class Middleware>
            requires(Middleware::kind == profile::RouteKind::Direct98260)
        [[nodiscard]] static StageResult run(ExploitSession &session,
                                             const profile::kernel_offsets &decoded,
                                             const char *debug_dir, bool force_attack,
                                             VictimChain &chain);
    };

    /* Host-testable protocol helpers: fixed asset fingerprints, failure
     * classification and the monotonic run.sh phase tracker. They carry no
     * state of their own and are shared by the launcher and the host test. */
    namespace cve98260 {
        /* Fixed SHA-256 table mirrored from the app bundle. The app verifies
         * the same eight files before staging them (`Cve98260Assets.kt`), and
         * `ASSETS.md` records the same values; a mismatch on either side means
         * the tree is not the verified CVE-2026-98260 build. */
        struct AssetFingerprint final {
            std::string_view name;
            uint64_t size;
            std::string_view sha256;
        };

        inline constexpr AssetFingerprint kAssets[] = {
            {"ASSETS.md", 3641,
             "e3bb3ceaef79f422b26585b5255ee2668f1b7e939af7412ee51c17a4ff58bdd1"},
            {"clean.sh", 791,
             "43cedd17e88295eae580d43c2cca0b1b374936c352b28cef736b95523c4e3a0c"},
            {"ko-syms-6.12.58.txt", 7853,
             "4e564f13a09b756ddacd38fc817f9089bd854dbd6fb0bb3a5e5fe288457a656b"},
            {"lib.sh", 66,
             "b5e79cc964e689a7091057473e2520597be897fea79690c2b838474a04c3e204"},
            {"libmagicroot.so", 81608,
             "c1e3b020c6f81c6ca8e0e2d4c068de2c8150c53907773d8d9690e539e835bf7e"},
            {"magicroot", 8240,
             "e644d4818c590b87346be53ac9db6b5dd1ec0687a462d4776281a912f858d470"},
            {"root_stage.sh", 1707,
             "607fdb32a0e3dbf1fc1289f799039e8d2a54b79a4f6d2d68733c6bac57a0b7c5"},
            {"run.sh", 6450,
             "169cda43280aaccf4c77895a7b35561988a9fddc7841b6b59a898b9e8719563c"},
        };

        /* run.sh accepts 6.12.38 too, but the pinned bundle ships only the
         * 6.12.58 symbol table, so the backend refuses 6.12.38 rather than
         * launching a tree that cannot pass run.sh's `missing_ko_syms` check. */
        [[nodiscard]] inline bool release_supported(std::string_view release) noexcept {
            return release.starts_with("6.12.58-");
        }

        /* run.sh selects its symbol table from the exact release prefix, e.g.
         * 6.12.58-android16-... -> ko-syms-6.12.58.txt. */
        [[nodiscard]] inline std::string_view symbols_file_name(
            std::string_view release) noexcept {
            (void) release;
            return "ko-syms-6.12.58.txt";
        }

        /* `pm path <package>` prints one `package:<apk>` line per split; the
         * base APK is the sibling of the `lib/arm64/libksud.so` directory the
         * manager check needs. Prefer base.apk, otherwise the first line. */
        [[nodiscard]] inline std::string manager_apk_path(std::string_view output) {
            std::string first;
            size_t position = 0;
            while ((position = output.find("package:", position)) !=
                   std::string_view::npos) {
                const size_t start = position + 8U;
                const size_t end = output.find_first_of("\r\n", start);
                const std::string_view path =
                        output.substr(start, end == std::string_view::npos
                                                 ? std::string_view::npos
                                                 : end - start);
                if (path.ends_with("base.apk")) return std::string(path);
                if (first.empty()) first.assign(path);
                if (end == std::string_view::npos) break;
                position = end + 1U;
            }
            return first;
        }

        /* Error classes. `token` is the wire code used by the app preflight
         * (`Cve98260Issue.code`) and by the `FAIL=` classifier; the sample
         * codes come from run.sh and root_stage.sh. */
        enum class FailureClass : uint8_t {
            None = 0,
            UnsupportedKernel,
            UnsupportedEnvironment,
            NoSuManager,
            StageKsud,
            ExtractKo,
            BadKmi,
            MissingKoSyms,
            MissingNativeLib,
            MissingLauncher,
            Precheck,
            SuUnavailable,
            KsuChain,
            LauncherExited,
            ParkedZombie,
            Timeout,
            AssetTreeMissing,
            AssetHashMismatch,
            TargetNotWritable,
            TracefsUnavailable,
            VerifyFailed,
            UnexpectedExit,
            Unknown,
        };

        [[nodiscard]] inline const char *failure_class_token(
            FailureClass failure) noexcept {
            switch (failure) {
                case FailureClass::None: return "none";
                case FailureClass::UnsupportedKernel:
                case FailureClass::UnsupportedEnvironment: return "unsupported_kernel";
                case FailureClass::NoSuManager: return "no_su_manager";
                case FailureClass::StageKsud: return "stage_ksud";
                case FailureClass::ExtractKo: return "extract_ko";
                case FailureClass::BadKmi: return "bad_kmi";
                case FailureClass::MissingKoSyms: return "missing_ko_syms";
                case FailureClass::MissingNativeLib: return "missing_native_lib";
                case FailureClass::MissingLauncher: return "missing_launcher";
                case FailureClass::Precheck: return "precheck";
                case FailureClass::SuUnavailable: return "su_unavailable";
                case FailureClass::KsuChain: return "ksu_chain";
                case FailureClass::LauncherExited: return "launcher_exited";
                case FailureClass::ParkedZombie: return "parked_zombie";
                case FailureClass::Timeout: return "timeout";
                case FailureClass::AssetTreeMissing:
                case FailureClass::AssetHashMismatch: return "asset_hash";
                case FailureClass::TargetNotWritable: return "workdir";
                case FailureClass::TracefsUnavailable: return "tracefs";
                case FailureClass::VerifyFailed: return "verify_failed";
                case FailureClass::UnexpectedExit:
                case FailureClass::Unknown: return "chain_failed";
            }
            return "chain_failed";
        }

        [[nodiscard]] inline FailureClass classify_failure_token(
            std::string_view token) noexcept {
            if (token == "unsupported_kernel") return FailureClass::UnsupportedKernel;
            if (token == "no_su_manager") return FailureClass::NoSuManager;
            if (token == "stage_ksud") return FailureClass::StageKsud;
            if (token == "extract_ko") return FailureClass::ExtractKo;
            if (token == "bad_kmi") return FailureClass::BadKmi;
            if (token == "missing_ko_syms") return FailureClass::MissingKoSyms;
            if (token == "missing_native_lib") return FailureClass::MissingNativeLib;
            if (token == "missing_launcher") return FailureClass::MissingLauncher;
            if (token == "precheck") return FailureClass::Precheck;
            if (token == "su_unavailable") return FailureClass::SuUnavailable;
            if (token == "ksu_chain") return FailureClass::KsuChain;
            if (token == "launcher_exited") return FailureClass::LauncherExited;
            if (token == "parked_zombie") return FailureClass::ParkedZombie;
            return FailureClass::Unknown;
        }

        /* run.sh prints `FAIL=<token>`; root_stage prints plain STAGE_FAIL,
         * which the launcher maps separately. */
        [[nodiscard]] inline FailureClass classify_failure_line(
            std::string_view line) noexcept {
            if (!line.starts_with("FAIL=")) return FailureClass::None;
            line.remove_prefix(5);
            const size_t end = line.find_first_of(" (");
            if (end != std::string_view::npos) line = line.substr(0, end);
            return classify_failure_token(line);
        }

        /* Phases reported through support::run_state. The visible app phases
         * are preflight -> tracefs -> race -> ko_patch -> finit_module ->
         * root_stage -> verify; plant1..plant3 are the three KSU plants inside
         * the race phase and are reported separately for diagnostics. */
        enum class ChainPhase : uint8_t {
            None = 0,
            Preflight,
            Tracefs,
            Race,
            Plant1,
            Plant2,
            Plant3,
            Ko,
            Finit,
            RootStage,
            Verify,
        };

        [[nodiscard]] inline const char *chain_phase_token(ChainPhase phase) noexcept {
            switch (phase) {
                case ChainPhase::None: return "none";
                case ChainPhase::Preflight: return "preflight";
                case ChainPhase::Tracefs: return "tracefs";
                case ChainPhase::Race: return "race";
                case ChainPhase::Plant1: return "plant1";
                case ChainPhase::Plant2: return "plant2";
                case ChainPhase::Plant3: return "plant3";
                case ChainPhase::Ko: return "ko";
                case ChainPhase::Finit: return "finit";
                case ChainPhase::RootStage: return "root_stage";
                case ChainPhase::Verify: return "verify";
            }
            return "none";
        }

        /* Lenient mapping of the verified chain's own log lines; matches the
         * app-side Cve98260Progress parser so both report the same phase. */
        [[nodiscard]] inline ChainPhase phase_for_log_line(
            std::string_view line) noexcept {
            if (line.find("KSU_CHAIN_OK") != std::string_view::npos ||
                line.find("suprobe") != std::string_view::npos || line == "DONE") {
                return ChainPhase::Verify;
            }
            if (line.find("root_stage") != std::string_view::npos ||
                line.starts_with("[stage]") ||
                line.find("ROOT_STAGE_OK") != std::string_view::npos ||
                line.find("STAGE_FAIL") != std::string_view::npos ||
                line.find("userspace already usable") != std::string_view::npos) {
                return ChainPhase::RootStage;
            }
            if (line.find("finit") != std::string_view::npos ||
                line.find("kernelsu module live") != std::string_view::npos) {
                return ChainPhase::Finit;
            }
            if (line.find("ko_patch") != std::string_view::npos ||
                line.find("PATCHED=") != std::string_view::npos) {
                return ChainPhase::Ko;
            }
            if (line.find("loader uid/gid plant") != std::string_view::npos) {
                return ChainPhase::Plant3;
            }
            if (line.find("cap plant") != std::string_view::npos ||
                line.find("cap_effective") != std::string_view::npos) {
                return ChainPhase::Plant2;
            }
            if (line.find("selinux plant") != std::string_view::npos ||
                line.find("selinux permissive") != std::string_view::npos) {
                return ChainPhase::Plant1;
            }
            if (line.find("[+] plant1 ") != std::string_view::npos) {
                return ChainPhase::Plant1;
            }
            if (line.find("[+] plant2 ") != std::string_view::npos) {
                return ChainPhase::Plant2;
            }
            if (line.find("[+] plant3 ") != std::string_view::npos) {
                return ChainPhase::Plant3;
            }
            if (line.find("[+] plant attempt") != std::string_view::npos) {
                return ChainPhase::Plant3;
            }
            if (line.find("[+] child=") != std::string_view::npos ||
                line.find("[cred]") != std::string_view::npos ||
                line.find("cred leak") != std::string_view::npos) {
                return ChainPhase::Race;
            }
            if (line.find("[trace]") != std::string_view::npos ||
                line.find("[base]") != std::string_view::npos ||
                line.find("[+] pid=") != std::string_view::npos ||
                line.find("trace event id") != std::string_view::npos ||
                line.find("base calibration") != std::string_view::npos) {
                return ChainPhase::Tracefs;
            }
            if (line.find("[precheck]") != std::string_view::npos ||
                line.find("CVE-2026-98260 uid=") != std::string_view::npos) {
                return ChainPhase::Preflight;
            }
            return ChainPhase::None;
        }

        struct PhaseStep final {
            ChainPhase completed = ChainPhase::None;
            ChainPhase started = ChainPhase::None;
        };

        /* Monotonic phase tracker: a late line can never regress the visible
         * phase, matching the app-side tracker. */
        class PhaseTracker final {
        public:
            [[nodiscard]] bool advance(ChainPhase next, PhaseStep *step) noexcept {
                if (next == ChainPhase::None ||
                    static_cast<uint8_t>(next) <= static_cast<uint8_t>(current_)) {
                    return false;
                }
                if (step != nullptr) {
                    step->completed = current_;
                    step->started = next;
                }
                current_ = next;
                return true;
            }

            [[nodiscard]] bool observe(std::string_view line,
                                       PhaseStep *step) noexcept {
                return advance(phase_for_log_line(line), step);
            }

            [[nodiscard]] ChainPhase current() const noexcept { return current_; }

        private:
            ChainPhase current_ = ChainPhase::None;
        };

        /* 200 ms default; `execution.race.state_poll_interval_us` is the
         * existing profile/wire poll knob, so a profile can select 250/500 ms
         * without a new cross-layer field. Values below 200 ms are ignored
         * (the shared futex tuning uses 1 ms and is not a log-poll setting);
         * the upper bound is 1000 ms. */
        [[nodiscard]] inline uint32_t log_poll_interval_ms(
            const profile::execution_settings &execution) noexcept {
            constexpr uint32_t kDefault = 200;
            constexpr uint32_t kMax = 1000;
            if (execution.race_state_poll_interval_us == 0) return kDefault;
            const uint64_t rounded =
                (static_cast<uint64_t>(execution.race_state_poll_interval_us) + 999U) /
                1000U;
            if (rounded < kDefault) return kDefault;
            if (rounded > kMax) return kMax;
            return static_cast<uint32_t>(rounded);
        }

        /* run.sh refuses a second run when PARKED carries the current boot id;
         * a stale marker from an earlier boot is removed by run.sh itself. */
        [[nodiscard]] inline bool parked_same_boot(std::string_view boot_id,
                                                   std::string_view parked) noexcept {
            return !boot_id.empty() && !parked.empty() && boot_id == parked;
        }
    } // namespace cve98260

    /* Availability is owned by component_catalog::backend_available(); the
     * declared identity and this policy must name the same backend. */
    static_assert(Cve2026_98260Policy::kind == runtime::backend::Cve2026_98260::kind);
    static_assert(runtime::backend_available(Cve2026_98260Policy::kind));
} // namespace ghostlock::session::backend

#endif
