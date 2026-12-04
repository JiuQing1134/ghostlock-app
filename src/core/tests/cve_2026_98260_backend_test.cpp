/* Host test for the CVE-2026-98260 launcher protocol: the fixed asset table
 * shared with the app, release gating, FAIL classification, the monotonic phase
 * tracker and SHA-256. The live-asset section additionally re-hashes the app's
 * bundled tree when this test runs from `src/`, so native and app tables cannot
 * drift. */

#include "session/backend/cve_2026_98260_backend.hpp"
#include "support/sha256.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

using namespace ghostlock;
namespace proto = ghostlock::session::backend::cve98260;

namespace {
    void test_sha256() {
        using support::sha256_hex;
        assert(sha256_hex("") ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert(sha256_hex("abc") ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert(sha256_hex(
                   "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

        /* Chunked and one-shot hashing must agree. */
        std::string payload(1000, 'a');
        support::Sha256State state;
        support::sha256_init(&state);
        for (size_t offset = 0; offset < payload.size(); offset += 37) {
            const size_t length =
                    std::min<size_t>(37, payload.size() - offset);
            support::sha256_update(&state, payload.data() + offset, length);
        }
        const std::string chunked =
                support::sha256_hex(support::sha256_final(&state));
        assert(chunked == sha256_hex(payload));

        assert(support::sha256_hex_is_valid(chunked));
        assert(!support::sha256_hex_is_valid(""));
        assert(!support::sha256_hex_is_valid(
                "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"));
        assert(!support::sha256_hex_is_valid(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"));
    }

    void test_fixed_asset_table() {
        constexpr size_t count =
                sizeof(proto::kAssets) / sizeof(proto::kAssets[0]);
        assert(count == 8);
        for (const proto::AssetFingerprint &asset : proto::kAssets) {
            assert(!asset.name.empty());
            assert(asset.size > 0);
            assert(support::sha256_hex_is_valid(asset.sha256));
        }
        assert(proto::kAssets[0].name == "ASSETS.md");
        assert(proto::kAssets[6].name == "root_stage.sh");
        assert(proto::kAssets[7].name == "run.sh");
    }

    void test_release_gate() {
        assert(proto::release_supported(
            "6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k"));
        /* The pinned bundle has no 6.12.38 symbol table. */
        assert(!proto::release_supported(
            "6.12.38-android16-5-gfde7767f6ef6-abogki481467632-4k"));
        assert(!proto::release_supported(
            "6.12.23-android16-5-gcd85666d7884-abogki452537391-4k"));
        assert(!proto::release_supported(""));
        assert(proto::symbols_file_name(
                   "6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k") ==
               "ko-syms-6.12.58.txt");
    }

    void test_manager_apk_path() {
        assert(proto::manager_apk_path(
                   "package:/data/app/~~A==/me.weishu.kernelsu-B==/base.apk\r\n") ==
               "/data/app/~~A==/me.weishu.kernelsu-B==/base.apk");
        /* A split APK can be listed first; base.apk is the one whose sibling
         * lib/ directory contains libksud.so. */
        assert(proto::manager_apk_path(
                   "package:/data/app/x/split_config.arm64_v8a.apk\n"
                   "package:/data/app/x/base.apk\n") ==
               "/data/app/x/base.apk");
        assert(proto::manager_apk_path("package:/data/app/x/other.apk\n") ==
               "/data/app/x/other.apk");
        assert(proto::manager_apk_path("Error: package not found\n").empty());
        assert(proto::manager_apk_path("").empty());
    }

    void test_failure_classification() {
        using proto::FailureClass;
        assert(proto::classify_failure_line("FAIL=unsupported_kernel") ==
               FailureClass::UnsupportedKernel);
        assert(proto::classify_failure_line("FAIL=no_su_manager") ==
               FailureClass::NoSuManager);
        assert(proto::classify_failure_line("FAIL=stage_ksud") ==
               FailureClass::StageKsud);
        assert(proto::classify_failure_line("FAIL=extract_ko") ==
               FailureClass::ExtractKo);
        assert(proto::classify_failure_line("FAIL=bad_kmi") ==
               FailureClass::BadKmi);
        assert(proto::classify_failure_line("FAIL=missing_ko_syms") ==
               FailureClass::MissingKoSyms);
        assert(proto::classify_failure_line("FAIL=missing_native_lib") ==
               FailureClass::MissingNativeLib);
        assert(proto::classify_failure_line("FAIL=missing_launcher") ==
               FailureClass::MissingLauncher);
        assert(proto::classify_failure_line("FAIL=precheck") ==
               FailureClass::Precheck);
        assert(proto::classify_failure_line(
                   "FAIL=su_unavailable (GRANT_ROOT bootstrap failed)") ==
               FailureClass::SuUnavailable);
        assert(proto::classify_failure_line("FAIL=ksu_chain") ==
               FailureClass::KsuChain);
        assert(proto::classify_failure_line("FAIL=launcher_exited") ==
               FailureClass::LauncherExited);
        assert(proto::classify_failure_line(
                   "FAIL=parked_zombie (same boot has a held stale timer)") ==
               FailureClass::ParkedZombie);
        assert(proto::classify_failure_line("FAIL=something_else") ==
               FailureClass::Unknown);
        assert(proto::classify_failure_line("PARKED=1") == FailureClass::None);
        assert(proto::classify_failure_line("DONE") == FailureClass::None);

        /* Wire tokens stay identical to the app's Cve98260Issue codes. */
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::UnsupportedKernel)) == "unsupported_kernel");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::NoSuManager)) == "no_su_manager");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::AssetHashMismatch)) == "asset_hash");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::TargetNotWritable)) == "workdir");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::TracefsUnavailable)) == "tracefs");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::ParkedZombie)) == "parked_zombie");
        assert(std::string_view(proto::failure_class_token(
                   FailureClass::VerifyFailed)) == "verify_failed");
    }

    void test_phase_mapping() {
        using proto::ChainPhase;
        assert(proto::phase_for_log_line(
                   "CVE-2026-98260 uid=2000 selinux=Enforcing so=...") ==
               ChainPhase::Preflight);
        assert(proto::phase_for_log_line("[precheck] app: release=...") ==
               ChainPhase::Preflight);
        assert(proto::phase_for_log_line("[trace] start_used=0") ==
               ChainPhase::Tracefs);
        assert(proto::phase_for_log_line("[base] made=12 best=0xffff") ==
               ChainPhase::Tracefs);
        assert(proto::phase_for_log_line("[+] pid=123 cpu=0") ==
               ChainPhase::Tracefs);
        assert(proto::phase_for_log_line("[+] child=42 cred=0xffff") ==
               ChainPhase::Race);
        assert(proto::phase_for_log_line("[+] selinux plant attempt 1/6") ==
               ChainPhase::Plant1);
        assert(proto::phase_for_log_line(
                   "[ksu] selinux permissive, slide=0xffff verified") ==
               ChainPhase::Plant1);
        assert(proto::phase_for_log_line("[+] cap plant attempt 1/6") ==
               ChainPhase::Plant2);
        assert(proto::phase_for_log_line(
                   "[+] loader uid/gid plant attempt 1/3") ==
               ChainPhase::Plant3);
        assert(proto::phase_for_log_line(
                   "[ksu] ko_patch slide=0xffff release=6.12.58") ==
               ChainPhase::Ko);
        assert(proto::phase_for_log_line(
                   "[child] finit_module(/data/local/tmp/kernelsu.ko)=0") ==
               ChainPhase::Finit);
        assert(proto::phase_for_log_line("[ksu] kernelsu module live") ==
               ChainPhase::Finit);
        assert(proto::phase_for_log_line(
                   "[ksu] KSU root, running root_stage (bootstrap path)") ==
               ChainPhase::RootStage);
        assert(proto::phase_for_log_line("[stage] uid=0 ctx=u:r:ksu:s0") ==
               ChainPhase::RootStage);
        assert(proto::phase_for_log_line("ROOT_STAGE_OK") ==
               ChainPhase::RootStage);
        assert(proto::phase_for_log_line("[ksu] suprobe rc=0 out=...") ==
               ChainPhase::Verify);
        assert(proto::phase_for_log_line("KSU_CHAIN_OK") == ChainPhase::Verify);
        assert(proto::phase_for_log_line("DONE") == ChainPhase::Verify);
        assert(proto::phase_for_log_line("PARKED=1") == ChainPhase::None);
        assert(proto::phase_for_log_line("unrelated") == ChainPhase::None);
    }

    void test_phase_tracker_monotonic() {
        using proto::ChainPhase;
        proto::PhaseTracker tracker;
        assert(tracker.current() == ChainPhase::None);

        proto::PhaseStep step;
        assert(tracker.observe("[precheck] app: release=...", &step));
        assert(step.completed == ChainPhase::None);
        assert(step.started == ChainPhase::Preflight);

        assert(tracker.observe("[trace] start_used=0", &step));
        assert(step.completed == ChainPhase::Preflight);
        assert(step.started == ChainPhase::Tracefs);

        /* A repeated or out-of-order line must not regress the phase. */
        assert(!tracker.observe("[precheck] app: release=...", &step));
        assert(!tracker.observe("[trace] start_used=0", &step));
        assert(tracker.current() == ChainPhase::Tracefs);

        assert(tracker.observe("[+] cap plant attempt 1/6", &step));
        assert(step.completed == ChainPhase::Tracefs);
        assert(step.started == ChainPhase::Plant2);

        assert(!tracker.observe("[+] child=42 cred=0xffff", &step));
        assert(tracker.current() == ChainPhase::Plant2);

        assert(tracker.observe("DONE", &step));
        assert(step.completed == ChainPhase::Plant2);
        assert(step.started == ChainPhase::Verify);
    }

    void test_poll_interval() {
        profile::execution_settings execution{};
        execution.race_state_poll_interval_us = 0;
        assert(proto::log_poll_interval_ms(execution) == 200);
        execution.race_state_poll_interval_us = 250000;
        assert(proto::log_poll_interval_ms(execution) == 250);
        execution.race_state_poll_interval_us = 500000;
        assert(proto::log_poll_interval_ms(execution) == 500);
        /* The shared futex tuning sets 1 ms; that must not turn into a 1 ms
         * log-poll loop. */
        execution.race_state_poll_interval_us = 1000;
        assert(proto::log_poll_interval_ms(execution) == 200);
        execution.race_state_poll_interval_us = 4000000;
        assert(proto::log_poll_interval_ms(execution) == 1000);
    }

    void test_parked_same_boot() {
        assert(proto::parked_same_boot("boot-a", "boot-a"));
        assert(!proto::parked_same_boot("boot-a", "boot-b"));
        assert(!proto::parked_same_boot("", ""));
        assert(!proto::parked_same_boot("boot-a", ""));
        assert(!proto::parked_same_boot("", "boot-a"));
    }

    /* The app bundle is the second authority for the fixed table; when the test
     * runs from `src/` it re-hashes the real files so the two cannot drift. */
    void test_live_asset_tree() {
        constexpr std::string_view root = "../app/src/main/assets/cve98260/";
        struct stat info {};
        if (stat(std::string(root).c_str(), &info) != 0 ||
            S_ISDIR(info.st_mode) == 0) {
            std::puts("cve_2026_98260_backend_test: app asset tree not found; "
                      "skipping live hash check");
            return;
        }
        for (const proto::AssetFingerprint &asset : proto::kAssets) {
            const std::string path =
                    std::string(root) + std::string(asset.name);
            struct stat file_info {};
            assert(stat(path.c_str(), &file_info) == 0);
            assert(S_ISREG(file_info.st_mode) != 0);
            assert(static_cast<uint64_t>(file_info.st_size) == asset.size);
            std::string hex;
            assert(support::sha256_file_hex(path.c_str(), &hex));
            assert(std::string_view(hex) == asset.sha256);
        }
    }
} // namespace

int32_t main() {
    test_sha256();
    test_fixed_asset_table();
    test_release_gate();
    test_manager_apk_path();
    test_failure_classification();
    test_phase_mapping();
    test_phase_tracker_monotonic();
    test_poll_interval();
    test_parked_same_boot();
    test_live_asset_tree();
    std::puts("cve_2026_98260_backend_test: ok");
    return 0;
}
