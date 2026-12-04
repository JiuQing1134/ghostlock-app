package com.ghostlock.app.data

import android.content.Context
import com.ghostlock.app.R
import com.ghostlock.app.domain.model.Cve98260Issue

/**
 * Maps a [Cve98260Issue.code] to the localized, actionable message shown in
 * the log and the UI error card. Every message already includes the next step
 * (install the stock manager, reboot, clean the work dir, ...).
 */
internal object Cve98260IssueText {
    fun messageRes(code: String): Int = when (code) {
        "unsupported_kernel" -> R.string.cve98260_error_unsupported_kernel
        "unsupported_route" -> R.string.cve98260_error_unsupported_route
        "no_su_manager" -> R.string.cve98260_error_no_su_manager
        "stage_ksud" -> R.string.cve98260_error_stage_ksud
        "extract_ko" -> R.string.cve98260_error_extract_ko
        "bad_kmi" -> R.string.cve98260_error_bad_kmi
        "missing_ko_syms" -> R.string.cve98260_error_missing_ko_syms
        "missing_native_lib" -> R.string.cve98260_error_missing_native_lib
        "missing_launcher" -> R.string.cve98260_error_missing_launcher
        "precheck" -> R.string.cve98260_error_precheck
        "ksu_chain" -> R.string.cve98260_error_ksu_chain
        "su_unavailable" -> R.string.cve98260_error_su_unavailable
        "launcher_exited" -> R.string.cve98260_error_launcher_exited
        "parked_zombie" -> R.string.cve98260_error_parked_zombie
        "same_boot_launch" -> R.string.cve98260_error_same_boot_launch
        "shizuku_not_ready" -> R.string.cve98260_error_shizuku_not_ready
        "asset_hash" -> R.string.cve98260_error_asset_hash
        "stage_failed" -> R.string.cve98260_error_stage_failed
        "workdir" -> R.string.cve98260_error_workdir
        "space" -> R.string.cve98260_error_space
        "tracefs" -> R.string.cve98260_error_tracefs
        "timeout" -> R.string.cve98260_error_timeout
        "verify_failed" -> R.string.cve98260_error_verify_failed
        else -> R.string.cve98260_error_chain_failed
    }

    fun message(context: Context, issue: Cve98260Issue): String =
        context.getString(messageRes(issue.code), issue.detail.ifBlank { "-" })

    /** Issues after which only a full reboot (not an app restart) is safe. */
    fun rebootRequired(code: String): Boolean =
        code == "parked_zombie" || code == "same_boot_launch" || code == "timeout"

    /** Issues the stock KernelSU manager would fix. */
    fun installManagerSuggested(code: String): Boolean =
        code == "no_su_manager" || code == "stage_ksud" ||
            code == "extract_ko" || code == "bad_kmi"

    const val KernelSuReleasesUrl = "https://github.com/tiann/KernelSU/releases/latest"
}
