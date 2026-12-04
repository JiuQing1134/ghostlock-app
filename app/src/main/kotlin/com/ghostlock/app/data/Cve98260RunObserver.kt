package com.ghostlock.app.data

import com.ghostlock.app.domain.model.Cve98260Issue
import com.ghostlock.app.domain.model.Cve98260Report
import com.ghostlock.app.domain.model.Cve98260Verification

/**
 * Observes one CVE-2026-98260 run while forwarding every line to the normal
 * log sink. It recognizes the chain's status markers (`FAIL=`, `PARKED=1`,
 * the `[cve98260] issue=` preflight line, the post-DONE `[verify]` line) and
 * builds the report the UI shows after the run.
 */
internal class Cve98260RunObserver(private val sink: (String) -> Unit) {
    @Volatile
    var nativeStarted = false
        private set
    @Volatile
    var parked = false
        private set
    @Volatile
    var failCode: String? = null
        private set
    @Volatile
    var verification: Cve98260Verification? = null
        private set
    @Volatile
    var timeout = false
        private set
    @Volatile
    var issue: Cve98260Issue? = null
        private set

    fun log(line: String) {
        val trimmed = line.trim()
        when {
            trimmed.contains("starting native:") -> nativeStarted = true
            trimmed.contains("did not finish within") -> timeout = true
            else -> Unit
        }
        if (trimmed.contains("PARKED=1")) parked = true
        failPattern.find(trimmed)?.groupValues?.get(1)?.let { failCode = it }
        if (trimmed.startsWith(IssuePrefix)) {
            issue = parseIssue(trimmed.removePrefix(IssuePrefix))
        }
        if (trimmed.startsWith(Cve98260Verification.VerifyPrefix)) {
            val parsed = Cve98260Verification.parse(trimmed)
            val previous = verification
            /* Both the native backend and the UserService emit a verify line;
             * never let a later, weaker probe downgrade a confirmed success. */
            if (parsed != null && (previous == null || !previous.ok || parsed.ok)) {
                verification = parsed
            }
        }
        sink(line)
    }

    fun report(exitCode: Int): Cve98260Report {
        val failure = failCode
        val resolvedIssue = when {
            timeout -> Cve98260Issue("timeout", "run.sh")
            parked || failure == "parked_zombie" ->
                Cve98260Issue("parked_zombie", failure ?: "PARKED=1")

            issue != null -> issue
            failure != null -> Cve98260Issue(mapFail(failure), "FAIL=$failure")
            verification?.ok == false -> Cve98260Issue("verify_failed", "ok=false")
            nativeStarted && verification == null && exitCode == 0 ->
                Cve98260Issue("verify_failed", "verification missing")

            exitCode != 0 -> Cve98260Issue("chain_failed", "exit=$exitCode")
            else -> null
        }
        val success = resolvedIssue == null && exitCode == 0 &&
            nativeStarted && verification?.ok == true && !parked
        return Cve98260Report(
            started = nativeStarted,
            issue = resolvedIssue,
            parked = parked || failure == "parked_zombie",
            verification = verification,
            success = success,
        )
    }

    private fun parseIssue(payload: String): Cve98260Issue {
        val code = payload.substringBefore(' ').trim()
        val detail = payload.substringAfter("detail=", "").trim()
        return Cve98260Issue(code.ifEmpty { "chain_failed" }, detail)
    }

    private fun mapFail(code: String): String = when (code) {
        "unsupported_kernel", "no_su_manager", "stage_ksud", "extract_ko",
        "bad_kmi", "missing_ko_syms", "missing_native_lib", "missing_launcher",
        "precheck", "ksu_chain", "su_unavailable", "launcher_exited",
        "parked_zombie",
            -> code

        else -> "chain_failed"
    }

    companion object {
        const val IssuePrefix = "[cve98260] issue="

        fun issueLine(issue: Cve98260Issue): String =
            "$IssuePrefix${issue.code} detail=${issue.detail.replace('\n', ' ')}"

        private val failPattern = Regex("(?:^|\\s)FAIL=([a-z0-9_]+)")
    }
}
