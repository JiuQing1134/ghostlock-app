package com.ghostlock.app.shizuku

import android.content.Context
import com.ghostlock.app.data.Cve98260Preflight
import com.ghostlock.app.domain.model.Cve98260Verification
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Post-DONE verification, executed inside the Shizuku UserService (uid 2000,
 * no seccomp). It proves the temporary root is actually usable instead of
 * trusting `run.sh`'s DONE marker: `su -c id` must return uid 0 in the
 * KernelSU domain, SELinux state is recorded, and the module/manager/ksud
 * must still be present. The result travels to the app as one line.
 */
internal object Cve98260Verify {
    fun collect(context: Context): Cve98260Verification {
        val id = listOf(
            listOf("su", "-c", "id"),
            listOf("/system/bin/su", "-c", "id"),
            listOf("/data/adb/ksu/bin/su", "-c", "id"),
        ).firstNotNullOfOrNull { args ->
            runCommand(args, TimeoutMs).takeIf { it.contains("uid=") }
        }.orEmpty()
        val selinux = runCommand(listOf("getenforce"), 3_000L).ifBlank {
            runCommand(listOf("/system/bin/getenforce"), 3_000L)
        }.trim()
        val modules = runCatching { File("/proc/modules").readText() }.getOrDefault("")
        val moduleLive = Regex("(?m)^kernelsu\\s").containsMatchIn(modules)
        val managerInstalled = runCatching {
            context.packageManager.getApplicationInfo(Cve98260Preflight.StockManager, 0)
        }.isSuccess || runCommand(
            listOf("pm", "path", Cve98260Preflight.StockManager),
            3_000L,
        ).contains("package:")
        val ksudInstalled = File("/data/adb/ksud").isFile
        val uid = Regex("uid=(\\d+)").find(id)?.groupValues?.get(1).orEmpty()
        val securityContext = Regex("context=(\\S+)").find(id)?.groupValues?.get(1).orEmpty()
        val ok = uid == "0" && securityContext.startsWith("u:r:ksu") &&
            moduleLive && managerInstalled
        return Cve98260Verification(
            uid = uid,
            context = securityContext,
            selinux = selinux.ifEmpty { "unknown" },
            moduleLive = moduleLive,
            managerInstalled = managerInstalled,
            ksudInstalled = ksudInstalled,
            ok = ok,
        )
    }

    fun format(verification: Cve98260Verification): String = buildString {
        append(Cve98260Verification.VerifyPrefix)
        append("uid=").append(verification.uid.ifEmpty { "?" })
        append(" context=").append(verification.context.ifEmpty { "?" })
        append(" selinux=").append(verification.selinux.ifEmpty { "?" })
        append(" module=").append(if (verification.moduleLive) "live" else "missing")
        append(" manager=").append(if (verification.managerInstalled) "present" else "missing")
        append(" ksud=").append(if (verification.ksudInstalled) "present" else "missing")
        append(" ok=").append(verification.ok)
    }

    private fun runCommand(args: List<String>, timeoutMs: Long): String = runCatching {
        val process = ProcessBuilder(args)
            .redirectErrorStream(true)
            .start()
        try {
            if (!process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly()
                ""
            } else {
                process.inputStream.bufferedReader().use { it.readText() }
            }
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }.getOrDefault("")

    private const val TimeoutMs = 8_000L
}
