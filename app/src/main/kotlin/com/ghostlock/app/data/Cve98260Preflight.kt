package com.ghostlock.app.data

import android.content.Context
import com.ghostlock.app.domain.model.Cve98260Issue
import com.ghostlock.app.domain.model.ShizukuStatus
import java.io.File

/**
 * Fast, side-effect-free CVE-2026-98260 preflight.
 *
 * App-side checks run before the Shizuku UserService is bound; shell-side
 * checks run inside the UserService (uid 2000) before the native process is
 * started. Any issue aborts the launch with an actionable localized message,
 * so the native chain is never entered with a wrong kernel, route, manager,
 * filesystem, tracefs mount or asset tree.
 */
internal object Cve98260Preflight {
    /** `run.sh` only ships the 6.12.58 symbol table; 6.12.38 is not bundled. */
    const val KernelPrefix = "6.12.58-"

    /** Stock manager `run.sh` extracts ksud/kernelsu.ko from. */
    const val StockManager = "me.weishu.kernelsu"

    /** Working tree the Shizuku UserService stages and launches from. */
    const val WorkDirectory = "/data/local/tmp/ghostlock-app"

    /** Matches the staging copy plus the extracted ko/ksud and logs. */
    const val RequiredFreeBytes = 64L * 1024 * 1024

    fun kernelIssue(release: String): Cve98260Issue? =
        if (release.startsWith(KernelPrefix)) null else Cve98260Issue("unsupported_kernel", release)

    fun routeIssue(profileBlob: ByteArray?): Cve98260Issue? =
        if (profileBlob != null && Cve98260Assets.isDirect98260(profileBlob)) {
            null
        } else {
            Cve98260Issue("unsupported_route")
        }

    fun managerIssue(context: Context): Cve98260Issue? {
        val info = runCatching {
            context.packageManager.getApplicationInfo(StockManager, 0)
        }.getOrNull() ?: return Cve98260Issue("no_su_manager", StockManager)
        val lib = info.nativeLibraryDir?.let { File(it, "libksud.so") }
        if (lib == null || !lib.isFile) {
            return Cve98260Issue("no_su_manager", "$StockManager (libksud.so)")
        }
        return null
    }

    fun shizukuIssue(status: ShizukuStatus): Cve98260Issue? =
        if (status == ShizukuStatus.READY) null else Cve98260Issue("shizuku_not_ready", status.name)

    /**
     * Every app-side gate for a direct_98260 run. The caller must abort when
     * the returned list is not empty and must not bind the UserService.
     */
    fun evaluateApp(
        context: Context,
        release: String,
        profileBlob: ByteArray?,
        shizukuStatus: ShizukuStatus,
    ): List<Cve98260Issue> = buildList {
        kernelIssue(release)?.let(::add)
        routeIssue(profileBlob)?.let(::add)
        managerIssue(context)?.let(::add)
        shizukuIssue(shizukuStatus)?.let(::add)
        Cve98260Assets.verifyBundled(context)?.let(::add)
    }

    /**
     * Shell-side gates inside the Shizuku UserService. The asset tree check is
     * separate ([Cve98260Assets.verifyStaged]) because the first run has no
     * staged tree yet; [evaluateShell] only covers the environment.
     */
    fun evaluateShell(workDir: File): List<Cve98260Issue> = buildList {
        workDirIssue(workDir)?.let(::add)
        spaceIssue(workDir)?.let(::add)
        tracefsIssue()?.let(::add)
        parkedIssue(workDir, bootId())?.let(::add)
    }

    fun workDirIssue(workDir: File): Cve98260Issue? {
        if (!workDir.isDirectory && !workDir.mkdirs()) {
            return Cve98260Issue("workdir", workDir.absolutePath)
        }
        if (!workDir.canWrite()) return Cve98260Issue("workdir", workDir.absolutePath)
        return null
    }

    fun spaceIssue(workDir: File): Cve98260Issue? {
        val usable = runCatching { workDir.usableSpace }.getOrDefault(0L)
        if (usable <= 0L) return Cve98260Issue("space", "unknown")
        if (usable < RequiredFreeBytes) {
            return Cve98260Issue("space", "${usable / (1024 * 1024)} MB")
        }
        return null
    }

    fun tracefsIssue(): Cve98260Issue? {
        val root = File("/sys/kernel/tracing")
        if (!root.isDirectory) return Cve98260Issue("tracefs", root.absolutePath)
        /* The chain needs the per-CPU raw pipe; trace_marker alone is not
         * enough. Requiring at least one readable per_cpu entry catches a
         * tracefs that is mounted but not exposed to the shell domain. */
        val perCpu = File(root, "per_cpu")
        if (!perCpu.isDirectory) return Cve98260Issue("tracefs", perCpu.absolutePath)
        val readable = runCatching {
            perCpu.listFiles()?.any { File(it, "trace_pipe_raw").canRead() } == true
        }.getOrDefault(false)
        return if (readable) null else Cve98260Issue("tracefs", "trace_pipe_raw")
    }

    /**
     * `run.sh` refuses a second run when `PARKED` carries this boot's id, but
     * the app must refuse before binding so the user sees the Chinese reason
     * and no native process is started.
     */
    fun parkedIssue(workDir: File, bootId: String): Cve98260Issue? {
        val parked = File(File(workDir, Cve98260Assets.Directory), "PARKED")
        if (!parked.isFile) return null
        val marker = runCatching { parked.readText().trim() }.getOrDefault("")
        return if (marker.isNotEmpty() && marker == bootId) {
            Cve98260Issue("parked_zombie", "PARKED=$marker")
        } else {
            null
        }
    }

    /** Current boot id; "unknown" when the file is unavailable (host tests). */
    fun bootId(): String = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrNull()?.takeIf { it.isNotEmpty() } ?: "unknown"
}
