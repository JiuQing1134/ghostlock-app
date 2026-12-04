package com.ghostlock.app.data

import android.content.Context
import com.ghostlock.app.data.route.RouteKind
import com.ghostlock.app.domain.model.Cve98260Issue
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest

/**
 * Stages the bundled CVE-2026-98260 chain into `<GHOSTLOCK_HOME>/cve98260/`,
 * the tree the native `cve_2026_98260` backend validates and launches
 * (`run.sh`, `magicroot`, `libmagicroot.so`, `root_stage.sh`, `lib.sh`,
 * `clean.sh`, `ko-syms-<release>.txt`). Assets are only packaged in the APK,
 * while the native process runs from a writable directory, so the app must
 * copy them before every 98260 launch.
 *
 * Staging is hash-gated and atomic per file: the bundled bytes are copied to
 * a sibling temporary directory, every copy is verified against the fixed
 * table below (mirroring `assets/cve98260/ASSETS.md`), and only then is each
 * file renamed into place. A failed or half-written staging never becomes the
 * launch tree. The existing `cve98260` directory is never deleted, so the
 * `PARKED` marker written by a held-zombie run survives every restage.
 */
internal object Cve98260Assets {
    const val Directory = "cve98260"

    /** Sibling scratch directory; removed after a successful staging. */
    const val StagingDirectory = ".cve98260-staging"

    /** One bundled file with its expected size/hash/mode. */
    data class Asset(
        val name: String,
        val size: Long,
        val sha256: String,
        val executable: Boolean = false,
    )

    /**
     * Fixed hash table for the eight bundled assets. It is byte-for-byte the
     * table in `app/src/main/assets/cve98260/ASSETS.md`; `ASSETS.md` itself is
     * included so a partially packaged APK is rejected too.
     */
    val Assets: List<Asset> = listOf(
        Asset("ASSETS.md", 3641, "e3bb3ceaef79f422b26585b5255ee2668f1b7e939af7412ee51c17a4ff58bdd1"),
        Asset("clean.sh", 791, "43cedd17e88295eae580d43c2cca0b1b374936c352b28cef736b95523c4e3a0c", executable = true),
        Asset("ko-syms-6.12.58.txt", 7853, "4e564f13a09b756ddacd38fc817f9089bd854dbd6fb0bb3a5e5fe288457a656b"),
        Asset("lib.sh", 66, "b5e79cc964e689a7091057473e2520597be897fea79690c2b838474a04c3e204", executable = true),
        Asset("libmagicroot.so", 81608, "c1e3b020c6f81c6ca8e0e2d4c068de2c8150c53907773d8d9690e539e835bf7e"),
        Asset("magicroot", 8240, "e644d4818c590b87346be53ac9db6b5dd1ec0687a462d4776281a912f858d470", executable = true),
        Asset("root_stage.sh", 1707, "607fdb32a0e3dbf1fc1289f799039e8d2a54b79a4f6d2d68733c6bac57a0b7c5", executable = true),
        Asset("run.sh", 6450, "169cda43280aaccf4c77895a7b35561988a9fddc7841b6b59a898b9e8719563c", executable = true),
    )

    sealed interface StageResult {
        /** The staged tree already matches every expected hash; nothing was written. */
        data object Unchanged : StageResult

        /** Every expected file was verified and moved into place. */
        data object Staged : StageResult

        /** Staging/verification failed; the caller must not launch the chain. */
        data class Failed(val issue: Cve98260Issue) : StageResult
    }

    /** True when the resolved GLK1 document selects the 98260 backend route. */
    fun isDirect98260(profileBlob: ByteArray): Boolean =
        NativeProfileDocument.fromBinary(profileBlob)?.let { document ->
            RouteKind.fromWire(document.routeKind) == RouteKind.DIRECT_98260
        } == true

    /**
     * Verifies the assets compiled into the APK before any device-side work.
     * A mismatch means this build must not run the 98260 chain at all.
     */
    fun verifyBundled(context: Context): Cve98260Issue? {
        for (asset in Assets) {
            val digest = runCatching {
                context.assets.open("$Directory/${asset.name}").use { input ->
                    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                    val md = MessageDigest.getInstance("SHA-256")
                    var total = 0L
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        md.update(buffer, 0, read)
                        total += read
                    }
                    total to md.digest().toHex()
                }
            }.getOrNull() ?: return Cve98260Issue(
                "asset_hash",
                "${asset.name}（缺失）",
            )
            if (digest.first != asset.size || digest.second != asset.sha256) {
                return Cve98260Issue("asset_hash", asset.name)
            }
        }
        return null
    }

    /** Verifies the staged tree `<workDir>/cve98260`; null when every hash matches. */
    fun verifyStaged(workDir: File): Cve98260Issue? {
        val target = File(workDir, Directory)
        for (asset in Assets) {
            val file = File(target, asset.name)
            if (!file.isFile || file.length() != asset.size) {
                return Cve98260Issue("asset_hash", asset.name)
            }
            val digest = runCatching { sha256(file) }.getOrNull()
                ?: return Cve98260Issue("asset_hash", asset.name)
            if (digest != asset.sha256) {
                return Cve98260Issue("asset_hash", asset.name)
            }
        }
        return null
    }

    /**
     * Copies every bundled asset below [Directory] into `<workDir>/cve98260`.
     *
     * The scratch tree is fully written and hash-verified before any file is
     * renamed over the live tree. Files whose staged copy already matches are
     * left untouched, and `PARKED`/logs/ksud from a previous attempt are never
     * removed. Returns [StageResult.Failed] when staging cannot be completed;
     * the caller must then abort instead of launching an incomplete chain.
     */
    fun stage(context: Context, workDir: File): StageResult {
        val target = File(workDir, Directory)
        if (target.isDirectory && verifyStaged(workDir) == null) {
            applyExecutableBits(target)
            return StageResult.Unchanged
        }
        if (!workDir.isDirectory && !workDir.mkdirs()) {
            return failed("workdir", workDir.absolutePath)
        }
        val staging = File(workDir, StagingDirectory)
        if (staging.exists() && !staging.deleteRecursively()) {
            return failed("cleanup", staging.absolutePath)
        }
        if (!staging.mkdirs()) return failed("mkdir", staging.absolutePath)
        try {
            for (asset in Assets) {
                val copied = runCatching {
                    context.assets.open("$Directory/${asset.name}").use { input ->
                        FileOutputStream(File(staging, asset.name)).use { output ->
                            input.copyTo(output)
                            output.flush()
                            output.fd.sync()
                        }
                    }
                }
                if (copied.isFailure) {
                    return failed("copy", asset.name)
                }
                if (!matches(File(staging, asset.name), asset)) {
                    return Cve98260Issue("asset_hash", asset.name).let { StageResult.Failed(it) }
                }
            }
            if (!target.isDirectory && !target.mkdirs()) {
                return failed("mkdir", target.absolutePath)
            }
            for (asset in Assets) {
                val staged = File(staging, asset.name)
                val destination = File(target, asset.name)
                if (matches(destination, asset)) continue
                /* Same filesystem: rename replaces the old inode atomically.
                 * The copy fallback only exists for filesystems that refuse
                 * rename-over-existing (e.g. a Windows host in unit tests). */
                if (!staged.renameTo(destination)) {
                    runCatching {
                        staged.copyTo(destination, overwrite = true)
                    }.onFailure {
                        return failed("rename", asset.name)
                    }
                }
            }
            applyExecutableBits(target)
            val mismatch = verifyStaged(workDir)
            return if (mismatch == null) StageResult.Staged else StageResult.Failed(mismatch)
        } catch (error: Exception) {
            android.util.Log.e("GhostLock", "cve98260 asset staging failed", error)
            return failed("exception", error.message ?: error::class.simpleName.orEmpty())
        } finally {
            runCatching { staging.deleteRecursively() }
        }
    }

    private fun applyExecutableBits(target: File) {
        Assets.filter { it.executable }.forEach { asset ->
            File(target, asset.name).takeIf { it.isFile }?.setExecutable(true, false)
        }
    }

    private fun failed(stage: String, detail: String): StageResult.Failed =
        StageResult.Failed(Cve98260Issue("stage_failed", "$stage: $detail"))

    private fun matches(file: File, asset: Asset): Boolean =
        file.isFile && file.length() == asset.size &&
            runCatching { sha256(file) == asset.sha256 }.getOrDefault(false)

    private fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                md.update(buffer, 0, read)
            }
        }
        return md.digest().toHex()
    }

    private fun ByteArray.toHex(): String = joinToString("") { byte ->
        "%02x".format(byte.toInt() and 0xff)
    }
}
