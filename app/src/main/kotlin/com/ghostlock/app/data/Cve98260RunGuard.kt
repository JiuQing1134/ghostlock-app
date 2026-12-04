package com.ghostlock.app.data

import com.ghostlock.app.domain.model.Cve98260Issue
import java.io.File
import java.io.FileOutputStream
import java.util.Properties

/**
 * Same-boot single-run guard for the CVE-2026-98260 chain.
 *
 * A 98260 attempt can end with a deliberately held stale-timer zombie; a
 * second attempt in the same boot can panic the kernel. `run.sh` protects
 * itself with the `PARKED` marker, but the app has to block before binding
 * Shizuku so the user gets a Chinese explanation and no native process is
 * started. The guard also records the last failure for panic diagnosis.
 */
internal class Cve98260RunGuard(
    private val directory: File,
    private val bootIdProvider: () -> String = Cve98260Preflight::bootId,
) {
    private val stateFile = File(directory, FileName)

    data class State(
        val bootId: String = "",
        val attempted: Boolean = false,
        val parked: Boolean = false,
        val failure: String = "",
        val updatedAt: Long = 0L,
    )

    fun currentBootId(): String = bootIdProvider()

    /**
     * A blocker for the next attempt, or null when this boot has no previous
     * attempt. A stale file from an earlier boot is ignored (and overwritten
     * by the next [markAttempt]).
     */
    fun inspect(): Cve98260Issue? {
        val state = load() ?: return null
        if (state.bootId.isEmpty() || state.bootId != currentBootId()) return null
        if (state.parked) return Cve98260Issue("parked_zombie", state.failure)
        if (state.attempted) return Cve98260Issue("same_boot_launch", state.failure)
        return null
    }

    /** Persist the attempt before the UserService can start the native chain. */
    fun markAttempt() {
        write(
            State(
                bootId = currentBootId(),
                attempted = true,
                parked = false,
                failure = "",
                updatedAt = System.currentTimeMillis(),
            ),
        )
    }

    /**
     * Undo [markAttempt] when the shell preflight failed and no native process
     * was started, so a fixable issue (manager, tracefs, space) can be retried
     * without a reboot.
     */
    fun rollbackAttempt() {
        val state = load() ?: return
        if (state.bootId != currentBootId() || state.parked) return
        write(state.copy(attempted = false, failure = "", updatedAt = System.currentTimeMillis()))
    }

    fun markParked(failure: String) {
        val state = load() ?: State()
        write(
            state.copy(
                bootId = currentBootId(),
                attempted = true,
                parked = true,
                failure = failure,
                updatedAt = System.currentTimeMillis(),
            ),
        )
    }

    fun markFailure(failure: String) {
        val state = load() ?: State()
        if (state.parked) return
        write(
            state.copy(
                bootId = currentBootId(),
                attempted = true,
                failure = failure,
                updatedAt = System.currentTimeMillis(),
            ),
        )
    }

    fun load(): State? {
        if (!stateFile.isFile) return null
        return runCatching {
            val properties = Properties()
            stateFile.inputStream().use(properties::load)
            State(
                bootId = properties.getProperty(KeyBootId, ""),
                attempted = properties.getProperty(KeyAttempted) == "1",
                parked = properties.getProperty(KeyParked) == "1",
                failure = properties.getProperty(KeyFailure, ""),
                updatedAt = properties.getProperty(KeyUpdatedAt, "0").toLongOrNull() ?: 0L,
            )
        }.getOrNull()
    }

    private fun write(state: State) {
        runCatching {
            if (!directory.isDirectory) directory.mkdirs()
            val properties = Properties().apply {
                setProperty(KeyBootId, state.bootId)
                setProperty(KeyAttempted, if (state.attempted) "1" else "0")
                setProperty(KeyParked, if (state.parked) "1" else "0")
                setProperty(KeyFailure, state.failure)
                setProperty(KeyUpdatedAt, state.updatedAt.toString())
            }
            /* Write-then-rename: a panic mid-write must not leave a truncated
             * state file that hides the attempt on the next launch. */
            val temp = File(directory, "$FileName.tmp")
            FileOutputStream(temp).use { output ->
                properties.store(output, "ghostlock cve98260 guard")
                output.flush()
                output.fd.sync()
            }
            if (!temp.renameTo(stateFile)) {
                temp.copyTo(stateFile, overwrite = true)
                temp.delete()
            }
        }.onFailure {
            android.util.Log.e("GhostLock", "cannot persist cve98260 guard state", it)
        }
    }

    private companion object {
        const val FileName = ".ghostlock_cve98260_state.properties"
        const val KeyBootId = "boot_id"
        const val KeyAttempted = "attempted"
        const val KeyParked = "parked"
        const val KeyFailure = "failure"
        const val KeyUpdatedAt = "updated_at"
    }
}
