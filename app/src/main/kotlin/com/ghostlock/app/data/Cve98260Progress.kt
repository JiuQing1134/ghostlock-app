package com.ghostlock.app.data

import com.ghostlock.app.domain.model.Cve98260Report
import com.ghostlock.app.domain.model.Cve98260RunStep

/**
 * Maps the verified CVE-2026-98260 chain output to the seven user-visible
 * phases:
 *
 * `preflight -> tracefs -> race/plant1-3 -> KO patch -> finit_module ->
 * root_stage -> verify`.
 *
 * The native backend forwards every `run.sh`/`magicroot` line prefixed with
 * `[cve98260] `. Markers are matched leniently so a line wrapped by the log
 * formatter or carrying extra fields still advances the phase. The tracker is
 * monotonic: once a phase completed it never regresses, and a `FAIL=` /
 * `KSU_CHAIN_FAIL` / `PARKED=1` line fails the phase currently in progress.
 */
internal class Cve98260Progress {
    private val states = linkedMapOf<String, String>().apply {
        Phases.forEach { put(it, Pending) }
    }
    private val progress = mutableMapOf<String, Int>()
    private var maxReached = -1

    fun reset() {
        states.keys.forEach { states[it] = Pending }
        progress.clear()
        maxReached = -1
    }

    /** Returns true when the visible step list changed. */
    @Synchronized
    fun feed(line: String): Boolean {
        val text = line.trim()
        if (text.isEmpty()) return false
        var changed = false

        fun advance(index: Int): Boolean {
            if (index < maxReached) return false
            var touched = false
            for (prior in 0 until index) {
                if (states[Phases[prior]] != Done && states[Phases[prior]] != Failed) {
                    states[Phases[prior]] = Done
                    touched = true
                }
            }
            if (states[Phases[index]] == Pending) {
                states[Phases[index]] = Running
                touched = true
            }
            if (index > maxReached) {
                maxReached = index
                touched = true
            }
            return touched
        }

        fun complete(index: Int): Boolean {
            val touched = advance(index)
            if (states[Phases[index]] != Done) {
                states[Phases[index]] = Done
                return true
            }
            return touched
        }

        if (text.contains("CVE-2026-98260 uid=") ||
            text.contains("cve98260: uid=") ||
            text.contains("starting native:")
        ) {
            changed = advance(IndexPreflight) || changed
        }
        if (text.contains("[trace]") || text.contains("[+] pid=")) {
            changed = advance(IndexTracefs) || changed
        }
        if (text.contains("[base] made=") || text.contains("[+] plant attempt") ||
            text.contains("[+] selinux plant attempt") || text.contains("[+] cap plant attempt")
        ) {
            changed = advance(IndexRace) || changed
        }
        val plant = Regex("\\[\\+] plant([123])\\b").find(text)?.groupValues?.get(1)?.toIntOrNull()
        if (plant != null) {
            changed = advance(IndexRace) || changed
            val current = progress[Phases[IndexRace]] ?: 0
            if (plant > current) {
                progress[Phases[IndexRace]] = plant
                changed = true
            }
        }
        if (text.contains("[ksu] ko_patch")) {
            changed = advance(IndexKoPatch) || changed
        }
        if (text.contains("PATCHED=")) {
            changed = complete(IndexKoPatch) || changed
        }
        if (text.contains("[+] loader uid/gid plant attempt") ||
            text.contains("[child] finit_module(")
        ) {
            changed = advance(IndexFinit) || changed
        }
        if (text.contains("[ksu] kernelsu module live")) {
            changed = complete(IndexFinit) || changed
        }
        if (text.contains("[ksu] KSU root, running root_stage") ||
            text.contains("[stage] uid=") ||
            text.contains("[ksu] userspace already usable")
        ) {
            changed = advance(IndexRootStage) || changed
        }
        if (text.contains("ROOT_STAGE_OK") ||
            text.contains("[ksu] root_stage status=0x0") ||
            text.contains("[ksu] userspace already usable")
        ) {
            changed = complete(IndexRootStage) || changed
        }
        if (text.contains("KSU_CHAIN_OK") || text.endsWith("DONE")) {
            changed = advance(IndexVerify) || changed
        }
        if (Cve98260VerificationPrefixes.any(text::contains)) {
            changed = advance(IndexVerify) || changed
            if (text.contains("ok=true")) {
                changed = complete(IndexVerify) || changed
            } else if (text.contains("ok=false")) {
                changed = failCurrent() || changed
            }
        }
        if (text.contains("FAIL=") || text.contains("KSU_CHAIN_FAIL") ||
            text.contains("PARKED=1") || text.contains("finit failed") ||
            text.contains("root_stage failed")
        ) {
            changed = failCurrent() || changed
        }
        return changed
    }

    /** Applies the final report/exit code once the run returned. */
    @Synchronized
    fun finish(exitCode: Int, report: Cve98260Report?) {
        when {
            report?.success == true -> {
                states.keys.forEach { if (states[it] != Failed) states[it] = Done }
                maxReached = Phases.lastIndex
            }

            report?.issue != null || exitCode != 0 -> failCurrent()
            exitCode == 0 -> states.keys.forEach {
                if (states[it] == Pending || states[it] == Running) states[it] = Done
            }
        }
    }

    @Synchronized
    fun snapshot(): List<Cve98260RunStep> = Phases.map { phase ->
        val isRace = phase == Phases[IndexRace]
        Cve98260RunStep(
            phase = phase,
            state = states[phase] ?: Pending,
            progress = if (isRace) progress[phase] ?: 0 else 0,
            total = if (isRace) RacePlants else 0,
        )
    }

    private fun failCurrent(): Boolean {
        val running = states.entries.indexOfLast { it.value == Running }
        val index = if (running >= 0) running else states.entries.indexOfFirst { it.value == Pending }
        if (index < 0) return false
        if (states[Phases[index]] == Failed) return false
        states[Phases[index]] = Failed
        if (index > maxReached) maxReached = index
        return true
    }

    companion object {
        const val Pending = "pending"
        const val Running = "running"
        const val Done = "done"
        const val Failed = "failed"

        const val PhasePreflight = "preflight"
        const val PhaseTracefs = "tracefs"
        const val PhaseRace = "race"
        const val PhaseKoPatch = "ko_patch"
        const val PhaseFinit = "finit_module"
        const val PhaseRootStage = "root_stage"
        const val PhaseVerify = "verify"

        const val RacePlants = 3

        val Phases = listOf(
            PhasePreflight,
            PhaseTracefs,
            PhaseRace,
            PhaseKoPatch,
            PhaseFinit,
            PhaseRootStage,
            PhaseVerify,
        )

        private const val IndexPreflight = 0
        private const val IndexTracefs = 1
        private const val IndexRace = 2
        private const val IndexKoPatch = 3
        private const val IndexFinit = 4
        private const val IndexRootStage = 5
        private const val IndexVerify = 6

        private val Cve98260VerificationPrefixes = listOf("[verify]")
    }
}
