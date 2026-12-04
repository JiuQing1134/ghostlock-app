package com.ghostlock.app.data

import com.ghostlock.app.domain.model.Cve98260Issue
import com.ghostlock.app.domain.model.Cve98260Report
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Cve98260ProgressTest {
    private fun stateOf(steps: List<com.ghostlock.app.domain.model.Cve98260RunStep>, phase: String) =
        steps.first { it.phase == phase }.state

    @Test
    fun `phases advance in execution order`() {
        val progress = Cve98260Progress()
        progress.reset()
        progress.feed("[cve98260] CVE-2026-98260 uid=2000 selinux=Enforcing")
        progress.feed("[cve98260] [trace] start_used=12")
        progress.feed("[cve98260] [+] pid=1234 cpu=2")
        progress.feed("[cve98260] [base] made=8 best=0x1 count=3")
        progress.feed("[cve98260] [+] plant1 target=1 etid=2")
        progress.feed("[cve98260] [+] plant2 target=1 etid=2")
        progress.feed("[cve98260] [+] plant3 target=1 etid=2")
        progress.feed("[cve98260] [ksu] ko_patch slide=1 release=x")
        progress.feed("[cve98260] PATCHED=226 MISSING=0 VERMAGIC=6.12.58")
        progress.feed("[cve98260] [+] loader uid/gid plant attempt 1/3")
        progress.feed("[cve98260] [ksu] kernelsu module live")
        progress.feed("[cve98260] [ksu] KSU root, running root_stage (bootstrap path)")
        progress.feed("[cve98260] ROOT_STAGE_OK")
        progress.feed("[cve98260] KSU_CHAIN_OK")
        progress.feed("[verify] uid=0 context=u:r:ksu:s0 selinux=Enforcing module=live manager=present ksud=present ok=true")

        val steps = progress.snapshot()
        Cve98260Progress.Phases.forEach { assertEquals("$it: ${steps}", Cve98260Progress.Done, stateOf(steps, it)) }
        assertEquals(3, steps.first { it.phase == Cve98260Progress.PhaseRace }.progress)
    }

    @Test
    fun `failure marks the running phase and keeps earlier work`() {
        val progress = Cve98260Progress()
        progress.reset()
        progress.feed("[cve98260] CVE-2026-98260 uid=2000")
        progress.feed("[cve98260] [trace] start_used=1")
        progress.feed("[cve98260] [+] pid=42 cpu=0")
        progress.feed("[cve98260] FAIL=unsupported_kernel")

        val steps = progress.snapshot()
        assertEquals(Cve98260Progress.Failed, stateOf(steps, Cve98260Progress.PhaseTracefs))
        assertEquals(Cve98260Progress.Done, stateOf(steps, Cve98260Progress.PhasePreflight))
        assertEquals(Cve98260Progress.Pending, stateOf(steps, Cve98260Progress.PhaseVerify))
    }

    @Test
    fun `successful report completes every phase`() {
        val progress = Cve98260Progress()
        progress.reset()
        progress.finish(
            0,
            Cve98260Report(
                started = true,
                success = true,
            ),
        )
        assertTrue(progress.snapshot().all { it.state == Cve98260Progress.Done })
    }

    @Test
    fun `failed report leaves a failed phase`() {
        val progress = Cve98260Progress()
        progress.reset()
        progress.feed("[cve98260] CVE-2026-98260 uid=2000")
        progress.finish(
            1,
            Cve98260Report(started = false, issue = Cve98260Issue("no_su_manager")),
        )
        assertTrue(progress.snapshot().any { it.state == Cve98260Progress.Failed })
    }
}
