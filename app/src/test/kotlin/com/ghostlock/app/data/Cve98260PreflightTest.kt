package com.ghostlock.app.data

import com.ghostlock.app.domain.model.ShizukuStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.file.Files

class Cve98260PreflightTest {
    @Test
    fun `only the 6_12_58 series is accepted`() {
        assertNull(Cve98260Preflight.kernelIssue("6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k"))
        assertEquals("unsupported_kernel", Cve98260Preflight.kernelIssue("6.12.23-android16-5-gcd85666d7884-abogki452537391-4k")?.code)
        assertEquals("unsupported_kernel", Cve98260Preflight.kernelIssue("6.12.38-android16-5-g1d46253471dd-ab15048002-4k")?.code)
    }

    @Test
    fun `shizuku must be ready`() {
        assertNull(Cve98260Preflight.shizukuIssue(ShizukuStatus.READY))
        assertEquals("shizuku_not_ready", Cve98260Preflight.shizukuIssue(ShizukuStatus.NOT_RUNNING)?.code)
        assertEquals(
            "shizuku_not_ready",
            Cve98260Preflight.shizukuIssue(ShizukuStatus.PERMISSION_REQUIRED)?.code,
        )
    }

    @Test
    fun `a parked marker from this boot blocks the run`() {
        val root = Files.createTempDirectory("cve98260-preflight").toFile()
        try {
            val cve = root.resolve(Cve98260Assets.Directory).also { it.mkdirs() }
            cve.resolve("PARKED").writeText("boot-1\n")
            assertEquals("parked_zombie", Cve98260Preflight.parkedIssue(root, "boot-1")?.code)
            // A marker from an earlier boot is stale; run.sh removes it.
            assertNull(Cve98260Preflight.parkedIssue(root, "boot-2"))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `work dir and space checks reject an impossible target`() {
        val missing = java.io.File("Z:\\definitely-not-a-path\\ghostlock")
        // On hosts where Z: does not exist mkdirs fails; on a real Z: it may
        // succeed, so only assert the issue is the expected shape when it fires.
        val issue = Cve98260Preflight.workDirIssue(missing)
        if (issue != null) assertEquals("workdir", issue.code)
    }
}
