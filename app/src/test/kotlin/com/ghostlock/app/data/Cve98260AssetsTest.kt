package com.ghostlock.app.data

import android.app.Application
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class Cve98260AssetsTest {
    private val context: Application = RuntimeEnvironment.getApplication()

    @Test
    fun `all eight bundled assets match the fixed table`() {
        assertEquals(8, Cve98260Assets.Assets.size)
        assertNull(Cve98260Assets.verifyBundled(context))
    }

    @Test
    fun `staging verifies the tree and never deletes PARKED`() {
        val root = Files.createTempDirectory("cve98260-assets").toFile()
        try {
            val parked = File(root, "${Cve98260Assets.Directory}/PARKED")
            parked.parentFile!!.mkdirs()
            parked.writeText("boot-1\n")

            assertEquals(Cve98260Assets.StageResult.Staged, Cve98260Assets.stage(context, root))
            assertNull(Cve98260Assets.verifyStaged(root))
            assertEquals("boot-1\n", parked.readText())
            assertTrue(File(root, "${Cve98260Assets.Directory}/run.sh").isFile)

            /* A second run sees identical hashes and writes nothing. */
            assertEquals(Cve98260Assets.StageResult.Unchanged, Cve98260Assets.stage(context, root))
            assertEquals("boot-1\n", parked.readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `a tampered staged file is replaced atomically`() {
        val root = Files.createTempDirectory("cve98260-tamper").toFile()
        try {
            assertEquals(Cve98260Assets.StageResult.Staged, Cve98260Assets.stage(context, root))
            val parked = File(root, "${Cve98260Assets.Directory}/PARKED")
                .apply { writeText("boot-2\n") }
            val run = File(root, "${Cve98260Assets.Directory}/run.sh")
            run.writeText("tampered")

            assertEquals(Cve98260Assets.StageResult.Staged, Cve98260Assets.stage(context, root))
            assertNull(Cve98260Assets.verifyStaged(root))
            assertEquals("boot-2\n", parked.readText())
        } finally {
            root.deleteRecursively()
        }
    }
}
