package com.ghostlock.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.file.Files

class Cve98260RunGuardTest {
    @Test
    fun `same boot attempt blocks a second run`() {
        val root = Files.createTempDirectory("cve98260-guard").toFile()
        try {
            val guard = Cve98260RunGuard(root) { "boot-a" }
            assertNull(guard.inspect())
            guard.markAttempt()
            assertEquals("same_boot_launch", guard.inspect()?.code)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `parked marker wins and requires reboot`() {
        val root = Files.createTempDirectory("cve98260-guard").toFile()
        try {
            val guard = Cve98260RunGuard(root) { "boot-b" }
            guard.markAttempt()
            guard.markParked("PARKED=1")
            val issue = guard.inspect()
            assertEquals("parked_zombie", issue?.code)
            assertEquals("PARKED=1", issue?.detail)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `a new boot ignores the previous attempt`() {
        val root = Files.createTempDirectory("cve98260-guard").toFile()
        try {
            var boot = "boot-c"
            val guard = Cve98260RunGuard(root) { boot }
            guard.markAttempt()
            boot = "boot-d"
            assertNull(guard.inspect())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `rollback allows a retry after a shell preflight failure`() {
        val root = Files.createTempDirectory("cve98260-guard").toFile()
        try {
            val guard = Cve98260RunGuard(root) { "boot-e" }
            guard.markAttempt()
            guard.rollbackAttempt()
            assertNull(guard.inspect())
        } finally {
            root.deleteRecursively()
        }
    }
}
