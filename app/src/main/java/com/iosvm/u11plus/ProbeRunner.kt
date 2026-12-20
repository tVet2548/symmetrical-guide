package com.iosvm.u11plus

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

private fun Process.stopAndWait() {
    if (!isAlive) return
    destroyForcibly()
    if (!waitFor(2, TimeUnit.SECONDS)) {
        throw IOException("Probe did not stop after termination request")
    }
}

// Multiple Activity instances share the same child executables and report files.
// Keep the lock through child cleanup, the recovery run and report publication.
private val sessionLock = Mutex()

internal suspend fun <T> withProbeSession(block: suspend () -> T): T =
    sessionLock.withLock { block() }

private data class ProbeResult(val exitCode: Int?, val lines: List<String>) {
    fun failure() = if (exitCode == null) "FAIL: probe timed out" else "FAIL: probe exit $exitCode"
}

internal suspend fun executeProbe(command: List<String>, crashTest: Boolean): String {
    if (crashTest) require(command.size >= 2 && command.last() == "--crash-test")
    val result = runOnce(command)
    val output = result.lines.joinToString("\n")
    if (!crashTest) {
        val passed = result.exitCode == 0 && result.lines.any { it.startsWith("PASS:") }
        return (if (passed) "PASS" else result.failure()) + "\n$output"
    }
    if (result.exitCode != 139 || "Child entering intentional fault" !in result.lines) {
        return "${result.failure()}\n$output"
    }

    // A surviving Activity alone doesn't establish that Start works again.
    currentCoroutineContext().ensureActive()
    val restart = runOnce(command.dropLast(1))
    val expected = listOf("Hello from the Relict ARM64 guest!",
                          "PASS: ENOSYS continued; EFAULT; write and exit")
    val verdict = when {
        restart.exitCode != 0 -> "${restart.failure()} on restart after child fault"
        restart.lines != expected -> "FAIL: unexpected output on restart after child fault"
        else -> "PASS: child fault isolated; Start succeeded again"
    }
    // Reserve output space for the second run even if the crash handler was noisy.
    return (listOf(verdict) + result.lines.take(5) + "Restart:" + restart.lines.take(10))
        .joinToString("\n")
}

private suspend fun runOnce(command: List<String>): ProbeResult = runInterruptible(Dispatchers.IO) {
    val child = ProcessBuilder(command).redirectErrorStream(true).start()
    val lines = mutableListOf<String>()
    val collect = FutureTask {
        child.inputStream.buffered().use { input ->
            val line = StringBuilder()
            while (lines.size < 15) {
                val byte = input.read()
                if (byte == -1) {
                    if (line.isNotEmpty()) lines.add(line.toString())
                    break
                }
                if (byte == 10) {
                    lines.add(line.toString().trimEnd('\r'))
                    line.clear()
                } else if (line.length < 1024) {
                    line.append(byte.toChar())
                }
            }
            // Continue draining without retaining any additional output.
            val buffer = ByteArray(4096)
            while (input.read(buffer) != -1) Unit
        }
    }
    try {
        Thread(collect, "relict-probe-output").apply { isDaemon = true }.start()
        val exited = child.waitFor(8, TimeUnit.SECONDS)
        if (!exited) child.stopAndWait()
        try {
            collect.get(2, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.ExecutionException) {
            // Some runtimes close the pipe on forced termination. Keep complete lines.
            if (exited || e.cause !is IOException) throw e
        }
        ProbeResult(if (exited) child.exitValue() else null, lines)
    } finally {
        collect.cancel(true)
        child.stopAndWait()
    }
}
