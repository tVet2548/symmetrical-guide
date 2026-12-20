// Linux host only. Compile alongside ProbeRunner.kt with kotlinx-coroutines-core.
package com.iosvm.u11plus

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.nio.file.Files

fun main() = runBlocking {
    suspend fun start() {
        val result = executeProbe(listOf("/bin/echo", "PASS: startup"), false)
        check(result == "PASS\nPASS: startup") { result }
    }
    start()
    suspend fun faultThen(restart: String): String {
        val script = """
            if [ "$1" = "--crash-test" ]; then
                ulimit -c 0
                echo 'Child entering intentional fault' >&2
                kill -SEGV $$
            fi
            $restart
        """.trimIndent()
        return executeProbe(listOf("/bin/sh", "-c", script, "probe", "--crash-test"), true)
    }
    val fault = faultThen("echo 'Hello from the Relict ARM64 guest!'; echo 'PASS: ENOSYS continued; EFAULT; write and exit'")
    check(fault.startsWith("PASS: child fault isolated; Start succeeded again\n")) { fault }
    val broken = faultThen("exit 42")
    check(broken.startsWith("FAIL:") && "exit 42" in broken) { broken }
    val unrelated = faultThen("echo 'PASS: startup'")
    check(unrelated.startsWith("FAIL: unexpected output")) { unrelated }
    val missing = executeProbe(listOf("/bin/sh", "-c", "exit 139", "probe", "--crash-test"), true)
    check(missing.startsWith("FAIL: probe exit 139")) { missing }
    start()

    val pidFile = Files.createTempFile("relict-probe", ".pid")
    try {
        val job = launch {
            withProbeSession {
                executeProbe(listOf("/bin/sh", "-c", "echo \$\$ > \"\$1\"; exec sleep 30", "probe", pidFile.toString()), false)
            }
            error("cancelled child returned a verdict")
        }
        withTimeout(4_000) {
            while (Files.readString(pidFile).trim().toLongOrNull() == null) delay(10)
            val pid = Files.readString(pidFile).trim().toLong()
            check(ProcessHandle.of(pid).orElseThrow().isAlive)
            val queued = launch(start = CoroutineStart.UNDISPATCHED) {
                withProbeSession { error("another child was admitted during execution") }
            }
            queued.cancelAndJoin()
            job.cancelAndJoin()
            check(!ProcessHandle.of(pid).map { it.isAlive }.orElse(false)) { "cancelled child survived" }
        }
        withProbeSession { start() }
    } finally {
        Files.deleteIfExists(pidFile)
    }
    val timeout = executeProbe(listOf("/bin/sh", "-c", "echo waiting; exec sleep 30"), false)
    check(timeout == "FAIL: probe timed out\nwaiting") { timeout }
    start()
    println("PASS: child crash, recovery verdicts, serialized sessions, interruptible cancellation, timeout, immediate restart")
}
