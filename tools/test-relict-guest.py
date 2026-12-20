"""Exercise the actual built-in fixture on native ARM64 Linux."""
import signal
import subprocess
import sys

program = sys.argv[1]
expected_output = [
    "Hello from the Relict ARM64 guest!",
    "PASS: ENOSYS continued; EFAULT; write and exit",
]


def check_start(label):
    result = subprocess.run([program], capture_output=True, text=True, timeout=8)
    assert result.returncode == 0, (label, result.returncode, result.stderr)
    assert result.stdout.splitlines() == expected_output, (label, result.stdout)


check_start("initial Start")
crash = subprocess.run([program, "--crash-test"], capture_output=True, text=True, timeout=8)
assert crash.returncode == -signal.SIGSEGV, (crash.returncode, crash.stderr)
assert crash.stderr.strip() == "Child entering intentional fault", crash.stderr
check_start("Start immediately after SIGSEGV")
# Android's crash handler masks SIGSYS and calls getpid outside the guest.
handler = subprocess.run(
    [program, "--test-crash-handler-getpid"], capture_output=True, text=True, timeout=8
)
assert handler.returncode == 77, (handler.returncode, handler.stderr)
assert handler.stderr.strip() == "Child entering intentional fault", handler.stderr
check_start("Start after masked-SIGSYS crash handler")
print("ARM64: Start, SIGSEGV isolation, immediate Start and masked-SIGSYS regression passed")
macho = subprocess.run([program, "--static-macho"], capture_output=True, text=True, timeout=8)
assert macho.returncode == 0, (macho.returncode, macho.stdout, macho.stderr)
assert macho.stdout.splitlines() == [
    "Hello from static Darwin ARM64!",
    "PASS: Darwin write (4) and exit (1) trapped",
], macho.stdout
print("ARM64: static Mach-O loaded, trapped write and exit, and exited with status 0")
