"""Host-only tests using synthetic QEMU serial transcripts."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).with_name("check-relict-dyld-trace.py").resolve()
TRACE = """Commpage: 0xfffffc000 read-only, version 3, ARM64/kernel page shift 14/14
Mapped: dyld=3 main=1 cache=3 (inactive) entry=0x1000 stack=0x2000
First trap: x16=-28 (-28) x8=0 dyld+0x2d708
PASS: task_self_trap returned guest port 1; dyld executed its next instruction
Second trap: x16=-26 (-26) x8=12 dyld+0x2d6f0
PASS: mach_reply_port returned guest port 2; dyld executed its next instruction
Third trap: x16=372 (372) x8=12 dyld+0x2eb50
PASS: thread_selfid returned guest thread ID 1; dyld executed its next instruction
Fourth trap: x16=2147483648 (-2147483648) x8=12 dyld+0x2eeb4
PASS: set cthread self recorded guest TPIDRRO_EL0=0x3000; dyld returned with unchanged x0 and condition flags
Emulated TPIDRRO_EL0 reads after set cthread: 0
Fifth trap: x16=169 (169) x8=1 dyld+0x2ec28
csops operands: pid=0 op=0 output=0x4000 size=4
Stopped at the next dyld event without a reply
Relict probe guest wait status: 0
[    9.239888] reboot: Power down
"""


class TraceTests(unittest.TestCase):
    def check(self, trace, exit_code, text, *options):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.log"
            path.write_bytes(trace.encode("utf-8"))
            result = subprocess.run(
                [sys.executable, TOOL, path, *options], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
        self.assertIn(text, result.stdout + result.stderr)
        if exit_code:
            self.assertNotIn("Trace check passed", result.stdout)

    def test_isolated_and_wrapped_serial_output(self):
        self.check(TRACE, 0, "unanswered csops status query")
        wrapped = "mode=0\nRelict probe guest wait status: 0\nmode=3\n" + TRACE
        self.check(wrapped.replace("\n", "\r\n"), 0, "unanswered csops status query")

    def register_lines(self):
        lines = TRACE.splitlines()
        for i in (2, 4, 6, 8, 11):
            pc = 0x100000 + int(lines[i].split("dyld+")[1], 16)
            args = {8: [0x3000, 0, 0, 2], 11: [0, 0, 0x4000, 4]}.get(i, [0] * 4)
            lines[i] += f" pc={pc:#x}" + "".join(
                f" x{j}={x:#x}" for j, x in enumerate(args + [0] * 4))
        lines[3] += " result=0x1"
        lines[5] += " result=0x2"
        lines[7] += " result=0x1 x1=0x0 carry=0"
        return lines

    def test_register_evidence(self):
        lines = self.register_lines()
        trace = "\n".join(lines)
        self.check(trace, 0, "unanswered csops")
        self.check(trace.replace("pc=0x12ec28", "pc=0x12ec24"), 1, "inconsistent dyld PC")
        self.check(trace.replace(" x7=0x0", "", 1), 1, "expected task_self_trap registers")
        self.check(trace.replace("carry=0", "carry=1"), 1, "expected thread_selfid resume")
        self.check(trace.replace("x2=0x4000", "x2=0x5000"), 1, "expected csops status operands")

    def denial_lines(self):
        lines = self.register_lines()
        sixth = lines[11].replace("Fifth", "Sixth").replace("169", "327").replace("ec28", "ecdc")
        lines[13:13] = [
            "csops denied: EPERM x0=1 x1=0 carry=1; no status written",
            lines[10], sixth,
        ]
        return lines

    def test_denial(self):
        denial = "\n".join(self.denial_lines())
        self.check(denial, 0, "reached issetugid", "--denial")
        self.check(denial.replace("carry=1", "carry=0"), 1, "expected denied status", "--denial")
        self.check(denial.replace("327", "328"), 1, "expected issetugid", "--denial")

    def credential_lines(self):
        lines = self.denial_lines()
        seventh = lines[-4].replace("Sixth", "Seventh").replace("327", "294").replace("ecdc", "ea30")
        lines[-3:-3] = ["issetugid: fresh guest x0=0 x1=0 carry=0", lines[10], seventh]
        return lines

    def test_credentials_requires_resume_after_zero_reply(self):
        lines = self.credential_lines()
        seventh = lines[-4]
        trace = "\n".join(lines)
        self.check(trace, 0, "reached syscall 294", "--credentials")
        wrapped = "mode=4\n" + TRACE + "mode=5\n" + trace
        pending = "\nPending step stop at unchanged PC after SIGSYS"
        self.check(wrapped.replace("status written", "status written" + pending),
                   0, "reached syscall 294", "--credentials")
        self.check(wrapped.replace("guest x0=0", "guest x0=1"), 1, "expected issetugid reply",
                   "--credentials")
        self.check(trace.replace(seventh, ""), 1, "expected syscall 294", "--credentials")
        self.check(trace.replace("pc=0x12ea30", "pc=0x12ea34"), 1, "inconsistent dyld PC",
                   "--credentials")

    def region_lines(self):
        lines = self.credential_lines()
        eighth = lines[-4].replace("Seventh", "Eighth").replace("294", "338").replace("ea30", "ee44")
        lines[-3:-3] = [
            "shared_region_check_np: base=0x180000000 readback OK x0=0 x1=0 carry=0",
            lines[10], eighth,
        ]
        return lines

    def test_region_requires_correct_readback_and_next_stop(self):
        lines = self.region_lines()
        eighth = lines[-4]
        trace = "\n".join(lines)
        self.check(trace, 0, "reached syscall 338", "--region")
        self.check(trace.replace("0x180000000", "0x180004000"), 1, "expected region reply", "--region")
        self.check(trace.replace(eighth, ""), 1, "expected syscall 338", "--region")

    def cache_lines(self):
        lines = self.region_lines()
        eighth = lines[-4]
        directory = "stat64: /System/Library/Caches/com.apple.dyld/"
        lines[-3:-3] = [
            directory + "enable-dylibs-to-override-cache x0=2 carry=1 bytes=0",
            lines[10], eighth.replace("Eighth", "Ninth"),
            directory + "dyld_shared_cache_arm64.development x0=2 carry=1 bytes=0",
            lines[10], eighth.replace("Eighth", "Tenth"),
            directory + "dyld_shared_cache_arm64 x0=0 carry=0 bytes=144",
            lines[10], eighth.replace("Eighth", "Eleventh"),
            directory + "no-dyld2-accelerator-tables x0=2 carry=1 bytes=0",
            lines[10],
        ]
        return lines

    def test_cache_data_reaches_stderr(self):
        lines = self.cache_lines()
        lines.insert(0, "Cache data: v2 pages=32104 links=10382456 (private, non-executable)")
        lines.insert(-3, "Twelfth trap: x16=339 (339) x8=0 dyld+0x2ec70 pc=0x12ec70 "
                     "x0=0x2 x1=0x8000 x2=0x0 x3=0x0 x4=0x0 x5=0x0 x6=0x0 x7=0x0")
        trace = "mode=8\n" + "\n".join(lines)
        self.check(trace, 0, "reached fstat64", "--cache-data")
        for before, after, expected in (
            ("links=10382456", "links=0", "expected cache rebasing"),
            ("x0=0x2 x1=0x8000", "x0=0x1 x1=0x8000", "unexpected fstat64"),
            ("x1=0x8000", "x1=0x0", "unexpected fstat64"),
            ("x16=339", "x16=338", "expected Twelfth"),
        ):
            self.check(trace.replace(before, after), 1, expected, "--cache-data")

    def test_four_cache_stats_and_specific_fault(self):
        lines = self.cache_lines()
        lines[-3:-3] = [
            "Twelfth trap: stopped with signal 11 (code 2) at pc=0x10d6cc",
            "Fault address: 0x1b3520db0", "dyld+0xd6cc instruction=a900241f",
        ]
        trace = "\n".join(lines)
        self.check(trace, 0, "stopped at SIGSEGV", "--cache-stat")
        for before, after, expected in (
            ("bytes=144", "bytes=143", "expected stat64"),
            (".development", "_development", "expected stat64"),
            ("x0=2 carry=1", "x0=2 carry=0", "expected stat64"),
            ("signal 11", "signal 5", "expected Twelfth"),
            ("0x10d6cc", "0x10d6cd", "expected Twelfth"),
            ("0x1b3520db0", "0x0", "expected fault address"),
            ("a900241f", "00000000", "expected fault instruction"),
        ):
            self.check(trace.replace(before, after), 1, expected, "--cache-stat")

    def test_rejects_truncated_or_reordered_events(self):
        self.check(TRACE[:TRACE.index("csops operands")], 1, "expected csops status operands")
        self.check(TRACE[:TRACE.index("[")], 1, "expected guest shutdown")
        lines = TRACE.splitlines()
        lines[4], lines[5] = lines[5], lines[4]
        self.check("\n".join(lines), 1, "expected mach_reply_port")

    def test_rejects_a_false_pass(self):
        cases = (
            ("guest port 2;", "guest port 1;", "expected mach_reply_port resume"),
            ("pid=0 op=0", "pid=0 op=1", "expected csops status operands"),
            ("without a reply", "after replying", "expected unanswered stop"),
            ("wait status: 0", "wait status: 256", "expected probe wait status"),
        )
        for original, replacement, message in cases:
            with self.subTest(original=original):
                self.check(TRACE.replace(original, replacement), 1, message)
        self.check(TRACE + "PASS: dyld booted\n", 1, "unexpected output after guest shutdown")

    def test_earlier_modes_cannot_fill_missing_evidence(self):
        partial = TRACE.replace("Third trap: x16=372 (372) x8=12 dyld+0x2eb50\n", "")
        self.check(TRACE + "mode=3\n" + partial, 1, "expected thread_selfid")


if __name__ == "__main__":
    unittest.main()
