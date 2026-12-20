#!/usr/bin/env python3
"""Check saved 15G77 QEMU output through the selected startup stop."""

import argparse
from pathlib import Path
import re


ADDRESS = r"0x[1-9a-f][0-9a-f]*"
EXPECTED = (
    ("commpage", r"Commpage: 0xfffffc000 read-only, version 3, ARM64/kernel page shift 14/14"),
    ("image mappings", rf"Mapped: dyld=3 main=1 cache=3 \(inactive\) entry={ADDRESS} stack={ADDRESS}"),
    ("task_self_trap", r"First trap: x16=-28 \(-28\) x8=0 dyld\+0x2d708"),
    ("task_self_trap resume",
     r"PASS: task_self_trap returned guest port 1; dyld executed its next instruction"),
    ("mach_reply_port", r"Second trap: x16=-26 \(-26\) x8=[0-9]+ dyld\+0x2d6f0"),
    ("mach_reply_port resume",
     r"PASS: mach_reply_port returned guest port 2; dyld executed its next instruction"),
    ("thread_selfid", r"Third trap: x16=372 \(372\) x8=[0-9]+ dyld\+0x2eb50"),
    ("thread_selfid resume",
     r"PASS: thread_selfid returned guest thread ID 1; dyld executed its next instruction"),
    ("thread pointer call",
     r"Fourth trap: x16=2147483648 \(-2147483648\) x8=[0-9]+ dyld\+0x2eeb4"),
    ("thread pointer resume",
     rf"PASS: set cthread self recorded guest TPIDRRO_EL0={ADDRESS}; "
     r"dyld returned with unchanged x0 and condition flags"),
    ("thread pointer read count", r"Emulated TPIDRRO_EL0 reads after set cthread: [0-9]+"),
    ("csops", r"Fifth trap: x16=169 \(169\) x8=[0-9]+ dyld\+0x2ec28"),
    ("csops status operands", rf"csops operands: pid=0 op=0 output={ADDRESS} size=4"),
    ("unanswered stop", r"Stopped at the next dyld event without a reply"),
    ("probe wait status", r"Relict probe guest wait status: 0"),
    ("guest shutdown", r"\[\s*[0-9]+\.[0-9]+\] reboot: Power down"),
)


def check_trace(trace: str, denial=False, credentials=False, region=False, cache_stat=False, cache_data=False) -> None:
    """Check event order and the stop boundary, not firmware or boot authenticity."""
    lines = trace.splitlines()
    if any(line.startswith("FAIL:") for line in lines):
        raise ValueError("trace reports a failure")
    last_mode = 8 if cache_data else 7 if cache_stat else 6 if region else 5 if credentials else 4 if denial else 3
    mode = f"mode={last_mode}"
    starts = [index + 1 for index, line in enumerate(lines) if line == mode]
    if len(starts) > 1:
        raise ValueError("trace contains more than one selected run")
    # Earlier modes cannot supply missing events in the selected run.
    start = starts[0] if starts else 0
    detailed = any(" pc=" in line or " result=" in line for line in lines[start:])
    base = None
    replies = {"task_self_trap resume": " result=0x1", "mach_reply_port resume": " result=0x2",
               "thread_selfid resume": " result=0x1 x1=0x0 carry=0"}
    expected = EXPECTED
    if cache_data:
        expected = (("cache rebasing", r"Cache data: v2 pages=32104 links=10382456 "
                      r"\(private, non-executable\)"),) + expected
    if last_mode >= 4:
        if not detailed:
            raise ValueError("denial test requires register evidence")
        steps = (
            ("denied status", r"csops denied: EPERM x0=1 x1=0 carry=1; no status written",
             "issetugid", r"Sixth trap: x16=327 \(327\) x8=[0-9]+ dyld\+0x2ecdc"),
            ("issetugid reply", r"issetugid: fresh guest x0=0 x1=0 carry=0",
             "syscall 294", r"Seventh trap: x16=294 \(294\) x8=[0-9]+ dyld\+0x2ea30"),
            ("region reply", r"shared_region_check_np: base=0x180000000 readback OK x0=0 x1=0 carry=0",
             "syscall 338", r"Eighth trap: x16=338 \(338\) x8=[0-9]+ dyld\+0x2ee44"),
        )
        steps = steps[:last_mode - 3]
        if last_mode >= 7:
            directory = "/System/Library/Caches/com.apple.dyld/"
            missing = "x0=2 carry=1 bytes=0"
            for filename, outcome, ordinal in (
                ("enable-dylibs-to-override-cache", missing, "Ninth"),
                ("dyld_shared_cache_arm64.development", missing, "Tenth"),
                ("dyld_shared_cache_arm64", "x0=0 carry=0 bytes=144", "Eleventh"),
                ("no-dyld2-accelerator-tables", missing, "Twelfth"),
            ):
                reply = re.escape(f"stat64: {directory}{filename} {outcome}")
                event = rf"{ordinal} trap: x16=338 \(338\) x8=[0-9]+ dyld\+0x2ee44"
                if ordinal == "Twelfth" and cache_data:
                    event = r"Twelfth trap: x16=339 \(339\) x8=[0-9]+ dyld\+0x2ec70"
                elif ordinal == "Twelfth":
                    event = rf"Twelfth trap: stopped with signal 11 \(code 2\) at pc={ADDRESS}"
                steps += ((f"stat64 {filename}", reply, f"{ordinal} trap", event),)
        extra = []
        pending = "Pending step stop at unchanged PC after SIGSYS"
        for reply, result, trap, event in steps:
            extra.append((reply, result))
            after_reply = start + len(expected) - 3 + len(extra)
            if lines[after_reply:after_reply + 1] == [pending]:
                extra.append(("pending step", pending))
            extra.append(("thread pointer reads", r"Emulated TPIDRRO_EL0 reads after set cthread: [0-9]+"))
            extra.append((trap, event))
        if cache_stat:
            extra.extend([
                ("fault address", r"Fault address: 0x1b3520db0"),
                ("fault instruction", r"dyld\+0xd6cc instruction=a900241f"),
            ])
        expected = expected[:-3] + tuple(extra) + expected[-3:]
    for index, (label, pattern) in enumerate(expected, start):
        if detailed and "trap: x16=" in pattern:
            pattern += rf" pc=({ADDRESS})" + "".join(
                rf" x{i}=(0x[0-9a-f]{{1,16}})" for i in range(8))
            match = re.fullmatch(pattern, lines[index]) if index < len(lines) else None
            if not match:
                raise ValueError(f"expected {label} registers")
            pc, *args = (int(value, 16) for value in match.groups())
            offset = int(lines[index].split("dyld+")[1].split()[0], 16)
            if base is None:
                base = pc - offset
            if base <= 0 or pc - offset != base:
                raise ValueError("inconsistent dyld PC")
            if label == "Twelfth trap" and (args[0] != 2 or not args[1]):
                raise ValueError("unexpected fstat64 arguments")
            if label == "thread pointer call":
                if args[3] != 2:
                    raise ValueError("unexpected thread pointer subcode")
                thread_base = args[0]
            if label == "csops":
                if args[:2] != [0, 0] or args[3] != 4:
                    raise ValueError("unexpected csops arguments")
                output = args[2]
        if detailed:
            pattern += replies.get(label, "")
            if label == "Twelfth trap" and cache_stat:
                pattern = pattern.replace(ADDRESS, hex(base + 0xd6cc))
            if label == "thread pointer resume":
                pattern = pattern.replace(ADDRESS, hex(thread_base))
            if label == "csops status operands":
                pattern = pattern.replace(ADDRESS, hex(output))
        if index >= len(lines) or re.fullmatch(pattern, lines[index]) is None:
            raise ValueError(f"line {index + 1}: expected {label}")
    if len(lines) != start + len(expected):
        raise ValueError("unexpected output after guest shutdown")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="saved QEMU serial log or isolated mode block")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--credentials", action="store_true", help="require issetugid then syscall 294")
    modes.add_argument("--denial", action="store_true", help="require EPERM then issetugid")
    modes.add_argument("--region", action="store_true", help="require region readback then syscall 338")
    modes.add_argument("--cache-stat", action="store_true", help="require cache metadata and next stop")
    modes.add_argument("--cache-data", action="store_true", help="require rebasing and fstat64(2)")
    args = parser.parse_args()
    try:
        check_trace(args.trace.read_text(encoding="utf-8"), args.denial, args.credentials, args.region, args.cache_stat,
                    args.cache_data)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Trace check failed: {error}\n")
    if args.cache_data:
        print("Trace check passed: private cache data rebased; dyld reached fstat64 on fd 2.")
        return
    if args.cache_stat:
        print("Four stat64 replies verified; dyld stopped at SIGSEGV in the inactive cache.")
        return
    if args.region:
        print("Trace check passed: shared region readback verified; dyld reached syscall 338.")
        return
    if args.credentials:
        print("Trace check passed: issetugid returned zero; dyld reached syscall 294.")
        return
    if args.denial:
        print("Trace check passed: csops denied; dyld reached issetugid.")
        return
    print("Trace check passed: 15G77 dyld stopped at an unanswered csops status query.")


if __name__ == "__main__":
    main()
