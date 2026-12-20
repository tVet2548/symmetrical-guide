"""Replay a mode 9 console log from the 15G77 fixture with or without libSystem.

A passing regression means dyld printed the expected *failure*. The zero
wait status is the supervisor's and cannot establish guest entry or exit.
"""

import argparse
from pathlib import Path
import re


def check_diagnostic(text, linked=False):
    lines = text.splitlines()
    if [line for line in lines if line.startswith("mode=")] != ["mode=9"]:
        raise ValueError("expected a single mode 9 run")
    if "FAIL:" in text or [s for s in lines if s.startswith("Relict probe guest wait status:")] != [
        "Relict probe guest wait status: 0"
    ]:
        raise ValueError("probe failed or incomplete")

    events = iter(lines)

    def expect(prefix, args=""):
        for line in events:
            if line.startswith(prefix) and args in line:
                return line
        raise ValueError(f"missing or out of order: {prefix} {args}")

    expect("mode=9")
    expect("Cache data: v2 pages=32104 links=10382456 ")
    expect("csops denied: EPERM x0=1 x1=0 carry=1; no status written")
    expect("shared_region_check_np: base=0x180000000 readback OK")
    expect("stat64: /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64 x0=0 carry=0 bytes=144")
    expect("mach_absolute_time: ticks=")
    expect("getpid: guest pid=2 x1=0 carry=0")
    expect("After getpid trap: x16=336 ", " x0=0x2 x1=0x2 x2=0x16 ")
    expect("PROC_PIDREGIONPATHINFO2: no mapped vnode; EINVAL carry=1")
    expect("After region path trap: x16=-27 ")
    expect("thread_self_trap: port=3 send_refs=1")
    for offset in ("2a4d4", "2a610", "11fc4"):
        expect("Guest lock exit dyld+0x" + offset)
    if linked:
        # D10AP 15G77: libSystem.B.dylib __mod_init_func, after v2 rebasing.
        first = re.search(r"First trap: .*?dyld\+0x2d708 pc=(0x[0-9a-f]+)", text)
        if not first or "Guest stderr:" in text or text.count("Cache boundary:") != 1:
            raise ValueError("missing dyld base or unexpected diagnostic")
        lr = int(first[1], 16) - 0x2d708 + 0xf1a4
        boundary = expect("Cache boundary:")
        if boundary != (f"Cache boundary: pc=0x18002ca8c offset=0x2ca8c lr={lr:#x} "
                        "(stopped before execution)"):
            raise ValueError("wrong initializer or call site")
    else:
        expect("After thread self trap: x16=-18 ", " x0=0x1 x1=0x3 ")
        expect("mach_port_deallocate: port=3 send_refs=0 x0=0")
        expect("fstat64: console fd=2 bytes=144 x0=0 carry=0")

        # Preserve trailing spaces between chunks. The probe renders LF as '.'.
        stderr = ""
        for label in ("After thread self", "After stderr"):
            trap = expect(label + " trap: x16=4 ", " x0=0x2 ")
            chunk = expect("Guest stderr: ").removeprefix("Guest stderr: ")
            if f" x2={len(chunk):#x} " not in trap:
                raise ValueError("stderr write length mismatch")
            stderr += chunk
        if stderr != "dyld: libdyld.dylib support not present for LC_MAIN.":
            raise ValueError(f"unexpected dyld diagnostic: {stderr!r}")
        expect("After stderr trap: x16=48 ", " dyld+0x2edfc ")
        if next(events, None) != "Stopped at the next dyld event without a reply":
            raise ValueError("expected unanswered sigprocmask")
    expect("Relict probe guest wait status: 0")

    ticks = []
    for line in lines:
        if line.startswith("mach_absolute_time:"):
            match = re.fullmatch(r"mach_absolute_time: ticks=(\d+) hz=24000000", line)
            if not match:
                raise ValueError("invalid clock reply")
            ticks.append(int(match[1]))
    if len(ticks) < 2 or ticks != sorted(ticks):
        raise ValueError("missing or unordered clock replies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--libsystem", action="store_true")
    args = parser.parse_args()
    text = args.log.read_text()
    try:
        check_diagnostic(text, args.libsystem)
    except ValueError as exc:
        parser.error(str(exc))
    if args.libsystem:
        changes = (("pc=0x18002ca8c", "pc=0x18002ca90"), ("lr=0x", "lr=0x1"),
                   ("offset=0x2ca8c", "offset=0x2ca90"), ("mode=9", "mode=8"))
    else:
        changes = (("LC_MAIN", "SUCCESS"), ("send_refs=0", "send_refs=1"),
                   ("x16=48 ", "x16=49 "), ("mode=9", "mode=9\nmode=9"))
    for old, new in changes:
        try:
            check_diagnostic(text.replace(old, new), args.libsystem)
        except ValueError:
            continue
        raise SystemExit(f"accepted corrupted trace: {old} -> {new}")
    result = "libSystem initializer boundary" if args.libsystem else "missing libdyld LC_MAIN diagnostic"
    print(f"PASS: {result}, rejected four altered logs; guest main did not start")


if __name__ == "__main__":
    main()
