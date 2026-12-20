"""Check isolated ARM64 Linux dyld diagnostics, including init's wait status."""
import re
import argparse
from pathlib import Path


DISPLAY = (
    ("/usr/libexec/backboardd", "0x1000073bc", 3),
    ("/System/Library/CoreServices/SpringBoard.app/SpringBoard", "0x100015d48", 4),
)


def check(text, jobs=False, target=None):
    if any(marker in text for marker in ("FAIL:", "Next unhandled", "Fault address:",
                                         "Launchd boundary:", "SpringBoard boundary:",
                                         "backboardd boundary:", "Entered shared cache")):
        raise ValueError("unexpected stop or execution")
    lines = text.splitlines()
    events = iter(lines)

    def expect(pattern):
        for line in events:
            match = re.fullmatch(pattern, line)
            if match:
                return match
        raise ValueError(f"missing or out of order: {pattern}")

    path, entry, pid = target or ("/sbin/launchd", "0x10000e824", 2)
    name = Path(path).name
    label = name if target else "Launchd"
    expect(re.escape(f"{label} LC_MAIN entry={entry} (map only)"))
    expect(re.escape(f"Entering dyld for a mapped {path} ({name} entry={entry})"))
    first = expect(r"First trap: x16=-28 .* dyld\+0x2d708 pc=(0x[0-9a-f]+) .*")
    base = int(first[1], 16) - 0x2d708
    expect(r"csops denied: EPERM x0=1 x1=0 carry=1; no status written")
    expect(f"getpid: guest pid={pid} x1=0 carry=0")
    if target:
        expect(r"Symbol lookups: 1 stop=dyld\+0x12bb0 step=[0-9]+")
    else:
        expect(r"Symbol lookups: 1024 stop=dyld\+0x12bb0 step=[0-9]+")
    if target:
        expect(r"Binding stop: dyld\+0x19f8c -> dyld\+0x1a118")
        if pid == 3:
            expect(r"Binding stop: dyld\+0x10fe4 -> dyld\+0x11080")
        else:
            expect(rf"After region path trap: x16=75 .* dyld\+0x2ed24 pc={base + 0x2ed24:#x} "
                   r"x0=0x100a88000 x1=0x18000 x2=0x5 .*")
            expect("madvise: MADV_FREE __LINKEDIT addr=0x100a88000 len=0x18000 "
                   "retained shared pages x0=0 x1=0 carry=0")
    else:
        expect(rf"After region path trap: x16=5 .* dyld\+0x2e6c4 pc={base + 0x2e6c4:#x} "
               rf"x0={base + 0x308ca:#x} x1=0x2 .*")
        expect("open: /dev/dtracehelper O_RDWR ENOENT x0=2 x1=0 carry=1")
    expect(rf"After region path trap: x16=-27 .* dyld\+0x2d6fc pc={base + 0x2d6fc:#x} .*")
    expect("thread_self_trap: port=3 send_refs=1")
    if target:
        expect(r"Completed image scans=[1-9][0-9]* linear blocks=[1-9][0-9]*")
    expect(rf"Cache boundary: pc=0x18002ca8c offset=0x2ca8c lr={base + 0xf1a4:#x} "
           r"\(stopped before execution\)")
    expect(r"Traced child wait status: 0x9 \(supervisor stopped the child\)")
    expect("QEMU init: / probe wait status=0")
    for prefix in (f"{label} LC_MAIN", "Cache boundary:", "Traced child wait status:",
                   "QEMU init: / probe wait status="):
        if sum(line.startswith(prefix) for line in lines) != 1:
            raise ValueError("expected one diagnostic session")

    if jobs:
        for path, entry, _ in DISPLAY:
            expect(re.escape(f"{Path(path).name} LC_MAIN entry={entry} (map only)"))
            expect(re.escape(f"Map only: argv[0]={path} apple[0]=executable_path={path}"))
            expect(re.escape("QEMU init: /. probe wait status=0"))
        if sum(line.startswith("QEMU init: /. probe wait status=") for line in lines) != 2:
            raise ValueError("expected two isolated map probes")


def check_display(log):
    # Split only at the second executable, so one child's events and
    # successful wait cannot satisfy assertions for the other.
    sections = re.split(r"(?=^SpringBoard LC_MAIN )", log, flags=re.MULTILINE)
    if len(sections) != 2:
        raise ValueError("expected backboardd followed by SpringBoard")
    for section, target in zip(sections, DISPLAY):
        check(section, target=target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--display", action="store_true",
                       help="check backboardd then SpringBoard console runs")
    modes.add_argument("--jobs", action="store_true",
                        help="require subsequent backboardd and SpringBoard mappings under /.")
    args = parser.parse_args()
    log = args.log.read_text()
    validate = check_display if args.display else lambda text: check(text, args.jobs)
    validate(log)
    changes = [("EPERM" if args.display else "ENOENT", "success"), ("0x18002ca8c", "0x18002ca90"),
               ("status: 0x9", "status: 0xb"), ("probe wait status=0", "probe wait status=0x100")]
    if args.jobs:
        changes.extend([("0x1000073bc", "0x1000073bd"), ("0x100015d48", "0x100015d44"),
                        ("QEMU init: /. probe wait status=0", "QEMU init: /. probe wait status=0xb")])
    if args.display:
        changes.extend([("guest pid=4", "guest pid=3"), ("len=0x18000", "len=0x1c000"), ("0x1000073bc", "0x1000073bd"),
                        ("0x100015d48", "0x100015d44")])
    for before, after in changes:
        try:
            validate(log.replace(before, after))
        except ValueError:
            continue
        raise SystemExit(f"accepted corruption: {before}")
    subjects = "backboardd and SpringBoard" if args.display else "launchd"
    print(f"PASS: {subjects} mapped, dyld reached libSystem boundary; rejected {len(changes)} altered logs")
