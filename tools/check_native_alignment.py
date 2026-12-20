"""Check the extracted arm64 APK binaries with llvm-readelf -lW."""

import subprocess
import sys
from pathlib import Path

PAGE = 0x4000
REQUIRED = {"librelict_support.so", "libcore_sandbox.so", "librelict_probe.so",
            "librelict_guest.so", "libc++_shared.so"}


def check(readelf, binary):
    loads, relros = [], []
    for line in subprocess.check_output([readelf, "-lW", binary], text=True).splitlines():
        fields = line.split()
        if not fields or fields[0] not in ("LOAD", "GNU_RELRO"):
            continue
        kind, offset, start = fields[:3]
        segment = (int(offset, 16), int(start, 16), int(fields[5], 16), int(fields[-1], 16))
        (loads if kind == "LOAD" else relros).append(segment)

    if not loads:
        raise ValueError("no PT_LOAD headers")
    for offset, start, _, alignment in loads:
        if alignment < PAGE or alignment % PAGE or (offset - start) % PAGE:
            raise ValueError(f"PT_LOAD at {start:#x}: alignment {alignment:#x}, offset {offset:#x}")

    for offset, start, size, _ in relros:
        end = start + size
        page_start = start - start % PAGE
        page_end = (end + PAGE - 1) // PAGE * PAGE
        # Bionic protects whole pages. LLD can start RELRO at the start of a
        # LOAD after leading page padding or end before trailing page padding.
        # Neither rounded edge may cover bytes outside RELRO in a LOAD.
        owners = [
            (file_offset, addr, length)
            for file_offset, addr, length, _ in loads
            if addr <= start < end <= addr + length
        ]
        if len(owners) != 1 or offset - owners[0][0] != start - owners[0][1]:
            raise ValueError(f"invalid GNU_RELRO range [{start:#x}, {end:#x})")
        if owners[0][1] < start and start % PAGE:
            raise ValueError(f"GNU_RELRO at {start:#x} covers earlier data in its LOAD")
        if end % PAGE and owners[0][1] + owners[0][2] > end:
            raise ValueError(f"GNU_RELRO ending at {end:#x} covers later data in its LOAD")
        if any((file_offset, addr, length) != owners[0]
               and length and addr < page_end and addr + length > page_start
               for file_offset, addr, length, _ in loads):
            raise ValueError(f"GNU_RELRO at {start:#x} shares its protected pages with another LOAD")
        print(f"{binary.name}: GNU_RELRO [{start:#x}, {end:#x}) (protects [{page_start:#x}, {page_end:#x}))")
    if not relros:
        print(f"{binary.name}: no GNU_RELRO")
    print(f"{binary.name}: {len(loads)} PT_LOAD segments, all at least 16 KiB aligned")


def main(readelf, directory):
    binaries = {binary.name: binary for binary in Path(directory).glob("*.so")}
    missing = REQUIRED - binaries.keys()
    if missing:
        sys.exit(f"Missing native binaries: {', '.join(sorted(missing))}")
    failed = False
    for binary in sorted(binaries.values()):
        try:
            check(readelf, binary)
        except (ValueError, subprocess.CalledProcessError) as exc:
            print(f"{binary.name}: {exc}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"Usage: {sys.argv[0]} <llvm-readelf> <extracted-library-directory>")
    sys.exit(main(*sys.argv[1:]))
