"""Audit QEMU 10.2 OBJD-T logs for unintended native TPIDRRO_EL0 reads.

Use with the separate serial trace checker. Translation is not proof of
execution: reject even a translated read conservatively. Keep the translation
log private as it contains firmware bytes.
"""
import argparse
from pathlib import Path
import re

TEXT_SIZE = 0x30000


def check(log, assembly, image):
    bases = [int(pc, 16) - 0x2d708 for pc in
             re.findall(r"First trap: .*?pc=(0x[0-9a-f]+)", log)]
    if len(bases) != 2 or len(set(bases)) != 2:
        raise ValueError("expected two distinct dyld mappings")
    reads = {off for off in range(0, TEXT_SIZE, 4)
             if int.from_bytes(image[off:off + 4], "little") & ~31 == 0xd53bd060}
    if len(reads) != 24:
        raise ValueError("unexpected 15G77 thread pointer instruction layout")

    translated = {base: set() for base in bases}
    address = None
    for line in assembly:
        if line.startswith("0x"):
            address = int(line.split(":")[0], 16)
        elif line.startswith("OBJD-T: ") and address is not None:
            block = bytes.fromhex(line[8:])
            for base in bases:
                offset = address - base
                if 0 <= offset < TEXT_SIZE:
                    if offset % 4 or len(block) % 4 or image[offset:offset + len(block)] != block:
                        raise ValueError(f"unexpected instructions at dyld+{offset:#x}")
                    translated[base].update(range(offset, offset + len(block), 4))
            address += len(block)  # long translations span multiple OBJD-T lines
        else:
            address = None

    for base, offsets in translated.items():
        if not {0x2d708, 0x19f8c, 0x1a118, 0x2d6fc}.issubset(offsets):
            raise ValueError(f"missing dyld translations at {base:#x}")
        if reads & offsets:
            raise ValueError(f"translated native TLS read at dyld+{min(reads & offsets):#x}")
        print(f"dyld {base:#x}: {len(offsets)} instruction locations match; no raw TLS reads")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    parser.add_argument("translations", type=Path)
    parser.add_argument("dyld", type=Path)
    args = parser.parse_args()
    with args.translations.open() as assembly:
        check(args.serial.read_text(), assembly, args.dyld.read_bytes())
