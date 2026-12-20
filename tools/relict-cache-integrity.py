#!/usr/bin/env python3
"""Check a local 15G77 ARM64 cache's embedded page hashes, not its provenance."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import runpy
import struct
import sys

signature = runpy.run_path(str(Path(__file__).with_name("verify-macho-signature.py")))
require = signature["require"]


def verify_cache(path, *, inspect=None, pc=None):
    with Path(path).open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as image:
        # Apple dyld 551 launch-cache/dyld_cache_format.h:33-42.
        require(len(image) >= 56 and image[:16] == b"dyld_v1   arm64\0", "expected dyld_v1 ARM64 cache")
        table, count = struct.unpack_from("<II", image, 16)
        offset, size = struct.unpack_from("<QQ", image, 40)
        size = size or len(image) - offset
        require(12 <= size <= 32 * 1024 * 1024 and offset + size == len(image),
                "invalid cache signature range")
        require(0 < count <= 64 and 56 <= table <= offset - count * 32, "invalid cache mapping table")
        regions = []
        pc_offset = None
        for address, length, start, maximum, initial in struct.iter_unpack(
                "<3Q2I", image[table:table + count * 32]):
            require(length and start + length <= offset and address + length <= 1 << 64 and
                    maximum <= 7 and not initial & ~maximum, "invalid or unsealed cache mapping")
            regions.append((address, address + length))
            if pc is not None and address <= pc and pc + 4 <= address + length and initial & 4:
                pc_offset = start + pc - address
        regions.sort()
        require(all(a[1] <= b[0] for a, b in zip(regions, regions[1:])), "overlapping cache mappings")

        # 15G77 has an ad hoc directory, empty requirements and an empty CMS wrapper.
        # XNU 4570 osfmk/kern/cs_blobs.h: CS_ADHOC, CSMAGIC_BLOBWRAPPER, CS_CDHASH_LEN.
        slots = signature["parse_superblob"](image[offset:])
        require(slots.keys() <= {0, 2, 0x10000}, "unsupported cache signature slots")
        if 2 in slots:
            require(slots[2] == struct.pack(">III", 0xFADE0C01, 12, 0), "unsupported requirements")
        if inspect is None and 0x10000 in slots:
            require(slots[0x10000] == struct.pack(">II", 0xFADE0B01, 8), "unsupported CMS wrapper")
        cd, pages, flags = signature["check_code_directory"](image, offset, slots)
        require(cd[39] == 12, "expected 4 KiB cache seal")
        result = {"pages": pages, "cdhash": hashlib.sha256(cd).digest()[:20].hex(),
                  "authenticated": False}
        if pc is not None:
            require(pc_offset is not None and pc % 4 == 0, "PC outside executable mapping")
            result.update(pc_offset=pc_offset, page=pc_offset // 4096)
        if inspect is None:
            require(flags == 2, "expected ad hoc 4 KiB cache seal")
        else:
            result.update(cms=inspect(cd, slots, flags), flags=flags)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    try:
        print(json.dumps(verify_cache(parser.parse_args().cache)))
    except (OSError, ValueError) as exc:
        print(f"Cache integrity check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
