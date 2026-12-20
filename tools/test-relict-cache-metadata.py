"""Check a real 15G77 metadata export against the staged cache, without libfsapfs."""
from pathlib import Path
import stat
import struct
import sys


def check(data, cache_size):
    if len(data) != 580 or any(data[435:]) or data[:291] != bytes(290) + b"\x01":
        raise ValueError("expected only the production cache on 15G77")
    row = data[291:435]
    dev, mode, links, inode = struct.unpack_from("<iHHQ", row)
    if dev != 1 or not stat.S_ISREG(mode) or not links or not inode:
        raise ValueError("invalid regular file identity")
    for offset in (32, 48, 64, 80):
        seconds, nanos = struct.unpack_from("<qq", row, offset)
        if seconds <= 0 or not 0 <= nanos < 1_000_000_000:
            raise ValueError("invalid timespec")
    size, blocks, block_size = struct.unpack_from("<qqi", row, 96)
    if size != cache_size or blocks <= 0 or block_size != 4096 or any(row[116:]):
        raise ValueError("invalid 15G77 file size, allocation or reserved fields")


if __name__ == "__main__":
    metadata, cache = map(Path, sys.argv[1:])
    check(metadata.read_bytes(), cache.stat().st_size)
