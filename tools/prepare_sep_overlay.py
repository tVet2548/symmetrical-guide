"""Create an opt-in, read-only D10 VM overlay for SEP boot testing.

Usage: python3 tools/prepare_sep_overlay.py PATH_TO_PREPARED_SANDBOX
Remove firmware/sep-15g77.overlay and cold boot to return to stock.
This is a virtual file, not a writable APFS transaction: allocation maps
are unchanged. Never apply these blocks to a physical disk.
"""

import argparse
import hashlib
import os
import struct
import tempfile
from pathlib import Path

from prepare_ipsw import compute_file_sha256

DISK_SHA = "b1586feba6053de59d7b421b1964de9293925c8fbb601e94791e8646bd5ee7fb"
SEP_SHA = "cb89f835948f1dcb1cec7bd80f64c6d23936fae77ae1549952f2c0ff1f9b3c1e"
APFS_START = 409640 * 512
PAYLOAD = 0xF3D94000
BLOCK = 4096
NAME = b"sep-firmware.img4\0"
# Next ID after the last extent key of this exact restore image.
FILE_ID = 0x10002A73A


def seal(leaf):
    a = b = 0
    for word, in struct.iter_unpack("<I", leaf[8:]):
        a += word
        b += a
    modulus = 0xFFFFFFFF
    low = modulus - (a + b) % modulus
    struct.pack_into("<II", leaf, 0, low, modulus - (a + low) % modulus)


def value(leaf, slot):
    offset, length = struct.unpack_from("<HH", leaf, 56 + 8 * slot + 4)
    return memoryview(leaf)[BLOCK - offset:BLOCK - offset + length]


def insert(leaf, slot, key, data):
    # Variable-size leaf: keys grow forward, values backward, TOC in key order.
    count, offset, capacity, start, space = struct.unpack_from("<I4H", leaf, 36)
    used = len(key) + len(data)
    if offset or slot > count or space < used or (count + 1) * 8 > capacity:
        raise ValueError("Unexpected APFS leaf layout")
    pos = 56 + capacity + start
    end = pos + space
    leaf[pos:pos + len(key)] = key
    leaf[end - len(data):end] = data
    entry = 56 + slot * 8
    leaf[entry + 8:64 + count * 8] = leaf[entry:56 + count * 8]
    struct.pack_into("<4H", leaf, entry, start, len(key), BLOCK - end + len(data), len(data))
    struct.pack_into("<I4H", leaf, 36, count + 1, 0, capacity, start + len(key), space - used)


def build(root):
    disk = root / "ios11_rootfs.img"
    directory = root / "firmware"
    if compute_file_sha256(disk) != DISK_SHA:
        raise ValueError("Requires the original D10 15G77 raw GPT image")
    with (directory / "sep-firmware.d10.RELEASE.im4p").open("rb") as component:
        firmware = component.read(2801807 + 1)
    if hashlib.sha256(firmware).hexdigest() != SEP_SHA:
        raise ValueError("Expected the verified 15G77 D10 SEP component")
    size = (len(firmware) + BLOCK - 1) & -BLOCK
    with disk.open("rb") as source:
        def read(offset, length=BLOCK):
            source.seek(offset)
            return bytearray(source.read(length))

        parent = read(0xC4201000)
        records = read(0x667A5000)
        inode = bytearray(value(read(0xC423C000), 11))
        if read(PAYLOAD, size) != bytes(size):
            raise ValueError("Expected an empty payload region")

    # Clone SmartIO's regular-file attributes; preserve its name, inode and extent.
    entry = bytearray(value(parent, 13))
    struct.pack_into("<Q", entry, 0, FILE_ID)
    struct.pack_into("<I", value(parent, 12), 56, 2)  # firmware directory children
    insert(parent, 14, struct.pack("<QH", 0x900000000002A607, len(NAME)) + NAME, entry)
    seal(parent)

    struct.pack_into("<Q", inode, 8, FILE_ID)
    # Rename the inline name xfield and move the 40-byte stream after 8-byte padding.
    inode[104:136] = NAME.ljust(24, b"\0")
    struct.pack_into("<H", inode, 94, 24 + 40)
    struct.pack_into("<H", inode, 98, len(NAME))
    struct.pack_into("<QQ", inode, 128, len(firmware), size)
    # Expand the 16-slot TOC by two slots before appending inode, refcount, extent.
    records[200:424] = records[184:408]
    struct.pack_into("<H", records, 42, 144)
    struct.pack_into("<H", records, 46, 3352 - 16)
    insert(records, 14, struct.pack("<Q", FILE_ID | (3 << 60)), inode)
    insert(records, 15, struct.pack("<Q", FILE_ID | (6 << 60)), struct.pack("<I", 1))
    insert(records, 16, struct.pack("<QQ", FILE_ID | (8 << 60), 0),
           struct.pack("<QQQ", size, (PAYLOAD - APFS_START) // BLOCK, 0))
    seal(records)

    target = directory / "sep-15g77.overlay"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / target.name
        path.write_bytes(parent + records + firmware.ljust(size, b"\0"))
        os.replace(path, target)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sandbox", type=Path)
    print(build(parser.parse_args().sandbox))
