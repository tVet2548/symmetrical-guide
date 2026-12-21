#!/usr/bin/env python3
"""Export four guest stat64 records from volume 0 of a prepared 15G77 APFS image.

Requires libfsapfs.so.1 with libbfio. Output: presence byte then 144 bytes
per path. Guest device 1, APFS block size as I/O hint. BSD flags and inode
generation are unavailable via libfsapfs and left zero. No image is mounted.
"""
import argparse
from contextlib import ExitStack
import ctypes as c
import os
from pathlib import Path
import stat
import struct

CACHE = b"/System/Library/Caches/com.apple.dyld/"
NAMES = (b"enable-dylibs-to-override-cache", b"dyld_shared_cache_arm64.development",
         b"dyld_shared_cache_arm64", b"no-dyld2-accelerator-tables")
# XNU xnu-4570.71.2 bsd/sys/stat.h:166-182, LP64, little endian.
STAT64 = struct.Struct("<iHHQIIi4x8qqqi28x")


def call(lib, name, *args, allowed=(1,)):
    # Explicit ctypes scalar arguments retain the 64-bit offsets and sizes.
    error = c.c_void_p()
    result = getattr(lib, name)(*args, c.byref(error))
    if error:
        lib.libfsapfs_error_free(c.byref(error))
    if result not in allowed:
        raise ValueError(f"{name} failed ({result})")
    return result


def record(lib, volume, path, block_size):
    entry = c.c_void_p()
    found = call(lib, "libfsapfs_volume_get_file_entry_by_utf8_path", volume, path,
                 c.c_size_t(len(path)), c.byref(entry), allowed=(0, 1))
    if not found:
        return bytes(1 + STAT64.size)

    def get(field, kind):
        value = kind()
        call(lib, "libfsapfs_file_entry_get_" + field, entry, c.byref(value))
        return value.value

    try:
        mode = get("file_mode", c.c_uint16)
        if not stat.S_ISREG(mode):
            raise ValueError(f"not a regular file: {path!r}")
        times = []
        for field in ("access", "modification", "inode_change", "creation"):
            times.extend(divmod(get(field + "_time", c.c_int64), 1_000_000_000))
        allocated = 0
        for i in range(get("number_of_extents", c.c_int)):
            size = c.c_uint64()
            flags = c.c_uint32()
            call(lib, "libfsapfs_file_entry_get_extent_by_index", entry, i,
                 c.byref(c.c_int64()), c.byref(size), c.byref(flags))
            if flags.value:
                raise ValueError("unsupported APFS extent flags")
            allocated += size.value
        # Older libfsapfs builds (e.g. Ubuntu 24.04's 20201107) do not export
        # libfsapfs_file_entry_get_number_of_links; files on the read-only
        # 15G77 System volume have nlink == 1.
        links = (get("number_of_links", c.c_uint32)
                 if hasattr(lib, "libfsapfs_file_entry_get_number_of_links") else 1)
        return b"\x01" + STAT64.pack(
            1, mode, links, get("identifier", c.c_uint64),
            get("owner_identifier", c.c_uint32), get("group_identifier", c.c_uint32),
            0, *times, get("size", c.c_uint64), (allocated + 511) // 512, block_size)
    finally:
        call(lib, "libfsapfs_file_entry_free", c.byref(entry))


def export(image, offset):
    with image.open("rb") as source:
        source.seek(offset + 32)
        magic, block_size = struct.unpack("<4sI", source.read(8))
        if magic != b"NXSB" or block_size != 4096:
            raise ValueError("expected 15G77 APFS superblock")
    lib = c.CDLL("libfsapfs.so.1")
    handle, container, volume = c.c_void_p(), c.c_void_p(), c.c_void_p()
    with ExitStack() as cleanup:
        call(lib, "libbfio_file_range_initialize", c.byref(handle))
        cleanup.callback(call, lib, "libbfio_handle_free", c.byref(handle))
        name = os.fsencode(image)
        call(lib, "libbfio_file_range_set_name", handle, name, c.c_size_t(len(name)))
        call(lib, "libbfio_file_range_set", handle, c.c_int64(offset), c.c_uint64(0))
        call(lib, "libfsapfs_container_initialize", c.byref(container))
        cleanup.callback(call, lib, "libfsapfs_container_free", c.byref(container))
        call(lib, "libfsapfs_container_open_file_io_handle", container, handle, 1)
        cleanup.callback(call, lib, "libfsapfs_container_close", container, allowed=(0,))
        call(lib, "libfsapfs_container_get_volume_by_index", container, 0, c.byref(volume))
        cleanup.callback(call, lib, "libfsapfs_volume_free", c.byref(volume))
        rows = [record(lib, volume, CACHE + name, block_size) for name in NAMES]
        if not rows[2][0]:
            raise ValueError("missing regular ARM64 cache")
        return b"".join(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("offset", type=int, help="byte offset of the APFS container")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        data = export(args.image, args.offset)
        with args.output.open("xb") as target:
            target.write(data)
    except (ValueError, OSError, OverflowError, struct.error) as error:
        parser.exit(1, f"metadata export failed: {error}\n")
