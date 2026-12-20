"""Read 15G77 System bytes from a digest-checked private snapshot, without mounting.

The caller must authenticate the expected digest independently. This module
does not grant signing status or authenticate a caller-supplied digest.
"""
from contextlib import ExitStack, contextmanager
import ctypes as c
import hashlib
import os
from pathlib import Path
import runpy
import stat
import subprocess
from tempfile import TemporaryDirectory
from typing import BinaryIO

_CACHE = runpy.run_path(str(Path(__file__).with_name("relict-cache-metadata.py")))
call = _CACHE["call"]
APFS_OFFSET = 209735680
CHUNK = 4 * 1024 * 1024


def _snapshot(dmg: Path, dest: Path, digest: bytes):
    if not isinstance(digest, bytes) or len(digest) != 48:
        raise ValueError("expected a SHA-384 System digest")
    hasher = hashlib.sha384()
    with os.fdopen(os.open(dmg, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 4 * 1024**3:
            raise ValueError("expected a regular System DMG of supported size")
        remaining = info.st_size
        with dest.open("xb") as target:
            while remaining:
                block = source.read(min(CHUNK, remaining))
                if not block:
                    raise ValueError("truncated System DMG")
                target.write(block)
                hasher.update(block)
                remaining -= len(block)
        if source.read(1) or hasher.digest() != digest:
            raise ValueError("System DMG SHA-384 mismatch")
    dest.chmod(0o400)


def _copy_file(lib, volume, relative_path: str, output: BinaryIO) -> int:
    if (not volume.value or not isinstance(relative_path, str) or
            "\0" in relative_path or "\\" in relative_path or
            any(part in ("", ".", "..") for part in relative_path.split("/"))):
        raise ValueError("expected a relative file path on an open System volume")
    name = b"/" + relative_path.encode("utf-8")
    entry = c.c_void_p()
    if not call(lib, "libfsapfs_volume_get_file_entry_by_utf8_path", volume, name,
                c.c_size_t(len(name)), c.byref(entry), allowed=(0, 1)):
        raise ValueError(f"missing System file: {relative_path}")
    try:
        mode, size = c.c_uint16(), c.c_uint64()
        call(lib, "libfsapfs_file_entry_get_file_mode", entry, c.byref(mode))
        call(lib, "libfsapfs_file_entry_get_size", entry, c.byref(size))
        if (not stat.S_ISREG(mode.value) or mode.value & (stat.S_ISUID | stat.S_ISGID)
                or not 0 < size.value <= 2 * 1024**3):
            raise ValueError(f"unsupported System file: {relative_path}")
        read = lib.libfsapfs_file_entry_read_buffer
        read.restype = c.c_ssize_t
        buf = c.create_string_buffer(min(CHUNK, size.value))
        remaining = size.value
        while remaining:
            error = c.c_void_p()
            requested = min(remaining, len(buf))
            count = read(entry, buf, c.c_size_t(requested), c.byref(error))
            if error:
                lib.libfsapfs_error_free(c.byref(error))
                raise ValueError(f"APFS read failed: {relative_path}")
            if not 0 < count <= requested:
                raise ValueError(f"invalid APFS read length: {relative_path}")
            if output.write(buf[:count]) != count:
                raise OSError(f"short output write: {relative_path}")
            remaining -= count
        return size.value
    finally:
        call(lib, "libfsapfs_file_entry_free", c.byref(entry))


@contextmanager
def system_volume(dmg: Path, digest: bytes):
    """Yield (copy_file(relative_path, output), metadata()) until cleanup."""
    with TemporaryDirectory(prefix="relict-system-") as temp, ExitStack() as cleanup:
        snapshot, image = Path(temp) / "system.dmg", Path(temp) / "system.raw"
        _snapshot(dmg, snapshot, digest)
        try:
            subprocess.run(["dmg2img", "-i", snapshot, "-o", image], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
        except subprocess.SubprocessError as error:
            raise ValueError("System DMG conversion failed") from error
        image.chmod(0o400)
        # Export also checks the APFS container magic, block size and cache presence.
        records = _CACHE["export"](image, APFS_OFFSET)
        lib = c.CDLL("libfsapfs.so.1")
        handle, container, volume = c.c_void_p(), c.c_void_p(), c.c_void_p()
        call(lib, "libbfio_file_range_initialize", c.byref(handle))
        cleanup.callback(call, lib, "libbfio_handle_free", c.byref(handle))
        name = os.fsencode(image)
        call(lib, "libbfio_file_range_set_name", handle, name, c.c_size_t(len(name)))
        call(lib, "libbfio_file_range_set", handle, c.c_int64(APFS_OFFSET), c.c_uint64(0))
        call(lib, "libfsapfs_container_initialize", c.byref(container))
        cleanup.callback(call, lib, "libfsapfs_container_free", c.byref(container))
        call(lib, "libfsapfs_container_open_file_io_handle", container, handle, 1)
        cleanup.callback(call, lib, "libfsapfs_container_close", container, allowed=(0,))
        call(lib, "libfsapfs_container_get_volume_by_index", container, 0, c.byref(volume))
        cleanup.callback(call, lib, "libfsapfs_volume_free", c.byref(volume))

        def copy_file(relative_path: str, output: BinaryIO) -> int:
            return _copy_file(lib, volume, relative_path, output)

        yield copy_file, lambda: records
