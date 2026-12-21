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
import socket
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import threading
from typing import BinaryIO

_CACHE = runpy.run_path(str(Path(__file__).with_name("relict-cache-metadata.py")))
call = _CACHE["call"]
STAT64 = _CACHE["STAT64"]
APFS_OFFSET = 209735680
CHUNK = 4 * 1024 * 1024

# Read-only VFS socket protocol (version 1, AF_UNIX SOCK_SEQPACKET, little-endian).
VFS_PROTO_VERSION = 1
VFS_OP_LSTAT = 1
VFS_OP_READLINK = 2
VFS_OP_READ_AT = 3
VFS_OP_READDIR = 4
VFS_MAX_PATH = 1023
VFS_MAX_READ = 65536
VFS_MAX_REQ = 2048
VFS_MAX_DIR_BATCH = 64

# Darwin errno values (XNU xnu-4570.71.2 bsd/sys/errno.h).
DARWIN_ENOENT = 2
DARWIN_EIO = 5
DARWIN_EACCES = 13
DARWIN_ENOTDIR = 20
DARWIN_EISDIR = 21
DARWIN_EINVAL = 22
DARWIN_ENAMETOOLONG = 63
DARWIN_ENOTSUP = 45

# Header: version (u8), op/status (u8), reserved (u16), payload_len/arg (u32).
VFS_REQ_HDR = struct.Struct("<BBHI")
VFS_RESP_HDR = struct.Struct("<BBHI")
VFS_READ_ARGS = struct.Struct("<QI")
VFS_DIR_ARGS = struct.Struct("<II")
VFS_DIR_ENTRY = struct.Struct("<QBH")


def _mode_to_dtype(mode: int) -> int:
    kind = stat.S_IFMT(mode)
    if kind == stat.S_IFREG:
        return 8  # DT_REG
    if kind == stat.S_IFDIR:
        return 4  # DT_DIR
    if kind == stat.S_IFLNK:
        return 10  # DT_LNK
    if kind == stat.S_IFCHR:
        return 2  # DT_CHR
    if kind == stat.S_IFBLK:
        return 6  # DT_BLK
    if kind == stat.S_IFIFO:
        return 1  # DT_FIFO
    if kind == stat.S_IFSOCK:
        return 12  # DT_SOCK
    return 0  # DT_UNKNOWN


def _normalize_vfs_path(raw: bytes) -> str:
    if not raw or len(raw) > VFS_MAX_PATH or b"\x00" in raw or b"\\" in raw:
        raise ValueError("invalid VFS path")
    text = raw.decode("utf-8", errors="strict")
    if not text.startswith("/"):
        raise ValueError("expected absolute VFS path")
    parts = [p for p in text.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError("parent traversal forbidden in VFS RPC")
    return "/" + "/".join(parts)


class ApfsVfsBackend:
    """Read-only libfsapfs-backed VFS provider for an already-opened 15G77 volume."""

    def __init__(self, lib, volume, block_size: int = 4096):
        self.lib = lib
        self.volume = volume
        self.block_size = block_size
        self._has_links = hasattr(lib, "libfsapfs_file_entry_get_number_of_links")
        self._has_read_at = hasattr(lib, "libfsapfs_file_entry_read_buffer_at_offset")
        self._has_seek = hasattr(lib, "libfsapfs_file_entry_seek_offset")
        self._read_at = getattr(lib, "libfsapfs_file_entry_read_buffer_at_offset", None)
        if self._read_at is not None:
            self._read_at.restype = c.c_ssize_t
        self._read_buf = getattr(lib, "libfsapfs_file_entry_read_buffer", None)
        if self._read_buf is not None:
            self._read_buf.restype = c.c_ssize_t
        self._seek = getattr(lib, "libfsapfs_file_entry_seek_offset", None)
        if self._seek is not None:
            self._seek.restype = c.c_int64
        self._cached_path = None
        self._cached_entry = c.c_void_p()

    def close(self):
        if self._cached_entry.value:
            call(self.lib, "libfsapfs_file_entry_free", c.byref(self._cached_entry), allowed=(0, 1))
            self._cached_entry = c.c_void_p()
            self._cached_path = None

    def _lookup_entry(self, path: str):
        if self._cached_path == path and self._cached_entry.value:
            return self._cached_entry, False
        raw = path.encode("utf-8")
        entry = c.c_void_p()
        found = call(self.lib, "libfsapfs_volume_get_file_entry_by_utf8_path",
                     self.volume, raw, c.c_size_t(len(raw)), c.byref(entry), allowed=(0, 1))
        if not found:
            return None, False
        return entry, True

    def _entry_get(self, entry, field: str, kind):
        value = kind()
        call(self.lib, "libfsapfs_file_entry_get_" + field, entry, c.byref(value))
        return value.value

    def _entry_utf8_str(self, entry, prefix: str) -> bytes:
        size_fn = prefix + "_size"
        if not hasattr(self.lib, size_fn) or not hasattr(self.lib, prefix):
            return b""
        sz = c.c_size_t()
        res = call(self.lib, size_fn, entry, c.byref(sz), allowed=(0, 1))
        if res != 1 or sz.value == 0:
            return b""
        if sz.value > 4096:
            return b""
        buf = c.create_string_buffer(sz.value)
        res = call(self.lib, prefix, entry, buf, sz, allowed=(0, 1))
        if res != 1:
            return b""
        return buf.raw.split(b"\x00", 1)[0]

    def _free_entry(self, entry, owned: bool):
        if owned and entry is not None and entry.value:
            call(self.lib, "libfsapfs_file_entry_free", c.byref(entry), allowed=(0, 1))

    def lstat(self, path: str):
        entry, owned = self._lookup_entry(path)
        if entry is None:
            return DARWIN_ENOENT, b""
        try:
            mode = self._entry_get(entry, "file_mode", c.c_uint16)
            ino = self._entry_get(entry, "identifier", c.c_uint64)
            uid = self._entry_get(entry, "owner_identifier", c.c_uint32)
            gid = self._entry_get(entry, "group_identifier", c.c_uint32)
            times = []
            for field in ("access", "modification", "inode_change", "creation"):
                times.extend(divmod(self._entry_get(entry, field + "_time", c.c_int64), 1_000_000_000))
            if stat.S_ISREG(mode):
                size = self._entry_get(entry, "size", c.c_uint64)
                allocated = 0
                for i in range(self._entry_get(entry, "number_of_extents", c.c_int)):
                    esize = c.c_uint64()
                    eflags = c.c_uint32()
                    call(self.lib, "libfsapfs_file_entry_get_extent_by_index", entry, i,
                         c.byref(c.c_int64()), c.byref(esize), c.byref(eflags))
                    if not eflags.value:
                        allocated += esize.value
                blocks = (allocated + 511) // 512
                links = self._entry_get(entry, "number_of_links", c.c_uint32) if self._has_links else 1
            elif stat.S_ISDIR(mode):
                size = 0
                blocks = 0
                links = self._entry_get(entry, "number_of_links", c.c_uint32) if self._has_links else 2
            elif stat.S_ISLNK(mode):
                target = self._entry_utf8_str(entry, "libfsapfs_file_entry_get_utf8_symbolic_link_target")
                size = len(target)
                blocks = 0
                links = 1
            else:
                size = 0
                blocks = 0
                links = 1
            data = STAT64.pack(1, mode, min(links, 65535), ino, uid, gid, 0,
                               *times, size, blocks, self.block_size)
            return 0, data
        except (ValueError, OSError, struct.error):
            return DARWIN_EIO, b""
        finally:
            self._free_entry(entry, owned)

    def readlink(self, path: str):
        entry, owned = self._lookup_entry(path)
        if entry is None:
            return DARWIN_ENOENT, b""
        try:
            mode = self._entry_get(entry, "file_mode", c.c_uint16)
            if not stat.S_ISLNK(mode):
                return DARWIN_EINVAL, b""
            target = self._entry_utf8_str(entry, "libfsapfs_file_entry_get_utf8_symbolic_link_target")
            if not target:
                return DARWIN_EIO, b""
            if len(target) > VFS_MAX_PATH:
                return DARWIN_ENAMETOOLONG, b""
            return 0, target
        except (ValueError, OSError):
            return DARWIN_EIO, b""
        finally:
            self._free_entry(entry, owned)

    def read_at(self, path: str, offset: int, length: int):
        if length < 0 or length > VFS_MAX_READ or offset < 0:
            return DARWIN_EINVAL, b""
        if self._cached_path != path or not self._cached_entry.value:
            self.close()
            raw = path.encode("utf-8")
            entry = c.c_void_p()
            found = call(self.lib, "libfsapfs_volume_get_file_entry_by_utf8_path",
                         self.volume, raw, c.c_size_t(len(raw)), c.byref(entry), allowed=(0, 1))
            if not found:
                return DARWIN_ENOENT, b""
            self._cached_path = path
            self._cached_entry = entry
        entry = self._cached_entry
        try:
            mode = self._entry_get(entry, "file_mode", c.c_uint16)
            if stat.S_ISDIR(mode):
                return DARWIN_EISDIR, b""
            if not stat.S_ISREG(mode) or (mode & (stat.S_ISUID | stat.S_ISGID)):
                return DARWIN_EACCES, b""
            size = self._entry_get(entry, "size", c.c_uint64)
            if offset >= size or length == 0:
                return 0, b""
            want = min(length, size - offset)
            buf = c.create_string_buffer(want)
            error = c.c_void_p()
            if self._has_read_at and self._read_at is not None:
                got = self._read_at(entry, buf, c.c_size_t(want), c.c_int64(offset), c.byref(error))
            elif self._has_seek and self._seek is not None and self._read_buf is not None:
                pos = self._seek(entry, c.c_int64(offset), 0, c.byref(error))
                if error:
                    self.lib.libfsapfs_error_free(c.byref(error))
                    return DARWIN_EIO, b""
                if pos != offset:
                    return DARWIN_EIO, b""
                error = c.c_void_p()
                got = self._read_buf(entry, buf, c.c_size_t(want), c.byref(error))
            else:
                return DARWIN_ENOTSUP, b""
            if error:
                self.lib.libfsapfs_error_free(c.byref(error))
                return DARWIN_EIO, b""
            if got < 0 or got > want:
                return DARWIN_EIO, b""
            return 0, buf.raw[:got]
        except (ValueError, OSError):
            self.close()
            return DARWIN_EIO, b""

    def readdir(self, path: str, start_index: int, max_count: int):
        if start_index < 0 or max_count <= 0:
            return DARWIN_EINVAL, b""
        limit = min(max_count, VFS_MAX_DIR_BATCH)
        entry, owned = self._lookup_entry(path)
        if entry is None:
            return DARWIN_ENOENT, b""
        try:
            mode = self._entry_get(entry, "file_mode", c.c_uint16)
            if not stat.S_ISDIR(mode):
                return DARWIN_ENOTDIR, b""
            total = self._entry_get(entry, "number_of_sub_file_entries", c.c_int)
            out = bytearray()
            end = min(total, start_index + limit)
            for idx in range(start_index, end):
                sub = c.c_void_p()
                call(self.lib, "libfsapfs_file_entry_get_sub_file_entry_by_index",
                     entry, c.c_int(idx), c.byref(sub))
                try:
                    sub_name = self._entry_utf8_str(sub, "libfsapfs_file_entry_get_utf8_name")
                    if not sub_name or len(sub_name) > 255 or b"/" in sub_name:
                        continue
                    sub_mode = self._entry_get(sub, "file_mode", c.c_uint16)
                    sub_ino = self._entry_get(sub, "identifier", c.c_uint64)
                    chunk = VFS_DIR_ENTRY.pack(sub_ino, _mode_to_dtype(sub_mode), len(sub_name)) + sub_name
                    if len(out) + len(chunk) > 60000:
                        break
                    out.extend(chunk)
                finally:
                    call(self.lib, "libfsapfs_file_entry_free", c.byref(sub), allowed=(0, 1))
            return 0, bytes(out)
        except (ValueError, OSError, struct.error):
            return DARWIN_EIO, b""
        finally:
            self._free_entry(entry, owned)


def handle_vfs_request(backend, msg: bytes) -> bytes:
    """Decode one VFS request frame and encode one response frame."""
    if len(msg) < VFS_REQ_HDR.size or len(msg) > VFS_MAX_REQ:
        return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_EINVAL, 0, 0)
    ver, op, _res, _arg = VFS_REQ_HDR.unpack_from(msg, 0)
    if ver != VFS_PROTO_VERSION:
        return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_EINVAL, 0, 0)
    body = msg[VFS_REQ_HDR.size:]
    try:
        if op == VFS_OP_LSTAT:
            status, data = backend.lstat(_normalize_vfs_path(body))
        elif op == VFS_OP_READLINK:
            status, data = backend.readlink(_normalize_vfs_path(body))
        elif op == VFS_OP_READ_AT:
            if len(body) < VFS_READ_ARGS.size:
                return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_EINVAL, 0, 0)
            offset, length = VFS_READ_ARGS.unpack_from(body, 0)
            path = _normalize_vfs_path(body[VFS_READ_ARGS.size:])
            status, data = backend.read_at(path, offset, length)
        elif op == VFS_OP_READDIR:
            if len(body) < VFS_DIR_ARGS.size:
                return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_EINVAL, 0, 0)
            index, max_count = VFS_DIR_ARGS.unpack_from(body, 0)
            path = _normalize_vfs_path(body[VFS_DIR_ARGS.size:])
            status, data = backend.readdir(path, index, max_count)
        else:
            return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_ENOTSUP, 0, 0)
    except (ValueError, UnicodeDecodeError):
        return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, DARWIN_EINVAL, 0, 0)
    return VFS_RESP_HDR.pack(VFS_PROTO_VERSION, status, 0, len(data)) + data


class VfsSocketServer:
    """Single-threaded daemon server answering read-only VFS requests over SOCK_SEQPACKET."""

    def __init__(self, backend):
        self.backend = backend
        self.server_sock, self.client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            self.client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
            self.client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        except OSError:
            pass
        self._thread = threading.Thread(target=self._serve, name="relict-vfs-server", daemon=True)
        self._thread.start()

    @property
    def client_fd(self) -> int:
        return self.client_sock.fileno()

    def _serve(self):
        try:
            while True:
                data = self.server_sock.recv(VFS_MAX_REQ + 64)
                if not data:
                    break
                reply = handle_vfs_request(self.backend, data)
                self.server_sock.sendall(reply)
        except OSError:
            pass

    def close(self):
        try:
            self.client_sock.close()
        except OSError:
            pass
        try:
            self.server_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.server_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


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
def system_volume(dmg: Path, digest: bytes, *, include_vfs: bool = False):
    """Yield (copy_file, metadata) or (copy_file, metadata, vfs_backend) until cleanup."""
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

        if include_vfs:
            vfs = ApfsVfsBackend(lib, volume, block_size=4096)
            cleanup.callback(vfs.close)
            yield copy_file, lambda: records, vfs
        else:
            yield copy_file, lambda: records
