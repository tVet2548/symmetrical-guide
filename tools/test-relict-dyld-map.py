"""Host-only regression for mapping permissions; no guest instructions run.

Pass a host build of tools/relict-dyld-probe.c and optionally a host build of
tools/test-relict-dyld-permissions.c to inspect actual Linux page protections.
"""
from contextlib import ExitStack
import errno
import fcntl
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

PAGE = 0x4000
CACHE = Path("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64")


def macho(kind, vmaddr, maximum, *extra):
    segment = struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", vmaddr, PAGE, 0, PAGE,
                          maximum, 5, 0, 0)
    if kind == 7:
        # LC_UNIXTHREAD with ARM_THREAD_STATE64 and an in-segment entry.
        entry = struct.pack("<4I33Q2I", 5, 288, 6, 68, *([0] * 32), vmaddr + 0x1000, 0, 0)
    else:
        entry = struct.pack("<III20s", 0xE, 32, 12, b"/usr/lib/dyld\0")
    commands = segment + entry + b"".join(extra)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, kind, 2 + len(extra), len(commands), 0, 0)
    return (header + commands).ljust(PAGE, b"\0")


def cache(maximum):
    header = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 0, 0)
    mapping = struct.pack("<3Q2I", 0x180000000, PAGE, 0, maximum, 5)
    return (header + mapping).ljust(PAGE, b"\0")


def check_snapshots(probe, paths):
    provenance = runpy.run_path(str(Path(__file__).with_name("relict-provenance.py")))
    with ExitStack() as stack:
        def copy(path, output):
            return output.write(path.read_bytes())

        fds = [provenance["snapshot"](stack, copy, path) for path in paths]
        for fd in fds:
            for change in (lambda: os.pwrite(fd, b"X", 0), lambda: os.ftruncate(fd, 0)):
                try:
                    change()
                except OSError as exc:
                    if exc.errno != errno.EPERM:
                        raise
                else:
                    raise AssertionError("sealed file was mutable")

        def invoke(descriptors, mode="--map-launchd"):
            return subprocess.run([probe, "--sealed", mode, *map(str, descriptors)],
                                  pass_fds=descriptors, capture_output=True, text=True, timeout=10)

        mutable = os.memfd_create("mutable", os.MFD_ALLOW_SEALING)
        stack.callback(os.close, mutable)
        os.write(mutable, paths[1].read_bytes())
        fcntl.fcntl(mutable, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
        for i in range(3):
            bad = fds.copy()
            bad[i] = mutable
            result = invoke(bad)
            if result.returncode != 1 or "immutable snapshot" not in result.stderr:
                raise AssertionError(result)
        if invoke(fds, "--launchd").returncode != 2:
            raise AssertionError("sealed interface accepted invalid mode")
        if invoke(fds, "--trace-launchd").returncode != 2:
            raise AssertionError("sealed trace accepted missing metadata fd")
        if invoke([*fds, mutable], "--trace-launchd").returncode != 1:
            raise AssertionError("sealed trace accepted mutable metadata fd")
        unsealed = subprocess.run([probe, "unused", "--trace-launchd", "3", "4", "5", "6"],
                                  capture_output=True, text=True, timeout=10)
        if unsealed.returncode != 2:
            raise AssertionError(f"unsealed trace mode accepted: {unsealed}")
        # Verify sealed trace rejects non-3-segment caches, then reaches AArch64
        # execution check with a valid 3-segment v2 cache and sealed metadata.
        meta = bytearray(4 * (1 + 144))
        meta[2 * 145] = 1
        struct.pack_into("<Q", meta, 2 * 145 + 1 + 96, paths[2].stat().st_size)
        meta_fd = provenance["snapshot_bytes"](stack, "cache-metadata", bytes(meta))
        bad_cache_trace = subprocess.run([probe, "--sealed", "--trace-launchd",
                                          *map(str, (*fds, meta_fd))],
                                         pass_fds=(*fds, meta_fd), capture_output=True,
                                         text=True, timeout=10)
        if bad_cache_trace.returncode != 1 or "unexpected cache layout" not in bad_cache_trace.stderr:
            raise AssertionError(bad_cache_trace)
        v2_cache = bytearray(3 * PAGE)
        struct.pack_into("<16s4I", v2_cache, 0, b"dyld_v1   arm64", 248, 3, 0, 0)
        for i, prot in enumerate((5, 3, 1)):
            struct.pack_into("<3Q2I", v2_cache, 248 + 32 * i, 0x180000000 + i * PAGE,
                             PAGE, i * PAGE, prot, prot)
        struct.pack_into("<QQ", v2_cache, 56, PAGE * 2, 48)
        struct.pack_into("<6I2Q4H", v2_cache, PAGE * 2, 2, 4096, 40, 4, 48, 0,
                         0xffff0000000000, 0, 0x4000, 0x4000, 0x4000, 0x4000)
        v2_fd = provenance["snapshot_bytes"](stack, "dyld_shared_cache_arm64", bytes(v2_cache))
        v2_meta = bytearray(4 * (1 + 144))
        v2_meta[2 * 145] = 1
        struct.pack_into("<Q", v2_meta, 2 * 145 + 1 + 96, len(v2_cache))
        v2_meta_fd = provenance["snapshot_bytes"](stack, "cache-metadata-v2", bytes(v2_meta))
        trace_fds = (fds[0], fds[1], v2_fd, v2_meta_fd)
        trace_result = subprocess.run([probe, "--sealed", "--trace-launchd",
                                       *map(str, trace_fds)],
                                      pass_fds=trace_fds, capture_output=True,
                                      text=True, timeout=10)
        if ("Launchd LC_MAIN entry=0x100001000 (sealed exec)" not in trace_result.stdout or
                "Mapped: dyld=1 main=1 cache=3 (sealed-exec)" not in trace_result.stdout):
            raise AssertionError(trace_result)
        # Reject non-socket fd passed to --vfs-fd.
        bad_vfs = subprocess.run([probe, "--sealed", "--trace-launchd",
                                  *map(str, trace_fds), "--vfs-fd", str(mutable)],
                                 pass_fds=(*trace_fds, mutable), capture_output=True,
                                 text=True, timeout=10)
        if bad_vfs.returncode != 1 or "SOCK_SEQPACKET" not in bad_vfs.stderr:
            raise AssertionError(bad_vfs)
        original = paths[1].read_bytes()
        paths[1].write_bytes(b"replaced after verification")
        result = invoke(fds)
        paths[1].write_bytes(original)
        if (result.returncode or "argv[0]=/sbin/launchd" not in result.stdout or
                "Launchd LC_MAIN entry=0x100001000 (map only)" not in result.stdout):
            raise AssertionError(result)
    print("PASS: sealed mappings survive source replacement and reject mutable descriptors")


def check_vfs_socket(probe, permissions):
    sv = runpy.run_path(str(Path(__file__).with_name("relict_system_volume.py")))
    stat64 = sv["STAT64"]
    dir_entry = sv["VFS_DIR_ENTRY"]

    class MockBackend:
        def lstat(self, path):
            if path == "/etc":
                return 0, stat64.pack(1, 0o120755, 1, 12, 0, 0, 0, *([0] * 8), 11, 0, 4096)
            if path == "/private":
                return 0, stat64.pack(1, 0o040755, 2, 13, 0, 0, 0, *([0] * 8), 0, 0, 4096)
            if path == "/private/etc":
                return 0, stat64.pack(1, 0o040755, 2, 14, 0, 0, 0, *([0] * 8), 0, 0, 4096)
            if path == "/private/etc/hosts":
                return 0, stat64.pack(1, 0o100644, 1, 15, 0, 0, 0, *([0] * 8), 20, 1, 4096)
            return sv["DARWIN_ENOENT"], b""

        def readlink(self, path):
            if path == "/etc":
                return 0, b"private/etc"
            return sv["DARWIN_ENOENT"], b""

        def read_at(self, path, offset, length):
            if path != "/private/etc/hosts":
                return sv["DARWIN_ENOENT"], b""
            data = b"127.0.0.1 localhost\n"
            return 0, data[offset:offset + length]

        def readdir(self, path, start_idx, max_count):
            if path != "/private/etc" or start_idx > 0 or max_count <= 0:
                return 0, b""
            return 0, dir_entry.pack(15, 8, 5) + b"hosts"

    backend = MockBackend()
    # Direct protocol framing & path-validation checks.
    bad_ver = sv["VFS_REQ_HDR"].pack(99, sv["VFS_OP_LSTAT"], 0, 4) + b"/etc"
    if sv["VFS_RESP_HDR"].unpack_from(sv["handle_vfs_request"](backend, bad_ver), 0)[1] != sv["DARWIN_EINVAL"]:
        raise AssertionError("bad VFS protocol version not rejected")
    dotdot = sv["VFS_REQ_HDR"].pack(sv["VFS_PROTO_VERSION"], sv["VFS_OP_LSTAT"], 0, 11) + b"/../etc/foo"
    if sv["VFS_RESP_HDR"].unpack_from(sv["handle_vfs_request"](backend, dotdot), 0)[1] != sv["DARWIN_EINVAL"]:
        raise AssertionError("parent traversal not rejected in VFS RPC")
    missing = sv["VFS_REQ_HDR"].pack(sv["VFS_PROTO_VERSION"], sv["VFS_OP_LSTAT"], 0, 5) + b"/nope"
    if sv["VFS_RESP_HDR"].unpack_from(sv["handle_vfs_request"](backend, missing), 0)[1] != sv["DARWIN_ENOENT"]:
        raise AssertionError("missing path did not return ENOENT in VFS RPC")

    srv = sv["VfsSocketServer"](backend)
    try:
        res = subprocess.run([permissions, "--test-vfs-sock", str(srv.client_fd)],
                             pass_fds=(srv.client_fd,), capture_output=True, text=True, timeout=10)
        print(res.stdout, end="")
        if res.returncode != 0 or "PASS: C <-> Python VfsSocketServer SOCK_SEQPACKET round-trip" not in res.stdout:
            raise AssertionError(f"VFS socket round-trip failed ({res.returncode}): {res.stderr}")
    finally:
        srv.close()

    # Verify probe accepts a live SOCK_SEQPACKET --vfs-fd alongside sealed descriptors.
    provenance = runpy.run_path(str(Path(__file__).with_name("relict-provenance.py")))
    with ExitStack() as stack:
        dylinker = provenance["snapshot_bytes"](stack, "dyld", macho(7, 0, 5))
        launchd_img = provenance["snapshot_bytes"](stack, "launchd", macho(2, 0x100000000, 5,
                                                   struct.pack("<IIQQ", 0x80000028, 24, 0x1000, 0)))
        v2_cache = bytearray(3 * PAGE)
        struct.pack_into("<16s4I", v2_cache, 0, b"dyld_v1   arm64", 248, 3, 0, 0)
        for i, prot in enumerate((5, 3, 1)):
            struct.pack_into("<3Q2I", v2_cache, 248 + 32 * i, 0x180000000 + i * PAGE,
                             PAGE, i * PAGE, prot, prot)
        struct.pack_into("<QQ", v2_cache, 56, PAGE * 2, 48)
        struct.pack_into("<6I2Q4H", v2_cache, PAGE * 2, 2, 4096, 40, 4, 48, 0,
                         0xffff0000000000, 0, 0x4000, 0x4000, 0x4000, 0x4000)
        v2_fd = provenance["snapshot_bytes"](stack, "dyld_shared_cache_arm64", bytes(v2_cache))
        v2_meta = bytearray(4 * (1 + 144))
        v2_meta[2 * 145] = 1
        struct.pack_into("<Q", v2_meta, 2 * 145 + 1 + 96, len(v2_cache))
        v2_meta_fd = provenance["snapshot_bytes"](stack, "cache-metadata-v2", bytes(v2_meta))
        srv2 = sv["VfsSocketServer"](backend)
        try:
            fds = (dylinker, launchd_img, v2_fd, v2_meta_fd)
            r = subprocess.run([probe, "--sealed", "--trace-launchd", *map(str, fds),
                                "--vfs-fd", str(srv2.client_fd)],
                               pass_fds=(*fds, srv2.client_fd), capture_output=True,
                               text=True, timeout=10)
            if "VFS: verified read-only APFS rootfs socket" not in r.stdout:
                raise AssertionError(r)
        finally:
            srv2.close()
    print("PASS: probe accepts verified SOCK_SEQPACKET --vfs-fd alongside sealed images")


def main():
    probe = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        dylinker = root / "usr/lib/dyld"
        dylinker.parent.mkdir(parents=True)
        executable = root / "main"
        cache_path = root / CACHE
        cache_path.parent.mkdir(parents=True)
        dylinker.write_bytes(macho(7, 0, 5))

        for label, macho_max, cache_max, status, line in (
            ("valid baseline", 5, 5, 0, "Mapped: dyld=1 main=1 cache=1 (inactive)"),
            ("Mach-O initial execute exceeds maximum", 1, 5, 1,
             "invalid Mach-O segment protection limits"),
            ("cache initial execute exceeds maximum", 5, 1, 1,
             "invalid shared-cache protection limits"),
        ):
            executable.write_bytes(macho(2, 0x100000000, macho_max))
            cache_path.write_bytes(cache(cache_max))
            result = subprocess.run([probe, root, executable, "--map-only"],
                                    capture_output=True, text=True, timeout=10, check=False)
            output = result.stdout + result.stderr
            if result.returncode != status or line not in output:
                raise AssertionError((label, result.returncode, output))
            print(f"PASS: {label}")

        for mode in (0o4600, 0o2600):
            executable.chmod(mode)
            result = subprocess.run([probe, root, executable, "--credentials"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode != 1 or "set-ID fixture unsupported" not in result.stderr:
                raise AssertionError(result)
        executable.chmod(0o600)
        print("PASS: credential trace rejects set-ID images")

        # A bad chain must stop before any guest instruction or metadata lookup.
        raw = bytearray(3 * PAGE)
        struct.pack_into("<16s4I", raw, 0, b"dyld_v1   arm64", 248, 3, 0, 0)
        for i, prot in enumerate((5, 3, 1)):
            struct.pack_into("<3Q2I", raw, 248 + 32 * i, 0x180000000 + i * PAGE,
                             PAGE, i * PAGE, prot, prot)
        struct.pack_into("<QQ", raw, 56, PAGE * 2, 48)
        struct.pack_into("<6I2Q4H", raw, PAGE * 2, 2, 4096, 40, 4, 48, 0,
                         0xffff0000000000, 0, 0, 0x4000, 0x4000, 0x4000)
        for delta, reason in ((4, "overlapping cache chain"), (4096, "cache chain outside page")):
            struct.pack_into("<Q", raw, PAGE, delta << 38)
            cache_path.write_bytes(raw)
            result = subprocess.run([probe, root, executable, "--cache-data", root / "unused"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode != 1 or reason not in result.stderr or cache_path.read_bytes() != raw:
                raise AssertionError(result)
        print("PASS: invalid v2 chains rejected without modifying the cache")

        launchd = root / "sbin/launchd"
        launchd.parent.mkdir(exist_ok=True)
        cache_path.write_bytes(cache(5))
        def lc_main(offset):
            return struct.pack("<IIQQ", 0x80000028, 24, offset, 0)

        base = 0x100000000
        launchd.write_bytes(macho(2, base, 5, lc_main(0x1000)))
        result = subprocess.run([probe, root, "--map-launchd"], check=True,
                                capture_output=True, text=True, timeout=10)
        if "argv[0]=/sbin/launchd apple[0]=executable_path=/sbin/launchd" not in result.stdout:
            raise AssertionError(result.stdout)
        if "LC_MAIN entry=0x100001000" not in result.stdout:
            raise AssertionError(result.stdout)
        check_snapshots(probe, [dylinker, launchd, cache_path])
        for mode, path in (
            ("--map-springboard", "/System/Library/CoreServices/SpringBoard.app/SpringBoard"),
            ("--map-backboardd", "/usr/libexec/backboardd"),
        ):
            executable = root / path[1:]
            executable.parent.mkdir(parents=True, exist_ok=True)
            executable.write_bytes(launchd.read_bytes())
            result = subprocess.run([probe, root, mode], check=True, capture_output=True,
                                    text=True, timeout=10)
            if f"argv[0]={path} apple[0]=executable_path={path}" not in result.stdout:
                raise AssertionError(result.stdout)
            rejected = subprocess.run([probe, root, mode, "--console", "metadata"],
                                      capture_output=True, timeout=10)
            if rejected.returncode != 2:
                raise AssertionError(rejected)
            console_mode = mode.replace("--map-", "--")
            for bits in (0o4600, 0o2600):
                executable.chmod(bits)
                rejected = subprocess.run([probe, root, console_mode, "--console", "metadata"],
                                          capture_output=True, text=True, timeout=10)
                if rejected.returncode != 1 or "set-ID fixture unsupported" not in rejected.stderr:
                    raise AssertionError(rejected)
            executable.chmod(0o600)
        print("PASS: SpringBoard and backboardd paths, mode isolation and set-ID rejection")
        thread = struct.pack("<4I33Q2I", 5, 288, 6, 68, *([0] * 32), base + 0x2000, 0, 0)
        launchd.write_bytes(macho(2, base, 5, thread))
        result = subprocess.run([probe, root, "--map-launchd"], check=True,
                                capture_output=True, text=True, timeout=10)
        if "LC_UNIXTHREAD entry=0x100002000" not in result.stdout:
            raise AssertionError(result.stdout)
        for commands in ((), (lc_main(0),), (lc_main(0x1001),), (lc_main(PAGE),),
                         (lc_main(2**64 - 1),), (lc_main(0x1000), lc_main(0x2000))):
            launchd.write_bytes(macho(2, base, 5, *commands))
            result = subprocess.run([probe, root, "--map-launchd"], capture_output=True,
                                    text=True, timeout=10)
            if result.returncode != 1 or "system executable entry" not in result.stderr:
                raise AssertionError(result)
        print("PASS: launchd entry forms, missing, header, alignment, range, overflow, duplicate")
        launchd.write_bytes(dylinker.read_bytes())
        result = subprocess.run([probe, root, "--map-launchd"], capture_output=True,
                                text=True, timeout=10)
        if result.returncode != 1 or "unsupported thin ARM64" not in result.stderr:
            raise AssertionError(result)
        print("PASS: launchd stack identity and wrong image rejection")

        if len(sys.argv) > 2:
            permissions = Path(sys.argv[2]).resolve(strict=True)
            # Last page includes zero-fill, so only the first is eligible.
            for prot in (3, 1):
                linkedit = struct.pack("<II16s4Q4I", 0x19, 72, b"__LINKEDIT",
                                       base + PAGE, 2 * PAGE, PAGE, PAGE + 1, prot, prot, 0, 0)
                launchd.write_bytes(macho(2, base, 5, lc_main(0x1000), linkedit)
                                    + bytes(PAGE + 1))
                if prot == 3:
                    rejected = subprocess.run([probe, root, "--map-launchd"], text=True,
                                              capture_output=True, timeout=10)
                    if rejected.returncode != 1 or "invalid read-only __LINKEDIT" not in rejected.stderr:
                        raise AssertionError(rejected)
            struct.pack_into("<Q", raw, PAGE, 0)
            cache_path.write_bytes(raw)
            perm_result = subprocess.run([permissions, launchd, dylinker, cache_path],
                                         capture_output=True, text=True, timeout=10)
            print(perm_result.stdout, end="")
            if perm_result.returncode != 0:
                raise AssertionError(
                    f"permissions test failed ({perm_result.returncode}): {perm_result.stderr}"
                )
            for marker in (
                "PASS: exclusive sequence decoder",
                "PASS: guest Mach VM arena (map/alloc/dealloc/split/protect/zero-on-reuse/caps/EXEC refusal)",
                "PASS: Mach IPC/MIG server (host_info/stats/version/page_size/clocks/atm/multiuser/special_ports/ports/task/sem)",
                "PASS: pending_step diff checks, sigprocmask rules, VM errno mapping, and bsdthread_register",
                "PASS: Darwin low-VA placement (ISA_MASK/FAST_DATA_MASK, arena, dyld, stack)",
                "PASS: Darwin read-only VFS (PID 1/PPID 0, stat64/lstat64, symlinks, open/read/pread/lseek/fcntl/dir/attrlist, EROFS)",
                "PASS: launchd BSD/MAC wave (__mac_syscall/ioctl/dup2/sigaction/rlimit/statfs64/proc_info/kqueue/memorystatus)",
                "PASS: linear region CFG decoder and VFS path/bytes_read log",
            ):
                if marker not in perm_result.stdout:
                    raise AssertionError(f"missing {marker!r} in {perm_result.stdout!r}")
            check_vfs_socket(probe, permissions)


if __name__ == "__main__":
    main()
