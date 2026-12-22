#!/usr/bin/env python3
"""Verify Apple CDN provenance and map or trace sealed 15G77 inputs on Linux."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
from http.client import HTTPException
import os
from pathlib import Path
import runpy
import subprocess

from relict_apple_manifest import fetch_system_digest
from relict_apple_cms import inspect_cms
from relict_system_volume import VfsSocketServer, system_volume

HERE = Path(__file__).parent
inventory = runpy.run_path(str(HERE / "relict-firmware-preflight.py"))
cache = runpy.run_path(str(HERE / "relict-cache-integrity.py"))
signature = cache["signature"]
require = signature["require"]
SPRING = inventory["SPRINGBOARD"]
BUNDLE = str(Path(SPRING).parent)
TARGETS = {"launchd": "sbin/launchd", "backboardd": inventory["BACKBOARDD"],
           "springboard": SPRING}
DYLD = "usr/lib/dyld"
CACHE = inventory["CACHE"]
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK


def snapshot(stack, copy_file, name):
    fd = os.memfd_create(Path(name).name, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    stack.callback(os.close, fd)
    with os.fdopen(fd, "wb", closefd=False) as output:
        size = copy_file(name, output)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
    require(os.fstat(fd).st_size == size, f"snapshot size mismatch: {name}")
    return fd


def snapshot_bytes(stack, name, data):
    return snapshot(stack, lambda _, output: output.write(data), name)


def descriptor(fd):
    return Path(f"/proc/self/fd/{fd}")


def check_images(files, *, audit=False, root=None):
    def path(name):
        return descriptor(files[name])

    def inspect(cd, slots, flags):
        return inspect_cms(cd, slots, flags, root, signature["verify_cms"])

    verified = True
    inventory["system_version"](path(inventory["SYSTEM_VERSION"]))
    inventory["job_metadata"](path(BUNDLE + "/Info.plist"), inventory["SPRINGBOARD_INFO"])
    for label, expected in inventory["JOBS"].items():
        inventory["job_metadata"](path(f"System/Library/LaunchDaemons/{label}.plist"), expected)
    for name in (DYLD, *TARGETS.values()):
        image = path(name).read_bytes()
        offset, slots = signature["signature_slots"](image)
        if name == SPRING:
            for slot, suffix in ((1, "/Info.plist"), (3, "/_CodeSignature/CodeResources")):
                require(slot not in slots, f"ambiguous special slot {slot}")
                slots[slot] = path(BUNDLE + suffix).read_bytes()
        cd, pages, flags = signature["check_code_directory"](image, offset, slots)
        if not audit:
            require(flags & 2, f"expected ad hoc signature: {name}")
        cms = inspect(cd, slots, flags)
        verified &= cms == "verified"
        print(f"{name}: {pages} pages, CDHash {hashlib.sha256(cd).hexdigest()[:40]}, "
              f"flags={flags:#x}, CMS={cms}", flush=True)
    pc = 0x18002CA8C
    result = cache["verify_cache"](path(CACHE), inspect=inspect if audit else None, pc=pc)
    print(f"{CACHE}: {result['pages']} pages, CDHash {result['cdhash']}", flush=True)
    print(f"Cache PC {pc:#x}: sealed file offset {result['pc_offset']:#x}, "
          f"page {result['page']}", flush=True)
    if audit:
        print(f"Cache flags={result['flags']:#x}, CMS={result['cms']}", flush=True)
        return verified and result["cms"] == "verified"


def verify_and_map(dmg, probe, root=None, *, trace=False, selected_targets=None, max_steps=None):
    digest = fetch_system_digest()
    print(f"Apple HTTPS 15G77 D10AP System SHA384 {digest.hex()}", flush=True)
    with ExitStack() as stack:
        names = [DYLD, *TARGETS.values(), CACHE, inventory["SYSTEM_VERSION"],
                 BUNDLE + "/Info.plist", BUNDLE + "/_CodeSignature/CodeResources"]
        names.extend(f"System/Library/LaunchDaemons/{label}.plist" for label in inventory["JOBS"])
        with system_volume(dmg, digest, include_vfs=trace) as opened:
            if trace:
                copy_file, get_metadata, vfs_backend = opened
            else:
                copy_file, get_metadata = opened
                vfs_backend = None
            files = {name: snapshot(stack, copy_file, name) for name in names}
            metadata_fd = snapshot_bytes(stack, "cache-metadata", get_metadata()) if trace else None
            if probe is None:
                return check_images(files, audit=True, root=root)
            check_images(files)
            chosen = selected_targets or (("launchd",) if trace else tuple(TARGETS))
            if trace:
                vfs_server = VfsSocketServer(vfs_backend)
                stack.callback(vfs_server.close)
                for option in chosen:
                    name = TARGETS[option]
                    fds = (files[DYLD], files[name], files[CACHE], metadata_fd)
                    vfs_fd = vfs_server.client_fd
                    cmd = [probe, "--sealed", "--trace-" + option, *map(str, fds),
                           "--vfs-fd", str(vfs_fd)]
                    if max_steps is not None:
                        cmd.extend(["--max-steps", str(max_steps)])
                    subprocess.run(cmd, pass_fds=(*fds, vfs_fd), check=True, timeout=960)
            else:
                for option in chosen:
                    name = TARGETS[option]
                    fds = (files[DYLD], files[name], files[CACHE])
                    subprocess.run([probe, "--sealed", "--map-" + option, *map(str, fds)],
                                   pass_fds=fds, check=True, timeout=60)
    if trace:
        print("System provenance, page hashes and sealed trace run verified.")
    else:
        print("System provenance and sealed mappings verified. Process authorization: unavailable.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dmg", type=Path)
    parser.add_argument("probe", type=Path, nargs="?", help="trusted build of relict-dyld-probe.c")
    parser.add_argument("--signatures-only", action="store_true",
                        help="audit embedded CMS without mapping; exit 2 if incomplete")
    parser.add_argument("--apple-root", type=Path, help="AppleIncRootCertificate.cer (DER)")
    parser.add_argument("--trace", action="store_true",
                        help="run verified sealed snapshots with PROT_EXEC via --sealed --trace-TARGET")
    parser.add_argument("--max-steps", type=int, default=None,
                        help="override probe allow-exec step budget (1000..536870912)")
    parser.add_argument("--target", dest="targets", action="append", choices=tuple(TARGETS),
                        help="target executable for mapping or --trace (repeatable)")
    args = parser.parse_args()
    if args.signatures_only != (args.probe is None) or (args.apple_root and args.probe):
        parser.error("supply either a probe or --signatures-only [--apple-root DER]")
    if args.signatures_only and (args.trace or args.targets):
        parser.error("--signatures-only cannot be combined with --trace or --target")
    if args.max_steps is not None and not (1000 <= args.max_steps <= 536870912):
        parser.error("--max-steps must be between 1000 and 536870912")
    if args.max_steps is not None and not args.trace:
        parser.error("--max-steps requires --trace")
    try:
        if args.signatures_only:
            complete = verify_and_map(args.dmg, None, args.apple_root)
            print("Application CMS profile:", "verified" if complete else "incomplete",
                  "| Process authorization: unavailable.")
            raise SystemExit(0 if complete else 2)
        verify_and_map(args.dmg, args.probe.resolve(strict=True),
                       trace=args.trace, selected_targets=args.targets,
                       max_steps=args.max_steps)
    except (OSError, ValueError, HTTPException, subprocess.SubprocessError) as error:
        parser.exit(1, f"Provenance check failed: {error}\n")
