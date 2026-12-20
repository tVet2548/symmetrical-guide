#!/usr/bin/env python3
"""Extract the unmodified D10AP kernel from the pinned 15G77 IPSW for inspection.

Archive and member digest verification establishes byte identity. This tool
does not verify an Apple signing ticket or grant process authorization.
"""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import stat
import struct
from tempfile import TemporaryFile
from xml.parsers.expat import ExpatError
import zipfile

from prepare_ipsw import (
    IPSW_OFFICIAL_SHA256,
    TARGET_BOARD_CONFIG,
    TARGET_BUILD_VERSION,
    TARGET_IOS_VERSION,
    TARGET_PRODUCT_TYPE,
    _read_der_tlv,
    decompress_im4p_payload,
    parse_im4p_or_img4,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_member(archive, name, limit):
    entries = [info for info in archive.infolist() if info.filename == name]
    require(len(entries) == 1 and 0 < entries[0].file_size <= limit,
            f"missing, ambiguous or oversized ZIP member: {name}")
    return archive.read(entries[0])


def copy_pinned_ipsw(ipsw, snapshot):
    digest = hashlib.sha256()
    with os.fdopen(os.open(ipsw, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 4 << 30,
                "expected a regular IPSW within the supported size limit")
        remaining = info.st_size
        while remaining:
            block = source.read(min(4 << 20, remaining))
            require(block, "IPSW was truncated during verification")
            snapshot.write(block)
            digest.update(block)
            remaining -= len(block)
        require(not source.read(1) and digest.hexdigest() == IPSW_OFFICIAL_SHA256,
                "IPSW SHA-256 does not match the pinned 15G77 archive")
    snapshot.seek(0)


def stock_kernel(ipsw):
    # Parse the private snapshot that was hashed, not a mutable source path.
    with TemporaryFile("w+b") as source:
        copy_pinned_ipsw(ipsw, source)
        with zipfile.ZipFile(source) as archive:
            manifest = plistlib.loads(read_member(archive, "BuildManifest.plist", 16 << 20))
            require((manifest["ProductBuildVersion"], manifest["ProductVersion"]) ==
                    (TARGET_BUILD_VERSION, TARGET_IOS_VERSION) and
                    TARGET_PRODUCT_TYPE in manifest["SupportedProductTypes"],
                    "unexpected IPSW build or product")
            identities = [entry for entry in manifest["BuildIdentities"]
                          if entry["Info"]["DeviceClass"] == TARGET_BOARD_CONFIG.lower()]
            require(sorted(entry["Info"]["RestoreBehavior"] for entry in identities) ==
                    ["Erase", "Update"], "expected one D10AP Erase and one Update identity")
            first, second = (entry["Manifest"]["KernelCache"] for entry in identities)
            path = first["Info"]["Path"]
            expected = first["Digest"]
            require(path == second["Info"]["Path"] and isinstance(expected, bytes) and
                    len(expected) == 48 and expected == second["Digest"],
                    "D10AP KernelCache entries disagree or lack SHA-384")
            raw = read_member(archive, path, 64 << 20)
    require(hashlib.sha384(raw).digest() == expected, "KernelCache member SHA-384 mismatch")
    tag, body, end = _read_der_tlv(raw, 0)
    magic_tag, magic, _ = _read_der_tlv(body, 0)
    require((tag, magic_tag, magic, end) == (0x30, 0x16, b"IM4P", len(raw)),
            "expected an exact IM4P member")
    image = parse_im4p_or_img4(raw)
    require(image.fourcc == "krnl" and image.compressed_hint == "lzss" and
            len(image.payload) >= 384 and
            0 < struct.unpack_from(">I", image.payload, 12)[0] <= 64 << 20,
            "unsupported D10AP kernel payload")
    kernel, method = decompress_im4p_payload(image)
    require(len(kernel) >= 32 and struct.unpack_from("<II", kernel) == (0xFEEDFACF, 0x100000C),
            "decoded payload is not an ARM64 Mach-O kernel")
    return path, expected.hex(), kernel, method


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipsw", type=Path)
    parser.add_argument("output", type=Path, help="new file for the unmodified ARM64 kernel")
    args = parser.parse_args()
    try:
        path, digest, kernel, method = stock_kernel(args.ipsw)
        with args.output.open("xb") as destination:
            destination.write(kernel)
    except (OSError, ValueError, TypeError, KeyError, struct.error,
            ExpatError, plistlib.InvalidFileException, zipfile.BadZipFile) as error:
        parser.exit(1, f"Stock kernel extraction failed: {error}\n")
    print(f"{path}: member SHA-384 {digest}")
    print(f"{method}: {len(kernel)} bytes, SHA-256 {hashlib.sha256(kernel).hexdigest()}")
    print("Process authorization was not verified.")


if __name__ == "__main__":
    main()
