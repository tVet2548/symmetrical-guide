#!/usr/bin/env python3
"""Offline integrity and CMS authentication for a bounded Mach-O signature profile.

Format reference: Apple XNU xnu-4570.71.2, osfmk/kern/cs_blobs.h.
This tool never sets process signing flags or makes an execution policy decision.
"""
import argparse
import hashlib
import hmac
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


class VerificationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def signature_slots(image):
    require(len(image) >= 32, "truncated Mach-O header")
    magic, cpu, _, _, count, size, _, _ = struct.unpack_from("<8I", image)
    require((magic, cpu) == (0xFEEDFACF, 0x0100000C), "expected thin ARM64 Mach-O")
    end = 32 + size
    require(end <= len(image) and count <= size // 8, "invalid load-command table")
    pos = 32
    sig = None
    info = None
    for _ in range(count):
        require(pos + 8 <= end, "truncated load command")
        cmd, length = struct.unpack_from("<II", image, pos)
        require(length >= 8 and length % 8 == 0 and pos + length <= end,
                "invalid load-command size")
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            require(length == 16 and sig is None, "invalid/duplicate LC_CODE_SIGNATURE")
            sig = struct.unpack_from("<II", image, pos + 8)
        elif cmd == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "truncated segment")
            segment, vm, span, fileoff, filesz, _, _, sections = struct.unpack_from(
                "<16s4Q3I", image, pos + 8)
            require(length == 72 + sections * 80, "invalid section table")
            for section in range(pos + 72, pos + length, 80):
                name, parent, addr, n, start = struct.unpack_from("<16s16sQQI", image, section)
                if name.split(b"\0", 1)[0] != b"__info_plist":
                    continue
                require(info is None, "duplicate Info.plist section")
                flags, = struct.unpack_from("<I", image, section + 64)
                require(segment == parent == b"__TEXT".ljust(16, b"\0") and
                        name == b"__info_plist".ljust(16, b"\0") and flags == 0 and
                        n > 0 and start >= end and fileoff <= start and
                        start + n <= fileoff + filesz <= len(image) and
                        addr == vm + start - fileoff and addr + n <= vm + span <= 1 << 64,
                        "invalid file-backed Info.plist section")
                info = start, start + n
        pos += length
    require(pos == end and sig is not None, "missing or malformed LC_CODE_SIGNATURE")
    offset, size = sig
    require(end <= offset and offset + size == len(image) and size >= 12,
            "invalid embedded signature range")
    slots = parse_superblob(image[offset:])
    if info is not None:
        # CSSLOT_INFOSLOT seals the exact section bytes, including any padding.
        start, stop = info
        require(stop <= offset and 1 not in slots, "uncovered or ambiguous Info.plist")
        slots[1] = image[start:stop]
    return offset, slots


def parse_superblob(blob):
    size = len(blob)
    require(size >= 12, "truncated signature SuperBlob")
    magic, total, count = struct.unpack_from(">III", blob)
    require(magic == 0xFADE0CC0 and 12 <= total <= size and not any(blob[total:]),
            "invalid embedded signature SuperBlob")
    index_end = 12 + count * 8
    require(index_end <= total and 0 < count <= 16, "invalid signature slot table")
    slots = {}
    ranges = []
    for slot, start in struct.iter_unpack(">II", blob[12:index_end]):
        require(slot not in slots and index_end <= start <= total - 8,
                "invalid/duplicate signature slot")
        _, length = struct.unpack_from(">II", blob, start)
        require(8 <= length <= total - start, "invalid slot size")
        limit = start + length
        require(all(limit <= lo or hi <= start for lo, hi in ranges), "overlapping slots")
        ranges.append((start, limit))
        slots[slot] = blob[start:limit]
    return slots


def check_code_directory(image, offset, slots):
    require(0 in slots, "missing primary CodeDirectory")
    require(all(slot == 0 or slot == 0x10000 or 1 <= slot <= 7 for slot in slots),
            "unsupported signature slots (including alternate CodeDirectories)")
    cd = slots[0]
    require(len(cd) >= 44, "truncated CodeDirectory")
    magic, _, version, flags, hashes, ident, special, count, limit = struct.unpack_from(">9I", cd)
    hash_size, hash_type, _, page_shift = struct.unpack_from(">4B", cd, 36)
    header_sizes = {0x20001: 44, 0x20100: 48, 0x20200: 52, 0x20300: 64, 0x20400: 88}
    require(magic == 0xFADE0C02 and version in header_sizes, "unsupported CodeDirectory version")
    header_size = header_sizes[version]
    require(len(cd) >= header_size, "truncated versioned CodeDirectory")
    require(version < 0x20100 or struct.unpack_from(">I", cd, 44)[0] == 0,
            "scatter CodeDirectories are unsupported")
    require(version < 0x20300 or struct.unpack_from(">Q", cd, 56)[0] == 0,
            "64-bit code limits are unsupported")
    require((hash_size, hash_type) == (32, 2), "expected complete SHA-256 code hashes")
    require(0 <= page_shift <= 20 and limit == offset, "invalid page size or incomplete image seal")
    page = (1 << page_shift) if page_shift else limit
    require(count == (limit + page - 1) // page and special <= 7,
            "invalid CodeDirectory slot counts")
    special_start = hashes - special * hash_size
    require(header_size <= ident < special_start and b"\0" in cd[ident:special_start] and
            hashes + count * hash_size <= len(cd),
            "invalid CodeDirectory hash/identifier bounds")
    for slot in range(count):
        start = slot * page
        digest = hashlib.sha256(image[start:min(start + page, limit)]).digest()
        expected = cd[hashes + slot * hash_size:hashes + (slot + 1) * hash_size]
        require(hmac.compare_digest(digest, expected), f"code page {slot} hash mismatch")
    for slot in range(1, special + 1):
        end = hashes - (slot - 1) * hash_size
        expected = cd[end - hash_size:end]
        if slot not in slots:
            require(not any(expected), f"missing data for sealed special slot {slot}")
        else:
            digest = hashlib.sha256(slots[slot]).digest()
            require(hmac.compare_digest(digest, expected), f"special slot {slot} hash mismatch")
    require(not any(0 < slot < 0x10000 and slot > special for slot in slots),
            "unsealed special slot")
    return cd, count, flags


def verify_cms(cd, cms, anchors):
    # Verify CMS content and chain with OpenSSL. Chain authentication is not a
    # code-signing purpose/entitlements check or a Darwin process trust result.
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        (tmp / "directory").write_bytes(cd)
        (tmp / "cms").write_bytes(cms)
        result = subprocess.run(
            ["openssl", "cms", "-verify", "-verify_retcode", "-binary", "-inform", "DER",
             "-in", str(tmp / "cms"), "-content", str(tmp / "directory"),
             "-signer", str(tmp / "signers"), "-certsout", str(tmp / "certs"),
             "-out", str(tmp / "verified"), "-CAfile", str(anchors.resolve()),
             "-no-CApath", "-no-CAstore", "-auth_level", "2", "-purpose", "any"],
            capture_output=True, timeout=30, check=False)
        detail = result.stderr.decode("utf-8", "replace").strip()
        require(result.returncode == 0,
                "CMS signature or explicit trust chain failed verification"
                + (f": {detail}" if detail else ""))
        require((tmp / "verified").read_bytes() == cd, "CMS authenticated different content")
        return (tmp / "signers").read_bytes(), (tmp / "certs").read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--info-plist", type=Path,
                        help="exact bundle Info.plist bytes sealed by special slot 1")
    parser.add_argument("--code-resources", type=Path,
                        help="exact _CodeSignature/CodeResources manifest sealed by slot 3; "
                             "does not verify the individual resources")
    parser.add_argument("--anchors", type=Path,
                        help="PEM trust anchors explicitly selected by the caller for CMS authentication")
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        offset, slots = signature_slots(image)
        # CSSLOT_INFOSLOT and CSSLOT_RESOURCEDIR cover the original bytes.
        # Never replace an embedded value or reserialize a bundle plist.
        for slot, path in ((1, args.info_plist), (3, args.code_resources)):
            if path is not None:
                require(slot not in slots, f"ambiguous special slot {slot}")
                slots[slot] = path.read_bytes()
        cd, count, flags = check_code_directory(image, offset, slots)
        print(f"CodeDirectory integrity: {count} SHA-256 code pages and sealed slots match "
              f"(flags={flags:#x}).", flush=True)
        wrapper = slots.get(0x10000)
        if wrapper is not None:
            require(wrapper[:4] == b"\xfa\xde\x0b\x01", "invalid CMS wrapper type")
        require(wrapper is not None and len(wrapper) > 8, "no embedded CMS signature to authenticate")
        require(not flags & 2, "ad hoc CodeDirectory does not declare a signer")
        require(args.anchors is not None, "CMS authentication requires explicit trust anchors")
        verify_cms(cd, wrapper[8:], args.anchors)
        print("CMS authentication: signature and chain verified against the supplied anchors.")
    except (VerificationError, OSError, subprocess.TimeoutExpired) as error:
        print(f"Not authenticated: {error}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
