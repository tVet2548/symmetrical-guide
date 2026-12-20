"""Exercise the offline verifier with temporary test-only certificates."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("verify-macho-signature.py")


class SignatureTests(unittest.TestCase):
    def test_embedded_info_plist(self):
        plist = b"<plist><dict/></plist>\0"
        base = 0x100000000

        def check(expected, *, copies=1, parent=b"__TEXT", flags=0, start=512,
                  address=base + 512, sealed=plist, external=False):
            # Recompute the page seal each time to exercise the independent slot check.
            section = struct.pack("<16s16sQQ8I", b"__info_plist", parent, address,
                                  len(plist), start, 0, 0, 0, flags, 0, 0, 0)
            segment = struct.pack("<II16s4Q4I", 0x19, 72 + copies * 80, b"__TEXT",
                                  base, 4096, 0, 4096, 5, 5, copies, 0) + section * copies
            page = bytearray(4096)
            struct.pack_into("<8I", page, 0, 0xFEEDFACF, 0x0100000C, 0, 2,
                             2, len(segment) + 16, 0, 0)
            page[32:32 + len(segment)] = segment
            struct.pack_into("<4I", page, 32 + len(segment), 0x1D, 16, 4096, 132)
            page[512:512 + len(plist)] = plist
            cd = (struct.pack(">9I4B", 0xFADE0C02, 112, 0x20001, 2, 80, 44, 1, 1,
                              4096, 32, 2, 0, 12) + bytes(4) + b"app\0"
                  + hashlib.sha256(sealed).digest() + hashlib.sha256(page).digest())
            with tempfile.TemporaryDirectory() as name:
                path = Path(name) / "image"
                path.write_bytes(page + struct.pack(">5I", 0xFADE0CC0, 132, 1, 0, 20) + cd)
                args = [sys.executable, str(TOOL), str(path)]
                if external:
                    info = Path(name) / "Info.plist"
                    info.write_bytes(plist)
                    args.extend(["--info-plist", str(info)])
                result = subprocess.run(args,
                                        text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn(expected, result.stderr)
            self.assertNotIn("CMS authentication:", result.stdout)
            return result.stdout

        self.assertIn("CodeDirectory integrity: 1 SHA-256", check("no embedded CMS signature"))
        check("special slot 1 hash mismatch", sealed=plist[:-1])
        check("missing data for sealed special slot 1", copies=0)
        check("duplicate Info.plist", copies=2)
        check("ambiguous special slot 1", external=True)
        check("no embedded CMS signature", copies=0, external=True)
        for invalid in (dict(parent=b"__DATA"), dict(flags=1), dict(address=base),
                        dict(start=4095, address=base + 4095)):
            check("invalid file-backed Info.plist", **invalid)

    def test_external_bundle_seals(self):
        info, resources = b"binary plist bytes", b"resource directory\n"
        page = bytearray(4096)
        struct.pack_into("<8I", page, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
        struct.pack_into("<4I", page, 32, 0x1D, 16, len(page), 196)
        cd = (struct.pack(">9I4BI", 0xFADE0C02, 176, 0x20001, 2, 144, 44, 3, 1,
                          len(page), 32, 2, 0, 12, 0) + b"app\0"
              + hashlib.sha256(resources).digest() + bytes(32)
              + hashlib.sha256(info).digest() + hashlib.sha256(page).digest())
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)
            image = tmp / "image"
            image.write_bytes(page + struct.pack(">5I", 0xFADE0CC0, 196, 1, 0, 20) + cd)

            def check(plist, manifest, expected):
                args = [sys.executable, str(TOOL), str(image)]
                for flag, data in (("--info-plist", plist), ("--code-resources", manifest)):
                    if data is not None:
                        path = tmp / flag
                        path.write_bytes(data)
                        args.extend([flag, str(path)])
                result = subprocess.run(args, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertEqual("CodeDirectory integrity:" in result.stdout,
                                 expected == "no embedded CMS signature")

            check(info, resources, "no embedded CMS signature")
            check(None, resources, "missing data for sealed special slot 1")
            check(info, None, "missing data for sealed special slot 3")
            check(info + b" ", resources, "special slot 1 hash mismatch")
            check(info, resources.rstrip(), "special slot 3 hash mismatch")

    def test_integrity_and_explicit_cms_trust_are_separate(self):
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)

            def openssl(*args):
                return subprocess.run(["openssl", *args], cwd=tmp, check=True,
                                      capture_output=True).stdout

            for cert in ("trusted", "other"):
                openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-sha256", "-days", "1", "-subj", f"/CN={cert}",
                        "-keyout", f"{cert}.key", "-out", f"{cert}.pem")

            page = bytearray(4096)
            struct.pack_into("<8I", page, 0, 0xFEEDFACF, 0x0100000C, 0, 7, 1, 16, 0, 0)
            struct.pack_into("<4I", page, 32, 0x1D, 16, len(page), 8192)

            def directory(data, flags):
                return (struct.pack(">9I4BI", 0xFADE0C02, 80, 0x20001, flags, 48, 44,
                                    0, 1, len(data), 32, 2, 0, 12, 0)
                        + b"app\0" + hashlib.sha256(data).digest())

            def write_image(data, cd, cms=b""):
                wrapper = struct.pack(">2I", 0xFADE0B01, 8 + len(cms)) + cms
                header = struct.pack(">7I", 0xFADE0CC0, 28 + len(cd) + len(wrapper), 2,
                                     0, 28, 0x10000, 28 + len(cd))
                (tmp / "image").write_bytes(bytes(data) + (header + cd + wrapper).ljust(8192, b"\0"))

            def check(exit_code, expected, anchors="trusted.pem"):
                result = subprocess.run([sys.executable, str(TOOL.resolve()), str(tmp / "image"),
                                         "--anchors", str(tmp / anchors)], capture_output=True,
                                        text=True)
                self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                self.assertIn(expected, result.stdout + result.stderr)

            cd = directory(page, 0)
            (tmp / "directory").write_bytes(cd)
            cms = openssl("cms", "-sign", "-binary", "-in", "directory", "-signer",
                          "trusted.pem", "-inkey", "trusted.key", "-outform", "DER")
            write_image(page, cd, cms)
            check(0, "CMS authentication: signature and chain verified")
            check(1, "CMS signature or explicit trust chain failed", "other.pem")

            page[128] ^= 1
            write_image(page, cd, cms)
            check(1, "code page 0 hash mismatch")
            write_image(page, directory(page, 0), cms)
            check(1, "CMS signature or explicit trust chain failed")

            write_image(page, directory(page, 2))
            check(1, "no embedded CMS signature")
            check(1, "CodeDirectory integrity: 1 SHA-256 code pages")


if __name__ == "__main__":
    unittest.main()
