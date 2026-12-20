"""Synthetic cache seals demonstrate byte integrity, never publisher identity."""
import hashlib
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

VERIFY = runpy.run_path(str(Path(__file__).with_name("relict-cache-integrity.py")))["verify_cache"]
PAGE = 4096
SIGNATURE = 2 * PAGE
DIRECTORY = SIGNATURE + 36


def make_cache(*, payload=1, mapped=SIGNATURE, signature_size=PAGE):
    data = bytearray(SIGNATURE)
    struct.pack_into("<16sII", data, 0, b"dyld_v1   arm64", 256, 1)
    struct.pack_into("<QQ", data, 40, SIGNATURE, signature_size)
    struct.pack_into("<3Q2I", data, 256, 0x180000000, mapped, 0, 5, 5)
    data[-1] = payload

    # Match 15G77's three slots: ad hoc CodeDirectory, requirements, empty CMS.
    requirements = struct.pack(">3I", 0xFADE0C01, 12, 0)
    wrapper = struct.pack(">2I", 0xFADE0B01, 8)
    identity = b"com.apple.dyld.cache.arm64.release\0"
    hashes = hashlib.sha256(requirements).digest() + bytes(32)
    hashes += hashlib.sha256(data[:PAGE]).digest() + hashlib.sha256(data[PAGE:]).digest()
    cd = (struct.pack(">9I4B4I4Q", 0xFADE0C02, 88 + len(identity + hashes), 0x20400,
                      2, 88 + len(identity) + 64, 88, 2, 2, SIGNATURE, 32, 2, 0, 12,
                      0, 0, 0, 0, 0, 0, SIGNATURE, 0) + identity + hashes)
    req_offset = 36 + len(cd)
    header = struct.pack(">9I", 0xFADE0CC0, req_offset + 20, 3, 0, 36,
                         2, req_offset, 0x10000, req_offset + 12)
    data.extend((header + cd + requirements + wrapper).ljust(PAGE, b"\0"))
    return data, hashlib.sha256(cd).hexdigest()[:40]


class CacheIntegrityTests(unittest.TestCase):
    def verify(self, data, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dyld_shared_cache_arm64"
            path.write_bytes(data)
            return VERIFY(path, **kwargs)

    def test_cache_pc_requires_a_complete_executable_instruction(self):
        data, _ = make_cache(mapped=PAGE + 6)
        result = self.verify(data, pc=0x180001000)
        self.assertEqual((result["pc_offset"], result["page"]), (PAGE, 1))
        for pc in (0x180001001, 0x180001004, 0x180002000):
            with self.assertRaisesRegex(ValueError, "outside executable mapping"):
                self.verify(data, pc=pc)

    def test_even_consistently_resealed_pages_are_not_authenticated(self):
        for value in (1, 2):
            data, cdhash = make_cache(payload=value)
            result = self.verify(data)
            self.assertEqual(result["pages"], 2)
            self.assertEqual(result["cdhash"], cdhash)
            self.assertIs(result["authenticated"], False)

    def test_implicit_signature_size_covers_to_eof(self):
        data, cdhash = make_cache(signature_size=0)
        self.assertEqual(self.verify(data)["cdhash"], cdhash)

    def test_modified_page_or_special_slot(self):
        for offset in (PAGE - 1, SIGNATURE - 1, DIRECTORY + 88 + 35):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                data, _ = make_cache()
                data[offset] ^= 1
                self.verify(data)

    def test_valid_hashes_cannot_extend_mapping_into_signature(self):
        data, _ = make_cache(mapped=SIGNATURE + PAGE)
        with self.assertRaises(ValueError):
            self.verify(data)

    def test_invalid_signature_layout(self):
        for offset, value in ((SIGNATURE + 24, 36), (DIRECTORY + 32, PAGE),
                              (DIRECTORY + 28, 1), (DIRECTORY + 16, 0xffffffff)):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                data, _ = make_cache()
                struct.pack_into(">I", data, offset, value)
                self.verify(data)

    def test_truncation_and_nonzero_padding(self):
        data, _ = make_cache()
        with self.assertRaises(ValueError):
            self.verify(data[:-1])
        data[-1] = 1
        with self.assertRaises(ValueError):
            self.verify(data)


if __name__ == "__main__":
    unittest.main()
