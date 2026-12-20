"""Targeted CLI regressions for Relict's read-only firmware inventory."""
import plistlib
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

TOOL = Path(__file__).with_name("relict-firmware-preflight.py").resolve()
VERSION = "System/Library/CoreServices/SystemVersion.plist"
CACHE = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.root = self.workspace / "system"
        self.ipsw = self.workspace / "firmware.ipsw"
        self.put(VERSION, plistlib.dumps({"ProductVersion": "11.4.1", "ProductBuildVersion": "15G77"}))
        for name, kind in (
            ("usr/lib/dyld", 7),
            ("sbin/launchd", 2),
            ("System/Library/CoreServices/SpringBoard.app/SpringBoard", 2),
        ):
            # Parser fixture only; these files are never executed.
            header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, kind, 1, 72, 0, 0)
            segment = struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", 0, 4096, 0, 104, 5, 5, 0, 0)
            self.put(name, header + segment)
        header = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 0, 0)
        self.put(CACHE, header + struct.pack("<3Q2I", 0x180000000, 64, 0, 5, 5))
        with zipfile.ZipFile(self.ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps({
                "ProductVersion": "11.4.1", "ProductBuildVersion": "15G77",
                "SupportedProductTypes": ["iPhone9,1"],
                "BuildIdentities": [{"Info": {"DeviceClass": "d10ap"}}],
            }))

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def run_preflight(self, *options):
        return subprocess.run(
            [sys.executable, TOOL, self.root, "--ipsw", self.ipsw, *options],
            capture_output=True, text=True, check=False)

    def test_inventory_pass_is_not_boot_or_signing_status(self):
        result = self.run_preflight()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("iPhone9,1/d10ap identity listed", result.stdout)
        self.assertIn("Boot/signing status: not tested", result.stdout)

    def test_wrong_build_and_escaped_guest_path_are_reported(self):
        self.put(VERSION, plistlib.dumps({"ProductVersion": "11.4.1", "ProductBuildVersion": "15G76"}))
        launchd = self.root / "sbin/launchd"
        external = self.workspace / "external"
        launchd.rename(external)
        launchd.symlink_to(external)
        result = self.run_preflight()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("expected iOS 11.4.1 (15G77)", result.stdout)
        self.assertIn("FAIL sbin/launchd: path resolves outside", result.stdout)

    def install_jobs(self):
        self.put("usr/libexec/backboardd", (self.root / "sbin/launchd").read_bytes())
        self.put("System/Library/CoreServices/SpringBoard.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.apple.springboard", "CFBundleExecutable": "SpringBoard",
            "CFBundlePackageType": "APPL", "CFBundleName": "SpringBoard",
        }))
        # Use the pinned service inventory as a baseline for targeted mutations.
        jobs = runpy.run_path(str(TOOL))["JOBS"]
        for label, job in jobs.items():
            self.put(f"System/Library/LaunchDaemons/{label}.plist",
                     plistlib.dumps(job, fmt=plistlib.FMT_BINARY))
        return jobs

    def test_jobs_include_backboardd_in_recursive_imports(self):
        self.install_jobs()
        cache = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 64, 1)
        cache += struct.pack("<3Q2I", 0x180000000, 128, 0, 5, 5)
        cache += struct.pack("<3Q2I", 0x180000000, 0, 0, 96, 0)
        self.put(CACHE, cache + b"/libA\0".ljust(32, b"\0"))
        result = self.run_preflight("--jobs", "--recursive")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("34 MachServices declared", result.stdout)
        self.assertIn("20 MachServices declared", result.stdout)
        self.assertIn("usr/libexec/backboardd: 0 unique cached images", result.stdout)
        image = self.root / "usr/libexec/backboardd"
        main = bytearray(image.read_bytes())
        struct.pack_into("<II", main, 16, 2, 104)
        image.write_bytes(main + struct.pack("<6I8s", 0xC, 32, 24, 0, 0, 0, b"/libB"))
        result = self.run_preflight("--jobs", "--recursive")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL outside cache index: b'/libB'", result.stdout)

    def test_jobs_reject_changed_launch_contracts(self):
        jobs = self.install_jobs()
        spring = jobs["com.apple.SpringBoard"]
        back = jobs["com.apple.backboardd"]
        services = back["MachServices"].copy()
        services["com.apple.CARenderServer"] = {"ResetAtClose": 1}
        for job, updates, field in (
            (spring, {"Program": "/other"}, "unexpected field 'Program'"),
            (back, {"ProgramArguments": ["/sbin/launchd"]}, "ProgramArguments"),
            (spring, {"RunAtLoad": 1}, "RunAtLoad"),
            (back, {"MachServices": services}, "MachServices.com.apple.CARenderServer.ResetAtClose"),
            (spring, {"EmbeddedHomeScreen": False}, "EmbeddedHomeScreen"),
        ):
            with self.subTest(field=field):
                path = self.put(f"System/Library/LaunchDaemons/{job['Label']}.plist",
                                plistlib.dumps({**job, **updates}))
                result = self.run_preflight("--jobs")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(field, result.stdout)
                path.write_bytes(plistlib.dumps(job))
        self.put("System/Library/CoreServices/SpringBoard.app/Info.plist",
                 plistlib.dumps({"CFBundleIdentifier": "com.apple.SpringBoard"}))
        result = self.run_preflight("--jobs")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("CFBundleIdentifier: expected 'com.apple.springboard'", result.stdout)

    def test_direct_import_index_and_missing_dependencies(self):
        cache = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 64, 1)
        cache += struct.pack("<3Q2I", 0x180000000, 128, 0, 5, 5)
        cache += struct.pack("<3Q2I", 0x180000000, 0, 0, 96, 0)
        self.put(CACHE, cache + b"/libA\0".ljust(32, b"\0"))
        image = self.root / "sbin/launchd"
        main = bytearray(image.read_bytes())
        struct.pack_into("<II", main, 16, 3, 136)
        main += struct.pack("<6I8s", 0xc, 32, 24, 0, 0, 0, b"/libA")
        main += struct.pack("<6I8s", 0x80000018, 32, 24, 0, 0, 0, b"/libB")
        image.write_bytes(main)
        result = self.run_preflight("--imports")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("1/2 direct imports indexed", result.stdout)
        self.assertIn("WEAK outside cache index", result.stdout)
        image.write_bytes(main.replace(b"/libA", b"/libC"))
        result = self.run_preflight("--imports")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL outside cache index", result.stdout)
        self.put(CACHE, cache[:-8] + struct.pack("<II", 9999, 0))
        result = self.run_preflight("--imports")
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid cache path offset", result.stdout)

    def test_recursive_cache_alias_cycle_and_broken_edges(self):
        def dylib(cmd, name):
            return struct.pack("<6I8s", cmd, 32, 24, 0, 0, 0, name)

        path = self.root / "sbin/launchd"
        main = bytearray(path.read_bytes())
        struct.pack_into("<II", main, 16, 2, 104)
        path.write_bytes(main + dylib(0xC, b"/alias"))
        base = 0x180000000
        cache = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 64, 2)
        cache += struct.pack("<3Q2I", base, 512, 256, 5, 5)
        for start in (128, 131):
            cache += struct.pack("<3Q2I", base + 32, 0, 0, start, 0)
        cache += b"/A\0/alias\0"
        image = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 4, 168, 0, 0)
        image += struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", base + 32,
                             256, 288, 256, 5, 5, 0, 0)
        image += dylib(0xD, b"/A") + dylib(0x8000001F, b"/A") + dylib(0x80000018, b"/opt")
        for data, status, expected in (
            (image, 0, "1 unique cached images; 2 dependency edges"),
            (image.replace(dylib(0x80000018, b"/opt"), dylib(0xC, b"/req")), 1, "-> b'/req'"),
            (image.replace(b"/A", b"/B"), 1, "install name disagrees"),
            (image[:20] + struct.pack("<I", 512) + image[24:], 1, "oversized load-command"),
        ):
            self.put(CACHE, (cache.ljust(288, b"\0") + data).ljust(768, b"\0"))
            result = self.run_preflight("--recursive")
            self.assertEqual(result.returncode, status, result.stdout + result.stderr)
            self.assertIn(expected, result.stdout)

    def test_cache_file_bounds_are_checked(self):
        header = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 0, 0)
        self.put(CACHE, header + struct.pack("<3Q2I", 0x180000000, 64, 64, 5, 5))
        result = self.run_preflight()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"FAIL {CACHE}: invalid cache region", result.stdout)


if __name__ == "__main__":
    unittest.main()
