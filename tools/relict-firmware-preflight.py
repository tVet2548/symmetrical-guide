#!/usr/bin/env python3
"""Read-only inventory of Relict's iPhone9,1 / iOS 11.4.1 System inputs.

A passing inventory is not a signature, launch, or boot result.
"""
import argparse
from pathlib import Path
import plistlib
import stat
import struct
from xml.parsers.expat import ExpatError
import zipfile

VERSION = "11.4.1"
BUILD = "15G77"
PRODUCT = "iPhone9,1"
BOARD = "d10ap"
SYSTEM_VERSION = "System/Library/CoreServices/SystemVersion.plist"
SPRINGBOARD = "System/Library/CoreServices/SpringBoard.app/SpringBoard"
BACKBOARDD = "usr/libexec/backboardd"
MACH_IMAGES = {
    "usr/lib/dyld": 7,  # MH_DYLINKER
    "sbin/launchd": 2,  # MH_EXECUTE
    SPRINGBOARD: 2,
}
CACHE = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"


# Fixed 15G77 launch contracts, including Mach service check-in and reset options.
# Compare parsed values so binary/XML encoding and dictionary order are immaterial.
SPRINGBOARD_INFO = {
    "CFBundleIdentifier": "com.apple.springboard",
    "CFBundleExecutable": "SpringBoard",
    "CFBundlePackageType": "APPL",
}
JOBS = {
    "com.apple.SpringBoard": {
        "CFBundleIdentifier": "com.apple.springboard",
        "EmbeddedHomeScreen": True,
        "EnablePressuredExit": False,
        "EnableTransactions": False,
        "HighPriorityIO": True,
        "KeepAlive": True,
        "Label": "com.apple.SpringBoard",
        "MachServices": {
            "PurpleSystemAppPort": {"ResetAtClose": True},
            "com.apple.SBUserNotification": True,
            "com.apple.UIKit.KeyboardManagement.hosted": True,
            "com.apple.UIKit.statusbarserver": True,
            "com.apple.aps.alertprovider.xpc": True,
            "com.apple.bulletinboard.dataproviderconnection": True,
            "com.apple.bulletinboard.observerconnection": True,
            "com.apple.bulletinboard.serverconduitconnection": True,
            "com.apple.bulletinboard.settingsconnection": True,
            "com.apple.bulletinboard.systemstateconnection": True,
            "com.apple.bulletinboard.utilitiesconnection": True,
            "com.apple.frontboard.systemappservices": True,
            "com.apple.frontboard.workspace": True,
            "com.apple.notificationcenter.widgetcontrollerconnection": True,
            "com.apple.pegasus": True,
            "com.apple.softwareupdateservicesui.tool": True,
            "com.apple.springboard": {"ResetAtClose": True},
            "com.apple.springboard.BBDataProvider": True,
            "com.apple.springboard.UIKit.migserver": {"ResetAtClose": True},
            "com.apple.springboard.alerts": {"ResetAtClose": True},
            "com.apple.springboard.backgroundappservices": {"ResetAtClose": True, "HideUntilCheckIn": True},
            "com.apple.springboard.blockableservices": {"ResetAtClose": True},
            "com.apple.springboard.carditemscontroller": True,
            "com.apple.springboard.icongeneration": True,
            "com.apple.springboard.processinvalidation": {"HideUntilCheckIn": True},
            "com.apple.springboard.remotenotifications": {"ResetAtClose": True},
            "com.apple.springboard.services": {"ResetAtClose": True, "HideUntilCheckIn": True},
            "com.apple.springboard.statusbarservices": {"ResetAtClose": True},
            "com.apple.springboard.watchdogserver": True,
            "com.apple.usernotification.notificationregistrar": True,
            "com.apple.usernotification.notificationscheduler": True,
            "com.apple.usernotifications.aps": True,
            "com.apple.usernotifications.aps.dev": True,
            "com.apple.usernotifications.usernotificationservice": True,
        },
        "POSIXSpawnType": "App",
        "ProgramArguments": ["/" + SPRINGBOARD],
        "RunAtLoad": True,
        "ThrottleInterval": 5,
        "UserName": "mobile",
    },
    "com.apple.backboardd": {
        "HighPriorityIO": True,
        "KeepAlive": True,
        "Label": "com.apple.backboardd",
        "MachServices": {
            "PurpleSystemEventPort": {"ResetAtClose": True},
            "PurpleWorkspacePort": {"ResetAtClose": True},
            "com.apple.AttentionAwareness": True,
            "com.apple.CARenderServer": {"ResetAtClose": True},
            "com.apple.accessibility.AXBackBoardServer": True,
            "com.apple.accessibility.gax.backboard": True,
            "com.apple.backboard.TouchDeliveryPolicyServer": True,
            "com.apple.backboard.altsysapp": True,
            "com.apple.backboard.animation-fence-arbiter": {"ResetAtClose": True},
            "com.apple.backboard.checkin": True,
            "com.apple.backboard.display.services": {"ResetAtClose": True},
            "com.apple.backboard.hid.focus": True,
            "com.apple.backboard.hid.services": {"ResetAtClose": True},
            "com.apple.backboard.system-app-server": True,
            "com.apple.backboard.watchdog": True,
            "com.apple.backlightd": True,
            "com.apple.iohideventsystem": {"ResetAtClose": True},
            "com.apple.iphone.axserver-systemwide": True,
            "com.apple.libEDR.Notification": True,
            "com.apple.uikit.GestureServer": True,
        },
        "POSIXSpawnType": "Interactive",
        "ProgramArguments": ["/" + BACKBOARDD],
        "RunAtLoad": True,
        "UserName": "mobile",
    },
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rooted_file(root, name):
    path = (root / name).resolve(strict=True)
    require(path.is_relative_to(root), "path resolves outside the System directory")
    meta = path.stat()
    require(stat.S_ISREG(meta.st_mode), "not a regular file")
    return path


def check_fields(actual, expected, prefix="", *, exact=True):
    require(isinstance(actual, dict), f"expected dictionary at {prefix or 'plist root'}")
    for key, value in expected.items():
        field = prefix + key
        if isinstance(value, dict):
            check_fields(actual.get(key), value, field + ".")
        else:
            # plist boolean flags cannot be replaced by integers such as 1.
            require(type(actual.get(key)) is type(value) and actual[key] == value,
                    f"{field}: expected {value!r}")
    if exact:
        for key in actual:
            require(key in expected, f"unexpected field {prefix}{key!r}")


def job_metadata(path, expected):
    require(path.stat().st_size <= 1024 * 1024, "oversized job or bundle plist")
    info = plistlib.loads(path.read_bytes())
    if "Label" not in expected:
        check_fields(info, expected, exact=False)
        return "com.apple.springboard (APPL), executable SpringBoard"
    check_fields(info, expected)
    return (f"{info['ProgramArguments'][0]} as mobile; RunAtLoad, KeepAlive; "
            f"{len(info['MachServices'])} MachServices declared")


def system_version(path):
    require(path.stat().st_size <= 1024 * 1024, "oversized SystemVersion.plist")
    info = plistlib.loads(path.read_bytes())
    require(isinstance(info, dict) and
            (info.get("ProductVersion"), info.get("ProductBuildVersion")) == (VERSION, BUILD),
            f"expected iOS {VERSION} ({BUILD})")
    return f"iOS {VERSION} ({BUILD})"


def manifest_board(path):
    with zipfile.ZipFile(path) as archive:
        item = archive.getinfo("BuildManifest.plist")
        require(item.file_size <= 16 * 1024 * 1024, "oversized BuildManifest.plist")
        info = plistlib.loads(archive.read(item))
    require(isinstance(info, dict) and
            (info.get("ProductVersion"), info.get("ProductBuildVersion")) == (VERSION, BUILD) and
            PRODUCT in (info.get("SupportedProductTypes") or ()) and
            any(isinstance(entry, dict) and isinstance(entry.get("Info"), dict) and
                entry["Info"].get("DeviceClass") == BOARD
                for entry in info.get("BuildIdentities", [])),
            f"manifest must name {PRODUCT}/{BOARD} and iOS {VERSION} ({BUILD})")
    return f"{PRODUCT}/{BOARD} identity listed (manifest metadata only)"


def image_header(path, file_type, imports=None):
    size = path.stat().st_size
    with path.open("rb") as file:
        return read_image(file, size, file_type, imports, size)


def read_image(file, size, file_type, imports, available, *, index=None, address=None):
    header = file.read(32)
    require(len(header) == 32, "truncated Mach-O header")
    magic, cpu, subtype, kind, count, commands, _, _ = struct.unpack("<8I", header)
    require((magic, cpu, kind) == (0xFEEDFACF, 0x0100000C, file_type) and
            (subtype & 0xFFFFFF) <= 1, "wrong thin ARM64 Mach-O type")
    require(0 < count <= commands // 8 and commands <= min(1024 * 1024, available - 32),
            "invalid or oversized load-command table")
    table = file.read(commands)
    require(len(table) == commands, "truncated load-command table")
    pos = 0
    install_name = None
    code_signature = False
    executable = False
    for _ in range(count):
        require(pos + 8 <= commands, "truncated load command")
        cmd, length = struct.unpack_from("<II", table, pos)
        require(length >= 8 and length % 8 == 0 and pos + length <= commands,
                "invalid load-command length")
        if cmd == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "truncated segment command")
            _, _, off, span = struct.unpack_from("<4Q", table, pos + 24)
            require(off <= size and span <= size - off, "segment exceeds file bounds")
            executable |= bool(struct.unpack_from("<I", table, pos + 60)[0] & 4 and span)
        elif imports is not None and cmd in (0xC, 0xD, 0x80000018, 0x8000001F, 0x80000023, 0x20):
            # dylib_command: load, weak, re-export, upward, lazy.
            require(length >= 24, "truncated dylib command")
            start = struct.unpack_from("<I", table, pos + 8)[0]
            require(24 <= start < length, "invalid dylib name offset")
            name, nul, _ = table[pos + start:pos + length].partition(b"\0")
            require(name and nul, "invalid dylib name")
            if cmd == 0xD:  # LC_ID_DYLIB
                require(install_name is None, "duplicate install name")
                install_name = name
            elif cmd != 0x20 or file_type != 6:  # Keep direct inventory; skip lazy cache edges.
                imports.append((name, cmd == 0x80000018))
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE; inventory, not verification
            require(length == 16 and not code_signature, "invalid signature load command")
            off, span = struct.unpack_from("<II", table, pos + 8)
            require(32 + commands <= off <= size and 0 < span <= size - off,
                    "signature range exceeds file bounds")
            code_signature = True
        pos += length
    if index is not None:
        require(index.get(install_name) == address, "install name disagrees with cache index")
    require(pos == commands and executable, "missing executable segment or invalid command table")
    return "ARM64 image; signature load command " + ("present" if code_signature else "absent")


def cache_header(path, names=None, regions=None):
    size = path.stat().st_size
    with path.open("rb") as file:
        header = file.read(32)
        require(len(header) == 32 and header[:16].rstrip(b"\0").split() == [b"dyld_v1", b"arm64"],
                "expected dyld_v1 ARM64 cache")
        offset, count = struct.unpack_from("<II", header, 16)
        require(0 < count <= 64 and 32 <= offset <= size and count * 32 <= size - offset,
                "invalid cache mapping table")
        file.seek(offset)
        mappings = file.read(count * 32)
        if names is not None:
            # dyld 551 dyld_cache_image_info uses file offsets, not VM addresses.
            images, total = struct.unpack_from("<II", header, 24)
            require(0 < total <= 65536 and 32 <= images <= size and total * 32 <= size - images,
                    "invalid cache image table")
            file.seek(images)
            entries = file.read(total * 32)
            require(len(entries) == total * 32, "truncated cache image table")
            for address, start in struct.iter_unpack("<Q16xI4x", entries):
                require(start < size, "invalid cache path offset")
                file.seek(start)
                name, nul, _ = file.read(1024).partition(b"\0")
                require(name.startswith(b"/") and nul, "invalid cache path")
                require(names.setdefault(name, address) == address, "conflicting cache path")

    require(len(mappings) == count * 32, "truncated cache mapping table")
    if regions is None:
        regions = []
    for address, length, offset, maximum, initial in struct.iter_unpack("<3Q2I", mappings):
        require(length and offset <= size and length <= size - offset and
                address + length <= 1 << 64 and maximum <= 7 and not initial & ~maximum,
                "invalid cache region")
        regions.append((address, address + length, offset, initial))
    regions.sort()
    require(all(left[1] <= right[0] for left, right in zip(regions, regions[1:])),
            "overlapping cache regions")
    return f"ARM64 cache; {count} mapping entries"


def walk_cache(path, names, regions, imports):
    # Keep aliases in the index, but visit each unslid Mach header only once.
    pending = [lib for lib, _ in imports if lib in names]
    seen = set()
    failures = edges = 0
    size = path.stat().st_size
    with path.open("rb") as file:
        while pending:
            lib = pending.pop()
            address = names[lib]
            if address in seen:
                continue
            seen.add(address)
            for base, end, offset, prot in regions:
                if base <= address <= end - 32 and prot & 4:
                    file.seek(offset + address - base)
                    break
            else:
                raise ValueError(f"{lib!r}: header outside executable cache mapping")
            deps = []
            try:
                read_image(file, size, 6, deps, end - address, index=names, address=address)
            except ValueError as error:
                raise ValueError(f"{lib!r}: {error}") from error
            edges += len(deps)
            require(edges <= 500000, "cache dependency budget exceeded")
            for dep, weak in deps:
                if dep in names:
                    pending.append(dep)
                else:
                    print(f"{'WEAK' if weak else 'FAIL'} {lib!r} -> {dep!r} outside cache index")
                    failures += int(not weak)
    return len(seen), edges, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_root", type=Path, help="local, readable System tree")
    parser.add_argument("--ipsw", type=Path, help="optional matching local IPSW for board metadata")
    parser.add_argument("--imports", action="store_true",
                        help="check direct executable imports against the 15G77 cache path index")
    parser.add_argument("--recursive", action="store_true",
                        help="also follow cached dylib dependencies by exact path (implies --imports)")
    parser.add_argument("--jobs", action="store_true",
                        help="check 15G77 SpringBoard and backboardd launch jobs and binaries")
    args = parser.parse_args()
    try:
        root = args.system_root.resolve(strict=True)
        require(root.is_dir(), "expected a System directory")
    except (OSError, ValueError) as error:
        parser.exit(2, f"System root: {error}\n")

    names = {} if args.imports or args.recursive else None
    regions = []
    checks = [(SYSTEM_VERSION, system_version), (CACHE, lambda path: cache_header(path, names, regions))]
    images_to_check = MACH_IMAGES.copy()
    if args.jobs:
        images_to_check[BACKBOARDD] = 2
        checks.append((Path(SPRINGBOARD).with_name("Info.plist"),
                       lambda path: job_metadata(path, SPRINGBOARD_INFO)))
        for label, expected in JOBS.items():
            checks.append((f"System/Library/LaunchDaemons/{label}.plist",
                           lambda path, job=expected: job_metadata(path, job)))
    failed = 0
    for name, check in checks:
        try:
            print(f"OK {name}: {check(rooted_file(root, name))}")
        except (OSError, ValueError, plistlib.InvalidFileException, ExpatError) as error:
            failed += 1
            print(f"FAIL {name}: {error}")
            if name == CACHE:
                names = None
    for name, kind in images_to_check.items():
        imports = [] if names is not None and kind == 2 else None
        try:
            print(f"OK {name}: {image_header(rooted_file(root, name), kind, imports)}")
        except (OSError, ValueError) as error:
            failed += 1
            print(f"FAIL {name}: {error}")
            continue
        if imports is not None:
            missing = [(lib, weak) for lib, weak in imports if lib not in names]
            print(f"{name}: {len(imports) - len(missing)}/{len(imports)} direct imports indexed")
            for lib, weak in missing:
                print(f"{'WEAK' if weak else 'FAIL'} outside cache index: {lib!r}")
                failed += int(not weak)
            if args.recursive:
                try:
                    images, edges, errors = walk_cache(rooted_file(root, CACHE), names, regions, imports)
                    print(f"{name}: {images} unique cached images; {edges} dependency edges")
                    failed += errors
                except (OSError, ValueError) as error:
                    print(f"FAIL {name}: {error}")
                    failed += 1
    if args.ipsw:
        try:
            print(f"OK IPSW: {manifest_board(args.ipsw)}")
        except (OSError, ValueError, TypeError, KeyError, plistlib.InvalidFileException, ExpatError,
                zipfile.BadZipFile) as error:
            failed += 1
            print(f"FAIL IPSW: {error}")
    else:
        print("IPSW board metadata: not checked")
    print("Boot/signing status: not tested (inventory only)")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
