"""Wrap one Clang Mach-O object section in a freestanding Mach-O executable."""
import pathlib
import struct
import sys

args = sys.argv[1:]
dyld_probe = args[:1] == ["--dyld-probe"]
source, output = map(pathlib.Path, args[1:] if dyld_probe else args)
obj = source.read_bytes()
magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", obj)
assert (magic, cpu, kind) == (0xFEEDFACF, 0x0100000C, 1)
sections = []
pos = 32
for _ in range(count):
    cmd, length = struct.unpack_from("<2I", obj, pos)
    assert length >= 8 and pos + length <= 32 + size <= len(obj)
    if cmd == 0x19:
        nsects, = struct.unpack_from("<I", obj, pos + 64)
        assert length == 72 + 80 * nsects
        for i in range(nsects):
            sect = pos + 72 + 80 * i
            if obj[sect:sect + 16].rstrip(b"\0") == b"__text":
                addr, length_bytes, offset, _, _, relocs = struct.unpack_from("<QQ4I", obj, sect + 32)
                assert addr == 0 and relocs == 0 and 0 < length_bytes <= len(obj) - offset
                sections.append(obj[offset:offset + length_bytes])
    pos += length
code, = sections
base = 0x100000000
offset = 0x4000
size = offset + len(code)
seg = struct.pack("<II16sQQQQ4I", 0x19, 152, b"__TEXT", base, 0x8000,
                  0, size, 5, 5, 1, 0)
section = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", base + offset,
                      len(code), offset, 2, 0, 0, 0x80000400, 0, 0, 0)
# ARM_THREAD_STATE64: x0–x28, fp, lr, sp, pc, cpsr, padding.
thread = struct.pack("<4I33Q2I", 5, 288, 6, 68, *([0] * 32), base + offset, 0, 0)
if dyld_probe:
    # LC_MAIN, LC_LOAD_DYLINKER and LC_VERSION_MIN_IPHONEOS (11.4.1).
    entry = struct.pack("<IIQQ", 0x80000028, 24, offset, 0)
    dylinker = struct.pack("<III20s", 0xE, 32, 12, b"/usr/lib/dyld\0")
    version = struct.pack("<4I", 0x25, 16, 0x0B0401, 0x0B0401)
    commands = seg + section + entry + dylinker + version
    count, flags = 4, 5
else:
    commands = seg + section + thread
    count, flags = 2, 1
header = struct.pack("<8I", magic, cpu, 0, 2, count, len(commands), flags, 0)
output.write_bytes((header + commands).ljust(offset, b"\0") + code)
