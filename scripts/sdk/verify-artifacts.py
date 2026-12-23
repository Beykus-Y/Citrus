#!/usr/bin/env python3
"""Verify the binary headers, not only the artifact naming convention."""
import argparse
import io
import pathlib
import struct
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def elf(stream, arch):
    head = stream.read(20)
    require(len(head) == 20 and head[:4] == b"\x7fELF", "not ELF")
    cls = {"amd64": 2, "arm64": 2, "arm": 1, "386": 1}[arch]
    machine = {"amd64": 62, "arm64": 183, "arm": 40, "386": 3}[arch]
    require(head[4] == cls and head[5] == 1, "unexpected ELF class or endian")
    actual_type, actual_machine = struct.unpack_from("<HH", head, 16)
    require(actual_type == 3 and actual_machine == machine, "wrong ELF type or machine")


def pe(stream, arch):
    head = stream.read(64)
    require(len(head) == 64 and head[:2] == b"MZ", "not a DOS/PE binary")
    stream.seek(struct.unpack_from("<I", head, 60)[0])
    head = stream.read(26)
    require(len(head) == 26 and head[:4] == b"PE\0\0", "missing PE signature")
    machine = {"amd64": 0x8664, "arm64": 0xAA64}[arch]
    actual_machine, = struct.unpack_from("<H", head, 4)
    characteristics, magic = struct.unpack_from("<HH", head, 22)
    require(actual_machine == machine and magic == 0x20B and characteristics & 0x2000, "wrong PE DLL type or machine")


def macho(stream, arch):
    head = stream.read(16)
    require(len(head) == 16 and head[:4] == b"\xcf\xfa\xed\xfe", "not 64-bit little-endian Mach-O")
    cpu, _, kind = struct.unpack_from("<III", head, 4)
    expected = {"amd64": 0x01000007, "arm64": 0x0100000C}[arch]
    require(cpu == expected and kind == 6, "wrong Mach-O dynamic library type or CPU")


def desktop(path, os_name, arch):
    with open(path, "rb") as stream:
        {"linux": elf, "windows": pe, "darwin": macho}[os_name](stream, arch)


def android(path, expected_abis):
    abis = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "x86_64": "amd64", "x86": "386"}
    with zipfile.ZipFile(path) as aar:
        names = aar.namelist()
        require(len(names) == len(set(names)), "duplicate AAR entries")
        require({"AndroidManifest.xml", "classes.jar"}.issubset(names), "AAR manifest or classes missing")
        with zipfile.ZipFile(io.BytesIO(aar.read("classes.jar"))) as classes:
            require(
                "io/github/getmikan/citrus/sdk/Sdk.class" in classes.namelist(),
                "generated Citrus SDK class missing",
            )
        libs = [n for n in names if n.startswith("jni/") and n.endswith(".so")]
        actual = {n.split("/")[1] for n in libs}
        require(actual == set(expected_abis), f"unexpected Android ABIs: {actual}")
        for lib in libs:
            with aar.open(lib) as stream:
                elf(stream, abis[lib.split("/")[1]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="target", required=True)
    desktop_parser = subs.add_parser("desktop")
    desktop_parser.add_argument("path", type=pathlib.Path)
    desktop_parser.add_argument("os", choices=("linux", "windows", "darwin"))
    desktop_parser.add_argument("arch", choices=("amd64", "arm64"))
    android_parser = subs.add_parser("android")
    android_parser.add_argument("path", type=pathlib.Path)
    android_parser.add_argument("abis", nargs="+", choices=("arm64-v8a", "armeabi-v7a", "x86_64", "x86"))
    args = parser.parse_args()
    if args.target == "desktop":
        desktop(args.path, args.os, args.arch)
    else:
        android(args.path, args.abis)
    print(f"Verified architecture(s): {args.path}")
