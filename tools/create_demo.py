"""Create a deterministic, explicitly synthetic Reid fixture. Python standard library only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def create(destination, image_format="raw", include_modules=False, overlap_modules=False):
    # A new directory prevents accidental replacement of evidence or prior outputs.
    destination.mkdir(parents=True, exist_ok=False)
    kernel = 0xFFFF800000400000
    banner = b"Linux version Reid synthetic fixture\n"
    memory = bytearray(0xD000)

    def pointer(pa, value):
        struct.pack_into("<Q", memory, pa, value)

    pointer(0x1800, 0x2007)
    pointer(0x2000, 0x3007)
    pointer(0x3010, 0x4007)
    for index in range(5):
        pointer(0x4000 + 8 * index, (0x8000 + 0x1000 * index) | 7)
    expected = [(0, "swapper/0"), (42, "reid-demo"), (1337, "fixture-worker")]
    for index, (pid, name) in enumerate(expected):
        pa = 0x8000 + 0x100 * index
        pointer(pa + 8, kernel + ((index + 1) % 3) * 0x100 + 8)
        pointer(pa + 16, kernel + ((index + 2) % 3) * 0x100 + 8)
        struct.pack_into("<i", memory, pa + 24, pid)
        memory[pa + 28 : pa + 28 + len(name)] = name.encode("ascii")
    memory[0xC000 : 0xC000 + len(banner)] = banner
    expected_modules = []
    if include_modules:
        pointer(0x8500, kernel + 0x608)
        pointer(0x8508, kernel + 0x708)
        for index, (name, base, size) in enumerate([
            ("reid_alpha", kernel + 0x100000, 0x3000),
            ("reid_beta", kernel + (0x101000 if overlap_modules else 0x200000), 0x5000),
        ]):
            pa = 0x8600 + index * 0x100
            pointer(pa + 8, kernel + (0x708 if index == 0 else 0x500))
            pointer(pa + 16, kernel + (0x500 if index == 0 else 0x608))
            memory[pa + 24 : pa + 24 + len(name)] = name.encode("ascii")
            pointer(pa + 64, base)
            struct.pack_into("<I", memory, pa + 72, size)
            expected_modules.append({"name": name, "base": f"0x{base:x}", "size": str(size)})
    image = bytes([0x52]) * 0x200 + memory[0x1000:]
    image_name = "memory.raw"
    extents = [{"physical_start": 0x1000, "file_offset": 0x200, "length": 0xC000}]
    pid_file_offset = "0x7318"
    if image_format == "lime":
        container = bytearray()
        for start, length in [(0x1000, 0x4000), (0x8000, 0x1000), (0xC000, 0x1000)]:
            container.extend(struct.pack("<IIQQ8x", 0x4C694D45, 1, start, start + length - 1))
            container.extend(memory[start : start + length])
        image = bytes(container)
        image_name = "memory.lime"
        extents = []
        pid_file_offset = "0x4158"

    def field(offset, descriptor):
        return {"offset": offset, "type": descriptor}

    link = {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}
    symbol_data = {
        "metadata": {"format": "6.2.0", "linux": {}, "producer": {"name": "Reid synthetic fixture generator", "version": "1"}},
        "base_types": {
            "int": {"kind": "int", "size": 4, "signed": True, "endian": "little"},
            "char": {"kind": "char", "size": 1, "signed": True, "endian": "little"},
        },
        "user_types": {
            "list_head": {"kind": "struct", "size": 16, "fields": {"next": field(0, link), "prev": field(8, link)}},
            "task_struct": {"kind": "struct", "size": 64, "fields": {
                "tasks": field(8, {"kind": "struct", "name": "list_head"}),
                "pid": field(24, {"kind": "base", "name": "int"}),
                "comm": field(28, {"kind": "array", "count": 16, "subtype": {"kind": "base", "name": "char"}}),
            }},
        },
        "symbols": {"init_task": {"address": kernel}, "linux_banner": {"address": kernel + 0x4000}},
        "enums": {},
    }
    if include_modules:
        symbol_data["base_types"].update({
            "unsigned int": {"kind": "int", "size": 4, "signed": False, "endian": "little"},
            "void": {"kind": "void", "size": 0, "signed": False, "endian": "little"},
        })
        symbol_data["user_types"].update({
            "module": {"kind": "struct", "size": 128, "fields": {
                "list": field(8, {"kind": "struct", "name": "list_head"}),
                "name": field(24, {"kind": "array", "count": 32, "subtype": {"kind": "base", "name": "char"}}),
                "core_layout": field(64, {"kind": "struct", "name": "module_layout"}),
            }},
            "module_layout": {"kind": "struct", "size": 24, "fields": {
                "base": field(0, {"kind": "pointer", "subtype": {"kind": "base", "name": "void"}}),
                "size": field(8, {"kind": "base", "name": "unsigned int"}),
            }},
        })
        symbol_data["symbols"]["modules"] = {"address": kernel + 0x500}
    symbols = encode(symbol_data)
    profile = encode({
        "schema": "reid.profile.m1/1", "target_os": "linux", "architecture": "x86_64",
        "image_format": image_format,
        "symbols_sha256": digest(symbols), "expected_banner": banner.decode("ascii"), "kernel_slide": 0,
        "translation": {"root": 0x1000, "physical_bits": 48, "nx_enabled": True, "page_1g_enabled": True, "pcid_enabled": False},
        "extents": extents,
    })
    fixture = encode({
        "schema": "reid.synthetic-fixture/1", "real_os_capture": False,
        "image_format": image_format, "image_file": image_name,
        "description": "Synthetic page tables and Linux-shaped structures; not a real kernel layout or supported OS build",
        "image_sha256": digest(image), "symbols_sha256": digest(symbols), "profile_sha256": digest(profile),
        "expected_processes": [{"pid": pid, "name": name} for pid, name in expected],
        "module_capability": include_modules, "expected_modules": expected_modules,
        "deliberate_structural_inconsistency": overlap_modules,
        "expected_rule_conditions": [{"rule_id": "REID-MODULE-OVERLAP", "scope": "modules", "start": "0xffff800000501000", "end_exclusive": "0xffff800000503000"}] if overlap_modules else [],
        "manual_trace": {"pid_42_va": "0xffff800000400118", "pid_42_pa": "0x8118", "pid_42_file_offset": pid_file_offset},
    })
    for name, data in [(image_name, image), ("symbols.json", symbols), ("profile.json", profile), ("fixture.json", fixture)]:
        with (destination / name).open("xb") as file:
            file.write(data)
    print(f"Synthetic fixture written to {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New directory; existing directories are refused")
    parser.add_argument("--format", choices=["raw", "lime"], default="raw", help="Synthetic image container format")
    parser.add_argument("--modules", action="store_true", help="Include synthetic legacy kernel-module structures and symbols")
    parser.add_argument("--overlap-modules", action="store_true", help="Deliberately overlap synthetic module ranges for rule testing; requires --modules")
    args = parser.parse_args()
    if args.overlap_modules and not args.modules:
        parser.error("--overlap-modules requires --modules")
    create(args.destination, args.format, args.modules, args.overlap_modules)
