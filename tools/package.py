#!/usr/bin/env python3
"""Build a self-contained, flat YaJarvis side-load ZIP with a checked ARM ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import struct
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1]
abis = {"arm64": (2, 183), "armv7": (1, 40), "android-arm64": (2, 183)}


def verify(arch, binary, manifest):
    if (binary[:4] != b"\x7fELF" or len(binary)<20 or binary[5] != 1
        or (binary[4], int.from_bytes(binary[18:20], "little")) != abis[arch]):
        raise ValueError("Executable is not the expected ARM ELF")
    head_offset = struct.unpack_from("<Q" if abis[arch][0] == 2 else "<I", binary, 32 if abis[arch][0] == 2 else 28)[0]
    entry_size, count = struct.unpack_from("<HH", binary, 54 if abis[arch][0] == 2 else 42)
    assert count > 0 and entry_size >= 32 and head_offset + entry_size * count <= len(binary)
    # Linux packages are static; Android binaries are loaded by the system linker (PT_INTERP).
    interpreted = any(struct.unpack_from("<I", binary, head_offset + i * entry_size)[0] == 3 for i in range(count))
    assert interpreted == (arch == "android-arm64")
    assert manifest["api"] == 1 and manifest["kind"] == "rust"
    assert manifest["id"] == "red-bridge" and manifest["provides"] == []
    assert manifest["arch"] == arch and manifest["main"] == "plugin"
    assert manifest.get("reboot_on_update",False) is False
    assert {s["key"]: s["type"] for s in manifest["settings"]} == {"link":"password","password":"password"}
    assert all(not s.get("default") and s.get("required") for s in manifest["settings"])
    assert manifest["category"] == "system" and manifest["min_core"] == "0.11.0"
    assert manifest["version"] == tomllib.loads((root / "app/Cargo.toml").read_text())["package"]["version"]
    assert manifest["actions"][0]["id"] == "status"


def put(z, name, data, executable=False):
    meta = ZipInfo(name, date_time=(2026, 12, 23, 0, 0, 0))
    meta.create_system = 3
    meta.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
    z.writestr(meta, data, compress_type=ZIP_DEFLATED, compresslevel=9)


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so validation is enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("arch", choices=abis)
    parser.add_argument("binary", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    manifest = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    manifest["arch"] = args.arch
    binary = args.binary.read_bytes()
    verify(args.arch, binary, manifest)
    args.destination.mkdir(parents=True, exist_ok=True)
    package = args.destination / f"jarvis-plugin-{args.arch}.zip"
    with ZipFile(package, "w") as archive:
        put(archive, "plugin.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode()+b"\n")
        put(archive, "plugin", binary, executable=True)
        for doc in ["LICENSE", "NOTICES.txt", "RUNTIME-NOTICES.txt", "README.md"]:
            put(archive, doc, (root / doc).read_bytes())
    with ZipFile(package) as archive:
        assert archive.testzip() is None
        assert archive.getinfo("plugin.json").file_size < 256*1024
        assert len(archive.infolist()) == 6
        assert set(archive.namelist()) == {
            "plugin.json", "plugin", "README.md", "LICENSE", "NOTICES.txt", "RUNTIME-NOTICES.txt"
        }
        assert sum(z.file_size for z in archive.infolist()) < 48*1024*1024
        assert package.stat().st_size < 24*1024*1024
        for z in archive.infolist():
            mode = z.external_attr >> 16
            assert stat.S_ISREG(mode)
            assert stat.S_IMODE(mode) == (0o755 if z.filename == "plugin" else 0o644)
        verify(args.arch, archive.read("plugin"), json.loads(archive.read("plugin.json")))
    print(hashlib.sha256(package.read_bytes()).hexdigest(), package.name)


if __name__ == "__main__":
    main()
