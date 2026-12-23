#!/usr/bin/env python3
"""Checks a modpack archive before the signing key is used on it.

Usage:
  python tools/validate-modpack.py --zip modpack.zip --version 4.3.0

The archive is expected in the format produced by tools/New-ModpackZip.ps1: manifest.json
at the root, no BOM, no unsafe paths, no real Xray resource pack. Exit code 0 means the
archive is safe to sign and publish.
"""
import argparse
import json
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

MANIFEST = "manifest.json"
MAX_ENTRIES = 20_000
MAX_UNCOMPRESSED = 8 * 1024 * 1024 * 1024  # 8 GiB: textures/audio packs can be large, zip bombs are not
PACK_ID = "gorizont"
MC_VERSION = "1.21.1"
LOADER = "neoforge"
XRAY_MARKERS = ("xray", "x-ray", "x_ray", "x ray", "рентген")


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zip", required=True)
    parser.add_argument("--version", required=True, help="expected pack version, e.g. 4.3.0")
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        fail("version must be three numbers separated by dots, e.g. 4.3.0")
    archive_path = Path(args.zip)
    if not archive_path.is_file():
        fail(f"archive not found: {archive_path}")
    try:
        archive = zipfile.ZipFile(archive_path)
    except zipfile.BadZipFile:
        fail("not a valid ZIP archive")
    with archive:
        infos = archive.infolist()
        if not infos:
            fail("archive is empty")
        if len(infos) > MAX_ENTRIES:
            fail(f"too many entries: {len(infos)}")
        if sum(info.file_size for info in infos) > MAX_UNCOMPRESSED:
            fail("archive unpacks to more than 8 GiB")
        seen = set()
        manifest_info = None
        mods = 0
        for info in infos:
            # Compress-Archive and zip tools may store backslashes, but only as separators, never as '..'.
            name = info.filename.replace("\\", "/")
            path = PurePosixPath(name)
            if path.is_absolute() or ":" in name or any(part in ("", "..") for part in path.parts if part):
                fail(f"unsafe path in archive: {info.filename!r}")
            if ".." in path.parts:
                fail(f"unsafe path in archive: {info.filename!r}")
            folded = name.rstrip("/").lower()
            if folded and folded in seen:
                fail(f"duplicate entry (Windows names are case-insensitive): {info.filename!r}")
            if folded:
                seen.add(folded)
            if not info.is_dir():
                if info.file_size and any(marker in name.lower() for marker in XRAY_MARKERS) and name.lower().startswith("resourcepacks/"):
                    fail(f"real Xray resource pack is not allowed in a published build: {info.filename}")
                if name == MANIFEST:
                    manifest_info = info
                elif name.startswith("mods/") and name.lower().endswith(".jar"):
                    mods += 1
        if manifest_info is None:
            fail("manifest.json is missing at the archive root")
        bad = archive.testzip()
        if bad is not None:
            fail(f"corrupted entry: {bad}")
        raw = archive.read(MANIFEST)
        if raw.startswith(b"\xef\xbb\xbf"):
            fail("manifest.json has a UTF-8 BOM; the launcher cannot read it")
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"manifest.json is not valid UTF-8 JSON: {exc}")
    expected = {
        "schema_version": 1,
        "pack_id": PACK_ID,
        "pack_version": args.version,
        "minecraft_version": MC_VERSION,
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            fail(f"manifest {key} must be {value!r}, got {manifest.get(key)!r}")
    loader = manifest.get("loader")
    if not isinstance(loader, dict) or loader.get("type") != LOADER or not re.fullmatch(r"\d+", str(loader.get("version", ""))):
        fail(f"manifest loader must be {LOADER} with a numeric NeoForge version")
    print(f"OK: modpack {args.version}, Minecraft {MC_VERSION}, NeoForge {loader['version']}, "
          f"{mods} mods, {len(infos)} entries, {archive_path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
