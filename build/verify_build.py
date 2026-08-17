#!/usr/bin/env python3
"""
Verify a built SysmonStreamer.exe before it ships.

Checks, in order:
  1. The file exists and is non-empty.
  2. It is a PE32+ (x86-64) binary -- not PE32 (x86). Pass --allow-32bit only
     for the Wine dev-iteration route, which cannot produce a 64-bit binary
     (see build/README.md); a 32-bit build must never be the one that ships.
  3. Its embedded manifest requests requireAdministrator.
  4. Its embedded PyInstaller archive contains the required resources: the
     three sysmonconfig.*.xml files, sysmon_versions.json, agent.json, and
     the pywin32 runtime DLL. Staged sysmon/<track>/Sysmon64.exe binaries are
     reported but not required (a build can legitimately ship with none yet
     staged, though it won't be deployable as-is).

Prints SHA256 and size, and writes a JSON build manifest next to the exe.
Exits non-zero if any hard check fails.

Uses PyInstaller.archive.readers.CArchiveReader to enumerate the onefile
archive's table of contents directly -- pure Python, no Wine/Windows needed,
so this runs identically on the Windows build host, inside Dockerfile.windows,
inside Dockerfile.wine, or on a developer's own machine for a quick check.
"""

import argparse
import hashlib
import json
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

REQUIRED_RESOURCES = (
    "agent.json",
    "sysmon_versions.json",
    "sysmonconfig.win7.xml",
    "sysmonconfig.win81.xml",
    "sysmonconfig.win10.xml",
)

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_I386 = 0x14C
PE32_PLUS_MAGIC = 0x20B


def fail(msg):
    print(f"[FAIL] {msg}", file=sys.stderr)
    return False


def ok(msg):
    print(f"[ OK ] {msg}")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_pe_header(path):
    """Return (machine, is_pe32_plus) parsed directly from the PE headers."""
    with open(path, "rb") as fh:
        data = fh.read(1 << 16)  # headers are always well within the first 64KB
    if data[:2] != b"MZ":
        raise ValueError("not an MZ/PE executable (missing 'MZ' signature)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError(f"no 'PE\\0\\0' signature at offset {pe_off}")
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    return machine, opt_magic == PE32_PLUS_MAGIC


def check_manifest_requires_admin(path):
    """
    The embedded Win32 manifest (from --uac-admin) is plain UTF-8 XML stored
    as an RT_MANIFEST resource. Locating and parsing the resource directory
    precisely is a lot of PE-parsing machinery for a boolean check; a direct
    byte-string search for the exact attribute PyInstaller/mt.exe emits is
    the same technique `signtool` and various CI scripts use for this, and
    is much cheaper. A false positive would require the literal string
    'requestedExecutionLevel level="requireAdministrator"' to appear
    elsewhere in the binary by coincidence, which does not happen in
    practice for PyInstaller-built exes.
    """
    needle = b'requestedExecutionLevel level="requireAdministrator"'
    with open(path, "rb") as fh:
        data = fh.read()
    return needle in data


def list_archive_toc(path):
    try:
        from PyInstaller.archive.readers import CArchiveReader
    except ImportError as exc:
        raise RuntimeError(
            "PyInstaller is not importable in this environment -- verify_build.py "
            "must run where pyinstaller was installed to build the exe."
        ) from exc
    reader = CArchiveReader(str(path))
    return list(reader.toc)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", nargs="?", default="dist/SysmonStreamer.exe")
    ap.add_argument("--allow-32bit", action="store_true",
                     help="Accept a PE32 (x86) binary. ONLY for the Wine "
                          "dev-iteration route -- never for a build you ship.")
    ap.add_argument("--manifest-out", default=None,
                     help="Where to write the JSON build manifest "
                          "(default: <exe's dir>/build-manifest.json)")
    ap.add_argument("--python-version", default=platform.python_version())
    args = ap.parse_args()

    exe = Path(args.exe)
    passed = True

    if not exe.is_file():
        fail(f"{exe} does not exist")
        return 1
    size = exe.stat().st_size
    if size == 0:
        return 1 if fail(f"{exe} is empty") else 0
    ok(f"{exe} exists ({size:,} bytes)")

    try:
        machine, is_pe32_plus = read_pe_header(exe)
    except ValueError as exc:
        fail(f"could not parse PE header: {exc}")
        return 1

    is_amd64 = machine == IMAGE_FILE_MACHINE_AMD64
    if is_amd64 and is_pe32_plus:
        ok("PE32+ (x86-64) -- correct architecture")
    elif machine == IMAGE_FILE_MACHINE_I386 and not is_pe32_plus:
        if args.allow_32bit:
            print("[WARN] PE32 (x86, 32-bit) -- --allow-32bit set, accepting for "
                  "DEV ITERATION ONLY. Do not ship this binary.", file=sys.stderr)
        else:
            passed = fail(
                "PE32 (x86, 32-bit), not PE32+ (x86-64). This build cannot ship. "
                "This is the known limitation of the Wine route's base image "
                "(tobix/pywine:3.8 only provides a 32-bit Python/Wine prefix) -- "
                "use Route A (GitHub Actions) or Route B (Windows container) "
                "for a real 64-bit build. See build/README.md.")
    else:
        passed = fail(f"unexpected PE machine=0x{machine:x} "
                       f"pe32_plus={is_pe32_plus}")

    if check_manifest_requires_admin(exe):
        ok("embedded manifest requests requireAdministrator")
    else:
        passed = fail("embedded manifest does NOT request requireAdministrator "
                       "-- was --uac-admin passed to PyInstaller?")

    try:
        toc = list_archive_toc(exe)
    except RuntimeError as exc:
        passed = fail(str(exc))
        toc = []

    if toc:
        missing = [r for r in REQUIRED_RESOURCES if r not in toc]
        if missing:
            passed = fail(f"missing bundled resources: {missing}")
        else:
            ok(f"all required config resources bundled: {REQUIRED_RESOURCES}")

        pywin32_dll = [n for n in toc if n.lower().endswith("pywintypes38.dll")]
        win32evtlog = [n for n in toc if n.lower().endswith("win32evtlog.pyd")]
        if pywin32_dll and win32evtlog:
            ok(f"pywin32 runtime present: {pywin32_dll[0]}, {win32evtlog[0]}")
        else:
            passed = fail(f"pywin32 runtime incomplete -- pywintypes DLL "
                           f"present={bool(pywin32_dll)}, "
                           f"win32evtlog.pyd present={bool(win32evtlog)}")

        sysmon_tracks = sorted({
            n.split("\\")[1] if "\\" in n else n.split("/")[1]
            for n in toc
            if (n.lower().startswith("sysmon\\") or n.lower().startswith("sysmon/"))
            and n.lower().endswith(".exe")
        })
        if sysmon_tracks:
            ok(f"staged Sysmon tracks embedded: {sysmon_tracks}")
        else:
            print("[WARN] no sysmon/<track>/Sysmon*.exe embedded -- this build "
                  "cannot deploy Sysmon on any host behind INetSim.", file=sys.stderr)

        ca_bundled = any(n.lower() == "ca.crt" for n in toc)
        if ca_bundled:
            ok("CA certificate embedded (agent will verify collector identity)")
        else:
            print("[WARN] no ca.crt embedded -- agent will NOT verify the "
                  "collector's identity.", file=sys.stderr)
    else:
        sysmon_tracks = []
        ca_bundled = False

    digest = sha256_of(exe)
    print(f"\nSHA256: {digest}")
    print(f"Size:   {size:,} bytes")

    manifest = {
        "built_utc": datetime.now(timezone.utc).isoformat(),
        "file": str(exe),
        "sha256": digest,
        "size_bytes": size,
        "pe_machine": hex(machine),
        "pe32_plus": is_pe32_plus,
        "supports_win7": args.python_version.startswith("3.8"),
        "python_version": args.python_version,
        "uac_admin": check_manifest_requires_admin(exe),
        "bundled_resources_ok": toc and not [r for r in REQUIRED_RESOURCES if r not in toc],
        "sysmon_tracks_embedded": sysmon_tracks,
        "ca_cert_embedded": ca_bundled,
        "verification_passed": passed,
    }
    manifest_path = Path(args.manifest_out) if args.manifest_out else exe.parent / "build-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"\nBuild manifest: {manifest_path}")

    if not passed:
        print("\nBUILD VERIFICATION FAILED", file=sys.stderr)
        return 1
    print("\nBuild verification passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
