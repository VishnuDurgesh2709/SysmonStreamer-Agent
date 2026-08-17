#!/usr/bin/env python3
"""
Windows version detection -> Sysmon version selection -> config adaptation.

Three problems this solves:

1. Sysmon dropped support for older Windows as it advanced. Installing the
   latest build on Windows 7 fails outright, so the agent must pick a version
   that matches the host.

2. A Sysmon binary rejects a config whose schemaversion it doesn't know
   ("Error: Incorrect or unsupported schema version"). Older schemas ARE
   accepted by newer binaries, so the safe move is always to clamp downward.

3. Older binaries lack newer event types. Rather than hardcode a version ->
   capability table (which drifts and which I'd get wrong), the agent runs
   `Sysmon64.exe -s`, reads the binary's OWN schema manifest, and strips
   config elements that binary can't parse -- then reports exactly which
   event IDs ended up disabled, so you know which model features go dark.
"""

import ctypes
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET

# --------------------------------------------------------------------------
# Windows version detection
# --------------------------------------------------------------------------


class _OSVERSIONINFOEXW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", ctypes.c_ulong),
        ("dwMajorVersion", ctypes.c_ulong),
        ("dwMinorVersion", ctypes.c_ulong),
        ("dwBuildNumber", ctypes.c_ulong),
        ("dwPlatformId", ctypes.c_ulong),
        ("szCSDVersion", ctypes.c_wchar * 128),
        ("wServicePackMajor", ctypes.c_ushort),
        ("wServicePackMinor", ctypes.c_ushort),
        ("wSuiteMask", ctypes.c_ushort),
        ("wProductType", ctypes.c_byte),
        ("wReserved", ctypes.c_byte),
    ]


VER_NT_WORKSTATION = 1


def detect_windows():
    """
    True OS version via RtlGetVersion.

    GetVersionEx() lies on Windows 8.1+ unless the binary carries a
    compatibility manifest -- it reports 6.2 forever. RtlGetVersion is not
    subject to the shim, so it is the only reliable source here.
    """
    info = _OSVERSIONINFOEXW()
    info.dwOSVersionInfoSize = ctypes.sizeof(info)
    status = ctypes.windll.ntdll.RtlGetVersion(ctypes.byref(info))
    if status != 0:
        raise RuntimeError(f"RtlGetVersion failed (NTSTATUS 0x{status & 0xFFFFFFFF:08X})")

    is_server = info.wProductType != VER_NT_WORKSTATION
    major, minor, build = info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber

    return {
        "major": major,
        "minor": minor,
        "build": build,
        "service_pack": info.wServicePackMajor,
        "is_server": is_server,
        "version_key": f"{major}.{minor}",
        "product_name": _friendly_name(major, minor, build, is_server),
        "arch": _arch(),
    }


def _friendly_name(major, minor, build, is_server):
    if (major, minor) == (6, 1):
        return "Windows Server 2008 R2" if is_server else "Windows 7"
    if (major, minor) == (6, 2):
        return "Windows Server 2012" if is_server else "Windows 8"
    if (major, minor) == (6, 3):
        return "Windows Server 2012 R2" if is_server else "Windows 8.1"
    if major == 10:
        if is_server:
            for b, name in ((26100, "Windows Server 2025"), (20348, "Windows Server 2022"),
                            (17763, "Windows Server 2019"), (14393, "Windows Server 2016")):
                if build >= b:
                    return name
            return "Windows Server (10.0)"
        if build >= 22000:
            return f"Windows 11 (build {build})"
        return f"Windows 10 (build {build})"
    return f"Windows {major}.{minor} (build {build})"


def _arch():
    try:
        pa = os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE", "")
        pa = pa.upper()
        if pa == "ARM64":
            return "arm64"
        if pa in ("AMD64", "IA64"):
            return "x64"
        return "x86"
    except Exception:
        return "x64"


# --------------------------------------------------------------------------
# Version policy
# --------------------------------------------------------------------------

# Ordered most-specific first. min_build is inclusive; None = no floor.
# Overridable at runtime via config/sysmon_versions.json.
DEFAULT_POLICY = [
    {
        "match": {"version": "10.0", "min_build": 17763},
        "sysmon_track": "15",
        "config": "sysmonconfig.win10.xml",
        "expected_missing_eids": [],
        "allow_microsoft_download": True,
        "notes": "Windows 10 1809+ / 11 / Server 2019+. Current Sysmon.",
    },
    {
        "match": {"version": "10.0", "min_build": 0},
        "sysmon_track": "14",
        "config": "sysmonconfig.win81.xml",
        "expected_missing_eids": [],
        "allow_microsoft_download": False,
        "notes": "Windows 10 pre-1809 / Server 2016. Sysmon 15 requires 1809+.",
    },
    {
        "match": {"version": "6.3"},
        "sysmon_track": "14",
        "config": "sysmonconfig.win81.xml",
        "expected_missing_eids": [],
        "allow_microsoft_download": False,
        "notes": "Windows 8.1 / Server 2012 R2.",
    },
    {
        "match": {"version": "6.2"},
        "sysmon_track": "14",
        "config": "sysmonconfig.win81.xml",
        "expected_missing_eids": [],
        "allow_microsoft_download": False,
        "notes": "Windows 8 / Server 2012.",
    },
    {
        "match": {"version": "6.1"},
        "sysmon_track": "12",
        "config": "sysmonconfig.win7.xml",
        "expected_missing_eids": [25, 26],
        "allow_microsoft_download": False,
        "notes": ("Windows 7 / Server 2008 R2. Sysmon 12.02 is the newest build "
                  "confirmed to install here; costs EID 25 and 26. Requires SP1 "
                  "+ KB4474419 for SHA-2 driver signing."),
    },
]


def select_sysmon_track(osinfo, policy=None):
    """Pick the Sysmon major track for this host. Raises if unsupported."""
    for rule in (policy or DEFAULT_POLICY):
        m = rule["match"]
        if m.get("version") != osinfo["version_key"]:
            continue
        if "min_build" in m and osinfo["build"] < m["min_build"]:
            continue
        return rule
    raise RuntimeError(
        f"No Sysmon version policy for "
        f"{osinfo.get('product_name', 'this host')} "
        f"({osinfo.get('version_key')} build {osinfo.get('build')}). "
        f"Sysmon requires Windows 7 / Server 2008 R2 or later; add a rule to "
        f"sysmon_versions.json if this OS should be supported."
    )


def load_policy(path):
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data.get("policy") or DEFAULT_POLICY
    return DEFAULT_POLICY


# --------------------------------------------------------------------------
# Binary capability probe
# --------------------------------------------------------------------------

_MANIFEST_VER = re.compile(r'<manifest\s+schemaversion="([\d.]+)"(?:\s+binaryversion="([^"]*)")?')
_EVENT_RULE = re.compile(r'<event\s+[^>]*?value="(\d+)"[^>]*?rulename="([^"]*)"')
_EVENT_RULE_ALT = re.compile(r'<event\s+[^>]*?rulename="([^"]*)"[^>]*?value="(\d+)"')


def probe_binary(binary, run=None):
    """
    Ask the Sysmon binary what it supports by parsing `Sysmon64.exe -s`.

    Returns {schema_version: float, binary_version: str,
             rules: {rulename -> [event ids]}}

    This is authoritative per-binary, which beats any hardcoded table.
    """
    runner = run or (lambda cmd: subprocess.run(
        cmd, capture_output=True, text=True, timeout=120,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)))

    result = runner([binary, "-s"])
    text = (result.stdout or "") + "\n" + (result.stderr or "")

    schema = None
    binver = None
    m = _MANIFEST_VER.search(text)
    if m:
        schema = float(m.group(1))
        binver = m.group(2)
    else:
        m2 = re.search(r"schema version\s+([\d.]+)", text, re.I)
        if m2:
            schema = float(m2.group(1))

    rules = {}
    for pat, order in ((_EVENT_RULE, "ve"), (_EVENT_RULE_ALT, "ev")):
        for match in pat.finditer(text):
            if order == "ve":
                eid, rulename = int(match.group(1)), match.group(2)
            else:
                rulename, eid = match.group(1), int(match.group(2))
            if rulename:
                rules.setdefault(rulename, [])
                if eid not in rules[rulename]:
                    rules[rulename].append(eid)

    return {"schema_version": schema, "binary_version": binver, "rules": rules}


# --------------------------------------------------------------------------
# Config adaptation
# --------------------------------------------------------------------------

# Fallback only, used when `-s` gives us nothing to work with.
FALLBACK_RULE_EIDS = {
    "ProcessCreate": [1], "FileCreateTime": [2], "NetworkConnect": [3],
    "ProcessTerminate": [5], "DriverLoad": [6], "ImageLoad": [7],
    "CreateRemoteThread": [8], "RawAccessRead": [9], "ProcessAccess": [10],
    "FileCreate": [11], "RegistryEvent": [12, 13, 14], "FileCreateStreamHash": [15],
    "PipeEvent": [17, 18], "WmiEvent": [19, 20, 21], "DnsQuery": [22],
    "FileDelete": [23], "ClipboardChange": [24], "ProcessTampering": [25],
    "FileDeleteDetected": [26], "FileBlockExecutable": [27],
    "FileBlockShredding": [28], "FileExecutableDetected": [29],
}


def adapt_config(src_path, out_path, capabilities, log=print):
    """
    Rewrite the config so the target binary will accept it.

      * clamp schemaversion down to what the binary supports
      * drop event elements the binary has no rulename for
      * leave everything else byte-for-byte intact

    Returns a report: which EIDs survive, which were dropped and why.
    """
    tree = ET.parse(src_path)
    root = tree.getroot()

    declared = root.get("schemaversion")
    binary_schema = capabilities.get("schema_version")
    supported = capabilities.get("rules") or {}
    changes = []

    # --- schemaversion ----------------------------------------------------
    if declared and binary_schema:
        try:
            if float(declared) > binary_schema:
                root.set("schemaversion", f"{binary_schema:.2f}")
                changes.append(f"schemaversion {declared} -> {binary_schema:.2f} "
                               f"(binary maximum)")
        except ValueError:
            pass

    # --- unsupported event elements --------------------------------------
    known = set(supported) or set(FALLBACK_RULE_EIDS)
    filtering = root.find("EventFiltering")
    dropped = []
    kept_eids, dropped_eids = set(), set()

    if filtering is not None:
        for node in list(filtering):
            tag = node.tag
            if tag == "RuleGroup":
                for child in list(node):
                    if child.tag not in known:
                        dropped.append(child.tag)
                        dropped_eids.update(_eids_for(child.tag, supported))
                        node.remove(child)
                    else:
                        kept_eids.update(_eids_for(child.tag, supported))
                if len(node) == 0:
                    filtering.remove(node)
                continue
            if tag not in known:
                dropped.append(tag)
                dropped_eids.update(_eids_for(tag, supported))
                filtering.remove(node)
            else:
                kept_eids.update(_eids_for(tag, supported))

    if dropped:
        changes.append(f"removed unsupported elements: {', '.join(sorted(set(dropped)))}")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    tree.write(out_path, encoding="utf-8", xml_declaration=True)

    report = {
        "source": src_path,
        "output": out_path,
        "declared_schema": declared,
        "binary_schema": binary_schema,
        "binary_version": capabilities.get("binary_version"),
        "changes": changes,
        "enabled_event_ids": sorted(kept_eids),
        "dropped_event_ids": sorted(dropped_eids - kept_eids),
        "dropped_elements": sorted(set(dropped)),
    }

    if changes:
        for c in changes:
            log("WARN", f"config adapted: {c}")
    else:
        log("INFO", "config accepted as-is; no adaptation needed")
    if report["dropped_event_ids"]:
        log("WARN", f"EVENT IDS NOT COLLECTED on this host: "
                    f"{report['dropped_event_ids']} -- any model feature derived "
                    f"from these will be structurally zero")
    return report


def _eids_for(rulename, supported):
    if rulename in supported and supported[rulename]:
        return set(supported[rulename])
    return set(FALLBACK_RULE_EIDS.get(rulename, []))


def config_declared_eids(path):
    """Which EIDs a config file asks for, ignoring binary capability."""
    root = ET.parse(path).getroot()
    filtering = root.find("EventFiltering")
    eids = set()
    if filtering is None:
        return eids
    for node in filtering.iter():
        if node.tag in FALLBACK_RULE_EIDS:
            eids.update(FALLBACK_RULE_EIDS[node.tag])
    return eids
