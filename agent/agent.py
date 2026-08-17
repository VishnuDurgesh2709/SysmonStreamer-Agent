#!/usr/bin/env python3
"""
SysmonStreamer Agent
====================
Single-binary endpoint agent:
  1. Self-elevates to Administrator (required to install Sysmon).
  2. Installs Sysmon if absent, or hot-reloads its config if already present.
  3. Tails Microsoft-Windows-Sysmon/Operational with a durable checkpoint.
  4. Streams events as newline-delimited JSON over TLS to the admin VM.
  5. Spools to disk when the collector is unreachable; drains on reconnect.
  6. Optionally registers itself to run at boot as SYSTEM.

Windows only. Requires pywin32.
"""

import argparse
import ctypes
import io
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.request import urlopen

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

import sysmon_policy as pol
import setup_ui as ui

AGENT_VERSION = "1.3.0"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
STATE_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "SysmonStreamer")
CHECKPOINT_FILE = os.path.join(STATE_DIR, "checkpoint.json")
SPOOL_FILE = os.path.join(STATE_DIR, "spool.jsonl")
LOG_FILE = os.path.join(STATE_DIR, "agent.log")
TASK_NAME = "SysmonStreamerAgent"
SYSMON_ZIP_URL = "https://download.sysinternals.com/files/Sysmon.zip"

DEFAULT_CONFIG = {
    "server_host": "10.0.0.10",
    "server_port": 9514,
    "tls": True,
    "ca_cert": "ca.crt",            # relative -> resolved against bundle/exe dir
    "client_cert": "",              # optional mutual TLS
    "client_key": "",
    "verify_hostname": True,
    "poll_interval": 3.0,
    "batch_size": 200,
    "heartbeat_interval": 60,
    "spool_max_mb": 256,
    "sysmon_config": "",            # "" = choose per-OS from sysmon_versions.json
    "verify_signature": True,       # Authenticode-verify Sysmon before running it
    "backfill_on_first_run": False,  # True = ship pre-existing log contents once

    # Version-aware Sysmon deployment.
    # sysmon_repo_url: internal HTTP(S) share holding per-track binaries, laid
    # out as <base>/13/Sysmon64.exe, <base>/14/Sysmon64.exe, etc.
    # Microsoft publishes ONLY the current release, so tracks 13 and 14 must
    # come from your own repo or be bundled at build time.
    "sysmon_repo_url": "",
    "sysmon_track_override": "",     # force a track, e.g. "13"; "" = auto-detect
    "sysmon_sha256": {},             # {"13/Sysmon64.exe": "<hex>"} -> verified on download
    "fail_on_degraded_config": False,  # True = abort if any EID can't be collected
}

# --------------------------------------------------------------------------
# Paths / logging
# --------------------------------------------------------------------------


def bundle_dir():
    """Directory of unpacked resources (PyInstaller onefile temp dir, or source dir)."""
    return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def exe_dir():
    """Directory the .exe actually lives in (for operator-editable files)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def resolve_resource(name):
    """Find a resource: next to the exe first (operator override), then bundled."""
    if not name:
        return ""
    if os.path.isabs(name):
        return name if os.path.isfile(name) else ""
    for base in (exe_dir(), bundle_dir(), STATE_DIR):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return ""


_log_lock = threading.Lock()


def log(level, msg):
    line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} [{level}] {msg}"
    with _log_lock:
        try:
            print(line, flush=True)
        except Exception:
            pass
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass


# --------------------------------------------------------------------------
# Privilege handling
# --------------------------------------------------------------------------


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def relaunch_elevated():
    """Re-launch self via UAC. Returns True if a prompt was raised."""
    params = " ".join(f'"{a}"' for a in sys.argv[1:])
    target = sys.executable if getattr(sys, "frozen", False) else sys.executable
    if not getattr(sys, "frozen", False):
        params = f'"{os.path.abspath(__file__)}" {params}'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", target, params, None, 1)
    return int(rc) > 32


# --------------------------------------------------------------------------
# Sysmon lifecycle
# --------------------------------------------------------------------------


def _run(cmd, timeout=180):
    log("DEBUG", f"exec: {' '.join(cmd)}")
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def sysmon_service_name():
    """Return the installed Sysmon service name, or None."""
    for name in ("Sysmon64", "Sysmon"):
        try:
            r = _run(["sc", "query", name], timeout=30)
            if r.returncode == 0 and "SERVICE_NAME" in (r.stdout or ""):
                return name
        except Exception:
            continue
    return None


def _sysmon_exe_name():
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return "Sysmon64a.exe"
    if platform.architecture()[0] == "64bit" or machine in ("amd64", "x86_64"):
        return "Sysmon64.exe"
    return "Sysmon.exe"


# --------------------------------------------------------------------------
# Collector address prompt
# --------------------------------------------------------------------------

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def parse_collector(value, default_port=9514):
    """
    Accepts '10.0.0.10', '10.0.0.10:9514', 'siem.corp.local:9514',
    '[fe80::1]:9514'. Returns (ok, (host, port)) or (False, message).
    """
    import ipaddress
    text = (value or "").strip()
    if not text:
        return False, "Enter an IP address or hostname."

    for prefix in ("tcp://", "https://", "http://"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
    text = text.rstrip("/")

    port = default_port
    host = text

    if text.startswith("["):                      # [IPv6]:port
        close = text.find("]")
        if close == -1:
            return False, "Unbalanced '[' in IPv6 address."
        host = text[1:close]
        rest = text[close + 1:]
        if rest.startswith(":"):
            port_text = rest[1:]
            if not port_text.isdigit():
                return False, "Port must be a number."
            port = int(port_text)
    elif text.count(":") == 1:                    # host:port
        host, _, port_text = text.partition(":")
        if not port_text.isdigit():
            return False, "Port must be a number."
        port = int(port_text)
    elif text.count(":") > 1:                     # bare IPv6
        host = text

    if not 1 <= port <= 65535:
        return False, "Port must be between 1 and 65535."
    if not host:
        return False, "Missing host."

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_unspecified:
            return False, "0.0.0.0 is not a destination; use the collector's real address."
        if ip.is_multicast:
            return False, "Multicast addresses are not valid here."
        return True, (host, port)
    except ValueError:
        pass

    if _HOSTNAME_RE.match(host):
        return True, (host, port)
    return False, "Not a valid IP address or hostname."


def probe_collector(host, port, cfg, timeout=8):
    """
    Try a real connection. Returns (ok, detail) with a specific cause on
    failure -- a cert-name mismatch and a closed port need different fixes.
    """
    probe = dict(cfg)
    probe["server_host"] = host
    probe["server_port"] = port
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        return False, ("No response from {}:{} within {}s. Firewall, or the "
                       "collector is not listening.".format(host, port, timeout))
    except OSError as exc:
        return False, "Cannot reach {}:{} -- {}".format(host, port, exc)

    if not cfg.get("tls", True):
        raw.close()
        return True, "TCP reachable (TLS disabled)"

    try:
        ctx = Shipper(probe)._ctx
        if ctx is None:
            raw.close()
            return True, "TCP reachable"
        sock = ctx.wrap_socket(raw, server_hostname=host)
        peer = sock.getpeercert()
        sock.close()
        cn = ""
        for part in (peer or {}).get("subject", ()):
            for k, v in part:
                if k == "commonName":
                    cn = v
        return True, "TLS handshake OK{}".format(" (collector CN={})".format(cn) if cn else "")
    except ssl.CertificateError as exc:
        return False, ("TLS certificate does not match '{}'. The collector cert was "
                       "issued for a different name -- regenerate it with "
                       "./gen_certs.sh {} , enter the name the cert was issued for, "
                       "or set verify_hostname false in agent.json.\n"
                       "        ({})".format(host, host, exc))
    except ssl.SSLError as exc:
        return False, ("TLS handshake failed with {}:{} -- {}. Check that ca.crt "
                       "matches the CA that signed the collector's "
                       "certificate.".format(host, port, exc))
    except Exception as exc:
        return False, "Connection to {}:{} failed -- {}".format(host, port, exc)
    finally:
        try:
            raw.close()
        except Exception:
            pass


def ask_collector(cfg):
    """
    Prompt for the collector address, test it, and return (host, port).

    Skipped entirely when non-interactive (the SYSTEM boot task) or when
    --server was passed, so unattended runs never block on stdin.
    """
    default_host = cfg.get("server_host") or ""
    default_port = int(cfg.get("server_port") or 9514)

    if not ui.interactive():
        log("INFO", "Non-interactive; using collector {}:{} from config".format(
            default_host, default_port))
        return default_host, default_port

    ui.section("Collector address")
    ui._out("  Where should this host stream its Sysmon logs?\n")
    ui._out("  Enter an IP or hostname; add :port to override {}.\n\n".format(default_port))

    default_text = "{}:{}".format(default_host, default_port) if default_host else None
    attempts = 0

    while True:
        answer = ui.prompt_text(
            "Collector address", default=default_text,
            validate=lambda v: parse_collector(v, default_port))

        if isinstance(answer, str):
            ok, parsed = parse_collector(answer, default_port)
            if not ok:
                ui._out("    {}\n".format(parsed))
                continue
            host, port = parsed
        elif answer:
            host, port = answer
        else:
            return default_host, default_port

        ui._out("\n  Testing {}:{} ...\n".format(host, port))
        probe_cfg = dict(cfg)
        probe_cfg["server_host"] = host
        ok, detail = probe_collector(host, port, probe_cfg)
        attempts += 1

        if ok:
            ui._out("    OK -- {}\n\n".format(detail))
            return host, port

        ui._out("    FAILED -- {}\n\n".format(detail))
        choice = ui.prompt_choice(
            "What now?",
            [("r", "Re-enter the address"),
             ("c", "Continue anyway (events spool to disk until it comes up)"),
             ("a", "Abort setup")],
            default="r")

        if choice == "c":
            ui._out("\n  Continuing. Events spool to disk and drain when the\n")
            ui._out("  collector becomes reachable.\n\n")
            return host, port
        if choice == "a":
            raise RuntimeError("Setup aborted at collector configuration")

        default_text = "{}:{}".format(host, port)
        if attempts >= 5:
            ui._out("  Five attempts so far. Confirm the collector is running:\n")
            ui._out("    python3 collector.py --cert certs/server.crt \\\n")
            ui._out("                         --key certs/server.key\n\n")


def save_runtime_config(cfg):
    """
    Persist the answered settings to ProgramData so the boot task -- which
    runs non-interactively and cannot prompt -- uses the same collector.
    """
    keep = ("server_host", "server_port", "tls", "ca_cert", "client_cert",
            "client_key", "verify_hostname", "poll_interval", "batch_size",
            "heartbeat_interval", "spool_max_mb", "backfill_on_first_run",
            "sysmon_config", "sysmon_repo_url", "sysmon_track_override",
            "sysmon_sha256", "verify_signature", "fail_on_degraded_config")
    data = {k: cfg[k] for k in keep if k in cfg and not k.startswith("_")}
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, "agent.json")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
        log("INFO", "Saved runtime config to {}".format(path))
        return path
    except Exception as exc:
        log("WARN", "Could not persist config: {}".format(exc))
        return None


def _sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def locate_sysmon_binary(track, cfg, allow_ms_download):
    """
    Resolve the Sysmon binary for a specific major track.

    Search order:
      1. sysmon\\<track>\\<exe>   bundled at build time or staged beside the exe
      2. <exe>                    a loose binary next to the agent
      3. <sysmon_repo_url>/<track>/<exe>   your internal repo
      4. download.sysinternals.com         ONLY if the OS supports the current
                                           release -- Microsoft does not publish
                                           an archive of older versions
    """
    wanted = _sysmon_exe_name()
    candidates = []
    for base in (exe_dir(), bundle_dir(), STATE_DIR):
        for cand in (wanted, "Sysmon64.exe", "Sysmon.exe"):
            candidates.append(os.path.join(base, "sysmon", str(track), cand))
    for base in (exe_dir(), bundle_dir(), STATE_DIR):
        for cand in (wanted, "Sysmon64.exe", "Sysmon.exe"):
            candidates.append(os.path.join(base, cand))

    for path in candidates:
        if os.path.isfile(path):
            log("INFO", f"Using local Sysmon binary: {path}")
            return path

    repo = (cfg.get("sysmon_repo_url") or "").rstrip("/")
    if repo:
        rel = f"{track}/{wanted}"
        url = f"{repo}/{rel}"
        log("INFO", f"Fetching Sysmon track {track} from internal repo: {url}")
        os.makedirs(os.path.join(STATE_DIR, "sysmon", str(track)), exist_ok=True)
        dest = os.path.join(STATE_DIR, "sysmon", str(track), wanted)
        try:
            with urlopen(url, timeout=180) as resp:
                blob = resp.read()
            if blob[:2] == b"PK":  # repo may serve a zip
                with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                    pick = next((n for n in zf.namelist()
                                 if n.lower().endswith(wanted.lower())), None)
                    if not pick:
                        raise RuntimeError(f"{wanted} not in archive at {url}")
                    blob = zf.read(pick)
            with open(dest, "wb") as fh:
                fh.write(blob)
            expected = (cfg.get("sysmon_sha256") or {}).get(rel)
            if expected:
                actual = _sha256(dest)
                if actual.lower() != expected.lower():
                    os.remove(dest)
                    raise RuntimeError(
                        f"SHA256 mismatch for {rel}: expected {expected}, got {actual}")
                log("INFO", f"SHA256 verified for {rel}")
            elif cfg.get("sysmon_sha256"):
                log("WARN", f"No pinned hash for {rel}; binary not verified")
            return dest
        except Exception as exc:
            log("WARN", f"Internal repo fetch failed: {exc}")

    if not allow_ms_download:
        raise RuntimeError(
            f"Sysmon track {track} is required for this OS, but no local binary was "
            f"found and Microsoft only publishes the current release. Bundle "
            f"sysmon\\{track}\\{wanted} at build time, or set sysmon_repo_url in "
            f"agent.json to an internal share holding it.")

    log("INFO", f"Downloading current Sysmon from {SYSMON_ZIP_URL}")
    os.makedirs(STATE_DIR, exist_ok=True)
    with urlopen(SYSMON_ZIP_URL, timeout=180) as resp:
        blob = resp.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        names = zf.namelist()
        pick = next((n for n in names if n.lower().endswith(wanted.lower())), None) \
            or next((n for n in names if n.lower().endswith("sysmon64.exe")), None)
        if not pick:
            raise RuntimeError(f"No Sysmon binary in archive: {names}")
        dest = os.path.join(STATE_DIR, os.path.basename(pick))
        with zf.open(pick) as src, open(dest, "wb") as out:
            out.write(src.read())
    log("INFO", f"Downloaded Sysmon to {dest}")
    return dest


def plan_sysmon(cfg):
    """Detect the OS and decide which Sysmon track to deploy."""
    osinfo = pol.detect_windows()
    log("INFO", f"Host OS: {osinfo['product_name']} "
                f"({osinfo['version_key']} build {osinfo['build']}, "
                f"SP{osinfo['service_pack']}, {osinfo['arch']})")

    override = str(cfg.get("sysmon_track_override") or "").strip()
    if override:
        log("WARN", f"sysmon_track_override set -- forcing track {override}, "
                    f"bypassing OS detection")
        return osinfo, {"sysmon_track": override, "allow_microsoft_download": False,
                        "notes": "operator override"}

    policy = pol.load_policy(resolve_resource("sysmon_versions.json"))
    rule = pol.select_sysmon_track(osinfo, policy)
    log("INFO", f"Selected Sysmon track {rule['sysmon_track']} -- {rule.get('notes', '')}")

    if osinfo["version_key"] == "6.1" and osinfo["service_pack"] < 1:
        log("WARN", "Windows 7 without SP1 detected -- Sysmon's driver will not "
                    "load. Install SP1 and KB4474419 (SHA-2 code signing) first.")
    return osinfo, rule


def resolve_sysmon_config(cfg, rule):
    """Per-OS config from the policy rule, unless explicitly overridden."""
    override = (cfg.get("sysmon_config") or "").strip()
    if override:
        path = resolve_resource(override)
        if not path:
            raise RuntimeError(f"sysmon_config '{override}' not found")
        log("INFO", f"Using operator-specified config: {path}")
        return path

    name = rule.get("config")
    if not name:
        raise RuntimeError(f"Policy rule for track {rule.get('sysmon_track')} "
                           f"has no 'config' entry and sysmon_config is unset")
    path = resolve_resource(name)
    if not path:
        raise RuntimeError(f"Config '{name}' required for this OS was not bundled")
    log("INFO", f"Using per-OS config: {path}")
    return path


def verify_sysmon_signature(binary):
    """
    Authenticode-verify the Sysmon binary before executing it.

    Sysmon installs a kernel driver. If the binary came from an archive mirror
    rather than Microsoft directly, this is what establishes provenance --
    the signature travels with the file regardless of where it was hosted.
    """
    ps = ("$s = Get-AuthenticodeSignature -LiteralPath '%s'; "
          "Write-Output ($s.Status.ToString() + '|' + $s.SignerCertificate.Subject)"
          % binary.replace("'", "''"))
    try:
        r = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=90)
    except Exception as exc:
        log("WARN", f"Signature check could not run: {exc}")
        return None
    out = (r.stdout or "").strip().splitlines()
    line = out[-1] if out else ""
    status, _, subject = line.partition("|")
    status = status.strip()
    if status != "Valid":
        raise RuntimeError(
            f"Authenticode verification FAILED for {binary}: status={status or 'unknown'}. "
            f"Refusing to install an unverified kernel driver. Set verify_signature "
            f"false only if you have another means of establishing provenance.")
    if "Microsoft" not in subject:
        raise RuntimeError(
            f"{binary} is signed, but not by Microsoft: {subject.strip()}")
    log("INFO", f"Authenticode OK: {subject.strip()[:90]}")
    return subject.strip()


def ensure_sysmon(cfg, config_xml_path=None):
    """Detect OS, pick a track and config, adapt to the binary, install."""
    osinfo, rule = plan_sysmon(cfg)
    track = rule["sysmon_track"]
    config_xml_path = config_xml_path or resolve_sysmon_config(cfg, rule)
    binary = locate_sysmon_binary(track, cfg, rule.get("allow_microsoft_download", False))

    if cfg.get("verify_signature", True):
        verify_sysmon_signature(binary)
    else:
        log("WARN", "verify_signature disabled -- installing an unverified kernel driver")

    # Ask the binary what it actually supports, then reshape the config to fit.
    caps = pol.probe_binary(binary, run=lambda c: _run(c, timeout=120))
    log("INFO", f"Sysmon binary reports schema {caps.get('schema_version')} "
                f"(binaryversion {caps.get('binary_version')}), "
                f"{len(caps.get('rules') or {})} event types")

    wanted_eids = pol.config_declared_eids(config_xml_path)
    effective = os.path.join(STATE_DIR, "sysmonconfig.effective.xml")
    report = pol.adapt_config(config_xml_path, effective, caps, log=log)
    report["os"] = osinfo
    report["track"] = track
    report["config"] = config_xml_path
    report["requested_event_ids"] = sorted(wanted_eids)

    expected_missing = set(rule.get("expected_missing_eids") or [])
    dropped = set(report["dropped_event_ids"])
    report["expected_missing_eids"] = sorted(expected_missing)
    report["unexpected_missing_eids"] = sorted(dropped - expected_missing)

    if expected_missing:
        log("WARN", f"Track {track} cannot collect EIDs {sorted(expected_missing)} "
                    f"(known limitation). Keep their feature_order slots populated "
                    f"with NaN, not dropped, or downstream columns shift.")
    if report["unexpected_missing_eids"]:
        log("ERROR", f"UNEXPECTED coverage loss: EIDs "
                     f"{report['unexpected_missing_eids']} were requested but the "
                     f"binary cannot collect them. This was not in the policy.")

    try:
        with open(os.path.join(STATE_DIR, "sysmon_deploy.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
    except Exception:
        pass

    if report["unexpected_missing_eids"] and cfg.get("fail_on_degraded_config"):
        raise RuntimeError(
            f"Aborting: unexpected coverage loss for EIDs "
            f"{report['unexpected_missing_eids']} and fail_on_degraded_config is set")

    existing = sysmon_service_name()
    if existing:
        log("INFO", f"Sysmon already installed as '{existing}'; applying config")
        r = _run([binary, "-accepteula", "-c", effective])
        out = ((r.stdout or "") + (r.stderr or ""))[-600:]
        if r.returncode != 0:
            raise RuntimeError(f"Sysmon config update failed (rc={r.returncode}): {out}")
        log("INFO", "Sysmon config updated")
        return existing, report

    log("INFO", f"Installing Sysmon track {track}...")
    r = _run([binary, "-accepteula", "-i", effective])
    out = ((r.stdout or "") + (r.stderr or ""))[-600:]
    if r.returncode != 0 and "already" not in out.lower():
        raise RuntimeError(f"Sysmon install failed (rc={r.returncode}): {out}")

    for _ in range(15):
        name = sysmon_service_name()
        if name:
            log("INFO", f"Sysmon installed as service '{name}'")
            return name, report
        time.sleep(1)
    raise RuntimeError("Sysmon installed but service did not appear")


# --------------------------------------------------------------------------
# Event log reader
# --------------------------------------------------------------------------


class SysmonReader:
    """Polls the Sysmon channel forward from a durable EventRecordID checkpoint."""

    def __init__(self, backfill=False):
        import win32evtlog  # imported lazily so --help works off-Windows
        self.evt = win32evtlog
        self.last_record = self._load_checkpoint(backfill)

    def _load_checkpoint(self, backfill):
        try:
            with open(CHECKPOINT_FILE, "r", encoding="utf-8") as fh:
                rec = int(json.load(fh).get("last_record_id", 0))
                log("INFO", f"Resuming from EventRecordID {rec}")
                return rec
        except Exception:
            pass
        if backfill:
            log("INFO", "No checkpoint; backfilling entire channel")
            return 0
        newest = self._newest_record_id()
        log("INFO", f"No checkpoint; starting at tail (EventRecordID {newest})")
        return newest

    def _save_checkpoint(self):
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            tmp = CHECKPOINT_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"last_record_id": self.last_record}, fh)
            os.replace(tmp, CHECKPOINT_FILE)
        except Exception as exc:
            log("WARN", f"Checkpoint write failed: {exc}")

    def _newest_record_id(self):
        """Highest EventRecordID currently in the channel (0 if empty)."""
        try:
            h = self.evt.EvtQuery(
                CHANNEL,
                self.evt.EvtQueryChannelPath | self.evt.EvtQueryReverseDirection,
                "*", None,
            )
            events = self._next(h, 1)
            if events:
                xml = self.evt.EvtRender(events[0], self.evt.EvtRenderEventXml)
                return int(self._parse(xml).get("record_id") or 0)
        except Exception as exc:
            log("WARN", f"Could not read channel tail: {exc}")
        return 0

    def _next(self, handle, count):
        """EvtNext across pywin32 signature variations; [] when drained."""
        try:
            return self.evt.EvtNext(handle, count, 1000, 0)
        except TypeError:
            try:
                return self.evt.EvtNext(handle, count)
            except Exception:
                return []
        except Exception:
            return []

    def poll(self, batch_size=200):
        """Return a list of new event dicts, oldest first."""
        query = f"*[System[(EventRecordID &gt; {self.last_record})]]"
        try:
            handle = self.evt.EvtQuery(
                CHANNEL,
                self.evt.EvtQueryChannelPath | self.evt.EvtQueryForwardDirection,
                query, None,
            )
        except Exception as exc:
            log("WARN", f"EvtQuery failed: {exc}")
            return []

        out = []
        while len(out) < batch_size:
            events = self._next(handle, min(100, batch_size - len(out)))
            if not events:
                break
            for ev in events:
                try:
                    xml = self.evt.EvtRender(ev, self.evt.EvtRenderEventXml)
                    rec = self._parse(xml)
                except Exception as exc:
                    log("WARN", f"Render failed: {exc}")
                    continue
                rid = int(rec.get("record_id") or 0)
                if rid <= self.last_record:
                    continue
                out.append(rec)
                self.last_record = max(self.last_record, rid)

        if out:
            self._save_checkpoint()
        return out

    @staticmethod
    def _parse(xml_text):
        """Windows Event XML -> flat dict."""
        root = ET.fromstring(xml_text)
        sysnode = root.find(EVT_NS + "System")
        rec = {}
        if sysnode is not None:
            def txt(tag):
                n = sysnode.find(EVT_NS + tag)
                return n.text if n is not None else None

            def attr(tag, key):
                n = sysnode.find(EVT_NS + tag)
                return n.get(key) if n is not None else None

            rec["event_id"] = int(txt("EventID") or 0)
            rec["record_id"] = txt("EventRecordID")
            rec["level"] = txt("Level")
            rec["computer"] = txt("Computer")
            rec["channel"] = txt("Channel")
            rec["timestamp"] = attr("TimeCreated", "SystemTime")
            rec["process_id"] = attr("Execution", "ProcessID")
            rec["thread_id"] = attr("Execution", "ThreadID")
            provider = sysnode.find(EVT_NS + "Provider")
            rec["provider"] = provider.get("Name") if provider is not None else None

        data = {}
        edata = root.find(EVT_NS + "EventData")
        if edata is not None:
            for node in edata.findall(EVT_NS + "Data"):
                key = node.get("Name") or f"Data{len(data)}"
                data[key] = node.text
        rec["event_data"] = data
        return rec


# --------------------------------------------------------------------------
# Shipper (TLS + disk spool)
# --------------------------------------------------------------------------


class Shipper:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sock = None
        self.host = cfg["server_host"]
        self.port = int(cfg["server_port"])
        self.spool_max = int(cfg.get("spool_max_mb", 256)) * 1024 * 1024
        self._ctx = self._build_ssl_context() if cfg.get("tls", True) else None

    def _build_ssl_context(self):
        ca = resolve_resource(self.cfg.get("ca_cert", ""))
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca or None)
        if not ca:
            log("WARN", "No CA certificate found -- server identity will NOT be verified")
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx.check_hostname = bool(self.cfg.get("verify_hostname", True))
            ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        cert = resolve_resource(self.cfg.get("client_cert", ""))
        key = resolve_resource(self.cfg.get("client_key", ""))
        if cert and key:
            ctx.load_cert_chain(cert, key)
            log("INFO", "Mutual TLS enabled (client certificate loaded)")
        return ctx

    def connect(self):
        if self.sock:
            return True
        try:
            raw = socket.create_connection((self.host, self.port), timeout=15)
            raw.settimeout(30)
            if self._ctx:
                self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)
            else:
                self.sock = raw
            log("INFO", f"Connected to collector {self.host}:{self.port}")
            self._send_raw(self._envelope("hello", {
                "agent_version": AGENT_VERSION,
                "os": platform.platform(),
                "arch": platform.machine(),
                "os_detail": self.cfg.get("_os_detail"),
                "sysmon_track": self.cfg.get("_sysmon_track"),
            }))
            return True
        except Exception as exc:
            log("WARN", f"Connect to {self.host}:{self.port} failed: {exc}")
            self._close()
            return False

    def _close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        self.sock = None

    @staticmethod
    def _envelope(kind, payload):
        return {
            "type": kind,
            "hostname": socket.gethostname(),
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }

    def _send_raw(self, obj):
        line = (json.dumps(obj, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        self.sock.sendall(line)

    def send_events(self, events):
        """Ship a batch; spool to disk on any failure. Never raises."""
        if not events:
            return
        msgs = [self._envelope("sysmon_event", e) for e in events]
        if not self.connect():
            self._spool(msgs)
            return
        try:
            self._drain_spool()   # backlog first, so the collector sees events in order
            for m in msgs:
                self._send_raw(m)
        except Exception as exc:
            log("WARN", f"Send failed ({exc}); spooling {len(msgs)} events")
            self._close()
            self._spool(msgs)

    def heartbeat(self, stats):
        if not self.connect():
            return
        try:
            self._send_raw(self._envelope("heartbeat", stats))
        except Exception:
            self._close()

    def _spool(self, msgs):
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            if os.path.exists(SPOOL_FILE) and os.path.getsize(SPOOL_FILE) > self.spool_max:
                log("WARN", "Spool at capacity; dropping oldest half")
                with open(SPOOL_FILE, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()
                with open(SPOOL_FILE, "w", encoding="utf-8") as fh:
                    fh.writelines(lines[len(lines) // 2:])
            with open(SPOOL_FILE, "a", encoding="utf-8") as fh:
                for m in msgs:
                    fh.write(json.dumps(m, ensure_ascii=False, default=str) + "\n")
        except Exception as exc:
            log("ERROR", f"Spool write failed: {exc}")

    def _drain_spool(self):
        if not os.path.exists(SPOOL_FILE) or os.path.getsize(SPOOL_FILE) == 0:
            return
        log("INFO", "Draining spooled events")
        try:
            with open(SPOOL_FILE, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            sent = 0
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                self.sock.sendall((line + "\n").encode("utf-8"))
                sent += 1
            open(SPOOL_FILE, "w").close()
            log("INFO", f"Drained {sent} spooled events")
        except Exception as exc:
            log("WARN", f"Spool drain interrupted: {exc}")
            self._close()


# --------------------------------------------------------------------------
# Persistence (run at boot as SYSTEM)
# --------------------------------------------------------------------------


def install_persistence():
    """Register a scheduled task so the agent starts at boot as SYSTEM."""
    if not getattr(sys, "frozen", False):
        log("WARN", "Persistence is intended for the frozen .exe build")
    target = os.path.join(STATE_DIR, "SysmonStreamer.exe")
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        if os.path.abspath(sys.executable).lower() != target.lower():
            import shutil
            shutil.copy2(sys.executable, target)
            for extra in ("agent.json", "ca.crt", "client.crt", "client.key", "sysmonconfig.xml"):
                src = os.path.join(exe_dir(), extra)
                if os.path.isfile(src):
                    shutil.copy2(src, os.path.join(STATE_DIR, extra))
    except Exception as exc:
        log("WARN", f"Could not stage agent into {STATE_DIR}: {exc}")
        target = sys.executable

    r = _run([
        "schtasks", "/Create", "/TN", TASK_NAME,
        "/TR", f'"{target}" run',
        "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F",
    ], timeout=60)
    if r.returncode == 0:
        log("INFO", f"Boot persistence installed (task '{TASK_NAME}')")
    else:
        log("ERROR", f"schtasks failed: {(r.stdout or '') + (r.stderr or '')}")
    return r.returncode == 0


def remove_persistence():
    _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], timeout=60)
    log("INFO", "Boot persistence removed")


def uninstall_all():
    remove_persistence()
    name = sysmon_service_name()
    if name:
        try:
            osinfo = pol.detect_windows()
            rule = pol.select_sysmon_track(osinfo, pol.load_policy(
                resolve_resource("sysmon_versions.json")))
            binary = locate_sysmon_binary(rule["sysmon_track"], DEFAULT_CONFIG,
                                          rule.get("allow_microsoft_download", False))
            _run([binary, "-accepteula", "-u", "force"])
            log("INFO", "Sysmon uninstalled")
        except Exception as exc:
            log("WARN", f"Sysmon uninstall failed: {exc}")


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------


def load_config(args):
    cfg = dict(DEFAULT_CONFIG)

    # Bundled defaults first, then the runtime copy written by setup. The
    # saved one must win: the boot task cannot prompt, so whatever the
    # operator answered during setup has to survive reboots.
    sources = []
    baked = resolve_resource("agent.json")
    if baked:
        sources.append(baked)
    saved = os.path.join(STATE_DIR, "agent.json")
    if os.path.isfile(saved) and os.path.abspath(saved) != os.path.abspath(baked or ""):
        sources.append(saved)

    for path in sources:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                cfg.update(json.load(fh))
            log("INFO", f"Loaded config from {path}")
        except Exception as exc:
            log("WARN", f"Bad config at {path}: {exc}; ignoring it")
    if args.server:
        ok, parsed = parse_collector(args.server, int(cfg.get("server_port") or 9514))
        if not ok:
            log("ERROR", f"--server {args.server}: {parsed}")
            raise SystemExit(2)
        cfg["server_host"], cfg["server_port"] = parsed
        cfg["_server_from_cli"] = True
    if args.port:
        cfg["server_port"] = args.port
    if args.no_tls:
        cfg["tls"] = False
    if args.backfill:
        cfg["backfill_on_first_run"] = True
    if getattr(args, "no_prompt", False):
        cfg["_server_from_cli"] = True
    return cfg


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------


def _stream_loop(cfg, reader, shipper, meta):
    """Poll -> ship -> heartbeat. Shared by `setup` and `run`."""
    poll_interval = float(cfg.get("poll_interval", 3.0))
    batch_size = int(cfg.get("batch_size", 200))
    hb_interval = int(cfg.get("heartbeat_interval", 60))
    last_hb = 0.0
    total = 0

    log("INFO", "Streaming {} -> {}:{}".format(
        CHANNEL, cfg["server_host"], cfg["server_port"]))
    while True:
        try:
            events = reader.poll(batch_size)
            if events:
                shipper.send_events(events)
                total += len(events)
                log("INFO", "Shipped {} events (total {})".format(len(events), total))
            now = time.time()
            if now - last_hb >= hb_interval:
                stats = {"events_shipped": total,
                         "last_record_id": reader.last_record,
                         "agent_version": AGENT_VERSION}
                stats.update(meta or {})
                shipper.heartbeat(stats)
                last_hb = now
            time.sleep(poll_interval if not events else 0.2)
        except KeyboardInterrupt:
            log("INFO", "Interrupted; shutting down")
            return
        except Exception as exc:
            log("ERROR", "Loop error: {}".format(exc))
            time.sleep(5)


def run_agent(cfg):
    """Headless streaming: assumes Sysmon is already deployed (boot task path)."""
    _svc, report = ensure_sysmon(cfg)
    cfg["_os_detail"] = report.get("os", {}).get("product_name")
    cfg["_sysmon_track"] = report.get("track")

    reader = SysmonReader(backfill=bool(cfg.get("backfill_on_first_run")))
    shipper = Shipper(cfg)
    _stream_loop(cfg, reader, shipper, {
        "sysmon_track": report.get("track"),
        "enabled_event_ids": report.get("enabled_event_ids"),
        "expected_missing_eids": report.get("expected_missing_eids"),
        "unexpected_missing_eids": report.get("unexpected_missing_eids"),
    })


def run_setup(cfg, stream_after=True):
    """
    Guided install with a staged progress bar. This is what setup.exe runs.

    Each step is independently fatal except where marked optional, so a failure
    stops with a specific message rather than a stack trace.
    """
    ui.banner(AGENT_VERSION)

    if not cfg.get("_server_from_cli"):
        host, port = ask_collector(cfg)
        cfg["server_host"] = host
        cfg["server_port"] = port
    else:
        log("INFO", "Collector set on the command line; skipping prompt")
    save_runtime_config(cfg)

    state = {}

    def s_detect(_):
        osinfo, rule = plan_sysmon(cfg)
        state["os"] = osinfo
        state["rule"] = rule
        return osinfo

    def s_config(_):
        path = resolve_sysmon_config(cfg, state["rule"])
        state["config"] = path
        return path

    def s_binary(_):
        path = locate_sysmon_binary(
            state["rule"]["sysmon_track"], cfg,
            state["rule"].get("allow_microsoft_download", False))
        state["binary"] = path
        return path

    def s_verify(_):
        if not cfg.get("verify_signature", True):
            raise RuntimeError("verify_signature disabled in agent.json")
        return verify_sysmon_signature(state["binary"])

    def s_probe(_):
        caps = pol.probe_binary(state["binary"], run=lambda c: _run(c, timeout=120))
        state["caps"] = caps
        return caps

    def s_adapt(_):
        effective = os.path.join(STATE_DIR, "sysmonconfig.effective.xml")
        rep = pol.adapt_config(state["config"], effective, state["caps"],
                               log=lambda *a: None)
        state["effective"] = effective
        state["report"] = rep
        expected = set(state["rule"].get("expected_missing_eids") or [])
        unexpected = sorted(set(rep["dropped_event_ids"]) - expected)
        state["unexpected"] = unexpected
        if unexpected and cfg.get("fail_on_degraded_config"):
            raise RuntimeError(
                "Unexpected coverage loss for EIDs {} and fail_on_degraded_config "
                "is set.".format(unexpected))
        return rep

    def s_install(_):
        existing = sysmon_service_name()
        flag = "-c" if existing else "-i"
        r = _run([state["binary"], "-accepteula", flag, state["effective"]])
        out = ((r.stdout or "") + (r.stderr or ""))[-500:]
        if r.returncode != 0 and "already" not in out.lower():
            raise RuntimeError("Sysmon {} failed (rc={}):\n{}".format(
                "reconfigure" if existing else "install", r.returncode, out.strip()))
        for _ in range(20):
            name = sysmon_service_name()
            if name:
                state["service"] = name
                return name
            time.sleep(1)
        raise RuntimeError("Sysmon ran but its service never appeared")

    def s_channel(_):
        import win32evtlog
        reader = SysmonReader(backfill=False)
        state["reader"] = reader
        return reader.last_record

    def s_connect(_):
        shipper = Shipper(cfg)
        if not shipper.connect():
            raise RuntimeError(
                "Cannot reach collector at {}:{}. Check the address in "
                "agent.json, firewall rules, and that collector.py is "
                "running.".format(cfg["server_host"], cfg["server_port"]))
        state["shipper"] = shipper
        return True

    def s_persist(_):
        if not install_persistence():
            raise RuntimeError("schtasks registration failed")
        return TASK_NAME

    steps = [
        ui.Step("Detecting Windows version", s_detect,
                lambda r: "{}  (track {} selected)".format(
                    r["product_name"], state["rule"]["sysmon_track"])),
        ui.Step("Selecting configuration", s_config,
                lambda r: os.path.basename(r)),
        ui.Step("Locating Sysmon binary", s_binary,
                lambda r: r),
        ui.Step("Verifying signature", s_verify,
                lambda r: (r or "")[:70], optional=not cfg.get("verify_signature", True)),
        ui.Step("Probing binary capabilities", s_probe,
                lambda r: "schema {}  (binaryversion {})".format(
                    r.get("schema_version"), r.get("binary_version"))),
        ui.Step("Preparing effective config", s_adapt,
                lambda r: "collecting EIDs {}".format(r["enabled_event_ids"])),
        ui.Step("Installing Sysmon", s_install,
                lambda r: "service '{}' running".format(r)),
        ui.Step("Opening event channel", s_channel,
                lambda r: "resuming from record {}".format(r)),
        ui.Step("Connecting to collector", s_connect,
                lambda r: "{}:{} ({})".format(
                    cfg["server_host"], cfg["server_port"],
                    "TLS" if cfg.get("tls", True) else "PLAINTEXT")),
        ui.Step("Registering boot task", s_persist,
                lambda r: "task '{}' as SYSTEM".format(r)),
    ]

    ok, _ctx = ui.run_steps(steps)

    if not ok:
        ui.outcome(False, "Setup FAILED. Nothing is streaming.")
        log("ERROR", "Setup aborted")
        return 1

    rep = state["report"]
    rows = [
        ("Host", state["os"]["product_name"]),
        ("Build", "{} build {} SP{} {}".format(
            state["os"]["version_key"], state["os"]["build"],
            state["os"]["service_pack"], state["os"]["arch"])),
        ("Sysmon track", state["rule"]["sysmon_track"]),
        ("Sysmon service", state.get("service")),
        ("Config", os.path.basename(state["config"])),
        ("Event IDs collected", rep["enabled_event_ids"]),
        ("Collector", "{}:{}".format(cfg["server_host"], cfg["server_port"])),
        ("Boot persistence", "enabled (SYSTEM)"),
        ("Logs", LOG_FILE),
    ]
    expected = state["rule"].get("expected_missing_eids") or []
    if expected:
        rows.append(("Known gaps", "EIDs {} unavailable on this track".format(expected)))
    if state.get("unexpected"):
        rows.append(("UNEXPECTED GAPS", state["unexpected"]))
    ui.summary(rows, "Deployment summary")

    if expected:
        ui.summary([
            ("Action needed", "Keep these EIDs' feature_order slots"),
            ("", "populated with NaN, not dropped. Removing"),
            ("", "the columns shifts every later feature."),
        ], "Note for the model pipeline")

    try:
        with open(os.path.join(STATE_DIR, "sysmon_deploy.json"), "w", encoding="utf-8") as fh:
            json.dump({"os": state["os"], "track": state["rule"]["sysmon_track"],
                       "report": rep, "unexpected": state.get("unexpected")},
                      fh, indent=2, default=str)
    except Exception:
        pass

    if not stream_after:
        ui.outcome(True, "Setup complete. Agent will start at next boot.")
        return 0

    ui.outcome(True, "Setup complete. Streaming now -- Ctrl+C to stop.", hold=False)
    _stream_loop(cfg, state["reader"], state["shipper"], {
        "track": state["rule"]["sysmon_track"],
        "enabled_event_ids": rep["enabled_event_ids"],
        "expected_missing_eids": expected,
        "unexpected_missing_eids": state.get("unexpected"),
    })
    return 0


def plan_only(cfg):
    """Dry run: report OS, chosen track, and config impact without installing."""
    osinfo, rule = plan_sysmon(cfg)
    track = rule["sysmon_track"]
    try:
        sysmon_cfg = resolve_sysmon_config(cfg, rule)
    except Exception as exc:
        log("ERROR", str(exc))
        return 1

    wanted = pol.config_declared_eids(sysmon_cfg)
    print()
    print(f"  Host           : {osinfo['product_name']}")
    print(f"  Version        : {osinfo['version_key']} build {osinfo['build']} "
          f"SP{osinfo['service_pack']} {osinfo['arch']}")
    print(f"  Sysmon track   : {track}")
    print(f"  Rationale      : {rule.get('notes', '')}")
    print(f"  Config         : {sysmon_cfg}")
    print(f"  EIDs requested : {sorted(wanted)}")
    if rule.get("expected_missing_eids"):
        print(f"  Known gaps     : {rule['expected_missing_eids']} "
              f"(accepted for this track)")

    try:
        binary = locate_sysmon_binary(track, cfg, rule.get("allow_microsoft_download", False))
    except Exception as exc:
        print(f"  Binary         : NOT AVAILABLE -- {exc}")
        return 1

    caps = pol.probe_binary(binary, run=lambda c: _run(c, timeout=120))
    print(f"  Binary         : {binary}")
    print(f"  Binary schema  : {caps.get('schema_version')} "
          f"(binaryversion {caps.get('binary_version')})")

    preview = os.path.join(STATE_DIR, "sysmonconfig.plan.xml")
    rep = pol.adapt_config(sysmon_cfg, preview, caps, log=lambda *_: None)
    print(f"  EIDs enabled   : {rep['enabled_event_ids']}")
    unexpected = sorted(set(rep["dropped_event_ids"]) -
                        set(rule.get("expected_missing_eids") or []))
    if unexpected:
        print(f"  UNEXPECTED LOSS: {unexpected}  <-- not in policy, investigate")
    if rep["changes"]:
        for c in rep["changes"]:
            print(f"  Adaptation     : {c}")
    print()
    return 0


def test_connection(cfg):
    s = Shipper(cfg)
    if s.connect():
        s.heartbeat({"probe": True, "agent_version": AGENT_VERSION})
        log("INFO", "Connection test PASSED")
        return 0
    log("ERROR", "Connection test FAILED")
    return 1


def main():
    ap = argparse.ArgumentParser(description="SysmonStreamer agent")
    ap.add_argument("command", nargs="?", default="setup",
                    choices=["setup", "deploy", "run", "plan", "install-persistence",
                             "remove-persistence", "uninstall", "test"],
                    help="deploy = install Sysmon + persistence + stream (default)")
    ap.add_argument("--server", help="collector hostname/IP override")
    ap.add_argument("--port", type=int, help="collector port override")
    ap.add_argument("--no-tls", action="store_true", help="plaintext TCP (lab only)")
    ap.add_argument("--backfill", action="store_true", help="ship existing log contents on first run")
    ap.add_argument("--no-elevate", action="store_true", help="do not attempt UAC elevation")
    args = ap.parse_args()

    if os.name != "nt":
        print("This agent runs on Windows only.")
        return 2

    os.makedirs(STATE_DIR, exist_ok=True)
    cfg = load_config(args)

    if args.command == "test":
        return test_connection(cfg)

    if args.command == "plan":
        return plan_only(cfg)

    if not is_admin():
        if args.no_elevate:
            log("ERROR", "Administrator rights required (Sysmon install needs SYSTEM-level access)")
            return 1
        log("INFO", "Requesting elevation...")
        if relaunch_elevated():
            return 0
        log("ERROR", "Elevation declined or failed")
        return 1

    log("INFO", f"SysmonStreamer {AGENT_VERSION} starting as Administrator")

    if args.command == "install-persistence":
        return 0 if install_persistence() else 1
    if args.command == "remove-persistence":
        remove_persistence()
        return 0
    if args.command == "uninstall":
        uninstall_all()
        return 0

    if args.command == "setup":
        try:
            return run_setup(cfg, stream_after=not args.no_stream)
        except KeyboardInterrupt:
            ui.outcome(False, "Setup cancelled by user.", hold=False)
            return 1
        except Exception as exc:
            log("ERROR", f"Setup failed: {exc}")
            ui.outcome(False, f"Setup failed: {exc}")
            return 1

    if args.command == "deploy":
        try:
            install_persistence()
        except Exception as exc:
            log("WARN", f"Persistence setup failed: {exc}")

    run_agent(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
