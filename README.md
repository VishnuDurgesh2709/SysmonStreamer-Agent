# SysmonStreamer — Agent

Builds the endpoint agent: a single Windows `.exe` that detects the OS version,
installs the matching Sysmon build, and streams its telemetry to your collector
over TLS.

This is one half of a pair. The other half is `SysmonStreamer-Collector`, which
runs on the admin VM. **Set that up first** — it generates the `ca.crt` this
build needs.

```
  THIS PACKAGE                                 Admin VM
  ┌──────────────────────────┐                ┌─────────────────────┐
  │ build.bat  ->  .exe      │                │ collector.py        │
  │   Install.bat on endpoint│   TLS 9514     │  events/*.jsonl     │
  │   ├─ detect Windows      │ ─────────────► │                     │
  │   ├─ install Sysmon      │   NDJSON       │                     │
  │   └─ stream events       │                │                     │
  └──────────────────────────┘                └─────────────────────┘
```

## Contents

| Path | Purpose |
|---|---|
| `build.bat` | Builds the exe and `SysmonStreamer-Deploy.zip`. Run on Windows. |
| `Install.bat` | Endpoint entry point. Self-elevates, runs setup. |
| `Uninstall.bat` | Removes the boot task and Sysmon. |
| `agent/agent.py` | The agent: install, tail, ship, spool. |
| `agent/sysmon_policy.py` | OS detection, track selection, config adaptation. |
| `agent/setup_ui.py` | Progress bar and installer prompts. |
| `config/agent.json` | Collector address, TLS, poll cadence. |
| `config/sysmon_versions.json` | OS → Sysmon track + config policy. |
| `config/sysmonconfig.win7.xml` | Win7/2008R2, schema 4.40, track 12. |
| `config/sysmonconfig.win81.xml` | Win8/8.1/2012R2/2016, schema 4.81, track 14. |
| `config/sysmonconfig.win10.xml` | Win10 1809+/11/2019+, schema 4.90, track 15. |
| `sysmon/{12,14,15}/` | **Stage Sysmon binaries here before building.** |
| `certs/` | **Stage `ca.crt` from the collector here before building.** |

## Two things to know up front

**You build the `.exe` yourself.** PyInstaller can't cross-compile, so the
binary has to be produced on Windows. `build.bat` is a one-command wrapper; a
dev VM is fine, you don't need a build server.

**Bundle the Sysmon binaries; don't fetch them at runtime.** In a lab behind
INetSim this isn't a preference — the simulator intercepts outbound traffic, so
a runtime download would fetch a dummy payload and try to execute it as a kernel
driver installer. Stage binaries under `sysmon\12\`, `sysmon\14\`,
`sysmon\15\`. See `sysmon\README.txt` for sourcing and verification.

## Build

Three routes are documented in `build/README.md` — GitHub Actions (recommended
for a deliverable), a Windows container, and a Wine container. What follows is
the plain local build.

**Prerequisite:** run the collector package's `gen_certs.sh` first and copy
`ca.crt` into `certs\`.

```
:: 1. stage certificates from the collector package
copy \\path\\to\\collector\\certs\\ca.crt certs\\
copy \\path\\to\\collector\\certs\\client.crt certs\\    :: mTLS only
copy \\path\\to\\collector\\certs\\client.key certs\\    :: mTLS only

:: 2. stage Sysmon binaries (see sysmon\README.txt)
copy Sysmon64_12.02.exe sysmon\12\Sysmon64.exe
copy Sysmon64_15.exe    sysmon\15\Sysmon64.exe

:: 3. set the default collector address
notepad config\agent.json

:: 4. build
build.bat
```

Produces **`SysmonStreamer-Deploy.zip`** — three files (`SysmonStreamer.exe`,
`Install.bat`, `Uninstall.bat`). Configs, certificates, and Sysmon binaries are
all inside the exe.

### Python version matters for Windows 7

**Python 3.8 is the last release supporting Windows 7.** Python 3.9's installer
actively refuses to install there, and a PyInstaller exe built with 3.9+ will
not launch on it.

This means one binary covers everything: **build on Python 3.8 (64-bit) and the
exe runs on Windows 7 SP1 through Windows 11, Server 2008 R2 through 2025.** You
do not need separate legacy and current builds.

If you build on 3.11 or 3.12 to "stay current", you silently drop Windows 7 and
find out on the endpoint, via a dialog with no useful text.

## Deploy

Unzip `SysmonStreamer-Deploy.zip` on the endpoint and double-click
`Install.bat`. It self-elevates via UAC, asks where to stream, then installs.

## Version-aware Sysmon deployment

The agent reads the true OS version with `RtlGetVersion` — not `GetVersionEx`,
which lies and reports 6.2 forever on Windows 8.1+ unless the binary carries a
compatibility manifest — then picks a track *and* a schema-matched config:

| Host | Track | Config | Schema | Known gaps |
|---|---|---|---|---|
| Windows 7 / Server 2008 R2 | **12** | `win7.xml` | 4.40 | EID 25, 26 |
| Windows 8 / 8.1 / Server 2012(R2) | 14 | `win81.xml` | 4.81 | — |
| Windows 10 pre-1809 / Server 2016 | 14 | `win81.xml` | 4.81 | — |
| Windows 10 1809+ / 11 / Server 2019+ | 15 | `win10.xml` | 4.90 | — |

Because each config's `schemaversion` already matches its track, the agent
performs **zero runtime adaptation** on a correctly staged build — verified
across all seven host profiles. The adaptation machinery is still there as a
safety net if a binary turns out older than expected, but it should never fire.
If it does, that's a signal something is staged wrong.

All of this is data, not code: edit `sysmon_versions.json` to change any
mapping. `sysmon_track_override` in `agent.json` forces a track outright, and
`sysmon_config` forces a specific config file.

### The Windows 7 trade-off

Track 12 costs EIDs 25 (ProcessTampering, needs 13.00) and 26
(FileDeleteDetected, needs 13.10). Accepted here because the host model has
minimal training support for both. Two consequences worth keeping visible:

- **Keep the feature slots.** `F_frac_e25` and `F_file_n_delete` must stay in
  their original `feature_order` positions. Drop the columns instead of the
  values and every feature after them shifts by two — a silent corruption of
  the entire vector, not just those two.
- **Win7 has no delete telemetry at all.** EID 26 normally carries the delete
  signal and EID 23 is off (it archives every deleted file, so a ransomware
  detonation fills the disk). On track 12 you get neither.

The gaps are declared up front in `expected_missing_eids`, so the agent
distinguishes *known* loss (warn and proceed) from *unexpected* loss (error,
and abort if `fail_on_degraded_config` is set). That distinction is the point:
a silent zero is indistinguishable from "nothing happened".

**If you later source Sysmon 13.x**, it's a three-line policy change: track
`13`, config `sysmonconfig.win81.xml`, empty `expected_missing_eids`. Worth
doing if EID 25/26 ever matter — 13.x is reachable via `web.archive.org`
snapshots of the official Sysinternals download URL, which mirror Microsoft's
own CDN. Verify SHA256 and Authenticode either way.

### Binary provenance

Sysmon installs a kernel driver, so the agent Authenticode-verifies every
binary before executing it and refuses to proceed unless the status is `Valid`
*and* the signer is Microsoft. The signature travels with the file, so this
establishes provenance regardless of which mirror the binary came from —
which is what makes archive-sourced older versions acceptable. `build.bat`
runs the same check at build time and prints SHA256 for each staged track so
you can pin them in `sysmon_sha256`.

### Config adaptation

Instead of hardcoding a version→capability table (which drifts, and which I'd
get wrong), the agent runs `Sysmon64.exe -s` and parses the binary's own schema
manifest — every `<event ... value="25" rulename="ProcessTampering">` entry it
declares. Then it:

1. clamps `schemaversion` down to the binary's maximum (never up — newer
   binaries accept older schemas, so 4.50 rides unchanged on tracks 13/14/15);
2. strips event elements the binary has no rulename for;
3. writes the result to `sysmonconfig.effective.xml` and installs *that*;
4. records exactly which EIDs survived in `sysmon_deploy.json`, and reports
   the enabled/dropped lists in every heartbeat.

That last point matters for AISH specifically: a silently degraded config means
a feature family reads zero at inference and you have no way to distinguish
"nothing happened" from "nothing was collected". Set
`fail_on_degraded_config: true` to make the agent refuse to start instead.

### Windows 7 build gotchas

Two things will bite in the AISH lab, neither of which is Sysmon's fault:

- **Python 3.8 is the last release supporting Windows 7.** A PyInstaller exe
  built with 3.9+ will not launch there. Build on 3.8 and one binary covers
  Windows 7 SP1 through Windows 11.
- **Win7 SP1 needs KB4474419** (SHA-2 code signing) or Sysmon's driver won't
  load. The agent warns if it detects Win7 below SP1, but can't detect the
  missing KB — check it yourself.

---

## Design notes

**Checkpointing.** The agent tracks the last `EventRecordID` it shipped in
`C:\ProgramData\SysmonStreamer\checkpoint.json`. Reboots and crashes resume
from that point rather than replaying or skipping. First run starts at the tail
by default; `--backfill` ships the existing channel contents once instead.

**Offline spooling.** When the collector is unreachable, events append to a
disk spool (256 MB default, oldest-half-dropped at the cap) and drain in order
on reconnect. A collector outage costs you nothing until the cap.

**Persistence via Scheduled Task, not a service.** A PyInstaller onefile binary
doesn't cleanly implement the Service Control Manager handshake, and forcing it
produces the kind of flaky start-up failures you find at 3am. A `ONSTART`
scheduled task running as SYSTEM is boring and reliable. Trade-off: no
automatic restart-on-crash, so the loop catches its own exceptions and retries
internally. If you want true service semantics, wrap it with NSSM or WinSW.

---

## Before you roll this out

A few things I'd want flagged if I were the one deploying it:

- **These configs log everything, by design.** Empty `onmatch="exclude"` blocks
  mean no filtering at all — correct for a detonation VM where you want full
  feature coverage, badly wrong for a production fleet. `ImageLoad` and
  `RegistryEvent` unfiltered generate enormous volume on a real endpoint. If you
  deploy beyond AISH, build a filtered variant and add it to the policy table.
- **Volume is real.** Unfiltered, budget well above the 50–500 MB/endpoint/day
  you'd see with a tuned config. Pilot and measure before going fleet-wide.
- **The embedded client key is a fleet credential, not a host identity.** Anyone
  who pulls the binary off an endpoint holds it. mTLS here proves "an agent from
  our build," not "this specific machine." If you need per-host identity, issue
  certificates at enrollment instead.
- **Nothing here authenticates the collector's data.** A host with the client
  cert can submit fabricated events. Treat the JSONL as telemetry, not evidence,
  unless you add signing.
- **No transport compression or backpressure.** Fine for hundreds of endpoints;
  at thousands you'll want batching with acknowledgements, or to point the agent
  at a proper broker (Kafka, Vector) instead of a raw socket.
- **Deployment consent.** Endpoint monitoring on machines you administer is
  normal practice, but it usually carries notification and policy obligations —
  worth confirming with whoever owns that at your org before the rollout rather
  than after.

## Verifying it works

On an endpoint after deploy:

```
sc query Sysmon64
schtasks /query /TN SysmonStreamerAgent
type C:\ProgramData\SysmonStreamer\agent.log
```

Then run `calc.exe` and watch a `ProcessCreate` appear on the collector console
within a few seconds.
