# Building `SysmonStreamer.exe`

| Route | Build host | Produces | Recommended for |
|---|---|---|---|
| **A. GitHub Actions** | GitHub's `windows-latest` | Real 64-bit exe | **Production / a deliverable** |
| **B. Windows container** | Windows host w/ Docker | Real 64-bit exe | Air-gapped, self-hosted CI |
| **C. Wine container** | Any Linux/macOS w/ Docker | **32-bit exe -- dev only, never ship** | Fast local iteration on non-Win7 logic |
| D. Plain `build.bat` | Any Windows box | Real 64-bit exe (if run on 64-bit Python 3.8) | Quick local iteration on Windows |

`make build-wine` / `make build-windows` (or `docker compose -f build/docker-compose.yml
run --rm build-wine` / `build-windows`) wrap B and C so you don't have to
remember the docker flags. Every route ends by running
`build/verify_build.py` against the produced exe, which checks it's really
PE32+ x86-64, that the embedded manifest requests `requireAdministrator`,
that the config/pywin32 resources actually bundled, and prints SHA256 +
writes `dist/build-manifest.json`.

---

## The one thing to get right first

**Python 3.8, if Windows 7 is a target.** Python 3.8 is the last release that
supports Windows 7; the 3.9 installer actively refuses to install there, and a
PyInstaller exe built with 3.9+ will not launch on it.

A single exe built on **Python 3.8 (64-bit)** runs on Windows 7 SP1 through
Windows 11 and Server 2008 R2 through 2025. That is the whole "works on every
Windows" requirement, satisfied by one binary. If you build on 3.11 or 3.12 to
"stay current", you silently drop Windows 7 and the failure appears only on the
endpoint, as a dialog with no useful text.

`requirements-build.txt` pins `pyinstaller==6.10.0` and `pywin32==306` because
both still support 3.8 -- verified against PyPI's own metadata:
`pyinstaller==6.10.0` declares `Requires-Python: >=3.8,<3.14` and ships a
`win_amd64` wheel; `pywin32==306` ships a `cp38-cp38-win_amd64` wheel. The
agent source (`agent/*.py`) was also compiled under a real Python 3.8.20
interpreter with `py_compile` and imports cleanly -- no post-3.8 syntax.

---

## Docker builds it. Docker cannot run it.

Sysmon is a **kernel-mode driver**. It installs a service and a filter driver
and needs the real Windows kernel:

- **Linux containers** have no Windows kernel. Nothing to install into.
- **Windows containers** share the host kernel and block driver installation
  by design. Process isolation gives you no `\Device\SysmonDrv`.

So the agent runs on the endpoint OS, always. Every Docker route below is a
*build box*: it produces `SysmonStreamer.exe`, which you then deploy to real
Windows machines. That is the only sane architecture for host telemetry — an
agent that could be containerised could not see the host it is meant to watch.

---

## Route A — GitHub Actions (recommended)

`.github/workflows/build-agent.yml` builds on GitHub's real Windows runner.

Why this one for a company deliverable:

- Builds on genuine Windows, not an emulation layer
- Every build is traceable to a commit, with logs an auditor can read
- Artifacts and SHA256 published automatically
- Free for public repos, cheap for private
- Has a code-signing step ready to enable

**Sysmon binaries and certificates never belong in git.** Certificates are
tiny and go in as base64 repository secrets. Sysmon binaries are not: this
was tested against a real repo, and `gh secret set` rejects a base64-encoded
Sysmon64.exe outright with `HTTP 422: Value is too large` -- GitHub Actions
secrets cap out around 48KB, and Sysmon64.exe alone is 3+ MB. No track's
binary fits as a secret, full stop.

Instead, Sysmon binaries go on a **draft release** used purely as private
asset storage (draft releases require repo auth to download, so the binaries
aren't publicly exposed even on a public repo -- unlike a normal published
release):

```bash
# one-time setup, from a machine with the binaries staged locally
gh release create sysmon-bin-store --draft \
  --title "Sysmon binary store (internal, not a software release)" \
  --notes "Assets the build workflow downloads at build time. Not a real release." \
  sysmon/12/Sysmon64.exe#Sysmon64-track12.exe \
  sysmon/14/Sysmon64.exe#Sysmon64-track14.exe \
  sysmon/15/Sysmon64.exe#Sysmon64-track15.exe

# certificate -- small enough for a real secret
base64 -w0 certs/ca.crt > ca.b64   # paste as CA_CRT_B64
```

The tag `sysmon-bin-store` is the default the workflow looks for; override it
with the `SYSMON_BINARIES_TAG` repository variable if you want a different
name. Use a tag that does **not** match `v*` -- that pattern triggers the
build workflow itself via its `push: tags:` trigger.

If you have a real internal artifact store already, swap the "Stage Sysmon
binaries" step for a pull from that instead -- the release-asset approach
here is a reasonable default for a repo with no other infrastructure, not a
requirement.

Then: Actions → Build agent → Run workflow.

## Route B — Windows container

Real Windows, self-hosted. Requires a Windows host running Docker Desktop in
**Windows container mode** (Linux mode cannot run these images) -- `make
build-windows` checks the Docker daemon's `OSType` first and refuses with a
clear message rather than failing confusingly partway through.

```powershell
cd build
docker build -f Dockerfile.windows -t sysmonstreamer-build ..
docker run --rm -v ${PWD}\..\dist:C:\out sysmonstreamer-build
```

The `mcr.microsoft.com/windows/servercore` base image is roughly 5 GB. Pull it
once and it caches.

Reviewed line-by-line (this repo has no Windows Docker host to actually run
it on, so it could not be executed end-to-end) and two real bugs were fixed:
the original combined the Python-installer's `PrependPath=1` step with an
immediate `python --version` sanity check *in the same `RUN` layer* --
`PrependPath` only updates the registry, which an already-running PowerShell
process never re-reads, so that check would have silently no-opped. It's now
its own `RUN` (a fresh process, which does pick up the new PATH). The `CMD`
also nested a redundant `powershell -Command "..."` inside the `SHELL`
directive that already invokes `powershell -Command`; simplified to shell-form
directly. `PYTHON_VERSION=3.8.10` was checked against python.org: it's
confirmed to be the actual last 3.8.x release with a Windows installer (every
later 3.8.x returns 404 for `-amd64.exe`).

## Route C — Wine container (dev iteration only -- confirmed 32-bit, do not ship)

```bash
make build-wine
# or: docker build --platform linux/amd64 -f build/Dockerfile.wine -t sysmonstreamer-wine .
#     docker run --rm --platform linux/amd64 -v "$PWD/dist:/out" sysmonstreamer-wine
```

**This was tested, and the verdict is not the caveat this section used to
carry.** The documented risk was that PyInstaller's dependency analysis under
Wine might miss `pywin32_system32` DLLs. A real build was run and its
PyInstaller archive TOC inspected directly (`PyInstaller.archive.readers.
CArchiveReader`, not a guess): `pywin32_system32\pywintypes38.dll`,
`win32\win32api.pyd`, and `win32\win32evtlog.pyd` all bundle correctly. That
specific risk did not materialize.

The real, disqualifying problem is architecture. `tobix/pywine:3.8` -- the
only maintained Wine+Python-3.8 Docker image found -- is a 32-bit-only Wine
prefix (`WINEARCH=win32`) with 32-bit Python at `C:\Python38-32`. The exe it
produces is confirmed **PE32 / `IMAGE_FILE_MACHINE_I386`** by reading the raw
PE header, not PE32+ x86-64. That fails this project's hard 64-bit
requirement outright.

A genuine fix was attempted: a fresh `WINEARCH=win64` prefix with the official
`python-3.8.10-amd64.exe` installer. `wine wineboot --init` crashed
immediately with an `anon_mmap_fixed` assertion in `ntdll` -- before Wine even
finished initializing, with or without `--security-opt seccomp=unconfined`.
Win64 Wine prefixes need large fixed-address memory reservations that are
known to be more fragile than win32 ones for exactly this reason (plausibly
why no public pywine-style image ships a 64-bit tag). This was under QEMU
amd64 emulation on an Apple Silicon host, so native amd64 Linux might behave
differently -- untested, no such host available -- but a hand-rolled,
unsupported 64-bit Wine+Python pipeline with no vendor image behind it isn't
something to hand a customer even if it can be coaxed into working.

**Use this route only** for iterating on agent logic that doesn't depend on
being 64-bit (arg parsing, config selection, policy code) on a Linux/macOS
box. It always runs `verify_build.py --allow-32bit`, which passes but prints
a loud non-shippable warning on every build. **For the actual deliverable,
use Route A or B.**

---

## Code signing — do not skip this for a company deliverable

An unsigned exe that requests admin rights and installs a kernel driver is the
exact shape of malware, and Windows treats it accordingly:

- **SmartScreen**: "Windows protected your PC" with a hidden Run button
- **Defender / third-party AV**: quarantine on download or first run
- **Enterprise policy**: many orgs block unsigned elevated binaries outright

Any of these in front of a client makes the product look broken. Get an
Authenticode certificate before the demo:

| Type | Cost/yr | SmartScreen |
|---|---|---|
| OV (standard) | ~$200–400 | Reputation builds over time; early downloads still warned |
| **EV** | ~$300–600 | Immediate trust. Worth it for a product. |

Signing is a single step once you have the cert:

```
signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 ^
  dist\SysmonStreamer.exe
```

Always timestamp (`/tr`) — without it the signature dies when the cert expires.
The workflow has this step ready; supply `SIGNING_CERT_B64` and
`SIGNING_CERT_PASSWORD` as secrets to enable it.

Note that Sysmon itself is already Microsoft-signed, and the agent verifies
that at install time. Signing your own binary is a separate obligation.

---

## Verifying a build before you ship it

Automated, runs at the end of every route (`build.bat`, both Dockerfiles, and
the GitHub Actions workflow):

```
python build\verify_build.py dist\SysmonStreamer.exe
```

Checks the exe exists, is PE32+ x86-64 (fails otherwise, unless
`--allow-32bit` -- the Wine route's own dev-only flag), has an embedded
manifest requesting `requireAdministrator`, and that its PyInstaller archive
actually contains `agent.json`, `sysmon_versions.json`, all three
`sysmonconfig.*.xml`, the pywin32 runtime DLL, and (informationally) which
`sysmon/<track>/` binaries and `ca.crt` got embedded. Prints SHA256 and size,
and writes `dist/build-manifest.json`.

That only proves the artifact is shaped correctly -- it cannot prove Sysmon's
driver actually loads, since driver installation is exactly what Docker can't
do. For that, still by hand:

```
SysmonStreamer.exe plan          :: OS detection + track choice, installs nothing
SysmonStreamer.exe test          :: collector connectivity + TLS
```

Then a real install on a real machine of each target OS. Minimum bar for a
deliverable: one Windows 7 SP1 VM and one Windows 10/11 VM. `plan` output on
each tells you the version detection and config selection are right; only a
real install proves the driver loads.
