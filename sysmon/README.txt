Stage the Sysmon binaries here before running build.bat.

    sysmon\12\Sysmon64.exe    Windows 7 / Server 2008 R2      <- use 12.02
    sysmon\14\Sysmon64.exe    Windows 8/8.1/2012R2, Win10 pre-1809, Server 2016
    sysmon\15\Sysmon64.exe    Windows 10 1809+, Windows 11, Server 2019+

Track 13 is also honoured if you place it at sysmon\13\ -- see the README
section "The Windows 7 trade-off" for when that is worth doing.

WHY THESE ARE NOT INCLUDED
  Sysinternals licensing restricts redistribution, so they are not shipped
  with this package. Source them yourself and confirm your organisation's
  licensing permits embedding them.

WHERE TO GET OLD VERSIONS
  Microsoft publishes only the CURRENT release at
  download.sysinternals.com/files/Sysmon.zip -- there is no official archive.
  Older builds are reachable through web.archive.org snapshots of the official
  Sysinternals download URL, which mirror Microsoft's own CDN.

VERIFY WHAT YOU DOWNLOAD
  Sysmon installs a kernel driver, so provenance matters more than the source.
  The Authenticode signature travels with the file:

    powershell -Command "Get-AuthenticodeSignature .\Sysmon64.exe | Format-List"

  Status must be 'Valid' and the signer must be Microsoft. build.bat enforces
  this at build time and the agent re-checks at install time. Record the
  SHA256 (build.bat prints it) in config\agent.json under sysmon_sha256.

DO NOT rely on runtime download in a lab behind INetSim. The simulator
intercepts outbound traffic and will answer with a dummy payload.
