// BECETTI SECURITY Core is Windows-only in everything it does: WMI, the
// registry, Event Log, DPAPI, Defender, TPM and PowerShell are the product's
// surface. The project intentionally targets plain net8.0 (so it can be
// compiled/tested on any OS build host), which makes the platform analyzer
// treat every Windows-only BCL call as cross-platform reachable (CA1416).
// This assembly-level marker tells it the truth: every call site here is
// Windows-only by design. Per-type attributes (e.g. ProcessThreatWatchService)
// remain as extra documentation.
using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("windows")]
