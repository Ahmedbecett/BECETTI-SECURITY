// The Core test suite exercises Windows-only services (WMI, registry, Event
// Log, DPAPI) and runs on windows-latest in CI. The assembly-level marker keeps
// CA1416 from flagging every test call site; see Core's AssemblyInfo.cs.
using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("windows")]
