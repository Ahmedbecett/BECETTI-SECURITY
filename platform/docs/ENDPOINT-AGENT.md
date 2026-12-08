# Windows endpoint agent: what is built, and what is not

This page exists because the agent is the part of the product that is hardest to
verify from a browser, and the easiest place to overstate what exists. Every
claim below is about the code in `src/Becetti.Security.Core/`, and every
limitation is one that a reader can check.

## Event collection: live subscription, with polling as fallback

`EventStreamService` (`src/Becetti.Security.Core/Services/EventStreamService.cs`)
subscribes to the Windows event channels with `EventLogWatcher`, which pushes
each record to the process as it is written.

The older polling path (`LocalSiemService` via `Get-WinEvent`, and
`PlatformAgentRunner.CollectSecurityEventsAsync` via `EventLogReader`) is still
present, because it is what works when the subscription cannot be created:

| Situation | Live stream | Polling |
|---|---|---|
| Agent runs elevated | Subscribed to all six channels | Not used for those channels |
| Agent runs unelevated | Security refused (`access denied`), recorded in `LastStartDiagnostics` | Used for the channels it can read |
| Sysmon not installed | Channel absent, reported not fatal | n/a |
| Server Core | PowerShell Operational absent, reported not fatal | n/a |

When the live stream is running, `CollectSecurityEventsAsync` returns before its
polled loop. That is deliberate: reading the same channel twice would deliver
every event to the SOC twice and charge the customer for both.

### Why this matters for detection

A service can be installed and deleted inside one polling interval. With a
60-second poll, that sequence produces no evidence at all. With the watcher it
produces a 7045 event and a 7040 event, which is the whole detection.

### Limits that are real

* **Bounded queue.** The queue holds 8,192 records. Beyond that the newest
  events are dropped and the batch reports `DroppedEvents` with a count. The
  drop is forwarded as a real event, not a log line, because an operator
  filtering "what happened on this host" needs to know the feed overflowed.
* **Elevation.** A non-elevated agent cannot read the Security channel. The
  service records `Security: access denied` rather than silently watching
  nothing.
* **Message text is truncated** to 320 characters, matching the polling
  collector, so an event looks the same whichever path collected it.
* **`EventLogWatcher` is Windows-only.** On any other platform `Start()` returns
  `UNSUPPORTED_OS`. The agent is a Windows endpoint agent; this is not a
  cross-platform claim.

### What is tested, and where

`tests/Becetti.Security.Core.Tests/EventStreamServiceTests.cs` asserts level
mapping, empty-batch behaviour, idempotent start, clean stop/dispose, honest
reporting of channels that could not be subscribed, and that the default channel
list has no duplicates.

The tests run on `windows-latest` in CI. **They have not been executed in the
environment where this work was written**, which has no .NET SDK. The code was
checked for balanced syntax and against the existing `EventStreamService`
consumer signatures, but "it compiles" is a claim only CI can make. If CI is red
on this commit, the failure is almost certainly a signature detail in
`PlatformEventMapper.FromWindowsEvent` or the `OperationResult` API.

## Local AI triage (ONNX / Phi-3)

**Not built.** The app's AI analysis is `BecettiAiService`, which calls a
configured cloud endpoint. There is no local model, no ONNX runtime dependency,
and no weights in the repository.

An on-device model is genuinely useful — it would let triage continue when the
SOC API is unreachable or when a customer will not send telemetry off-site — but
shipping it means adding a multi-hundred-megabyte model artifact to the release,
which is a distribution decision, not a coding one. The honest state is: **cloud
AI proxy only, no local inference.**

## Minifilter driver

**Not built, and not planned in this repository.** A kernel-mode file-system
minifilter requires a signed driver, a WHQL/attestation signing workflow, and a
separate crash-dump analysis process. None of that exists here.

What does exist instead:

* `FileHashService` computes hashes in user mode,
* the YARA file guard watches directories with `FileSystemWatcher`,
* `UsbProtectionService` inspects removable media on arrival.

These are user-mode and therefore bypassable by a kernel-level attacker. They
are not a substitute for a minifilter and are not described as one anywhere in
the UI.

## Update installation

**Not built.** `AppUpdaterService` checks the official GitHub Releases API,
compares versions numerically, and extracts the signed MSIX download URL. It
does **not** download, verify, or install anything, and the interface has no
method that does.

What would be required, and why it is not a one-line change:

1. Download the MSIX to a temporary path.
2. Verify the Authenticode signature and the package publisher against the
   expected certificate before running it. An updater that executes a downloaded
   package without checking its signature converts the update channel into
   remote code execution.
3. Hand off to the MSIX deployment API (`PackageManager.AddPackageAsync`) and
   handle the restart.
4. Respect Store policy: a packaged build must not self-update outside the
   Store, which the current code already agrees with — it returns an empty
   download URL for packaged builds (`MsixDownloadUrl = string.Empty`).

Step 2 is the part that cannot be skipped, and it cannot be tested in this
environment.

## Detonation host (Hyper-V / QEMU)

Documented in [SANDBOX.md](SANDBOX.md). The short version: sample submission,
static analysis, YARA generation and scoring are real. Execution happens in a
recorded synthetic harness and is labelled `simulated` in the API response and
in the UI. There is no VM host.

## Compliance coverage

Seven frameworks are evaluated: ISO 27001:2022, SOC 2 TSC, NIST CSF 2.0,
PCI DSS v4.0, HIPAA Security Rule, GDPR Art. 32-33, and CIS Controls v8 IG1.

Each control is mapped to checks that draw on endpoint and logging telemetry.
**The mapping is not a certification**, and the API says so: an empty tenant
scores 50-69 and reports gaps rather than a green board.
