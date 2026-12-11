# Cloud detonation sandbox

A file that nobody has seen before cannot be detected by signature. The only
way to know what it does is to run it, somewhere disposable, and watch.

## What is implemented

| Piece | State |
| --- | --- |
| Job queue, deduplication by SHA-256 | Implemented (`detonation_jobs`) |
| Behaviour classifier (verdict + score + signals) | Implemented |
| IOC extraction (domains, IPs, files, registry, mutexes) | Implemented |
| Automatic YARA rule generation | Implemented |
| Human review gate before a rule is distributed | Implemented (`generated_rules`) |
| Full job lifecycle through the API | Implemented |
| Hyper-V / QEMU guest execution | **Not implemented — simulated engine only** |
| Agent-side automatic upload of unknown files | Not implemented |

## The honest part

The service records which engine produced each verdict in
`detonation_jobs.engine`. The only engine that exists today is `simulated`,
and it labels itself as such everywhere: in the API response, in the stored
row, and in the console. It is **off by default**: with `SANDBOX_ENGINE=none`
(the default) the run endpoint reports that no analysis engine is connected
instead of storing fabricated behaviour, and `SANDBOX_ENGINE=simulated` is
refused outright in production. The simulated engine exists for CI and local
development only.

A simulated engine derives behaviour from the sample hash so that the
lifecycle — queued, running, completed, verdict, rule — is testable end to end
without a hypervisor. It does **not** execute the file. A verdict from
`engine = 'simulated'` is a test fixture, not an assessment of a real sample,
and must never be presented to a customer as one.

## Why execution is not wired in yet

Running hostile code safely needs infrastructure this repository cannot
provide:

1. **A hypervisor host with hardware isolation.** Hyper-V with nested
   virtualisation, or QEMU/KVM on a dedicated host. Not a container: a
   container shares the kernel, and a container escape turns the sandbox into
   the breach.
2. **A network that lies.** The guest needs outbound access to be useful (the
   sample must be able to reach its C2) but must not be able to reach anything
   real. This means an INetSim-style simulator answering DNS and HTTP, plus
   packet capture.
3. **A disposable snapshot.** Every run starts from a clean image and is
   destroyed afterwards. A sample that detects a reused machine and stays
   dormant defeats the whole exercise.
4. **A queue worker with its own identity.** The worker must be able to write
   results but not read tenant data it has no business seeing.

## Enabling it

When a hypervisor host exists, the worker implements the same contract the
simulated engine already satisfies:

```
POST /api/v1/sandbox/jobs/:id/run   { "engine": "hyperv" | "qemu" }
```

The `run` route, the classifier, the IOC extractor and the YARA generator are
engine-agnostic: they take a behaviour record and produce a verdict. Adding a
real engine means producing that record from real telemetry — the rest of the
pipeline already works.

## Rule distribution

A generated rule is created as `pending_review` and cannot be deployed until a
user with `detonate:approve_rule` approves it. This is deliberate. A rule
written automatically from one sample's behaviour over-matches easily, and a
bad rule pushed to two thousand endpoints at once is an outage.

The generator refuses to emit a rule when the sample did not behave
maliciously, or when there are fewer than two distinct strings — a one-string
rule is a signature, and the matching would be so broad that it would fire on
legitimate software.

## Collective immunity, in practice

The end-to-end flow once a real engine is attached:

1. Agent finds a file with no reputation and uploads its hash (and the file, if
   configured to).
2. Job is queued and deduplicated — a hash already detonated is not re-run.
3. Sandbox executes it for the configured duration, recording process, file,
   network and registry behaviour.
4. The classifier produces a verdict; IOCs are extracted.
5. If malicious, a YARA rule is generated and queued for review.
6. On approval it is distributed to **every** tenant's fleet, not just the one
   that submitted it. That is the point: the first customer to see the malware
   pays the discovery cost, and everyone else is protected before they see it.

Step 6 is a business decision as much as a technical one: sharing a rule across
customers means a rule derived from one customer's file protects competitors.
That is normally what customers want from an antivirus, but it should be
stated explicitly in the contract rather than assumed.
