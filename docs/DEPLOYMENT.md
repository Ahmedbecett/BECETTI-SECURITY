# Silent deployment of the endpoint agent

## What exists

| Artifact | What it does |
| --- | --- |
| `scripts/Deploy-BecettiAgent.ps1` | The silent deployment itself: trust the certificate, install the MSIX, enroll the machine. Runs elevated (SYSTEM for the MSI). |
| `src/Becetti.Security.Enroll` | Headless enrollment (`Becetti.Security.Enroll.exe enroll <server-url> <token>`). Runs as SYSTEM and writes the machine-wide credential. Exit codes: 0 enrolled, 1 refused, 2 unexpected failure, 64 usage. |
| `packaging/msi/Package.wxs`, `scripts/New-BecettiAgentMsi.ps1` | `BecettiAgent.msi`: a per-machine MSI that carries the MSIX, the script and the enrollment tool and runs the script as SYSTEM. |
| `scripts/Deploy-BecettiAgent.ps1 -DetectionScript` | Intune detection: prints text when the agent is installed (and whether it is enrolled). |

**Deployment is not production-ready:** the enrollment utility has been compiled by CI, but
neither the MSI build nor installation, upgrade or removal have been exercised on Windows.

**Security blocker on shared Windows machines:** the current machine-scoped DPAPI store and the
installer's `Users` Modify ACL allow local users to access or replace the device credential. A
local user with access to the file can decrypt it using machine-scope DPAPI and impersonate the
endpoint; the optional entropy is not a secret. Do not deploy this design to shared or untrusted
machines. A privileged Windows agent service with a restricted credential ACL and authenticated
IPC is needed before treating machine-wide enrollment as production-ready.

## Silent install

```powershell
# Build the MSI (needs the .NET 8 SDK; WiX 5 is installed as a .NET tool on first use)
.\scripts\New-BecettiAgentMsi.ps1 -MsixPath .\packaging\output\BECETTI-SECURITY_1.3.0.0_x64.msix `
    -CertificatePath .\packaging\output\BecettiTestCert.cer

# Install on a target machine (elevated)
msiexec /i BecettiAgent.msi /qn BECETTI_SERVER_URL=https://api.example BECETTI_ENROLLMENT_TOKEN=bse_...
```

What happens on the target machine:

1. The certificate bundled in the MSI is trusted in `LocalMachine\Root` and `TrustedPeople`
   (only when one was bundled; a Store-signed package needs no certificate).
2. The MSIX is provisioned for **every user** (`Add-AppxProvisionedPackage`); each user gets it
   at their next sign-in.
3. `Becetti.Security.Enroll.exe` enrolls the machine as SYSTEM. The credential is written to
   `%ProgramData%\BecettiSecurity\agent-session.dat` (DPAPI, machine scope), so every user of
   the machine is the same device. The directory is given the right for local users to replace
   or forget the credential, because the agent itself runs as the signed-in user.
4. `%ProgramData%\BecettiSecurity\deploy.log` and `enroll.log` record what happened.

`msiexec /x BecettiAgent.msi /qn` removes the provisioned package and the credential.

Without the MSI, the same steps run directly:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-BecettiAgent.ps1 `
    -MsixPath .\BECETTI-SECURITY.msix -Provision -EnrollToolPath .\Becetti.Security.Enroll.exe `
    -ServerUrl https://api.example -EnrollmentToken bse_...
```

## The enrollment token is a secret

* The token is a bearer credential: anyone who has it can enroll a device into the tenant until
  it expires or its uses run out. Create it with the fewest uses and the shortest life that fit
  the rollout (the console's Enrollment view), and revoke it afterwards.
* `msiexec /l*v` writes every property, including the token, into the log. Do not keep verbose
  logs; use `/l*e` only while diagnosing, and delete the log.
* The token is passed on the command line and may be visible to local process inspection and deployment tooling. Treat logs and process access as sensitive; verify your deployment platform does not record it.

## Certificate trust

A package signed with a self-signed test certificate is only trusted after that certificate is
installed on the machine (step 1 above, or the manual steps in the release notes). A package
signed by the Microsoft Store needs nothing. A package signed by a public code-signing
certificate needs nothing either, provided the certificate's subject matches the publisher in
`Package.appxmanifest`. See `docs/STORE-SUBMISSION.md`.

## macOS

There is no macOS agent, so there is no `.pkg`. A PKG can only deliver something that runs on
macOS; that agent does not exist yet.
