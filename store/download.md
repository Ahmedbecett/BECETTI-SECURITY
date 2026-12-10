# ⬇️ Download BECETTI SECURITY 1.3.0.0

Choose the file that matches what you need. **The second one is what most
people want** — it is the only one that installs on a normal Windows PC.

---

## 1. Microsoft Store submission package (v1.3.0.0)

> **For Partner Center upload only. It does NOT install on a PC.**

**[⬇ Download the Store package (.msixupload)](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases/download/store-package-1.3.0.0-release4/BECETTI-SECURITY_1.3.0.0_x64.msixupload)**

| | |
|---|---|
| File | `BECETTI-SECURITY_1.3.0.0_x64.msixupload` |
| Version | `1.3.0.0` (fourth component = 0, Microsoft Store requirement) |
| Signed | No — Microsoft re-signs it after certification |
| Package identity | `Ahmedbecetti.BECETTISECURITY` |
| Publisher | `CN=A5D5DC31-4A15-4059-8030-D96C51054596` |
| Capabilities | `runFullTrust`, `internetClient` (only) |

This is deliberately unsigned. Upload it at
**Partner Center → your app → Packages**. It is not a file you double-click.

**How to get the real SHA-256:** the authoritative SHA-256 is printed by the
Store package workflow run that produced the artifact (see the
`store-package-verification.txt` attached to the same release, or the
workflow run summary / annotations). Do not copy a hash from an older build.

**Build this artifact (GitHub Actions):** push the `store-package-1.3.0.0-release4` tag
(or run the **Store package** workflow manually from Actions with the default
settings). The workflow builds the unsigned `.msixupload`, verifies the
package identity/version/capabilities/payload, runs WACK, and publishes the
release assets.

---

## 2. Installable version (signed, side-load)

> **This is the one to download if you want to run the app on your PC.**

The sideload build is produced by the CI workflow on every push. Use the
highest-versioned `BECETTI-SECURITY_1.3.0.<build>_x64.msix` from the
**[Releases page](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases)**
(look for the newest `msix-test-*` release).

Each sideload release includes:
- `BECETTI-SECURITY_1.3.0.<build>_x64.msix` (signed test package)
- `BecettiTestCert.cer` (test certificate)
- `INSTALL.txt` (install steps)

### How to install (3 steps)

1. Double-click **`BecettiTestCert.cer`** → *Install Certificate* →
   **Local Machine** → *Place all certificates in the following store* →
   **Browse** → **Trusted People** → Finish.
2. Double-click **`BECETTI-SECURITY_1.3.0.<build>_x64.msix`**.
3. Click **Install**.

> If you skip step 1 you will get error **`0x800B010A`** ("A certificate chain
> could not be built"). That error means the certificate was not trusted —
> nothing is wrong with the app.

This build is signed with a **self-signed test certificate**, not a
Microsoft-issued or CA-trusted one. Your PC will not trust it until you do
step 1. The Microsoft Store version will not need it, because Microsoft signs
that one itself.

---

## 3. Verification reports

Each Store package release includes:
- `store-package-verification.txt` — identity, version, capabilities, payload, SHA-256
- `WACK-REPORT.xml` — Windows App Certification Kit output

The WACK report must show every requirement **PASS** and `appcert.exe` exit
code 0 before submission.

---

## Other links

- **[🔒 Privacy policy](https://github.com/Ahmedbecett/BECETTI-SECURITY/blob/main/store/privacy-policy.md)**
- **[📦 All releases](https://github.com/Ahmedbecett/BECETTI-SECURITY/releases)**
- **[💻 Source code](https://github.com/Ahmedbecett/BECETTI-SECURITY)**
- **[🛡️ Security policy](https://github.com/Ahmedbecett/BECETTI-SECURITY/blob/main/SECURITY.md)**

---

### Which file am I looking at?

| You want to… | Download |
|---|---|
| **Run the app on my PC** | **#2** — the `.msix` + certificate |
| Submit to the Microsoft Store | #1 — the `.msixupload` |
| Check that the build passed certification | #3 — the WACK report |

Downloading #1 and double-clicking it will do nothing useful: Windows has no
handler for `.msixupload`. That file only means something to Partner Center.
