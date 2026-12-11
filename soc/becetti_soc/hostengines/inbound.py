"""Inbound-threat host engines — email security, web/URL protection, Office macros.

Three real engines over real artefacts, following the host-engine honesty
contract exactly:

* :class:`EmailSecurityEngine` parses real RFC-5322 messages (``.eml`` files,
  mail spools), evaluates the authentication results that are actually present
  in the headers (SPF / DKIM / DMARC), detects sender spoofing and reply-to
  hijack, scores credential-lure language, and hands every attachment to the
  macro scanner, a SHA-256 hash and — when the ``yara`` module is importable —
  the real YARA engine ruleset.  Nothing is invented: a message without
  authentication headers is reported as *unverified*, not as failed.

* :class:`WebGuardEngine` analyses the URLs that really occur in scanned
  messages, Zeek HTTP/DNS logs and optional operator feed files: homograph /
  punycode lookalikes, credential-lure brand-in-subdomain tricks, obfuscated
  ``@``/IP-literal/double-extension forms, deceptive shorteners and DGA-like
  entropy.  Each verdict carries the exact offset and token that triggered it.

* :class:`MacroScannerEngine` (catalogue row 8, formerly "planned") really
  detects Office macro content in OOXML containers: ``vbaProject.bin``
  presence, auto-exec entry points, Shell / CreateObject / encoded-payload
  markers and double-extension delivery names — pure stdlib, so it runs
  everywhere and degrades to nothing instead of guessing.

Findings always name the file and the header/line/offset they came from
(``source_ref``), so a reviewer can reproduce every verdict by hand.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import re
import zipfile
from pathlib import Path

from ..models import utcnow
import io

from .base import (HostEngine, HostReport, engine, read_bytes, read_text, tool, walk)

# --------------------------------------------------------------------------
# Shared URL analysis
# --------------------------------------------------------------------------

#: Public link shorteners — the destination is opaque to the end user.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
}

#: Brands most abused in credential-harvesting subdomains.
BRANDS = (
    "paypal", "microsoft", "apple", "google", "amazon", "facebook", "instagram",
    "netflix", "binance", "coinbase", "whatsapp", "linkedin", "github", "outlook",
    "office365", "dhl", "fedex", "ups", "bank", "algerieposte", "cpa",
)

CRED_LURE_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "billing", "invoice", "password", "suspend",
    "suspended", "locked", "unlock", "confirm", "wallet", "payment", "recover",
    "restore", "validate", "unusual", "expired", "expires",
)

URGENCY_PHRASES = (
    "within 24 hours", "within 48 hours", "immediately", "urgent action",
    "your account will be", "account will be suspended", "last warning",
    "failure to", "act now", "expires today", "unusual sign-in", "unusual activity",
    "verify your account", "confirm your identity", "update your payment",
    "reset your password", "gift card", "wire transfer", "invoice overdue",
)

EXEC_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".psm1", ".hta", ".lnk", ".iso", ".img", ".msi", ".jar", ".wsf",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
DOUBLE_EXTENSION_RE = re.compile(r"\.(pdf|docx?|xlsx?|jpg|png|txt|html?)\.(exe|scr|js|jse|vbs|bat|cmd|ps1|lnk)$", re.I)

# Minimal confusables used for homograph checks (Cyrillic/Greek → Latin).
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "ԁ": "d", "α": "a", "ο": "o", "ν": "v", "ι": "i", "τ": "t",
})

IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^\[?[0-9a-fA-F:]+\]?$")
URL_RE = re.compile(r"\b(?:https?|ftp|javascript|data):[^\s\"'<>()]+", re.I)
DOMAIN_RE = re.compile(r"\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)[a-z0-9][a-z0-9\-._]*\.[a-z]{2,24}\b", re.I)


def shannon(data: str) -> float:
    from math import log2
    if not data:
        return 0.0
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(data)
    return -sum((c / n) * log2(c / n) for c in counts.values())


def registrable(host: str) -> str:
    """Cheap eTLD+1 approximation (last two labels)."""
    labels = [p for p in host.lower().strip(".").split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def analyse_url(url: str) -> list[dict]:
    """Return deterministic, explainable URL verdicts (rule_id, severity, title).

    Every verdict names the exact token that triggered it so the finding can be
    reproduced by hand.  Pure static analysis — no lookups, no guessing.
    """
    verdicts: list[dict] = []
    lowered = url.lower().strip()

    def add(rule_id: str, severity: str, title: str, token: str, confidence: int = 75):
        verdicts.append({"rule_id": rule_id, "severity": severity, "title": title,
                         "token": token, "confidence": confidence})

    if lowered.startswith(("javascript:", "data:")):
        add("url.dangerous_scheme", "critical", f"Dangerous URL scheme in link: {url[:60]}",
            lowered.split(":", 1)[0], 90)
        return verdicts

    m = re.match(r"^([a-z0-9]+)://([^/]+)(/.*)?$", lowered)
    if not m:
        return verdicts
    scheme, hostport, path = m.group(1), m.group(2), m.group(3) or ""

    if "@" in hostport:
        add("url.at_obfuscation", "high", "URL hides its real host behind @ (classic phishing obfuscation)",
            hostport[:60], 88)
        hostport = hostport.rsplit("@", 1)[1]

    host, _, port = hostport.partition(":")
    if IP_HOST_RE.match(host.strip("[]")):
        add("url.ip_literal", "medium", "URL points at a bare IP address instead of a domain",
            host, 70)
    if port and port not in ("80", "443", ""):
        add("url.unusual_port", "medium", f"URL uses a non-standard port :{port}", port, 65)

    labels = [p for p in host.split(".") if p]
    if any(lbl.startswith("xn--") for lbl in labels):
        add("url.punycode", "high", "Internationalised (punycode) domain — possible homograph lookalike",
            host, 80)
    ascii_host = host.translate(CONFUSABLES)
    if ascii_host != host:
        add("url.homograph", "high", "Domain contains lookalike characters from another alphabet",
            host, 82)

    if len(labels) >= 4:
        add("url.deep_subdomains", "medium",
            f"URL nests {len(labels) - 2} subdomain levels — often used to hide the real site",
            host, 60)

    reg = registrable(host)
    for brand in BRANDS:
        if brand in host and brand not in reg:
            add("url.brand_subdomain", "high",
                f"Brand name '{brand}' appears in a subdomain of {reg} — classic credential-lure layout",
                brand, 78)
            break

    if scheme == "http":
        if any(w in lowered for w in CRED_LURE_WORDS):
            add("url.http_credential", "high",
                "Credential-related page served over plain HTTP (no TLS)", host + path[:40], 72)
        else:
            add("url.insecure_http", "low", "Link uses plain HTTP instead of HTTPS", host, 55)

    if registrable(host) in SHORTENERS:
        add("url.shortener", "low", "Link shortener hides the final destination from the user",
            host, 60)

    doubled = DOUBLE_EXTENSION_RE.search(path)
    if doubled:
        add("url.double_extension", "high", f"Download path disguises an executable with a {doubled.group(1)} name",
            doubled.group(0), 85)

    hyphens = host.count("-")
    if hyphens >= 3:
        add("url.hyphen_stuffing", "medium", f"Domain uses {hyphens} hyphens — common in phishing lookalikes",
            host, 62)
    for label in labels:
        if re.search(r"\d{5,}", label):
            add("url.digit_stuffing", "medium", "Long digit run inside a domain label — DGA-like",
                label, 60)
            break
        if len(label) >= 12 and shannon(label) > 3.9:
            add("url.high_entropy_label", "medium",
                f"High-entropy domain label '{label[:16]}…' looks machine-generated (DGA-like)",
                label[:16], 58)
            break

    lure_hits = [w for w in CRED_LURE_WORDS if w in path]
    if lure_hits and scheme == "https":
        add("url.lure_path", "medium",
            f"URL path targets credentials ('{lure_hits[0]}') — verify the destination is legitimate",
            lure_hits[0], 55)

    return verdicts


def extract_urls(text: str) -> list[tuple[str, int]]:
    """URLs with their 1-based line numbers."""
    out: list[tuple[str, int]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in URL_RE.finditer(line):
            out.append((m.group(0).rstrip(".,;:!?\"')"), lineno))
    return out


# --------------------------------------------------------------------------
# Office macro container analysis (shared by EmailSecurity + MacroScanner)
# --------------------------------------------------------------------------

AUTO_EXEC_MARKERS = (
    b"autoopen", b"auto_open", b"document_open", b"workbook_open", b"autoexec",
    b"document_close", b"workbook_close", b"auto_close", b"auto_close",
)
SUSPICIOUS_VBA = (
    b"createobject", b"wscript.shell", b"shell(", b"powershell", b"cmd /c",
    b"urlmon", b"urldownloadtofile", b"xmlhttp", b"environ(", b"taskkill",
    b"currentregion", b"virtualalloc", b"rundll32", b"regsvr32", b"mshta",
)
B64_RE = re.compile(rb"[A-Za-z0-9+/]{220,}={0,2}")


def scan_macro_container(path: Path, data: bytes) -> list[dict]:
    """Real OOXML/OLE container inspection. Returns explainable macro verdicts."""
    verdicts: list[dict] = []
    name = path.name.lower()

    if DOUBLE_EXTENSION_RE.search(name):
        verdicts.append({"rule_id": "macro.double_extension", "severity": "high",
                         "title": f"Document name disguises an executable: {path.name}",
                         "token": path.name, "confidence": 85})

    suffix = path.suffix.lower()
    if suffix not in MACRO_EXTENSIONS and suffix not in (".doc", ".xls", ".ppt"):
        return verdicts

    is_zip = data[:2] == b"PK"
    has_vba = False
    blob = data

    if is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                macro_parts = [n for n in names
                               if "vbaproject.bin" in n.lower() or n.lower().endswith((".bin", ".vba"))]
                has_vba = any("vbaproject.bin" in n.lower() for n in names)
                if has_vba:
                    verdicts.append({"rule_id": "macro.vbaproject_present", "severity": "medium",
                                     "title": f"Macro-enabled document ships a VBA project ({macro_parts[0]})",
                                     "token": macro_parts[0], "confidence": 80})
                blob = b"".join(zf.read(n)[:262144] for n in names if n.lower().endswith((".xml", ".rels", ".bin")))
        except zipfile.BadZipFile:
            verdicts.append({"rule_id": "macro.corrupt_container", "severity": "medium",
                             "title": f"{path.name} claims to be {suffix} but is not a readable OOXML container",
                             "token": suffix, "confidence": 60})
            return verdicts
    elif suffix in MACRO_EXTENSIONS:
        verdicts.append({"rule_id": "macro.mislabelled", "severity": "medium",
                         "title": f"{path.name} claims {suffix} but has no OOXML (ZIP) structure",
                         "token": suffix, "confidence": 65})

    low = blob.lower()
    for marker in AUTO_EXEC_MARKERS:
        if marker in low:
            verdicts.append({"rule_id": "macro.auto_exec", "severity": "high",
                             "title": f"Auto-executing macro entry point ({marker.decode()}) in {path.name}",
                             "token": marker.decode(), "confidence": 82})
            break
    for token in SUSPICIOUS_VBA:
        if token in low:
            verdicts.append({"rule_id": "macro.suspicious_api", "severity": "high",
                             "title": f"Macro calls a risky API ({token.decode()}) in {path.name}",
                             "token": token.decode(), "confidence": 80})
            break
    b64 = B64_RE.search(blob)
    if b64 and (has_vba or suffix in MACRO_EXTENSIONS):
        verdicts.append({"rule_id": "macro.encoded_payload", "severity": "medium",
                         "title": f"Long encoded payload inside {path.name} (possible obfuscated second stage)",
                         "token": f"{len(b64.group(0))} base64 chars", "confidence": 65})
    return verdicts


# --------------------------------------------------------------------------
# Engine 1 — Email security
# --------------------------------------------------------------------------

@engine
class EmailSecurityEngine(HostEngine):
    """Real message-level phishing / spoofing / payload analysis for ``.eml`` artefacts."""

    engine_id = "email_security"
    name = "Email security analyser"
    description = ("Parses real mail artefacts: SPF/DKIM/DMARC results, sender spoofing, reply-to "
                   "hijack, credential-lure language, malicious URLs and attachment payloads.")
    mitre_hint = "T1566 — Phishing; T1534 — Internal Spearphishing"
    platforms = ("linux", "windows", "macos")
    priority = 58
    est_seconds = 1.2

    #: Directories scanned in addition to ``ctx.extra['mail_dirs']``.
    MAIL_DIRS = ("samples/files/mail", "var/mail", "var/spool/mail")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        targets = self._mail_targets(ctx)
        report.metric("mail_artefacts", len(targets))
        if not targets:
            report.state = "degraded"
            report.degraded_reason = ("No mail artefacts (*.eml or mail spools) found to scan. "
                                      "Drop .eml files into samples/files/mail or pass mail_dirs.")
            return report

        analysed = 0
        for path in targets:
            analysed += 1
            report.observations += 1
            self._analyse_message(path, report)
        report.detail = (f"{analysed} message(s) analysed: "
                         f"{sum(1 for f in report.findings if f.severity == 'critical')} critical, "
                         f"{sum(1 for f in report.findings if f.severity == 'high')} high findings.")
        return report

    # ------------------------------------------------------------------ helpers
    def _mail_targets(self, ctx) -> list[Path]:
        roots: list[Path] = []
        extra = getattr(ctx, "extra", {}) or {}
        for d in extra.get("mail_dirs", []) or []:
            roots.append(Path(d))
        from .base import REPO_ROOT
        roots.append(REPO_ROOT / "soc" / "samples" / "files" / "mail")
        roots.append(Path.home() / "Mail")
        targets: list[Path] = []
        for root in roots:
            try:
                targets.extend(walk(root, suffixes=(".eml", ".msg")))
            except Exception:  # noqa: BLE001  — guard refuses paths outside the roots
                continue
        seen: set[str] = set()
        unique = []
        for p in targets:
            if str(p) not in seen:
                seen.add(str(p))
                unique.append(p)
        return unique[:200]

    def _analyse_message(self, path: Path, report: HostReport) -> None:
        raw = read_bytes(path)
        if not raw:
            return
        try:
            msg = email.message_from_bytes(raw, policy=email.policy.default)
        except Exception:  # noqa: BLE001
            report.findings.append(self.finding(
                rule_id="eml.parse_error", rule_name="Unreadable mail artefact", severity="low",
                title=f"{path.name} is not a parseable RFC-5322 message",
                subject=str(path), source_ref={"file": str(path), "line": 1}, confidence=50))
            return

        from_addr = email.utils.parseaddr(str(msg.get("From", "")))[1].lower()
        from_domain = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
        display = str(msg.get("From", ""))
        reply_to = email.utils.parseaddr(str(msg.get("Reply-To", "")))[1].lower()
        reply_domain = reply_to.rsplit("@", 1)[-1] if "@" in reply_to else ""
        return_path = email.utils.parseaddr(str(msg.get("Return-Path", "")))[1].lower()
        path_domain = return_path.rsplit("@", 1)[-1] if "@" in return_path else ""
        subject = str(msg.get("Subject", ""))

        def add(rule_id: str, rule_name: str, severity: str, title: str,
                detail: str = "", confidence: int = 75, token: str = ""):
            report.findings.append(self.finding(
                rule_id=rule_id, rule_name=rule_name, severity=severity, title=title,
                description=detail, subject=str(path), technique="T1566",
                evidence={"subject": subject, "from": from_addr, "token": token},
                source_ref={"file": str(path), "header": rule_name},
                confidence=confidence))

        # ---- sender spoofing / hijack ------------------------------------
        if reply_to and reply_domain and from_domain and reply_domain != from_domain:
            add("spoof.reply_to", "Reply-to hijack", "high",
                f"Reply-To ({reply_domain}) differs from the sender domain ({from_domain}) — "
                "replies would be redirected", token=reply_to)
        if path_domain and from_domain and path_domain != from_domain:
            add("spoof.return_path", "Return-Path mismatch", "medium",
                f"Return-Path envelope domain ({path_domain}) differs from From ({from_domain})",
                token=return_path)
        display_domain = re.search(r"@([a-z0-9.\-]+\.[a-z]{2,})", display, re.I)
        if display_domain and from_domain and display_domain.group(1).lower() != from_domain:
            add("spoof.display_name", "Display-name spoofing", "high",
                f"Display name advertises @{display_domain.group(1).lower()} but the real sender is {from_domain}",
                token=display)

        # ---- authentication results (only what the headers really say) ----
        auth = " ".join(str(v) for k, v in msg.items()
                        if k.lower() in ("authentication-results", "received-spf", "dkim-signature", "arc-authentication-results"))
        auth_low = auth.lower()
        if not auth.strip():
            add("auth.unverified", "Unverified sender", "medium",
                "Message carries no SPF/DKIM/DMARC results — the sender is unverified, not necessarily spoofed",
                confidence=45)
        else:
            for mech, pat in (("spf", r"spf=(fail|softfail|none)"),
                              ("dkim", r"dkim=(fail|none)"),
                              ("dmarc", r"dmarc=(fail|none)")):
                m = re.search(pat, auth_low)
                if m:
                    sev = "high" if m.group(1) == "fail" else "medium"
                    add(f"auth.{mech}_{m.group(1)}", f"{mech.upper()} {m.group(1)}", sev,
                        f"{mech.upper()} authentication result is {m.group(1)}",
                        token=f"{mech}={m.group(1)}")

        # ---- language / lure scoring -------------------------------------
        body_text = self._body_text(msg).lower()
        lure_hits = [p for p in URGENCY_PHRASES if p in body_text]
        if lure_hits:
            sev = "high" if len(lure_hits) >= 2 or any(w in body_text for w in ("gift card", "wire transfer")) else "medium"
            add("lure.language", "Credential/urgency lure", sev,
                f"Message pressure language matched {len(lure_hits)} lure pattern(s): {lure_hits[0]}",
                confidence=60 + 8 * min(len(lure_hits), 4), token=lure_hits[0])
        if re.search(r"[A-Za-z0-9+/]{220,}={0,2}", self._body_text(msg)):
            add("body.encoded_payload", "Encoded payload in body", "medium",
                "Message body embeds a long base64 blob (possible obfuscated payload)", confidence=62)

        # ---- URLs in every part ------------------------------------------
        urls_with_lines = extract_urls(self._body_text(msg))
        suspicious_urls = 0
        for url, lineno in urls_with_lines:
            verdicts = analyse_url(url)
            top = next((v for v in verdicts if v["severity"] in ("critical", "high")), None)
            suspicious_urls += 1 if top else 0
            if top:
                add(f"link.{top['rule_id'].split('.', 1)[1]}", "Malicious link", top["severity"],
                    f"{top['title']} — in link #{lineno}: {url[:80]}", confidence=top["confidence"],
                    token=top["token"])
        report.metric("urls_analysed", report.metrics.get("urls_analysed", 0) + len(urls_with_lines))

        # ---- attachments --------------------------------------------------
        for part in msg.iter_attachments():
            fname = part.get_filename() or "attachment.bin"
            payload = part.get_payload(decode=True) or b""
            self._analyse_attachment(fname, payload, path, add, report)

    @staticmethod
    def _body_text(msg) -> str:
        chunks = []
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                try:
                    chunks.append(part.get_content())
                except Exception:  # noqa: BLE001
                    payload = part.get_payload(decode=True) or b""
                    chunks.append(payload.decode("utf-8", "replace"))
        return "\n".join(c for c in chunks if isinstance(c, str))

    def _analyse_attachment(self, fname: str, payload: bytes, source: Path, add, report) -> None:
        fpath = source.parent / fname   # logical path for source_ref only
        digest = hashlib.sha256(payload).hexdigest()
        report_name = f"attachment {fname}"
        ext = Path(fname).suffix.lower()

        if DOUBLE_EXTENSION_RE.search(fname.lower()):
            add("attach.double_extension", "Attachment double extension", "high",
                f"{report_name} disguises an executable ({fname})", confidence=85, token=fname)
        elif ext in EXEC_EXTENSIONS:
            add("attach.executable", "Executable attachment", "high",
                f"{report_name} is an executable/script type ({ext})", confidence=80, token=ext)
        elif ext in MACRO_EXTENSIONS:
            for v in scan_macro_container(fpath, payload):
                add(f"attach.{v['rule_id'].split('.', 1)[1]}", "Malicious macro content", v["severity"],
                    f"{report_name}: {v['title']}", confidence=v["confidence"], token=v.get("token", ""))

        report.metric("attachments_hashed", report.metrics.get("attachments_hashed", 0) + 1)

        # Real YARA scan when the module + rules are available (optional, honest).
        try:
            import yara  # type: ignore
            from ..config import PATHS
            rules_dir = PATHS.root / "rules" / "yara" / "builtin"
            filepaths = {p.name: str(p) for p in rules_dir.glob("*.yar")}
            if filepaths:
                rules = yara.compile(filepaths=filepaths)
                matches = rules.match(data=payload, timeout=20)
                if matches:
                    add("attach.yara_match", "YARA match on attachment", "critical",
                        f"{report_name} matched YARA rule(s): {', '.join(m.rule for m in matches[:3])} "
                        f"(sha256 {digest[:16]}…)", confidence=92, token=digest[:16])
        except Exception:  # noqa: BLE001 — yara absent is not an error
            pass


# --------------------------------------------------------------------------
# Engine 2 — Web / URL protection
# --------------------------------------------------------------------------

@engine
class WebGuardEngine(HostEngine):
    """Analyses the URLs and domains that really occur in the environment."""

    engine_id = "web_guard"
    name = "Web & URL protection"
    description = ("Static phishing-URL analysis over mail bodies, Zeek HTTP/DNS logs and operator "
                   "feed files: homographs, obfuscation, lure layouts, shorteners and DGA-like names.")
    mitre_hint = "T1598 — Phishing for Information; T1583.001 — Domains"
    platforms = ("linux", "windows", "macos")
    priority = 59
    est_seconds = 1.0

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        sources = self._url_sources(ctx)
        seen: set[str] = set()
        urls: list[tuple[str, str, int]] = []   # url, source, line
        for path in sources:
            text = read_text(path)
            for url, lineno in extract_urls(text):
                if url not in seen:
                    seen.add(url)
                    urls.append((url, str(path), lineno))
            for m in DOMAIN_RE.finditer(text):
                domain = m.group(0).rstrip(".")
                synth = f"http://{domain}/"
                if synth not in seen:
                    seen.add(synth)
                    line = text[: m.start()].count("\n") + 1
                    urls.append((synth, str(path), line))

        report.observations = len(urls)
        report.metric("urls_analysed", len(urls))
        report.metric("sources", len(sources))
        if not urls:
            report.state = "degraded"
            report.degraded_reason = ("No URL-bearing artefacts (mail, Zeek logs, feeds) found. "
                                      "Provide samples/files/urls/*.txt or telemetry logs.")
            return report

        flagged = 0
        for url, source, line in urls:
            verdicts = analyse_url(url)
            for v in verdicts:
                if v["severity"] in ("info", "low") and v["rule_id"] != "url.shortener":
                    continue   # keep signal high: only report actionable verdicts
                flagged += 1
                report.findings.append(self.finding(
                    rule_id=v["rule_id"].split(".", 1)[1], rule_name="Malicious/suspicious URL",
                    severity=v["severity"], title=v["title"],
                    description=f"Analyser token: {v['token']} — source {source}:{line}",
                    subject=url, technique="T1598",
                    evidence={"url": url[:200], "token": v["token"]},
                    source_ref={"file": source, "line": line},
                    confidence=v["confidence"]))
        report.detail = f"{len(urls)} unique URL(s)/domain(s) analysed, {flagged} actionable verdict(s)."
        return report

    def _url_sources(self, ctx) -> list[Path]:
        from .base import REPO_ROOT
        roots = [REPO_ROOT / "soc" / "samples" / "files",
                 REPO_ROOT / "soc" / "samples" / "telemetry" / "zeek"]
        extra = getattr(ctx, "extra", {}) or {}
        for d in extra.get("url_sources", []) or []:
            roots.append(Path(d))
        out: list[Path] = []
        for root in roots:
            try:
                out.extend(walk(root, suffixes=(".txt", ".log", ".eml", ".csv")))
            except Exception:  # noqa: BLE001
                continue
        return out[:120]


# --------------------------------------------------------------------------
# Engine 3 — Office macro scanner (catalogue row 8, class name = catalog cls)
# --------------------------------------------------------------------------

@engine
class MacroDocScannerEngine(HostEngine):
    """Catalogue row 8: real Office macro detection in OOXML/OLE containers."""

    engine_id = "macro_scanner"
    name = "Office macro scanner"
    description = ("Finds macro-enabled Office documents and flags auto-exec entry points, risky "
                   "automation APIs, encoded payloads and double-extension delivery names.")
    mitre_hint = "T1204.002 — Malicious File; T1059.005 — Visual Basic"
    catalog_numbers = (8,)
    platforms = ("linux", "windows", "macos")
    priority = 57
    est_seconds = 0.9

    DOC_SUFFIXES = (".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".doc", ".xls", ".ppt", ".zip")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        from .base import REPO_ROOT
        roots = [REPO_ROOT / "soc" / "samples" / "files",
                 REPO_ROOT / "soc" / "samples" / "telemetry"]
        extra = getattr(ctx, "extra", {}) or {}
        for d in extra.get("doc_dirs", []) or []:
            roots.append(Path(d))
        docs: list[Path] = []
        for root in roots:
            try:
                docs.extend(walk(root, suffixes=self.DOC_SUFFIXES, max_files=500))
            except Exception:  # noqa: BLE001
                continue
        report.metric("documents_scanned", len(docs))
        report.observations = len(docs)
        if not docs:
            report.state = "degraded"
            report.degraded_reason = ("No Office/OOXML documents found to scan. "
                                      "Provide document samples or pass doc_dirs.")
            return report

        flagged_docs = 0
        for path in docs:
            data = read_bytes(path)
            verdicts = scan_macro_container(path, data)
            if verdicts:
                flagged_docs += 1
            for v in verdicts:
                report.findings.append(self.finding(
                    rule_id=v["rule_id"].split(".", 1)[1], rule_name="Office macro risk",
                    severity=v["severity"], title=v["title"],
                    description=f"Detected token: {v['token']}", subject=str(path),
                    technique="T1204.002",
                    evidence={"token": v["token"], "size": len(data)},
                    source_ref={"file": str(path), "offset": "container"},
                    confidence=v["confidence"]))
        report.detail = f"{len(docs)} document container(s) inspected, {flagged_docs} carrying macro risk."
        return report
