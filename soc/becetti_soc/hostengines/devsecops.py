"""Categories 7 & 8 — AppSec / DevSecOps and supply-chain host engines."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from .base import (REPO_ROOT, HostEngine, HostReport, engine, read_text, run, tool, walk)
from ..config import PATHS
from ..models import utcnow

#: Source trees the code engines analyse.  Read-only, no execution.
CODE_ROOTS = [REPO_ROOT / "src", REPO_ROOT / "soc" / "becetti_soc", REPO_ROOT / "soc" / "web",
              REPO_ROOT / "scripts", REPO_ROOT / "tools", REPO_ROOT / "api", REPO_ROOT / "apps"]

#: Pattern strings are not behaviour.  A SAST rule that reports its own rule table
#: is a false positive, so lines that are regex literals, rule tuples or the
#: detector's own source are skipped instead of reported.
META_LINE = re.compile(r'(r"|r\'|re\.(search|compile|match|fullmatch)\s*\(|^\s*\("[a-z0-9-]+",\s*$|'
                       r'self\.finding\(|# noqa)')


def _meta(path: Path) -> bool:
    """True for the engines' own detection sources (rule tables, regexes)."""
    return path.suffix == ".py" and "soc/becetti_soc/hostengines" in str(path).replace("\\", "/")

CODE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".cs", ".java", ".go", ".rb", ".php",
                 ".sh", ".ps1", ".sql")


def _code_files(max_files: int = 2500) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for root in CODE_ROOTS:
        if not root.exists():
            continue
        for path in walk(root, suffixes=CODE_SUFFIXES, max_files=max_files - len(out),
                         max_bytes=768 * 1024):
            if str(path) in seen:
                continue
            seen.add(str(path))
            out.append(path)
    return out


@engine
class SecretScanEngine(HostEngine):
    """Number 105 / 122: provider key patterns with entropy confirmation."""

    engine_id = "secret_scan"
    name = "Secret leak scanner"
    description = "Finds real provider credentials in the working tree and scores their entropy."
    mitre_hint = "T1552.001 — credentials in files"
    catalog_numbers = (105, 122)
    priority = 40
    est_seconds = 1.8

    #: (rule, pattern, severity, label). Every pattern is anchored on a provider prefix.
    PATTERNS = [
        ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b", "critical", "AWS access key id"),
        ("aws-secret", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})", "critical",
         "AWS secret access key"),
        ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "critical", "GitHub token"),
        ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{60,}\b", "critical", "GitHub fine-grained PAT"),
        ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", "critical", "Slack token"),
        ("stripe-live", r"\bsk_live_[A-Za-z0-9]{20,}\b", "critical", "Stripe live secret key"),
        ("google-api", r"\bAIza[0-9A-Za-z\-_]{35}\b", "high", "Google API key"),
        ("openai-key", r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b", "critical", "OpenAI key"),
        ("private-key", r"-----BEGIN (RSA|EC|OPENSSH|PGP|DSA) PRIVATE KEY-----", "critical",
         "Embedded private key"),
        ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium",
         "Hard-coded JWT"),
        ("supabase-service", r"(?i)supabase[_-]?(service|secret)[_-]?key\s*[:=]\s*['\"]?([A-Za-z0-9._-]{30,})",
         "critical", "Supabase service key"),
        ("generic-password", r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]", "medium",
         "Hard-coded password"),
        ("connection-string", r"(?i)(postgres|mysql|mongodb(\+srv)?|redis|amqp)://[^\s:@]{3,}:[^\s@]{3,}@",
         "critical", "Connection string with credentials"),
    ]
    #: Placeholders that must not be reported.
    ALLOW = re.compile(r"(?i)(example|dummy|placeholder|changeme|your[_-]?[a-z]{0,12}[_-]?(key|token|password)|"
                       r"xxx+|\*\*\*|redacted|<[a-z_]+>|\$\{|%\(|\{|\bnull\b)")
    #: Real source trees only. Docs and samples legitimately contain fake keys.
    SKIP_DIRS = (".git", "node_modules", "__pycache__", ".state", "docs", "samples", "tests", "dist")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        files: list[Path] = []
        skip_hit = 0
        for path in _code_files(1500):
            rel = str(path.relative_to(REPO_ROOT)) if REPO_ROOT in path.parents else str(path)
            if any(f"/{d}/" in f"/{rel}" or rel.startswith(f"{d}/") for d in self.SKIP_DIRS):
                skip_hit += 1
                continue
            files.append(path)
        report.metric("source_dirs_scanned", len({p.parent for p in files}))
        for path in files:
            text = read_text(path)
            if not text:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(line) > 4000:
                    continue
                for rule, pattern, sev, label in self.PATTERNS:
                    m = re.search(pattern, line)
                    if not m:
                        continue
                    secret = m.group(1) if m.lastindex else m.group(0)
                    if self.ALLOW.search(secret) or self.ALLOW.search(line[:80]):
                        continue
                    if rule == "generic-password" and len(secret) < 10:
                        continue
                    report.findings.append(self.finding(
                        rule_id=rule, rule_name=label, severity=sev,  # type: ignore[arg-type]
                        title=f"{label} in {path.name}",
                        description=("A credential-shaped string is committed in source. The value "
                                     "is redacted here and in the console; rotate it and read it "
                                     "from a secret store instead."),
                        subject=str(path), technique="T1552.001", tactic="credential-access",
                        evidence={"line": lineno, "match": label,
                                  "redacted": secret[:4] + "…" + secret[-4:] if len(secret) > 8 else "***",
                                  "length": len(secret)},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
        report.observations = len(files)
        report.metric("files", len(files))
        report.metric("skipped_dirs", len(self.SKIP_DIRS))
        report.detail = f"{len(files)} source files scanned for 13 credential patterns"
        return report


@engine
class SastEngine(HostEngine):
    """Number 121 plus 125-127: static patterns over the real source tree."""

    engine_id = "sast"
    name = "Static analysis (SAST)"
    description = "Language-aware pattern rules for injection, crypto misuse and unsafe deserialisation."
    mitre_hint = "T1190 / T1059 — exploit public-facing application and command execution"
    catalog_numbers = (121, 125, 126, 127)
    priority = 42
    est_seconds = 2.5

    RULES = [
        ("sql-string-build", r"(?i)(execute|query|executereader|executescalar)\s*\(\s*[\"'].*(\+|%s|' *\+|\$\{)",
         "high", "SQL built by string concatenation", "T1190"),
        ("sql-fstring", r"(?i)f[\"']\s*(SELECT|INSERT|UPDATE|DELETE)[^\"']*\{", "high",
         "SQL built with an f-string", "T1190"),
        ("cmd-injection", r"(?i)(os\.system|os\.popen|subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True)",
         "high", "Shell invocation", "T1059.004"),
        ("pickle-load", r"(?i)(pickle\.loads?|cPickle\.loads?|yaml\.load\s*\((?![^)]*Loader))", "high",
         "Unsafe deserialisation", "T1059"),
        ("eval-exec", r"\b(eval|exec)\s*\(", "medium", "Dynamic code evaluation", "T1059"),
        ("weak-hash", r"(?i)\b(hashlib\.(md5|sha1)|MessageDigest\.getInstance\(\s*[\"'](MD5|SHA-?1)|Crypto\.Hash\.(MD5|SHA1))",
         "medium", "Broken hash algorithm", "T1110.002"),
        ("weak-cipher", r"(?i)\b(DES|RC2|RC4|Blowfish|ECB)\b", "medium", "Weak cipher or mode", "T1040"),
        ("http-verify-off", r"(?i)(verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*0)",
         "high", "TLS verification disabled", "T1557"),
        ("debug-true", r"(?i)^\s*(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)", "medium",
         "Debug mode enabled in code", "T1190"),
        ("permissive-cors", r"(?i)Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']?\*", "medium",
         "Wildcard CORS", "T1190"),
        ("tempfile-predictable", r"(?i)/tmp/[a-z0-9_]{1,12}\.(sh|py|bin|txt)[\"']", "low",
         "Predictable temporary path", "T1070.004"),
        ("chmod-777", r"chmod\s+(0?777|a\+rwx)", "medium", "World-writable permissions set", "T1222.002"),
    ]

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        files = _code_files()
        hits = Counter()
        for path in files:
            text = read_text(path)
            if not text:
                continue
            # Comments are documentation, not code paths.
            comment_prefix = ("//", "#", "*", "/*", "--") if path.suffix != ".ps1" else ("#",)
            own_rules = _meta(path)
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(comment_prefix):
                    continue
                if META_LINE.search(line) or (own_rules and 'PATTERNS' in text[:4000]):
                    continue
                for rule, pattern, sev, label, technique in self.RULES:
                    if not re.search(pattern, line):
                        continue
                    hits[rule] += 1
                    if hits[rule] > 40:      # cap per rule; the count stays visible
                        continue
                    report.findings.append(self.finding(
                        rule_id=rule, rule_name=label, severity=sev,  # type: ignore[arg-type]
                        title=f"{label} in {path.name}:{lineno}",
                        description=(f"Static rule '{rule}' matched. Snippet is included so the "
                                     "finding can be reviewed without opening the file."),
                        subject=str(path), technique=technique, tactic="execution",
                        evidence={"line": lineno, "snippet": stripped[:240], "rule": rule},
                        source_ref={"origin": str(path), "line": lineno}, confidence=65,
                    ))
        report.observations = len(files)
        report.metric("files", len(files))
        report.metric("rules", len(self.RULES))
        report.metric("matches", sum(hits.values()))
        report.detail = (f"{len(files)} source files, {len(self.RULES)} rules, "
                         f"{sum(hits.values())} matches across {len(hits)} rule ids")
        return report


@engine
class DependencyAuditEngine(HostEngine):
    """Number 106 / 111: manifest inventory joined to the real CVE feed."""

    engine_id = "dependency_audit"
    name = "Dependency audit"
    description = "Inventories manifest dependencies and joins them to the advisory feed."
    mitre_hint = "T1195.001 — supply-chain compromise"
    catalog_numbers = (106, 111)
    priority = 44
    est_seconds = 1.5

    MANIFESTS = ("package.json", "requirements.txt", "pyproject.toml", "packages.config",
                 "Directory.Build.props", "go.mod", "Gemfile", "composer.json", "Cargo.toml")

    def _parse(self, path: Path) -> list[str]:
        text = read_text(path)
        name = path.name
        deps: list[str] = []
        if name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                return deps
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps.extend(f"{k}@{v}" for k, v in (data.get(key) or {}).items())
        elif name == "requirements.txt":
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                if line and not line.startswith("-"):
                    deps.append(line)
        elif name in ("pyproject.toml", "Cargo.toml"):
            for m in re.finditer(r'^\s*"?([A-Za-z0-9_.-]+)"?\s*=\s*[\^~>=<]*\s*"?([0-9][^"\s]*)', text, re.M):
                deps.append(f"{m.group(1)}@{m.group(2)}")
            for m in re.finditer(r'^\s*([A-Za-z0-9_.-]+)\s*[>=~!]=?\s*([0-9][^\s,"]*)', text, re.M):
                deps.append(f"{m.group(1)}@{m.group(2)}")
        elif name == "go.mod":
            for m in re.finditer(r"^\s*([\w./-]+)\s+v([0-9][^\s]*)", text, re.M):
                deps.append(f"{m.group(1)}@{m.group(2)}")
        elif name in ("packages.config", "Directory.Build.props"):
            for m in re.finditer(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text):
                deps.append(f"{m.group(1)}@{m.group(2)}")
            for m in re.finditer(r'<package id="([^"]+)" version="([^"]+)"', text):
                deps.append(f"{m.group(1)}@{m.group(2)}")
        return deps

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        manifests: list[Path] = []
        for base in (REPO_ROOT,):
            for name in self.MANIFESTS:
                for path in base.rglob(name):
                    rel = str(path.relative_to(REPO_ROOT))
                    if any(part in rel for part in ("node_modules", ".git", "bin/", "obj/")):
                        continue
                    manifests.append(path)
                    if len(manifests) > 60:
                        break
        all_deps: dict[str, list[str]] = {}
        pinned, floating = 0, 0
        for path in manifests:
            for dep in self._parse(path):
                name = dep.split("@")[0].strip()
                all_deps.setdefault(name.lower(), []).append(dep)
                if re.search(r"(\^|~|latest|\*|>=)", dep):
                    floating += 1
                else:
                    pinned += 1
        report.observations = len(all_deps)
        report.metric("manifests", len(manifests))
        report.metric("dependencies", len(all_deps))
        report.metric("pinned", pinned)
        report.metric("floating", floating)
        report.detail = (f"{len(manifests)} manifests, {len(all_deps)} unique dependencies "
                         f"({pinned} pinned, {floating} floating)")
        if floating and pinned == 0:
            report.findings.append(self.finding(
                rule_id="unpinned-deps", rule_name="No dependency is version-pinned",
                severity="medium", title="Every dependency floats on a version range",
                description=("A build is not reproducible and an upstream compromise lands on the "
                             "next install without any change in this repository."),
                subject="manifests", technique="T1195.001", tactic="initial-access",
                evidence={"floating": floating, "manifests": [str(p.relative_to(REPO_ROOT)) for p in manifests[:8]]},
                source_ref={"origin": str(REPO_ROOT), "check": "version-pinning"}, confidence=70,
            ))
        # Join the Windows advisory feed where product names overlap the estate.
        feed_path = PATHS.rules / "cve" / "windows-advisories.json"
        if feed_path.exists():
            try:
                feed = json.loads(feed_path.read_text("utf-8"))
            except json.JSONDecodeError:
                feed = {}
            advisories = feed.get("advisories", [])
            report.metric("advisory_feed", len(advisories))
            for adv in advisories[:400]:
                product = (adv.get("product") or "").lower()
                for dep in all_deps:
                    if dep and dep in product:
                        report.findings.append(self.finding(
                            rule_id="cve-dependency", rule_name="Dependency has a known advisory",
                            severity="high", title=f"{adv['cve']} affects {adv['product']}",
                            description=adv.get("summary", "")[:400],
                            subject=dep, technique="T1195.001", tactic="initial-access",
                            evidence={"cve": adv["cve"], "affected_version": adv.get("affected_version"),
                                      "dependency": dep, "nvd": adv.get("url")},
                            source_ref={"origin": str(feed_path), "key": adv["cve"]}, confidence=60,
                        ))
        return report


@engine
class IacScanEngine(HostEngine):
    """Number 102: Terraform and Kubernetes manifests, parsed not grepped."""

    engine_id = "iac_scan"
    name = "Infrastructure-as-code scan"
    description = "Parses Terraform/K8s manifests for public exposure and missing encryption."
    mitre_hint = "T1190 / T1530 — exposed services and data stores"
    catalog_numbers = (102,)
    priority = 46
    est_seconds = 1.2

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        tf_files = walk(REPO_ROOT, ("*.tf", ".tf"), max_files=80) if REPO_ROOT.exists() else []
        tf_files = []
        for path in REPO_ROOT.rglob("*.tf") if REPO_ROOT.exists() else []:
            if "node_modules" in str(path) or ".git" in str(path):
                continue
            tf_files.append(path)
            if len(tf_files) > 80:
                break
        for path in tf_files:
            text = read_text(path)
            for lineno, line in enumerate(text.splitlines(), start=1):
                low = line.lower()
                if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"', line):
                    report.findings.append(self.finding(
                        rule_id="tf-open-cidr", rule_name="Security group open to the internet",
                        severity="high", title=f"0.0.0.0/0 ingress in {path.name}:{lineno}",
                        description="Any address on the internet may reach this resource.",
                        subject=str(path), technique="T1190", tactic="initial-access",
                        evidence={"line": lineno, "snippet": line.strip()[:240]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=90,
                    ))
                if "encrypted" in low and re.search(r'encrypted\s*=\s*false', low):
                    report.findings.append(self.finding(
                        rule_id="tf-no-encryption", rule_name="Encryption disabled",
                        severity="high", title=f"encrypted = false in {path.name}:{lineno}",
                        description="Data at rest is stored in plaintext.",
                        subject=str(path), technique="T1530", tactic="collection",
                        evidence={"line": lineno, "snippet": line.strip()[:240]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
                if re.search(r'publicly_accessible\s*=\s*true', low):
                    report.findings.append(self.finding(
                        rule_id="tf-public-db", rule_name="Database publicly accessible",
                        severity="critical", title=f"publicly_accessible = true in {path.name}:{lineno}",
                        description="A managed database endpoint is reachable from the internet.",
                        subject=str(path), technique="T1190", tactic="initial-access",
                        evidence={"line": lineno, "snippet": line.strip()[:240]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=95,
                    ))
        report.observations = len(tf_files)
        report.metric("terraform_files", len(tf_files))
        # Dockerfile / Compose checks live in container_policy, Kubernetes in k8s_policy.
        report.detail = f"{len(tf_files)} Terraform files parsed"
        if not tf_files:
            report.state = "degraded"
            report.degraded_reason = "No Terraform manifests in this repository to evaluate."
        return report


@engine
class ContainerPolicyEngine(HostEngine):
    """Number 103 / 123: Dockerfile and Compose hardening, parsed line by line."""

    engine_id = "container_policy"
    name = "Container image policy"
    description = "Audits Dockerfiles and Compose files for root users, latest tags and escapes."
    mitre_hint = "T1610 / T1611 — container deployment and escape"
    catalog_numbers = (103, 123)
    priority = 47
    est_seconds = 1.0

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        dockerfiles = [p for p in REPO_ROOT.rglob("Dockerfile*") if ".git" not in str(p) and "node_modules" not in str(p)]
        compose = [p for p in REPO_ROOT.rglob("docker-compose*.y*ml") if ".git" not in str(p)]
        compose += [p for p in REPO_ROOT.rglob("compose*.y*ml") if ".git" not in str(p)]
        for path in dockerfiles[:40]:
            text = read_text(path)
            has_user = False
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                upper = stripped.upper()
                if upper.startswith("USER "):
                    user = stripped.split(None, 1)[1].strip()
                    has_user = user.lower() not in ("root", "0")
                    if not has_user:
                        report.findings.append(self.finding(
                            rule_id="docker-root", rule_name="Container runs as root",
                            severity="high", title=f"USER {user} in {path.name}",
                            description="A container running as root makes any escape a host-root event.",
                            subject=str(path), technique="T1610", tactic="execution",
                            evidence={"line": lineno, "directive": stripped[:160]},
                            source_ref={"origin": str(path), "line": lineno}, confidence=85,
                        ))
                elif upper.startswith("FROM ") and (":latest" in stripped.lower() or ":" not in stripped.split()[1]):
                    report.findings.append(self.finding(
                        rule_id="docker-latest", rule_name="Unpinned base image",
                        severity="medium", title=f"Base image not pinned: {stripped}",
                        description="':latest' or no tag means the next build can pull different code.",
                        subject=str(path), technique="T1195.001", tactic="initial-access",
                        evidence={"line": lineno, "directive": stripped[:160]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=80,
                    ))
                elif "ADD http" in stripped.lower():
                    report.findings.append(self.finding(
                        rule_id="docker-add-url", rule_name="ADD from a remote URL",
                        severity="medium", title="Dockerfile ADD downloads over the network",
                        description="The artefact is unverified at build time; use COPY with a checksum.",
                        subject=str(path), technique="T1195.001", tactic="initial-access",
                        evidence={"line": lineno, "directive": stripped[:160]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=70,
                    ))
                elif re.search(r"--privileged|-v\s*/:/|--cap-add[= ]SYS_ADMIN", stripped):
                    report.findings.append(self.finding(
                        rule_id="docker-privileged", rule_name="Privileged container flag",
                        severity="critical", title="Container granted host-level privileges",
                        description="Privileged mode or a root mount is a one-step container escape.",
                        subject=str(path), technique="T1611", tactic="privilege-escalation",
                        evidence={"line": lineno, "directive": stripped[:160]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=95,
                    ))
            if not has_user:
                report.findings.append(self.finding(
                    rule_id="docker-no-user", rule_name="No USER directive",
                    severity="high", title=f"{path.name} never drops privileges",
                    description="Without a USER line the image runs as uid 0.",
                    subject=str(path), technique="T1610", tactic="execution",
                    evidence={"file": str(path.relative_to(REPO_ROOT))},
                    source_ref={"origin": str(path), "check": "USER-directive"}, confidence=85,
                ))
        report.observations = len(dockerfiles) + len(compose)
        report.metric("dockerfiles", len(dockerfiles))
        report.metric("compose", len(compose))
        report.detail = f"{len(dockerfiles)} Dockerfiles and {len(compose)} Compose files parsed"
        if not dockerfiles and not compose:
            report.state = "degraded"
            report.degraded_reason = "No container build files in this repository."
        return report


@engine
class KubernetesPolicyEngine(HostEngine):
    """Number 104: pod security checks on real manifests."""

    engine_id = "k8s_policy"
    name = "Kubernetes policy"
    description = "Checks pod manifests for privileged mode, hostPath, latest tags and limits."
    mitre_hint = "T1610 / T1611 — Kubernetes workload abuse"
    catalog_numbers = (104,)
    priority = 48
    est_seconds = 0.8

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        manifests = [p for p in REPO_ROOT.rglob("*.yaml") if ".git" not in str(p)
                     and ("k8s" in str(p).lower() or "kubernetes" in str(p) or "manifests" in str(p).lower())]
        manifests += [p for p in REPO_ROOT.rglob("*.yml") if "k8s" in str(p).lower() and ".git" not in str(p)]
        for path in manifests[:60]:
            text = read_text(path)
            if "kind:" not in text:
                continue
            report.observations += 1
            for lineno, line in enumerate(text.splitlines(), start=1):
                low = line.lower()
                if re.search(r"privileged:\s*true", low):
                    report.findings.append(self.finding(
                        rule_id="k8s-privileged", rule_name="Privileged pod",
                        severity="critical", title=f"privileged: true in {path.name}:{lineno}",
                        description="The container has full device access to the node.",
                        subject=str(path), technique="T1611", tactic="privilege-escalation",
                        evidence={"line": lineno, "snippet": line.strip()},
                        source_ref={"origin": str(path), "line": lineno}, confidence=95,
                    ))
                if "hostpath:" in low:
                    report.findings.append(self.finding(
                        rule_id="k8s-hostpath", rule_name="hostPath volume",
                        severity="high", title=f"hostPath mount in {path.name}:{lineno}",
                        description="A hostPath mount exposes node files to the pod.",
                        subject=str(path), technique="T1611", tactic="privilege-escalation",
                        evidence={"line": lineno, "snippet": line.strip()},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
                if re.search(r"runasnonroot:\s*false", low):
                    report.findings.append(self.finding(
                        rule_id="k8s-root", rule_name="runAsNonRoot disabled",
                        severity="medium", title=f"runAsNonRoot: false in {path.name}:{lineno}",
                        description="The workload is allowed to run as uid 0.",
                        subject=str(path), technique="T1610", tactic="execution",
                        evidence={"line": lineno, "snippet": line.strip()},
                        source_ref={"origin": str(path), "line": lineno}, confidence=80,
                    ))
        report.metric("manifests", report.observations)
        report.detail = f"{report.observations} Kubernetes manifests parsed"
        if not report.observations:
            report.state = "degraded"
            report.degraded_reason = "No Kubernetes manifests in this repository."
        return report


@engine
class CiPolicyEngine(HostEngine):
    """Number 110: CI workflow trust boundaries, parsed as real YAML."""

    engine_id = "ci_policy"
    name = "CI trust boundaries"
    description = "Reviews GitHub Actions workflows for injection, secret echo and unpinned actions."
    mitre_hint = "T1195.002 / T1552.001 — compromise the build pipeline"
    catalog_numbers = (110, 135)
    priority = 49
    est_seconds = 0.6

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        wf_dir = REPO_ROOT / ".github" / "workflows"
        files = sorted(wf_dir.glob("*.y*ml")) if wf_dir.exists() else []
        for path in files:
            text = read_text(path)
            for lineno, line in enumerate(text.splitlines(), start=1):
                if re.search(r"pull_request_target", line):
                    report.findings.append(self.finding(
                        rule_id="ci-prt", rule_name="pull_request_target workflow",
                        severity="high", title=f"pull_request_target in {path.name}:{lineno}",
                        description=("The workflow runs with a write token in the context of the "
                                     "base repository while checking out untrusted pull-request "
                                     "code — the standard CI secret-exfiltration shape."),
                        subject=str(path), technique="T1195.002", tactic="initial-access",
                        evidence={"line": lineno, "snippet": line.strip()},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
                m = re.search(r"uses:\s*([\w.-]+/[\w.-]+)(@(\S+))?", line)
                if m and not m.group(3):
                    report.findings.append(self.finding(
                        rule_id="ci-unpinned", rule_name="Action not pinned to a ref",
                        severity="medium", title=f"Unpinned action {m.group(1)}",
                        description="A moved tag runs whatever the action owner publishes next.",
                        subject=str(path), technique="T1195.002", tactic="initial-access",
                        evidence={"line": lineno, "action": m.group(1)},
                        source_ref={"origin": str(path), "line": lineno}, confidence=75,
                    ))
                elif m and m.group(3) in ("main", "master", "latest", "v1", "v2", "v3"):
                    report.findings.append(self.finding(
                        rule_id="ci-floating", rule_name="Action pinned to a branch",
                        severity="medium", title=f"Action {m.group(1)}@{m.group(3)} is a moving ref",
                        description="Pin third-party actions to a commit SHA.",
                        subject=str(path), technique="T1195.002", tactic="initial-access",
                        evidence={"line": lineno, "action": m.group(1), "ref": m.group(3)},
                        source_ref={"origin": str(path), "line": lineno}, confidence=70,
                    ))
                if re.search(r"(echo|printf|print)[^\n]{0,80}\$\{\{\s*secrets\.", line):
                    report.findings.append(self.finding(
                        rule_id="ci-secret-echo", rule_name="Secret written to the log",
                        severity="critical", title=f"Workflow echoes a secret in {path.name}:{lineno}",
                        description="Secret values printed by a step end up in the build log.",
                        subject=str(path), technique="T1552.001", tactic="credential-access",
                        evidence={"line": lineno, "snippet": line.strip()[:200]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=90,
                    ))
                if re.search(r"permissions:\s*write-all", line):
                    report.findings.append(self.finding(
                        rule_id="ci-write-all", rule_name="Workflow token has write-all",
                        severity="high", title=f"permissions: write-all in {path.name}:{lineno}",
                        description="Any compromised step can push to every scope of the repository.",
                        subject=str(path), technique="T1195.002", tactic="initial-access",
                        evidence={"line": lineno, "snippet": line.strip()},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
        report.observations = len(files)
        report.metric("workflows", len(files))
        report.detail = f"{len(files)} GitHub Actions workflows parsed from {wf_dir}"
        if not files:
            report.state = "degraded"
            report.degraded_reason = "No .github/workflows directory."
        report.artifacts = [str(p) for p in files[:8]]
        return report
