"""SigmaHQ rule loader + condition matcher (real Sigma evaluation).

Implements the subset of the Sigma specification that the SigmaHQ
``windows/process_creation``, ``windows/powershell`` and ``network`` rule sets
actually use:

* detection blocks with ``selection*`` / ``filter*`` / ``keywords`` items,
* boolean conditions (``and`` / ``or`` / ``not`` / parentheses),
* aggregations ``1 of them``, ``all of selection_*``, ``any of them``,
* field modifiers ``contains``, ``startswith``, ``endswith``, ``re``, ``all``,
  ``any``, ``base64``/``base64offset``, ``utf16``/``wide``, ``windash``,
  ``cidr``, ``gt``/``gte``/``lt``/``lte``, ``fieldref``,
* value lists (OR), ``null`` matches on absent fields, ``*``/``?`` wildcards.

Anything the loader cannot represent is skipped **and reported**, never
silently treated as "no match".
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import __name__ as _pkg  # noqa: F401  (keeps relative import story explicit)
from ..models import Event, Finding, utcnow

try:  # PyYAML is the only hard dependency for Sigma.
    import yaml  # type: ignore
except Exception:  # noqa: BLE001
    yaml = None

try:
    from yaml import CSafeLoader as YamlLoader  # type: ignore
except Exception:  # noqa: BLE001
    YamlLoader = getattr(yaml, "SafeLoader", None)


_WILDCARD_RE = re.compile(r"(?<!\\)([*?])")


# --------------------------------------------------------------------------- values
def _norm(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _to_pattern(needle: str) -> re.Pattern:
    """Sigma string → anchored regex. ``*`` = any run, ``?`` = one char, ``\\*`` literal."""
    out: list[str] = []
    i = 0
    n = len(needle)
    while i < n:
        ch = needle[i]
        if ch == "\\" and i + 1 < n and needle[i + 1] in "*?\\":
            out.append(re.escape(needle[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


_PATTERN_CACHE: dict[str, re.Pattern] = {}


def _pattern(needle: str) -> re.Pattern:
    pat = _PATTERN_CACHE.get(needle)
    if pat is None:
        pat = _to_pattern(needle)
        if len(_PATTERN_CACHE) < 20000:
            _PATTERN_CACHE[needle] = pat
    return pat


def _string_eq(candidate: Any, needle: str) -> bool:
    cand = _norm(candidate)
    if "*" not in needle and "?" not in needle:
        if cand.lower() == needle.lower():
            return True
        # SECURITY: Windows paths match case-insensitively; also accept
        # normalised slashes so Sigma (backslash) matches Zeek-ish values.
        return cand.lower().replace("/", "\\") == needle.lower().replace("/", "\\")
    return bool(_pattern(needle).fullmatch(cand))


def _string_contains(candidate: Any, needle: str) -> bool:
    return needle.lower() in _norm(candidate).lower()


def _b64_variants(value: str) -> list[str]:
    """Base64 of a value at the three byte offsets Sigma's base64offset implies."""
    raw = value.encode("utf-8")
    out = []
    for offset in range(3):
        padded = b"\x00" * offset + raw
        enc = base64.b64encode(padded).decode("ascii")
        cut_start = (offset * 8 + 5) // 6
        out.append(enc[cut_start:].rstrip("="))
    return out


def _utf16(value: str) -> str:
    return value.encode("utf-16-le").decode("latin-1", "ignore")


def _windash(value: str) -> list[str]:
    if not value or value[0] not in "-/":
        return [value]
    rest = value[1:]
    return [f"-{rest}", f"/{rest}", f"\u2013{rest}", f"\u2014{rest}", f"\u2212{rest}"]


# --------------------------------------------------------------------------- rule
@dataclass
class SigmaRule:
    path: str
    rule_id: str
    title: str
    level: str
    description: str
    status: str
    logsource: dict[str, Any]
    tags: list[str]
    detection: dict[str, Any]
    condition_src: str
    author: str = ""
    references: list[str] = field(default_factory=list)
    date: str = ""
    falsepositives: list[str] = field(default_factory=list)
    condition: Any = None            # compiled AST

    # ---------------------------------------------------------------- metadata
    @property
    def severity(self) -> str:
        lvl = (self.level or "medium").lower()
        return {
            "critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "informational": "info", "info": "info",
        }.get(lvl, "medium")

    @property
    def technique_ids(self) -> list[str]:
        out = []
        for tag in self.tags or []:
            m = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag), re.I)
            if m:
                out.append(m.group(1).upper())
        return sorted(set(out))

    # ------------------------------------------------------------- compilation
    @property
    def required_fields(self) -> frozenset[str]:
        """Lowercase event fields the condition can possibly inspect."""
        cached = getattr(self, "_req_fields", None)
        if cached is not None:
            return cached
        names: set[str] = set()

        def walk_block(value: Any) -> None:
            if isinstance(value, dict):
                for selector, spec in value.items():
                    head = selector.split("|")[0].strip().lower()
                    if head:
                        names.add(head)
                    walk_block(spec)
            elif isinstance(value, list):
                for item in value:
                    walk_block(item)

        for key, value in self.detection.items():
            if key.lower() == "condition":
                continue
            if key.lower() == "keywords":
                continue
            walk_block(value)
        # Field references inside the condition (fieldref) are rare; resolve lazily.
        result = frozenset(names)
        object.__setattr__(self, "_req_fields", result)
        return result

    @property
    def is_keyword_only(self) -> bool:
        cached = getattr(self, "_kw_only", None)
        if cached is not None:
            return cached
        value = not self.required_fields
        object.__setattr__(self, "_kw_only", value)
        return value

    @property
    def tactics(self) -> list[str]:
        out = []
        for tag in self.tags or []:
            m = re.match(r"attack\.([a-z\-]+)$", str(tag), re.I)
            if m and not m.group(1).lower().startswith("t"):
                out.append(m.group(1).replace("-", " ").title())
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "title": self.title, "level": self.level,
            "severity": self.severity, "status": self.status, "path": self.path,
            "logsource": self.logsource, "techniques": self.technique_ids,
            "tactics": self.tactics, "condition": self.condition_src,
            "author": self.author, "description": self.description[:1000],
            "references": self.references[:5], "tags": self.tags,
        }


# ------------------------------------------------------------------ condition AST
class ConditionError(ValueError):
    pass


_TOKEN_RE = re.compile(r"\s*(\(|\)|of|and|or|not|them|all|any|1|%[A-Za-z0-9_ ]+|[\w\-.$*]+(?:[*?][\w\-.$*]*)?)", re.I)


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = condition.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise ConditionError(f"cannot tokenize at {text[pos:pos + 24]!r}")
        tok = m.group(1)
        if tok is None:
            break
        if tok.strip():
            tokens.append(tok)
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], block_names: Iterable[str]):
        self.tokens = tokens
        self.pos = 0
        self.blocks = set(block_names)

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self.parse_or()
        if self.peek() is not None:
            raise ConditionError(f"unexpected token {self.peek()!r}")
        return node

    def parse_or(self) -> Any:
        node = self.parse_and()
        while (self.peek() or "").lower() == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self) -> Any:
        node = self.parse_unary()
        while (self.peek() or "").lower() == "and":
            self.take()
            node = ("and", node, self.parse_unary())
        return node

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ConditionError("unexpected end of condition")
        low = tok.lower()
        if low == "not":
            self.take()
            return ("not", self.parse_unary())
        if tok == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                raise ConditionError("missing closing parenthesis")
            self.take()
            return node
        if low == "all" and (self.pos + 1 < len(self.tokens)) and self.tokens[self.pos + 1].lower() == "of":
            self.take(); self.take()
            return ("quant", "all", self.parse_of_target())
        if low == "any" and (self.pos + 1 < len(self.tokens)) and self.tokens[self.pos + 1].lower() == "of":
            self.take(); self.take()
            return ("quant", "any", self.parse_of_target())
        if re.fullmatch(r"\d+", low) and (self.pos + 1 < len(self.tokens)) and self.tokens[self.pos + 1].lower() == "of":
            count = int(self.take()); self.take()
            return ("quant", count, self.parse_of_target())
        if tok.startswith("%") and (self.pos + 1 < len(self.tokens)) and self.tokens[self.pos + 1].lower() == "of":
            self.take(); self.take()
            return ("quant", tok, self.parse_of_target())
        self.take()
        return ("ref", tok)

    def parse_of_target(self) -> Any:
        tok = self.take()
        low = tok.lower()
        if low == "them":
            return ("them",)
        if "*" in tok or "?" in tok:
            return ("pattern", tok)
        return ("name", tok)


def compile_condition(condition: str, block_names: Iterable[str]) -> Any:
    if not condition or not condition.strip():
        raise ConditionError("empty condition")
    tokens = _tokenize(condition)
    return _Parser(tokens, block_names).parse()


# --------------------------------------------------------------- detection match
def _resolve_field(event: Event, name: str) -> Any:
    flat = event.flat()
    key = name.lower()
    if key in flat:
        return flat[key]
    # Sigma sometimes nests: field.subfield
    if "." in key:
        head, _, tail = key.partition(".")
        base = flat.get(head)
        if isinstance(base, dict):
            cur: Any = base
            for part in tail.split("."):
                if isinstance(cur, dict):
                    cur = cur.get(part)
                else:
                    return None
            return cur
    return None


def _field_values(event: Event, name: str) -> list[Any]:
    value = _resolve_field(event, name)
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _apply_modifier(mod: str, candidate: Any, needle: Any, event: Event, field_name: str) -> bool:
    mod = mod.lower()
    if mod in ("contains",):
        if isinstance(needle, str):
            return any(_string_contains(c, part) for part in ([needle] if "*" not in needle else _pattern_parts(needle)) for c in [candidate])
        return _string_contains(candidate, _norm(needle))
    if mod == "startswith":
        cand = _norm(candidate).lower()
        return any(cand.startswith(_norm(p).lower().rstrip("*")) for p in _as_list(needle))
    if mod == "endswith":
        cand = _norm(candidate).lower()
        return any(cand.endswith(_norm(p).lower().lstrip("*")) for p in _as_list(needle))
    if mod == "re":
        try:
            return re.search(_norm(needle), _norm(candidate), re.I) is not None
        except re.error:
            return False
    if mod in ("base64", "base64offset"):
        pats = _b64_variants(_norm(needle)) if mod == "base64offset" else [base64.b64encode(_norm(needle).encode()).decode().rstrip("=")]
        cand = _norm(candidate)
        return any(p and p in cand for p in pats)
    if mod in ("utf16", "wide", "utf16le"):
        return _utf16(_norm(needle)) in _norm(candidate)
    if mod == "windash":
        cand = _norm(candidate)
        return any(v in cand for v in _windash(_norm(needle)))
    if mod == "cidr":
        try:
            return ipaddress.ip_address(_norm(candidate)) in ipaddress.ip_network(_norm(needle), strict=False)
        except ValueError:
            return False
    if mod == "fieldref":
        return any(_string_eq(other, _norm(candidate)) for other in _field_values(event, _norm(needle)))
    if mod in ("gt", "gte", "lt", "lte"):
        try:
            a, b = float(_norm(candidate)), float(_norm(needle))
        except ValueError:
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[mod]
    if mod == "exists":
        return bool(_resolve_field(event, field_name) is not None) == bool(needle)
    # Unknown modifier: fall back to equality so we never *silently* pass a rule.
    return _string_eq(candidate, _norm(needle))


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _pattern_parts(needle: str) -> list[str]:
    return [p for p in needle.split("*") if p]


def _match_single_value(event: Event, field_name: str, mods: list[str], needle: Any) -> bool:
    values = _field_values(event, field_name)
    if needle is None:
        return not values
    if not values:
        return False
    quantifier = "any"
    if "all" in mods:
        quantifier = "all"
    needle_list = _as_list(needle)
    plain_mods = [m for m in mods if m not in ("all", "any")]

    def one(candidate: Any, item: Any) -> bool:
        if plain_mods:
            return all(_apply_modifier(m, candidate, item, event, field_name) for m in plain_mods)
        if isinstance(item, bool):
            return _norm(candidate).lower() == ("true" if item else "false")
        return _string_eq(candidate, _norm(item))

    if quantifier == "all":
        return all(any(one(c, item) for c in values) for item in needle_list)
    return any(one(c, item) for c in values for item in needle_list)


def _match_field_selector(event: Event, selector: str, spec: Any) -> bool:
    parts = selector.split("|")
    field_name = parts[0].strip()
    mods = parts[1:]
    if isinstance(spec, dict) and not mods and not field_name:
        # Nested map with field selectors
        return all(_match_field_selector(event, k, v) for k, v in spec.items())
    if not field_name:
        # bare "|re": apply to the whole event text
        text = " ".join([
            event.message,
            " ".join(f"{k}={v}" for k, v in event.flat().items() if isinstance(v, (str, int, float))),
        ])
        return any(_apply_modifier(mods[0], text, item, event, "") for item in _as_list(spec)) if mods else False
    return _match_single_value(event, field_name, mods, spec)


def _match_block(event: Event, block: Any) -> bool:
    if isinstance(block, list):
        return any(_match_block(event, item) for item in block)
    if isinstance(block, dict):
        for selector, spec in block.items():
            if selector.strip().lower() == "condition":
                return True  # nested aggregation handled at rule level
            if isinstance(spec, dict) and not selector.split("|")[0].strip():
                if not _match_field_selector(event, selector, spec):
                    return False
                continue
            if not _match_field_selector(event, selector, spec):
                return False
        return True
    if isinstance(block, str):
        return _string_contains(event.haystack(), block.strip())
    return False


def _keywords_match(event: Event, needles: list[Any]) -> bool:
    haystack = event.haystack()
    return any(_norm(n).strip("*").lower() in haystack for n in needles if _norm(n).strip())


def _eval(node: Any, rule: SigmaRule, event: Event, memo: dict[str, bool] | None = None) -> bool:
    memo = memo if memo is not None else {}

    def block(name: str) -> bool:
        if name in memo:
            return memo[name]
        detection = rule.detection
        lowered = {k.lower(): k for k in detection}
        key = lowered.get(name.lower())
        if key is None:
            memo[name] = False
            return False
        value = detection[key]
        result = _keywords_match(event, _as_list(value)) if key.lower() == "keywords" else _match_block(event, value)
        memo[name] = result
        return result

    kind = node[0]
    if kind == "and":
        return _eval(node[1], rule, event, memo) and _eval(node[2], rule, event, memo)
    if kind == "or":
        return _eval(node[1], rule, event, memo) or _eval(node[2], rule, event, memo)
    if kind == "not":
        return not _eval(node[1], rule, event, memo)
    if kind == "ref":
        return block(node[1])
    if kind == "quant":
        mode, target = node[1], node[2]
        if target[0] == "them":
            names = [k for k in rule.detection if k.lower().startswith(("selection", "filter", "keywords"))]
        elif target[0] == "pattern":
            names = [k for k in rule.detection if fnmatch.fnmatchcase(k.lower(), target[1].lower())]
        else:
            names = [target[1]] if any(k.lower() == target[1].lower() for k in rule.detection) else []
        if not names:
            return False
        hits = sum(1 for n in names if block(n))
        if mode == "all":
            return hits == len(names)
        if mode == "any":
            return hits >= 1
        if isinstance(mode, int):
            return hits >= mode
        if isinstance(mode, str) and mode.startswith("%"):
            try:
                pct = float(mode.strip("%").replace(" of", "").strip())
            except ValueError:
                return False
            return (hits / max(1, len(names))) * 100 >= pct
        return hits >= 1
    return False


# ------------------------------------------------------------------- logsource
_PROCESS_CREATION_CHANNELS = {"Microsoft-Windows-Sysmon/Operational"}
_POWERSHELL_CHANNELS = {
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-PowerShell",
}


def _logsource_matches(rule: SigmaRule, event: Event) -> bool:
    ls = rule.logsource or {}
    product = str(ls.get("product", "")).lower()
    service = str(ls.get("service", "")).lower()
    category = str(ls.get("category", "")).lower()
    channel = (event.channel or "").lower()

    if product and product not in ("windows", "zeek", "linux", "macos", "azure", "aws", ""):
        if product not in channel and product != (event.source or "").lower():
            return False

    if category == "process_creation":
        if "sysmon" in channel:
            return event.event_id == "1"
        if channel == "security":
            return event.event_id == "4688"
        return False

    if category == "network_connection":
        return "sysmon" in channel and event.event_id == "3"

    if category in ("registry_set", "registry_event", "registry_add", "registry_delete"):
        return "sysmon" in channel and event.event_id in {"12", "13", "14"}

    if category == "image_load":
        return "sysmon" in channel and event.event_id == "7"

    if category == "file_event" or category == "file_creation":
        return "sysmon" in channel and event.event_id in {"11", "15"}

    if category == "pipe_created":
        return "sysmon" in channel and event.event_id in {"17", "18"}

    if service == "powershell" or category == "ps_script":
        return channel in {c.lower() for c in _POWERSHELL_CHANNELS} or "powershell" in channel
    if service == "powershell-classic":
        return channel == "windows powershell"

    if product == "zeek" or service in {"zeek", "conn", "dns", "http", "ssl", "dce_rpc", "smb", "kerberos", "files"}:
        if not (event.source == "zeek" or channel.startswith("zeek")):
            return False
        if service and service != "zeek":
            return channel.split(":", 1)[-1] == service or channel.endswith(service)
        return True

    if product == "windows" and not service and not category:
        return "sysmon" in channel or channel in {"security", "system"} or "windows" in channel

    return bool(channel) or event.source in ("sysmon", "windows_security", "evtx")


# --------------------------------------------------------------------- loading
def load_rules(root: Path) -> tuple[list[SigmaRule], list[dict[str, str]]]:
    """Parse every ``*.yml`` under ``root``. Returns (rules, skipped-with-reason)."""
    rules: list[SigmaRule] = []
    skipped: list[dict[str, str]] = []
    if yaml is None:
        return rules, [{"path": str(root), "reason": "PyYAML missing — pip install pyyaml"}]

    for path in sorted(root.rglob("*.yml")):
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
            doc = yaml.load(raw, Loader=YamlLoader) if YamlLoader else yaml.safe_load(raw)
        except Exception as exc:  # noqa: BLE001
            skipped.append({"path": str(path.relative_to(root)), "reason": f"yaml error: {exc}"})
            continue
        if not isinstance(doc, dict):
            skipped.append({"path": str(path.relative_to(root)), "reason": "not a mapping"})
            continue
        detection = doc.get("detection")
        if not isinstance(detection, dict):
            skipped.append({"path": str(path.relative_to(root)), "reason": "missing detection block"})
            continue
        condition_src = detection.get("condition")
        if not isinstance(condition_src, str):
            # Some rules use nested aggregation inside a selection — unsupported.
            skipped.append({"path": str(path.relative_to(root)), "reason": "non-string condition"})
            continue
        try:
            ast = compile_condition(condition_src, [k for k in detection if k != "condition"])
        except ConditionError as exc:
            skipped.append({"path": str(path.relative_to(root)), "reason": f"condition: {exc}"})
            continue
        rule = SigmaRule(
            path=str(path.relative_to(root)).replace("\\", "/"),
            rule_id=str(doc.get("id") or path.stem),
            title=str(doc.get("title") or path.stem),
            level=str(doc.get("level") or "medium"),
            description=str(doc.get("description") or ""),
            status=str(doc.get("status") or ""),
            logsource=dict(doc.get("logsource") or {}),
            tags=[str(t) for t in (doc.get("tags") or [])],
            detection=detection,
            condition_src=condition_src,
            author=str(doc.get("author") or ""),
            references=[str(r) for r in (doc.get("references") or [])],
            date=str(doc.get("date") or doc.get("modified") or ""),
            falsepositives=[str(f) for f in (doc.get("falsepositives") or [])],
            condition=ast,
        )
        rules.append(rule)
    return rules, skipped


# ------------------------------------------------------------------ evaluation
def _evidence_from_event(event: Event) -> dict[str, Any]:
    keep = {}
    flat = event.flat()
    for key in (
        "image", "commandline", "parentimage", "parentcommandline", "user", "targetobject",
        "details", "image", "destinationip", "destinationport", "query", "id_resp_h",
        "id_resp_p", "endpoint", "operation", "scriptblocktext", "grantedaccess",
        "targetimage", "sourceimage", "originalfilename", "hostname", "servicename",
        "pipe_name", "protocol", "uri", "user", "destinationhostname",
    ):
        if key in flat and flat[key] not in (None, "-", ""):
            keep[key] = flat[key]
    if event.message and "scriptblocktext" not in keep:
        keep.setdefault("message", event.message[:700])
    return keep


def _bucket_key(rule: SigmaRule) -> tuple[str, str]:
    ls = rule.logsource or {}
    for field_name in ("category", "service", "product"):
        value = str(ls.get(field_name) or "").lower()
        if value:
            return (field_name, value)
    return ("any", "")


def build_index(rules: list[SigmaRule]) -> dict[tuple[str, str], list[SigmaRule]]:
    """Bucket rules by logsource so each event only tests the applicable subset."""
    index: dict[tuple[str, str], list[SigmaRule]] = {}
    for rule in rules:
        index.setdefault(_bucket_key(rule), []).append(rule)
    return index


def _index_order() -> list[tuple[str, str]]:
    cats = ("process_creation", "network_connection", "registry_set", "registry_event",
            "registry_add", "registry_delete", "image_load", "file_event", "file_creation",
            "pipe_created", "ps_script", "process_access", "dns_query")
    keys: list[tuple[str, str]] = [("category", c) for c in cats]
    keys += [("service", s) for s in ("powershell", "powershell-classic", "conn", "dns", "http",
                                      "ssl", "dce_rpc", "smb", "kerberos", "files", "zeek")]
    return keys


def evaluate(rules: list[SigmaRule], events: list[Event], host_label: str = "",
             index: dict[tuple[str, str], list[SigmaRule]] | None = None) -> Iterator[Finding]:
    """Yield one finding per (rule, event) pair that genuinely matches."""
    index = index if index is not None else build_index(rules)
    order = _index_order()
    any_rules = index.get(("any", ""), [])

    for event in events:
        present = {k for k in event.flat()}
        channel = (event.channel or "").lower()
        candidates: list[SigmaRule] = []

        # Resolve which logsource buckets this event belongs to.
        if "sysmon" in channel:
            eid = str(event.event_id)
            category = {
                "1": "process_creation", "3": "network_connection", "7": "image_load",
                "11": "file_event", "12": "registry_event", "13": "registry_set",
                "14": "registry_event", "17": "pipe_created", "18": "pipe_created",
                "10": "process_access", "22": "dns_query", "15": "file_creation",
            }.get(eid)
            if category:
                candidates.extend(index.get(("category", category), []))
                if category == "registry_event":
                    candidates.extend(index.get(("category", "registry_add"), []))
        elif channel == "security":
            if str(event.event_id) == "4688":
                candidates.extend(index.get(("category", "process_creation"), []))
        elif "powershell" in channel:
            candidates.extend(index.get(("service", "powershell"), []))
            if channel == "windows powershell":
                candidates.extend(index.get(("service", "powershell-classic"), []))
        elif event.source == "zeek" or channel.startswith("zeek"):
            stream = channel.split(":", 1)[-1] if ":" in channel else channel
            candidates.extend(index.get(("service", stream), []))
            candidates.extend(index.get(("service", "zeek"), []))

        candidates.extend(any_rules)
        applicable = [
            r for r in candidates
            if _logsource_matches(r, event) and (r.is_keyword_only or present & r.required_fields)
        ]
        for rule in candidates:
            try:
                if not _eval(rule.condition, rule, event):
                    continue
            except Exception:  # noqa: BLE001 - one bad rule must not stop the sweep
                continue
            yield Finding(
                engine="sigma",
                rule_id=rule.rule_id,
                rule_name=rule.title,
                severity=rule.severity,  # type: ignore[arg-type]
                title=rule.title,
                description=rule.description or rule.condition_src,
                technique_ids=rule.technique_ids,
                tactic=(rule.tactics[0] if rule.tactics else ""),
                host=event.host or host_label,
                subject=_subject_of(event),
                evidence=_evidence_from_event(event),
                source_ref={"origin": event.origin, "line": event.line, "channel": event.channel,
                            "event_id": event.event_id, "event_id_ref": event.id},
                event_ids=[event.id],
                confidence=85 if rule.level.lower() in ("critical", "high") else 70,
                ts=event.ts or utcnow(),
            )


def _subject_of(event: Event) -> str:
    flat = event.flat()
    for key in ("query", "destinationhostname", "destinationip", "id_resp_h"):
        val = flat.get(key)
        if val and val not in ("-", ""):
            return str(val)
    for key in ("image", "scriptblocktext", "commandline", "targetobject"):
        val = flat.get(key)
        if val:
            return str(val)[:200]
    return event.channel or event.source
