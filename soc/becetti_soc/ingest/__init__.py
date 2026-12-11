"""Telemetry ingestion: turn real artifacts into normalised :class:`Event`s.

Every loader records the artifact path and 1-based line/record offset so a
finding can always be traced back to the exact evidence that produced it.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator

from ..models import Event, parse_ts

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _eid(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _event_uid(origin: str, line: int, eid: str) -> str:
    raw = f"{origin}:{line}:{eid}".encode("utf-8", "replace")
    return hashlib.sha1(raw).hexdigest()[:16]


# --------------------------------------------------------------------- Sysmon JSONL
_SYSMON_CHANNELS = ("microsoft-windows-sysmon",)


def load_sysmon_jsonl(path: Path) -> Iterator[Event]:
    """Sysmon/Windows events as newline-delimited JSON (Mordor / nxlog / Winlogbeat shape)."""
    for lineno, line in enumerate(path.open("r", encoding="utf-8", errors="replace"), start=1):
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        channel = str(doc.get("Channel") or doc.get("channel") or "")
        eid = _eid(doc.get("EventID") or doc.get("event_id") or doc.get("EventId"))
        source = "sysmon" if "sysmon" in channel.lower() else "windows_security" if channel.lower() == "security" else "evtx"
        ts = parse_ts(doc.get("@timestamp") or doc.get("UtcTime") or doc.get("TimeCreated") or doc.get("EventTime"))
        fields = {k: v for k, v in doc.items() if k not in ("Message", "@timestamp", "tags")}
        yield Event(
            id=_event_uid(str(path), lineno, eid),
            source=source,
            channel=channel,
            event_id=eid,
            provider=str(doc.get("SourceName") or doc.get("Provider") or ""),
            host=str(doc.get("Hostname") or doc.get("host") or doc.get("Computer") or ""),
            user=str(doc.get("User") or doc.get("AccountName") or ""),
            ts=ts,
            message=str(doc.get("Message") or "")[:8000],
            fields=fields,
            origin=str(path),
            line=lineno,
        )


# -------------------------------------------------------------------- Windows EVTX
def load_evtx(path: Path, max_records: int = 200000) -> Iterator[Event]:
    """Parse a real ``.evtx`` file with the python-evtx binary parser."""
    try:
        from Evtx.Evtx import Evtx  # type: ignore
        from Evtx.Views import evtx_file_xml_view  # type: ignore
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            "python-evtx is not installed — run: python -m pip install python-evtx"
        ) from exc

    count = 0
    with Evtx(str(path)) as log:
        for xml, _record in evtx_file_xml_view(log):
            count += 1
            if count > max_records:
                break
            try:
                root = ET.fromstring(xml.encode("utf-8"))
            except ET.ParseError:
                continue
            system = root.find("e:System", _NS)
            if system is None:
                continue
            eid_el = system.find("e:EventID", _NS)
            provider = system.find("e:Provider", _NS)
            time_el = system.find("e:TimeCreated", _NS)
            channel_el = system.find("e:Channel", _NS)
            computer_el = system.find("e:Computer", _NS)
            level_el = system.find("e:Level", _NS)
            eid = _eid(eid_el.text if eid_el is not None else "")
            channel = channel_el.text if channel_el is not None and channel_el.text else ""
            fields: dict[str, Any] = {"Level": level_el.text if level_el is not None else "",
                                      "EventRecordID": (system.findtext("e:EventRecordID", default="", namespaces=_NS))}
            data = root.find("e:EventData", _NS)
            if data is not None:
                for node in data:
                    name = node.get("Name") or "Data"
                    fields[name] = (node.text or "").strip()
            rendered = ""
            if data is not None:
                rendered = " | ".join(f"{k}={v}" for k, v in fields.items() if k not in ("Level", "EventRecordID") and v)
            ts = parse_ts(time_el.get("SystemTime")) if time_el is not None else None
            subject_user = str(fields.get("TargetUserName") or fields.get("SubjectUserName") or "")
            yield Event(
                id=_event_uid(str(path), count, eid),
                source="windows_security" if channel.lower() == "security" else "evtx",
                channel=channel,
                event_id=eid,
                provider=(provider.get("Name") if provider is not None else "") or "",
                host=computer_el.text if computer_el is not None and computer_el.text else "",
                user=subject_user,
                ts=ts,
                message=rendered[:8000],
                fields=fields,
                origin=str(path),
                line=count,
            )


# ----------------------------------------------------------------------- Zeek logs
def load_zeek(path: Path) -> Iterator[Event]:
    """Parse real Zeek logs, both JSON-stream (``{"@stream":"conn",...}``) and classic TSV."""
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        first = fh.readline()
        fh.seek(0)
        is_json = first.lstrip().startswith("{")
        if is_json:
            yield from _load_zeek_json(fh, path)
        else:
            yield from _load_zeek_tsv(fh, path)


def _load_zeek_json(fh, path: Path) -> Iterator[Event]:
    for lineno, line in enumerate(fh, start=1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        stream = str(doc.get("@stream") or path.stem.split("_")[-1].split(".")[0])
        ts = parse_ts(doc.get("ts"))
        fields = {k.replace(".", "_"): v for k, v in doc.items() if not k.startswith("@")}
        summary = _zeek_summary(stream, doc)
        yield Event(
            id=_event_uid(str(path), lineno, stream),
            source="zeek",
            channel=f"zeek:{stream}",
            event_id=stream,
            provider="zeek",
            host=str(doc.get("host") or doc.get("@system") or ""),
            user=str(doc.get("user") or doc.get("id.orig_h") or ""),
            ts=ts,
            message=summary,
            fields=fields,
            origin=str(path),
            line=lineno,
        )


def _load_zeek_tsv(fh, path: Path) -> Iterator[Event]:
    fields: list[str] = []
    types: list[str] = []
    stream = path.stem.split(".")[0]
    for lineno, line in enumerate(fh, start=1):
        line = line.rstrip("\n")
        if line.startswith("#separator"):
            continue
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#types"):
            types = line.split("\t")[1:]
            continue
        if line.startswith("#") or not line.strip():
            continue
        values = line.split("\t")
        doc = {name.replace(".", "_"): values[i] if i < len(values) else "" for i, name in enumerate(fields)}
        if "ts" in doc:
            doc["ts"] = doc["ts"]
        ts = parse_ts(doc.get("ts"))
        yield Event(
            id=_event_uid(str(path), lineno, stream),
            source="zeek", channel=f"zeek:{stream}", event_id=stream, provider="zeek",
            host=str(doc.get("host") or ""), user=str(doc.get("user") or ""),
            ts=ts, message=_zeek_summary(stream, doc), fields=doc,
            origin=str(path), line=lineno,
        )


def _zeek_summary(stream: str, doc: dict[str, Any]) -> str:
    if stream == "conn":
        return (f"conn {doc.get('id.orig_h')}:{doc.get('id.orig_p')} -> "
                f"{doc.get('id.resp_h')}:{doc.get('id.resp_p')} proto={doc.get('proto')} "
                f"service={doc.get('service', '')} dur={doc.get('duration', '')} "
                f"orig_bytes={doc.get('orig_bytes', '')} resp_bytes={doc.get('resp_bytes', '')}")
    if stream == "dns":
        return f"dns query={doc.get('query')} qtype={doc.get('qtype_name')} answers={doc.get('answers')}"
    if stream == "http":
        return (f"http {doc.get('method')} {doc.get('host')}{doc.get('uri')} "
                f"status={doc.get('status_code')} ua={doc.get('user_agent', '')}")
    if stream == "ssl":
        return (f"ssl sni={doc.get('server_name')} version={doc.get('version')} "
                f"issuer={doc.get('issuer', '')} subject={doc.get('subject', '')}")
    if stream == "notice":
        return f"notice {doc.get('note')} msg={doc.get('msg')} src={doc.get('id.orig_h')}"
    if stream == "dce_rpc":
        return f"dce_rpc endpoint={doc.get('endpoint')} operation={doc.get('operation')}"
    if stream == "files":
        return f"file {doc.get('mime_type')} {doc.get('filename') or doc.get('fuid')}"
    if stream == "kerberos":
        return f"kerberos {doc.get('request_type')} success={doc.get('success')} client={doc.get('client')}"
    return f"{stream} " + " ".join(f"{k}={v}" for k, v in list(doc.items())[:6])


# ------------------------------------------------------------------ live Windows
def load_live_windows(channels: list[str], max_events: int = 2000) -> Iterator[Event]:
    """Pull real records from the host's own event log through ``wevtutil``."""
    import subprocess

    for channel in channels:
        try:
            proc = subprocess.run(  # noqa: S603
                ["wevtutil", "qe", channel, "/f:xml", f"/c:{max_events}", "/rd:true"],
                capture_output=True, text=True, errors="replace", timeout=180,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0 or not proc.stdout:
            continue
        # wevtutil prints a sequence of <Events><Event>…</Event></Events> chunks.
        for idx, chunk in enumerate(re.findall(r"<Event\b.*?</Event>", proc.stdout, re.S), start=1):
            try:
                root = ET.fromstring(chunk.encode("utf-8"))
            except ET.ParseError:
                continue
            system = root.find("e:System", _NS)
            if system is None:
                continue
            eid = _eid(system.findtext("e:EventID", default="", namespaces=_NS))
            channel_name = system.findtext("e:Channel", default="", namespaces=_NS)
            time_el = system.find("e:TimeCreated", _NS)
            fields: dict[str, Any] = {}
            data = root.find("e:EventData", _NS)
            if data is not None:
                for node in data:
                    fields[node.get("Name") or "Data"] = (node.text or "").strip()
            yield Event(
                id=_event_uid(f"live:{channel_name}", idx, eid),
                source="sysmon" if "sysmon" in channel_name.lower() else "windows_security",
                channel=channel_name,
                event_id=eid,
                provider=system.findtext("e:Provider", default="", namespaces={**_NS, "e": _NS["e"]}) or "",
                host=system.findtext("e:Computer", default="", namespaces=_NS),
                user=str(fields.get("TargetUserName") or fields.get("SubjectUserName") or ""),
                ts=parse_ts(time_el.get("SystemTime")) if time_el is not None else None,
                message=" | ".join(f"{k}={v}" for k, v in fields.items()),
                fields=fields,
                origin=f"live:{channel_name}",
                line=idx,
            )


# ------------------------------------------------------------------------- dispatch
SUPPORTED_SUFFIXES = {".jsonl", ".ndjson", ".json", ".evtx", ".log", ".tsv"}


def load_artifact(path: Path, max_records: int = 200000) -> Iterator[Event]:
    suffix = path.suffix.lower()
    name = path.name.lower()
    if suffix == ".evtx":
        yield from load_evtx(path, max_records=max_records)
    elif suffix in (".jsonl", ".ndjson"):
        yield from load_sysmon_jsonl(path)
    elif suffix == ".json":
        yield from load_sysmon_jsonl(path)
    elif suffix in (".log", ".tsv"):
        if any(tag in name for tag in ("conn", "dns", "http", "ssl", "notice", "dce_rpc",
                                       "files", "kerberos", "smb", "x509", "weird", "dpd")):
            yield from load_zeek(path)
        else:
            yield from load_sysmon_jsonl(path)
    else:
        raise ValueError(f"unsupported artifact type: {path.name}")
