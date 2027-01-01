"""Turn uploaded records into consistent, bounded event dictionaries."""

import csv
import io
import json
import re
import tempfile
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from defusedxml import ElementTree

EXTENSIONS = (".log", ".txt", ".csv", ".json", ".jsonl", ".ndjson", ".evtx")
MAX_FILES = 10
MAX_EVENTS = 25_000
MAX_RECORD = 65_536
MAX_EXPANDED = 40 * 1024 * 1024


class InvalidLog(ValueError):
    """A message suitable for the upload form."""


ISO = re.compile(r"\b\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?")
SYSLOG = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(\S+)")
# ISO-prefixed syslog with a host and a service. Do not take the service
# itself as a host in lines such as "2026-... sshd Accepted password ...".
ISO_HOST = re.compile(
    r"^(?:<\d+>)?(?:1 )?"
    + ISO.pattern
    + r"\s+([\w.-]+)\s+(?:(?:sshd|sudo|systemd|kernel|login|su)\b|[\w.-]+(?:\[\d+\])?:)",
    re.I,
)
ADDRESS = re.compile(
    r"(?<![\w:.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]{1,44}(?![\w:])"
)
USERNAME = re.compile(
    r"""(?:\b(?:user(?:name)?|account|uid|login)\s*[=:]\s*["']?|\b(?:failed|accepted) (?:password|publickey) for (?:invalid user )?|\b(?:invalid user|user|account) )([\w.@\\$-]+)""",
    re.I,
)
PROCESS = re.compile(r"\b(?:[\w.-]+\.exe|sshd|powershell|sudo|cmd|python|java)\b", re.I)
FILE = re.compile(r"""(?<![^\s"'=,<>])[^\s"'=,<>]+?\.(?:exe|apk|ps1|dll|sh|zip)\b""", re.I)
EVENT_ID = re.compile(r"\bevent\s*id[=: ]+(\d+)", re.I)


def first(pattern, text, group=0):
    match = pattern.search(text)
    return match.group(group) if match else ""


def valid_ip(token):
    try:
        addr = ip_address(token.strip("[]"))
        return str(getattr(addr, "ipv4_mapped", None) or addr)
    except ValueError:
        return ""


def timestamp(value, syslog):
    try:
        if value:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo:
                dt = dt.astimezone(UTC).replace(tzinfo=None)
        elif syslog:
            year = datetime.now(UTC).year
            dt = datetime.strptime(f"{year} {syslog[1]}", "%Y %b %d %H:%M:%S")
        else:
            return ""
        return dt.isoformat(sep=" ")
    except (ValueError, OverflowError):
        return ""


def event_from(raw, fields=None, kind=""):
    # Ignore punctuation and case differences between common field names.
    data = {
        re.sub(r"[^a-z0-9]", "", str(k).lower()): str(v).strip()
        for k, v in (fields or {}).items()
        if isinstance(v, (str, int, float))
    }

    def get(*names):
        return next((data[k] for k in names if data.get(k)), "")

    message = get("message", "event", "description", "msg", "action", "activity") or raw
    syslog = SYSLOG.search(message)
    eid = get("eventid", "eventcode") or first(EVENT_ID, message, 1)
    ip = get(
        "ip",
        "sourceip",
        "srcip",
        "ipaddress",
        "clientip",
        "remoteaddr",
        "remoteaddress",
        "sourceaddress",
    )
    if ip:
        ip = valid_ip(ip)
    else:
        ip = next((s for token in ADDRESS.finditer(message) if (s := valid_ip(token[0]))), "")
    if not kind:
        if eid or "microsoft-windows" in message.lower():
            kind = "windows"
        elif syslog or re.search(r"\b(?:sshd|sudo)\b", message):
            kind = "linux"
        elif re.search(r"\b(android|ios|logcat)\b", message, re.I):
            kind = "mobile"
        else:
            kind = "text"
    return dict(
        raw=raw,
        event=message,
        log_type=kind,
        timestamp=timestamp(
            get("timestamp", "datetime", "time", "timecreated", "systemtime", "eventtime")
            or first(ISO, message),
            syslog,
        ),
        source=get(
            "destinationhost",
            "desthost",
            "dsthost",
            "host",
            "hostname",
            "computer",
            "device",
            "source",
        )
        or (syslog[2] if syslog else first(ISO_HOST, message, 1)),
        ip=ip,
        user=get(
            "targetusername", "user", "username", "account", "accountname", "uid", "subjectusername"
        )
        or first(USERNAME, message, 1),
        process=get("process", "processname", "image", "application", "newprocessname")
        or first(PROCESS, message),
        file=get("file", "filename", "filepath", "targetfilename") or first(FILE, message),
        event_id=eid,
        outcome=get("outcome", "eventoutcome", "status", "result").lower(),
    )


def windows_event(xml):
    root = ElementTree.fromstring(xml)
    system = root.find("{*}System")
    if system is None:
        raise InvalidLog("A Windows event has no System element.")
    fields = {
        node.get("Name"): node.text for node in root.findall(".//{*}Data") if node.get("Name")
    }
    code = system.findtext("{*}EventID") or ""
    created = system.find("{*}TimeCreated")
    label = {"4624": "Successful logon", "4625": "Failed logon"}.get(code, "Windows event")
    fields.update(
        eventid=code,
        computer=system.findtext("{*}Computer"),
        systemtime=created.get("SystemTime") if created is not None else "",
        message=f"{label} · Event ID {code}",
    )
    return event_from(xml, fields, "windows")


def evtx_records(content):
    if len(content) < 4096 or not content.startswith(b"ElfFile\x00"):
        raise InvalidLog("The file is missing a Windows EVTX header.")
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise InvalidLog("Install python-evtx to read Windows event logs.") from exc
    # Evtx requires a real path. Only the temporary directory determines it.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "input.evtx"
        path.write_bytes(content)
        try:
            with Evtx(str(path)) as reader:
                for record in reader.records():
                    xml = record.xml()
                    if len(xml) > MAX_RECORD:
                        raise InvalidLog("A Windows event exceeds 65,536 characters.")
                    yield windows_event(xml)
        except InvalidLog:
            raise
        except Exception as exc:  # python-evtx can raise several low-level decoding errors
            raise InvalidLog(
                "Unable to decode this EVTX file. Check its format and integrity."
            ) from exc


def structured(obj, kind, number, raw=None):
    if not isinstance(obj, dict) or not obj:
        raise InvalidLog(f"Record {number} must be a nonempty JSON object.")
    normalized = json.dumps(obj, ensure_ascii=False, allow_nan=False)
    normalized.encode("utf-8")  # Reject JSON with unpaired Unicode surrogates.
    return event_from(raw or normalized, obj, kind)


def records(content, ext):
    if ext == ".evtx":
        yield from evtx_records(content)
        return
    try:
        codec = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = content.decode(codec)
    except UnicodeError as exc:
        raise InvalidLog("Use UTF-8 or UTF-16 with a byte order mark.") from exc
    if "\x00" in text:
        raise InvalidLog("This looks like binary data. Choose a text log or an EVTX file.")
    try:
        if ext == ".csv":
            reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            names = reader.fieldnames
            if (
                not names
                or len(names) > 200
                or any(not k.strip() for k in names)
                or len(set(names)) != len(names)
            ):
                raise InvalidLog("Use a CSV with 1–200 unique, named columns.")
            for row in reader:
                if None in row or None in row.values():
                    raise InvalidLog(
                        f"Column count does not match the header at CSV line {reader.line_num}."
                    )
                if any(v.strip() for v in row.values()):
                    yield structured(row, "csv", reader.line_num)
        elif ext == ".json":
            obj = json.loads(text)
            for i, item in enumerate(obj if isinstance(obj, list) else [obj], 1):
                yield structured(
                    item, "json", i, text.strip() if not isinstance(obj, list) else None
                )
        else:
            for i, line in enumerate(io.StringIO(text, newline=None), 1):
                line = line.rstrip("\n")
                if len(line) > MAX_RECORD:
                    raise InvalidLog(f"Line {i} exceeds 65,536 characters.")
                if not line.strip():
                    continue
                if ext in (".jsonl", ".ndjson"):
                    yield structured(json.loads(line), "json", i, line)
                else:
                    yield event_from(line)
    except InvalidLog:
        raise
    except json.JSONDecodeError as exc:
        line = exc.lineno if ext == ".json" else i
        raise InvalidLog(f"Invalid JSON at line {line}, column {exc.colno}.") from exc
    except (ValueError, csv.Error, RecursionError) as exc:
        raise InvalidLog("Unable to read a structured record. Check its size and format.") from exc


def parse_files(files):
    if not 1 <= len(files) <= MAX_FILES:
        raise InvalidLog(f"Select between 1 and {MAX_FILES} log files.")
    events = []
    expanded = 0
    for name, content in files:
        ext = Path(name).suffix.lower()
        if ext not in EXTENSIONS:
            raise InvalidLog("Unsupported file type. Choose a listed log format.")
        start = len(events)
        for number, row in enumerate(records(content, ext), 1):
            if any("\x00" in str(v) for v in row.values()):
                raise InvalidLog("Unexpected null character in an event.")
            expanded += len(row["raw"])
            if len(row["raw"]) > MAX_RECORD or expanded > MAX_EXPANDED:
                raise InvalidLog("Records exceed the size limit. Split the file into smaller logs.")
            if len(events) >= MAX_EVENTS:
                raise InvalidLog("An investigation supports up to 25,000 events.")
            row.update(filename=name, record_no=number)
            events.append(row)
        if len(events) == start:
            raise InvalidLog(f"No events found in {name}.")
    return events
